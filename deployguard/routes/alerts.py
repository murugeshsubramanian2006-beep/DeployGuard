"""Routes for Stage 7: Security Alerts and Alert Management."""

from __future__ import annotations

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

from deployguard.database import get_db
from deployguard.models import (
    get_alert_counts,
    get_alert_detail,
    get_scan,
    list_alert_audit_history,
    list_alert_notes,
    list_alerts_page,
)
from deployguard.routes.auth import login_required
from deployguard.services.alerts import (
    ALLOWED_STATUS_TRANSITIONS,
    VALID_ALERT_STATUSES,
    VALID_CHANGE_TYPES,
    VALID_SEVERITIES,
    AlertError,
    AlertNotFoundError,
    AlertTransitionError,
    add_investigation_note,
    transition_alert_status,
)
from deployguard.services.containment import (
    ContainmentError,
    StaleAlertError,
    approve_alert_change,
)

alerts_bp = Blueprint("alerts", __name__, url_prefix="/alerts")

ALERTS_PAGE_SIZE = 25
FILTERABLE_STATUSES: tuple[str, ...] = (
    *VALID_ALERT_STATUSES,
    "APPROVED",
)


def _render_alert_detail(alert_id: int, status_code: int = 200):
    db = get_db()
    alert = get_alert_detail(db, alert_id)
    if alert is None:
        abort(404)

    scan = get_scan(db, alert["scan_id"]) if alert["scan_id"] is not None else None
    notes = list_alert_notes(db, alert_id)
    history = list_alert_audit_history(db, alert_id)
    allowed_next = ALLOWED_STATUS_TRANSITIONS.get(alert["status"], set())

    return (
        render_template(
            "alert_detail.html",
            alert=alert,
            scan=scan,
            notes=notes,
            history=history,
            allowed_next=allowed_next,
        ),
        status_code,
    )


@alerts_bp.get("")
@alerts_bp.get("/")
@login_required
def list_view():
    """List security alerts with search, status/severity/type filters, and pagination."""
    db = get_db()
    query = request.args.get("q", "").strip()[:200]

    raw_status = request.args.get("status", "all").strip().upper()
    status_filter = raw_status if raw_status in FILTERABLE_STATUSES else "all"

    raw_severity = request.args.get("severity", "all").strip().upper()
    severity_filter = raw_severity if raw_severity in VALID_SEVERITIES else "all"

    raw_type = request.args.get("type", "all").strip().upper()
    type_filter = raw_type if raw_type in VALID_CHANGE_TYPES else "all"

    app_id: int | None = None
    raw_app_id = request.args.get("app_id", "").strip()
    if raw_app_id:
        try:
            app_id = int(raw_app_id)
        except ValueError:
            app_id = None

    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1

    alerts, total = list_alerts_page(
        db,
        query=query,
        status=status_filter,
        severity=severity_filter,
        change_type=type_filter,
        app_id=app_id,
        limit=ALERTS_PAGE_SIZE,
        offset=(page - 1) * ALERTS_PAGE_SIZE,
    )
    total_pages = max(1, (total + ALERTS_PAGE_SIZE - 1) // ALERTS_PAGE_SIZE)
    counts = get_alert_counts(db)

    return render_template(
        "alerts.html",
        alerts=alerts,
        counts=counts,
        total=total,
        query=query,
        status_filter=status_filter,
        severity_filter=severity_filter,
        type_filter=type_filter,
        app_id=app_id,
        page=page,
        total_pages=total_pages,
        valid_statuses=FILTERABLE_STATUSES,
        valid_severities=VALID_SEVERITIES,
        valid_types=VALID_CHANGE_TYPES,
    )


@alerts_bp.get("/<int:alert_id>")
@login_required
def detail_view(alert_id: int):
    """Display full details, hashes, scan context, notes, and history for one alert."""
    return _render_alert_detail(alert_id, 200)


@alerts_bp.post("/<int:alert_id>/status")
@login_required
def update_status_view(alert_id: int):
    """Validate and apply an administrator status change on an alert."""
    db = get_db()
    alert = get_alert_detail(db, alert_id)
    if alert is None:
        abort(404)

    expected_app_id = request.form.get("application_id", "").strip()
    if expected_app_id:
        try:
            if int(expected_app_id) != int(alert["application_id"]):
                abort(404)
        except ValueError:
            abort(400)

    new_status = request.form.get("status", "").strip().upper()
    note = request.form.get("note", "").strip()

    try:
        updated = transition_alert_status(
            db,
            alert_id=alert_id,
            new_status=new_status,
            user_id=g.user["id"],
            note=note,
        )
    except AlertNotFoundError:
        abort(404)
    except (AlertTransitionError, AlertError) as exc:
        flash(str(exc), "error")
        return _render_alert_detail(alert_id, 400)

    flash(
        f"Alert #{alert_id} status updated to {updated['status']}. "
        "The trusted baseline was not modified.",
        "success",
    )
    return redirect(url_for("alerts.detail_view", alert_id=alert_id))


@alerts_bp.post("/<int:alert_id>/approve")
@login_required
def approve_view(alert_id: int):
    """Explicitly approve a legitimate file change and update only that file's baseline."""
    db = get_db()
    alert = get_alert_detail(db, alert_id)
    if alert is None:
        abort(404)

    expected_app_id = request.form.get("application_id", "").strip()
    if expected_app_id:
        try:
            if int(expected_app_id) != int(alert["application_id"]):
                abort(404)
        except ValueError:
            abort(400)

    note = request.form.get("note", "").strip()
    try:
        approve_alert_change(
            db,
            alert_id=alert_id,
            user_id=g.user["id"],
            explanation=note,
            allowed_roots=current_app.config.get("ALLOWED_MONITORING_ROOTS"),
        )
    except AlertNotFoundError:
        abort(404)
    except (StaleAlertError, AlertTransitionError, ContainmentError, AlertError) as exc:
        flash(str(exc), "error")
        return _render_alert_detail(alert_id, 400)

    flash(
        f"Alert #{alert_id} approved. The trusted baseline was updated for "
        f"'{alert['relative_path']}' only.",
        "success",
    )
    return redirect(url_for("alerts.detail_view", alert_id=alert_id))


@alerts_bp.post("/<int:alert_id>/notes")
@login_required
def add_note_view(alert_id: int):
    """Add an administrator investigation note to an alert."""
    db = get_db()
    alert = get_alert_detail(db, alert_id)
    if alert is None:
        abort(404)

    note = request.form.get("note", "")
    try:
        add_investigation_note(
            db,
            alert_id=alert_id,
            user_id=g.user["id"],
            note=note,
        )
    except AlertNotFoundError:
        abort(404)
    except AlertError as exc:
        flash(str(exc), "error")
        return _render_alert_detail(alert_id, 400)

    flash("Investigation note saved.", "success")
    return redirect(url_for("alerts.detail_view", alert_id=alert_id))
