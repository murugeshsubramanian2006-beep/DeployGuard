"""Routes for Stage 4: Application Registration and Management."""

from __future__ import annotations

import json
import sqlite3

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
    BaselineError,
    BaselineExistsError,
    BaselineNotAllowedError,
    ScanError,
    ScanInProgressError,
    ScanNotAllowedError,
    count_unresolved_alerts_for_application,
    create_application,
    delete_application,
    get_application,
    get_application_by_name,
    get_application_by_path,
    get_baseline_files_page,
    get_scan_results,
    list_applications,
    list_scans_for_application,
    set_application_monitoring,
)
from deployguard.routes.auth import is_safe_redirect_url, login_required
from deployguard.security import validate_monitoring_directory
from deployguard.services.baseline import create_baseline_for_application
from deployguard.services.containment import ContainmentError, release_containment
from deployguard.services.scanner import run_integrity_scan

applications_bp = Blueprint("applications", __name__, url_prefix="/applications")

MAX_APP_NAME_LENGTH = 100
MAX_DESCRIPTION_LENGTH = 500
BASELINE_PAGE_SIZE = 100


@applications_bp.app_template_filter("filesize")
def filesize_filter(value) -> str:
    """Format a byte count as a short human-readable size."""
    try:
        size = float(value)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


@applications_bp.app_template_filter("utc")
def utc_filter(value) -> str:
    """Format an ISO-8601 UTC timestamp as 'YYYY-MM-DD HH:MM:SS'."""
    if not value:
        return ""
    return str(value)[:19].replace("T", " ")


@applications_bp.app_template_filter("duration_ms")
def duration_ms_filter(value) -> str:
    """Format a duration in milliseconds as a concise human-readable string."""
    try:
        ms = max(0, int(value))
    except (TypeError, ValueError):
        return "0 ms"
    if ms < 1000:
        return f"{ms} ms"
    seconds = ms / 1000.0
    if seconds < 60:
        return f"{seconds:.2f} s"
    minutes, rem = divmod(seconds, 60)
    return f"{int(minutes)}m {rem:.1f}s"


def _parse_json_dict(raw_value) -> dict:
    try:
        parsed = json.loads(raw_value or "{}")
        return parsed if isinstance(parsed, dict) else {}
    except (ValueError, TypeError):
        return {}


def _parse_baseline_details(app_row) -> dict:
    try:
        return _parse_json_dict(app_row["baseline_details"])
    except (IndexError, KeyError):
        return {}


def _parse_scan_details(scan_row) -> dict:
    if scan_row is None:
        return {}
    try:
        return _parse_json_dict(scan_row["scan_details"])
    except (IndexError, KeyError):
        return {}


@applications_bp.get("")
@applications_bp.get("/")
@login_required
def list_view():
    """List all registered applications with optional search and status filter."""
    db = get_db()
    all_apps = list_applications(db)

    query = request.args.get("q", "").strip()
    status_filter = request.args.get("status", "all").strip().lower()

    filtered = []
    for app_row in all_apps:
        if status_filter == "enabled" and not app_row["monitoring_enabled"]:
            continue
        if status_filter == "disabled" and app_row["monitoring_enabled"]:
            continue
        if query:
            q_lower = query.lower()
            haystack = (
                f"{app_row['name']} {app_row['description']} {app_row['root_path']}"
            ).lower()
            if q_lower not in haystack:
                continue
        filtered.append(app_row)

    return render_template(
        "applications.html",
        applications=filtered,
        total_count=len(all_apps),
        query=query,
        status_filter=status_filter,
    )


@applications_bp.route("/new", methods=["GET", "POST"])
@login_required
def register_view():
    """Register a new local application directory for future monitoring."""
    errors: dict[str, str] = {}
    form_data = {
        "name": "",
        "description": "",
        "root_path": "",
    }

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        root_path = request.form.get("root_path", "").strip()

        form_data = {
            "name": name,
            "description": description,
            "root_path": root_path,
        }

        if not name:
            errors["name"] = "Application name is required."
        elif len(name) > MAX_APP_NAME_LENGTH:
            errors["name"] = (
                f"Application name must be {MAX_APP_NAME_LENGTH} characters or fewer."
            )

        if len(description) > MAX_DESCRIPTION_LENGTH:
            errors["description"] = (
                f"Description must be {MAX_DESCRIPTION_LENGTH} characters or fewer."
            )

        allowed_roots = current_app.config.get("ALLOWED_MONITORING_ROOTS")
        is_valid_path, canonical_path, path_error = validate_monitoring_directory(
            root_path, allowed_roots=allowed_roots
        )
        if not is_valid_path or not canonical_path:
            errors["root_path"] = path_error or "Invalid directory path."

        db = get_db()
        if "name" not in errors and get_application_by_name(db, name) is not None:
            errors["name"] = "An application with this name is already registered."

        if (
            "root_path" not in errors
            and canonical_path is not None
            and get_application_by_path(db, canonical_path) is not None
        ):
            errors["root_path"] = (
                "This directory is already registered under another application."
            )

        if not errors and canonical_path is not None:
            try:
                app_id = create_application(
                    db,
                    name=name,
                    description=description,
                    root_path=canonical_path,
                    monitoring_enabled=True,
                    user_id=g.user["id"],
                )
            except sqlite3.IntegrityError:
                errors["general"] = (
                    "This application name or directory is already registered."
                )
            else:
                flash(f"Application '{name}' registered successfully.", "success")
                return redirect(url_for("applications.detail_view", app_id=app_id))

        return (
            render_template(
                "application_new.html",
                form_data=form_data,
                errors=errors,
            ),
            400,
        )

    return render_template(
        "application_new.html",
        form_data=form_data,
        errors=errors,
    )


def _render_app_detail(app_id: int, status_code: int = 200):
    db = get_db()
    app_row = get_application(db, app_id)
    if app_row is None:
        abort(404)

    recent_scans = list_scans_for_application(db, app_id, limit=10)
    latest_scan = recent_scans[0] if recent_scans else None
    previous_scans = recent_scans[1:] if len(recent_scans) > 1 else []
    latest_scan_results = (
        get_scan_results(db, latest_scan["id"]) if latest_scan is not None else []
    )
    unresolved_alert_count = count_unresolved_alerts_for_application(db, app_id)

    return (
        render_template(
            "application_detail.html",
            application=app_row,
            baseline_details=_parse_baseline_details(app_row),
            latest_scan=latest_scan,
            latest_scan_results=latest_scan_results,
            latest_scan_details=_parse_scan_details(latest_scan),
            previous_scans=previous_scans,
            unresolved_alert_count=unresolved_alert_count,
        ),
        status_code,
    )


@applications_bp.get("/<int:app_id>")
@login_required
def detail_view(app_id: int):
    """Display stored metadata, containment state, baseline, and scan results."""
    return _render_app_detail(app_id, 200)


@applications_bp.post("/<int:app_id>/containment/release")
@login_required
def release_containment_view(app_id: int):
    """Explicitly release logical containment mode once all alerts are resolved."""
    db = get_db()
    app_row = get_application(db, app_id)
    if app_row is None:
        abort(404)

    note = request.form.get("note", "").strip()
    try:
        release_containment(db, app_id, user_id=g.user["id"], note=note)
    except LookupError:
        abort(404)
    except ContainmentError as exc:
        flash(str(exc), "error")
        return _render_app_detail(app_id, 400)

    flash(
        f"Containment mode released for '{app_row['name']}'. "
        "Normal monitoring continues with the preserved trusted baseline.",
        "success",
    )
    return redirect(url_for("applications.detail_view", app_id=app_id))


@applications_bp.post("/<int:app_id>/scan")
@login_required
def run_scan_view(app_id: int):
    """Run a manual read-only integrity scan against the application's trusted baseline."""
    db = get_db()
    app_row = get_application(db, app_id)
    if app_row is None:
        abort(404)

    try:
        report = run_integrity_scan(
            db,
            app_id,
            trigger_type="manual",
            allowed_roots=current_app.config.get("ALLOWED_MONITORING_ROOTS"),
            user_id=g.user["id"],
        )
    except ScanNotAllowedError as exc:
        flash(str(exc), "error")
    except ScanInProgressError as exc:
        flash(str(exc), "warning")
    except ScanError as exc:
        flash(f"Integrity scan failed. {exc}", "error")
    except LookupError:
        abort(404)
    else:
        if report.total_changes > 0 or report.failed_count > 0:
            category = "warning"
        else:
            category = "success"
        flash(
            f"Integrity scan completed for '{app_row['name']}': "
            f"{report.modified_count} modified, {report.added_count} added, "
            f"{report.deleted_count} deleted, {report.unchanged_count} unchanged.",
            category,
        )

    return redirect(url_for("applications.detail_view", app_id=app_id))


@applications_bp.post("/<int:app_id>/baseline")
@login_required
def create_baseline_view(app_id: int):
    """Create the initial trusted SHA-256 baseline for an enabled application."""
    db = get_db()
    app_row = get_application(db, app_id)
    if app_row is None:
        abort(404)

    try:
        result = create_baseline_for_application(
            db,
            app_id,
            g.user["id"],
            allowed_roots=current_app.config.get("ALLOWED_MONITORING_ROOTS"),
        )
    except BaselineNotAllowedError as exc:
        flash(str(exc), "error")
    except BaselineExistsError:
        flash(
            "A trusted baseline already exists for this application. It was not replaced. "
            "An explicit rebuild workflow will be provided in a later stage.",
            "warning",
        )
    except BaselineError as exc:
        flash(f"Baseline creation failed. {exc}", "error")
    except LookupError:
        abort(404)
    else:
        category = "warning" if result.failed_count else "success"
        flash(
            f"Baseline created for '{app_row['name']}': {result.hashed_count} file(s) hashed, "
            f"{result.excluded_count} excluded, {result.failed_count} failed.",
            category,
        )

    return redirect(url_for("applications.detail_view", app_id=app_id))


@applications_bp.get("/<int:app_id>/baseline-files")
@login_required
def baseline_files_view(app_id: int):
    """List stored baseline file records with search and pagination."""
    db = get_db()
    app_row = get_application(db, app_id)
    if app_row is None:
        abort(404)

    query = request.args.get("q", "").strip()[:200]
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1

    rows, total = get_baseline_files_page(
        db,
        app_id,
        query=query,
        limit=BASELINE_PAGE_SIZE,
        offset=(page - 1) * BASELINE_PAGE_SIZE,
    )
    total_pages = max(1, (total + BASELINE_PAGE_SIZE - 1) // BASELINE_PAGE_SIZE)

    return render_template(
        "baseline_files.html",
        application=app_row,
        files=rows,
        total=total,
        query=query,
        page=page,
        total_pages=total_pages,
    )


@applications_bp.post("/<int:app_id>/toggle")
@login_required
def toggle_monitoring(app_id: int):
    """Enable or disable monitoring status for a registered application."""
    db = get_db()
    app_row = get_application(db, app_id)
    if app_row is None:
        abort(404)

    new_state = not bool(app_row["monitoring_enabled"])
    set_application_monitoring(db, app_id, new_state)
    state_label = "enabled" if new_state else "disabled"
    flash(
        f"Monitoring {state_label} for '{app_row['name']}'.",
        "success",
    )

    next_url = request.form.get("next")
    if is_safe_redirect_url(next_url):
        return redirect(next_url)
    return redirect(url_for("applications.detail_view", app_id=app_id))


@applications_bp.post("/<int:app_id>/delete")
@login_required
def delete_view(app_id: int):
    """Remove a registered application from DeployGuard without touching disk files."""
    db = get_db()
    app_row = get_application(db, app_id)
    if app_row is None:
        abort(404)

    app_name = app_row["name"]
    delete_application(db, app_id, user_id=g.user["id"])
    flash(
        f"Application '{app_name}' was removed from DeployGuard. Local files on disk were not modified.",
        "success",
    )
    return redirect(url_for("applications.list_view"))
