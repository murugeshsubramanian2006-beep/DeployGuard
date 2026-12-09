"""Authentication routes, session expiration, CSRF protection, and decorators."""

from __future__ import annotations

import hmac
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import urlparse

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from deployguard.database import get_db
from deployguard.models import (
    authenticate_user,
    count_alerts_for_scan,
    get_alert_counts,
    get_application_counts,
    get_latest_scan,
    get_user_by_id,
    list_applications,
    list_recent_alerts,
)
from deployguard.security import generate_csrf_token
from deployguard.services.scheduler import (
    MAX_SCAN_INTERVAL_SECONDS,
    MIN_SCAN_INTERVAL_SECONDS,
    get_monitoring_config,
    parse_bool_setting,
    update_monitoring_config,
)

auth_bp = Blueprint("auth", __name__)

STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
GENERIC_LOGIN_ERROR = "Invalid username or password."


def _wants_json_response() -> bool:
    """Return True if the client explicitly requests JSON (API calls)."""
    if request.path.startswith("/api/"):
        return True
    accept = request.accept_mimetypes
    return accept.accept_json and not accept.accept_html


def is_safe_redirect_url(target: str | None) -> bool:
    """Verify that a redirect target is a safe local relative path."""
    if not target:
        return False
    cleaned = target.strip()
    if not cleaned.startswith("/") or cleaned.startswith("//"):
        return False
    parsed = urlparse(cleaned)
    return parsed.scheme == "" and parsed.netloc == ""


def get_csrf_token() -> str:
    """Return the active session CSRF token, generating one if absent."""
    token = session.get("csrf_token")
    if not isinstance(token, str) or not token:
        token = generate_csrf_token()
        session["csrf_token"] = token
    return token


def verify_csrf_request() -> bool:
    """Validate the CSRF token on state-changing requests."""
    session_token = session.get("csrf_token")
    submitted_token = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRF-Token")
        or ""
    )
    if not session_token or not submitted_token:
        return False
    return hmac.compare_digest(str(session_token), str(submitted_token))


def enforce_session_and_csrf() -> object | None:
    """Before-request hook: load g.user, enforce session timeout, and verify CSRF."""
    g.user = None

    # 1. Enforce server-side session expiration when a user session exists
    user_id = session.get("user_id")
    if user_id is not None:
        now = datetime.now(timezone.utc)
        last_activity_raw = session.get("last_activity")
        lifetime = current_app.config.get("PERMANENT_SESSION_LIFETIME")

        expired = False
        if last_activity_raw and lifetime is not None:
            try:
                last_activity = datetime.fromisoformat(last_activity_raw)
                if last_activity.tzinfo is None:
                    last_activity = last_activity.replace(tzinfo=timezone.utc)
                if (now - last_activity) > lifetime:
                    expired = True
            except ValueError:
                expired = True
        else:
            expired = True

        if expired:
            session.clear()
            if _wants_json_response():
                return (
                    jsonify({"error": "Session expired. Please sign in again."}),
                    401,
                )
            flash("Your session has expired. Please sign in again.", "warning")
            return redirect(url_for("auth.login"))

        user = get_user_by_id(get_db(), int(user_id))
        if user is None:
            session.clear()
        else:
            g.user = user
            session["last_activity"] = now.isoformat()

    # 2. Enforce CSRF protection on all state-changing HTTP methods
    if request.method in STATE_CHANGING_METHODS:
        if not verify_csrf_request():
            if _wants_json_response():
                return jsonify({"error": "Invalid or missing CSRF token."}), 400
            abort(400, description="Invalid or missing CSRF token.")

    return None


def login_required(view):
    """Decorator that restricts access to authenticated administrator sessions."""

    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if g.get("user") is None:
            if _wants_json_response():
                return jsonify({"error": "Authentication required."}), 401
            next_url = request.full_path if request.query_string else request.path
            return redirect(url_for("auth.login", next=next_url))
        return view(*args, **kwargs)

    return wrapped_view


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Render and process the administrator login form."""
    if g.get("user") is not None:
        return redirect(url_for("auth.dashboard"))

    error_message: str | None = None
    username_value = ""

    if request.method == "POST":
        username_value = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username_value or not password:
            error_message = "Username and password are required."
        else:
            user = authenticate_user(get_db(), username_value, password)
            if user is None:
                error_message = GENERIC_LOGIN_ERROR
            else:
                # Rotate session state on successful login to prevent session fixation
                session.clear()
                session.permanent = True
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["role"] = user["role"]
                session["last_activity"] = datetime.now(timezone.utc).isoformat()
                session["csrf_token"] = generate_csrf_token()

                next_url = request.args.get("next") or request.form.get("next")
                if is_safe_redirect_url(next_url):
                    return redirect(next_url)
                return redirect(url_for("auth.dashboard"))

    # Ensure a CSRF token is present in the session for rendering the login form
    get_csrf_token()
    status_code = 401 if error_message == GENERIC_LOGIN_ERROR else (
        400 if error_message else 200
    )
    return (
        render_template(
            "login.html",
            error_message=error_message,
            username_value=username_value,
            next_url=request.args.get("next", ""),
        ),
        status_code,
    )


@auth_bp.post("/logout")
@login_required
def logout():
    """Terminate the active administrator session."""
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("auth.login"))


@auth_bp.get("/")
@login_required
def index():
    """Redirect authenticated root requests to the dashboard."""
    return redirect(url_for("auth.dashboard"))


def _build_dashboard_context(db) -> dict:
    app_counts = get_application_counts(db)
    recent_apps = list_applications(db)[:5]
    alert_counts = get_alert_counts(db)
    recent_alerts = list_recent_alerts(db, limit=5)

    monitoring_config = get_monitoring_config(db)
    scheduler = current_app.extensions.get("monitoring_scheduler")
    scheduler_status = (
        scheduler.get_status()
        if scheduler is not None
        else {"running": False, "last_cycle_at": None, "next_run_at": None}
    )

    last_scheduled_scan = get_latest_scan(db, trigger_type="scheduled")
    latest_scan = get_latest_scan(db)
    latest_scan_alert_count = (
        count_alerts_for_scan(db, latest_scan["id"]) if latest_scan is not None else 0
    )

    return {
        "app_counts": app_counts,
        "recent_apps": recent_apps,
        "alert_counts": alert_counts,
        "recent_alerts": recent_alerts,
        "monitoring": {
            "auto_monitoring_enabled": monitoring_config["auto_monitoring_enabled"],
            "scan_interval_seconds": monitoring_config["scan_interval_seconds"],
            "min_interval": MIN_SCAN_INTERVAL_SECONDS,
            "max_interval": MAX_SCAN_INTERVAL_SECONDS,
            "scheduler_running": scheduler_status["running"],
            "next_run_at": scheduler_status["next_run_at"],
            "last_scheduled_scan": last_scheduled_scan,
            "latest_scan": latest_scan,
            "latest_scan_alert_count": latest_scan_alert_count,
        },
    }


@auth_bp.get("/dashboard")
@login_required
def dashboard():
    """Protected dashboard displaying real application, scan, and alert summaries."""
    return render_template("dashboard.html", **_build_dashboard_context(get_db()))


@auth_bp.post("/monitoring/settings")
@login_required
def update_monitoring_settings():
    """Enable/disable automated periodic scanning and update the scan interval."""
    db = get_db()
    enabled_raw = request.form.get("auto_monitoring_enabled")
    auto_enabled = parse_bool_setting(enabled_raw, default=False)
    interval_raw = request.form.get("scan_interval_seconds", "")

    try:
        updated = update_monitoring_config(
            db,
            auto_monitoring_enabled=auto_enabled,
            scan_interval_seconds=interval_raw,
            user_id=g.user["id"],
        )
    except ValueError as exc:
        flash(str(exc), "error")
        return render_template("dashboard.html", **_build_dashboard_context(db)), 400

    scheduler = current_app.extensions.get("monitoring_scheduler")
    if scheduler is not None:
        scheduler.notify_settings_changed()

    state = "enabled" if updated["auto_monitoring_enabled"] else "disabled"
    flash(
        f"Automated periodic monitoring {state} "
        f"(interval: {updated['scan_interval_seconds']} seconds).",
        "success",
    )
    return redirect(url_for("auth.dashboard"))
