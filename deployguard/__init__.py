"""DeployGuard Flask application factory."""

from __future__ import annotations

import os
import threading
from typing import Any

from flask import Flask, jsonify

from config import get_config
from deployguard.cli import register_cli
from deployguard.database import init_app_db
from deployguard.routes.alerts import alerts_bp
from deployguard.routes.applications import applications_bp
from deployguard.routes.auth import (
    auth_bp,
    enforce_session_and_csrf,
    get_csrf_token,
)
from deployguard.routes.legal import legal_bp
from deployguard.services.scheduler import start_scheduler_for_app

_scheduler_guard_lock = threading.Lock()
_scheduler_started_pid: int | None = None


def should_start_scheduler(app: Flask) -> bool:
    """Guard against starting multiple background scheduler instances.

    Prevents duplicate schedulers under Flask's debug reloader (which spawns a
    parent watcher and a child worker) as well as repeated factory calls within
    the same process.
    """
    if app.config.get("TESTING"):
        return False
    if not app.config.get("ENABLE_SCHEDULER", True):
        return False

    # In Flask debug mode, only start the scheduler in the reloader child process.
    if app.debug and os.environ.get("WERKZEUG_RUN_MAIN") != "true":
        return False

    return True


def claim_scheduler_slot() -> bool:
    """Atomically claim the single scheduler slot for the current OS process."""
    global _scheduler_started_pid
    current_pid = os.getpid()
    with _scheduler_guard_lock:
        if _scheduler_started_pid == current_pid:
            return False
        _scheduler_started_pid = current_pid
        return True


def release_scheduler_slot() -> None:
    """Release the scheduler slot (used on clean shutdown or in tests)."""
    global _scheduler_started_pid
    with _scheduler_guard_lock:
        _scheduler_started_pid = None


def create_app(
    env_name: str | None = None,
    config_overrides: dict[str, Any] | None = None,
) -> Flask:
    """Create and configure the DeployGuard Flask application."""
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )

    config_cls = get_config(env_name)
    app.config.from_object(config_cls)
    if config_overrides:
        app.config.update(config_overrides)

    # Initialize SQLite schema and request teardown
    init_app_db(app)

    # Register blueprints, security hooks, template helpers, and CLI commands
    app.before_request(enforce_session_and_csrf)

    @app.context_processor
    def inject_security_context():
        return {"csrf_token": get_csrf_token}

    app.register_blueprint(auth_bp)
    app.register_blueprint(applications_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(legal_bp)
    register_cli(app)

    # Start single-instance background scheduler when permitted by deployment guards
    start_scheduler_for_app(
        app,
        should_start_fn=should_start_scheduler,
        claim_slot_fn=claim_scheduler_slot,
        release_slot_fn=release_scheduler_slot,
    )

    # Minimal health check endpoint for backend verification
    @app.get("/health")
    def health_check():
        return jsonify({"status": "ok", "service": "DeployGuard"}), 200

    return app
