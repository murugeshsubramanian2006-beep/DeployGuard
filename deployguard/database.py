"""SQLite database connection management, schema initialization, and transactions."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from flask import Flask, current_app, g

from deployguard.security import hash_password

DEFAULT_EXCLUSION_RULES = [
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
    "*.pyc",
    "*.pyo",
    "*.tmp",
    "*.swp",
    "*.log",
    ".DS_Store",
    "Thumbs.db",
]

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin' CHECK (role IN ('admin')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    root_path TEXT NOT NULL UNIQUE,
    monitoring_enabled INTEGER NOT NULL DEFAULT 1 CHECK (monitoring_enabled IN (0, 1)),
    baseline_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (baseline_status IN ('pending', 'ready', 'error')),
    baseline_created_at TEXT,
    last_scan_at TEXT,
    containment_active INTEGER NOT NULL DEFAULT 0 CHECK (containment_active IN (0, 1)),
    containment_activated_at TEXT,
    containment_reason TEXT NOT NULL DEFAULT '',
    containment_released_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baseline_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    application_id INTEGER NOT NULL,
    relative_path TEXT NOT NULL,
    file_name TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0,
    file_mtime TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE,
    UNIQUE (application_id, relative_path)
);

CREATE INDEX IF NOT EXISTS idx_baseline_files_app
    ON baseline_files (application_id);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    application_id INTEGER NOT NULL,
    trigger_type TEXT NOT NULL CHECK (trigger_type IN ('manual', 'scheduled', 'baseline')),
    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
    files_scanned INTEGER NOT NULL DEFAULT 0,
    unchanged_count INTEGER NOT NULL DEFAULT 0,
    modified_count INTEGER NOT NULL DEFAULT 0,
    added_count INTEGER NOT NULL DEFAULT 0,
    deleted_count INTEGER NOT NULL DEFAULT 0,
    excluded_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    error_summary TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    scan_details TEXT NOT NULL DEFAULT '{}',
    started_at TEXT NOT NULL,
    completed_at TEXT,
    FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scans_app_started
    ON scans (application_id, started_at DESC);

CREATE TABLE IF NOT EXISTS scan_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    application_id INTEGER NOT NULL,
    relative_path TEXT NOT NULL,
    file_name TEXT NOT NULL,
    change_type TEXT NOT NULL CHECK (change_type IN ('MODIFIED', 'ADDED', 'DELETED')),
    baseline_hash TEXT,
    current_hash TEXT,
    detected_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE,
    UNIQUE (scan_id, relative_path)
);

CREATE INDEX IF NOT EXISTS idx_scan_results_scan
    ON scan_results (scan_id, relative_path);

CREATE INDEX IF NOT EXISTS idx_scan_results_app
    ON scan_results (application_id, detected_at DESC);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    application_id INTEGER NOT NULL,
    scan_id INTEGER,
    file_name TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    change_type TEXT NOT NULL CHECK (change_type IN ('MODIFIED', 'ADDED', 'DELETED')),
    severity TEXT NOT NULL DEFAULT 'HIGH' CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH')),
    previous_hash TEXT,
    current_hash TEXT,
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK (
        status IN ('OPEN', 'INVESTIGATING', 'RESOLVED', 'APPROVED', 'REJECTED')
    ),
    detection_count INTEGER NOT NULL DEFAULT 1,
    investigation_notes TEXT NOT NULL DEFAULT '',
    status_updated_by INTEGER,
    status_updated_at TEXT,
    detected_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    resolved_at TEXT,
    detection_fingerprint TEXT,
    FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL,
    FOREIGN KEY (status_updated_by) REFERENCES users(id) ON DELETE SET NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_active_unique
    ON alerts (application_id, relative_path, change_type)
    WHERE status IN ('OPEN', 'INVESTIGATING');

CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_fingerprint_unique
    ON alerts (application_id, detection_fingerprint)
    WHERE detection_fingerprint IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_alerts_status_detected
    ON alerts (status, detected_at DESC);

CREATE INDEX IF NOT EXISTS idx_alerts_app_status
    ON alerts (application_id, status, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS alert_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    user_id INTEGER,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_alert_notes_alert
    ON alert_notes (alert_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER,
    application_id INTEGER,
    user_id INTEGER,
    action TEXT NOT NULL CHECK (
        action IN (
            'APPROVED',
            'REJECTED',
            'BASELINE_CREATED',
            'APP_REGISTERED',
            'APP_REMOVED',
            'SETTINGS_UPDATED',
            'ALERT_CREATED',
            'ALERT_STATUS_CHANGED',
            'ALERT_NOTE_ADDED',
            'ALERT_RESOLVED',
            'ALERT_REJECTED',
            'CONTAINMENT_ACTIVATED',
            'CONTAINMENT_RELEASED'
        )
    ),
    relative_path TEXT,
    explanation TEXT NOT NULL DEFAULT '',
    previous_hash TEXT,
    new_hash TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE SET NULL,
    FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created
    ON audit_logs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_alert
    ON audit_logs (alert_id, created_at DESC);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


# Additive, non-destructive column migrations (Stages 5, 6, and 9).
APPLICATION_MIGRATION_COLUMNS: dict[str, str] = {
    "baseline_included_count": "INTEGER NOT NULL DEFAULT 0",
    "baseline_hashed_count": "INTEGER NOT NULL DEFAULT 0",
    "baseline_excluded_count": "INTEGER NOT NULL DEFAULT 0",
    "baseline_failed_count": "INTEGER NOT NULL DEFAULT 0",
    "baseline_details": "TEXT NOT NULL DEFAULT '{}'",
    "containment_active": "INTEGER NOT NULL DEFAULT 0",
    "containment_activated_at": "TEXT",
    "containment_reason": "TEXT NOT NULL DEFAULT ''",
    "containment_released_at": "TEXT",
}

SCAN_MIGRATION_COLUMNS: dict[str, str] = {
    "unchanged_count": "INTEGER NOT NULL DEFAULT 0",
    "excluded_count": "INTEGER NOT NULL DEFAULT 0",
    "duration_ms": "INTEGER NOT NULL DEFAULT 0",
    "scan_details": "TEXT NOT NULL DEFAULT '{}'",
}


def migrate_schema(conn: sqlite3.Connection) -> list[str]:
    """Add missing columns to existing tables without touching existing data.

    Returns the list of column names that were added.
    """
    added: list[str] = []
    migrations = (
        ("applications", APPLICATION_MIGRATION_COLUMNS),
        ("scans", SCAN_MIGRATION_COLUMNS),
        ("alerts", {"detection_fingerprint": "TEXT"}),
    )
    for table_name, columns_map in migrations:
        existing = {
            row["name"]
            for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        }
        if not existing:
            continue
        for column, ddl in columns_map.items():
            if column not in existing:
                conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {column} {ddl}")
                added.append(column)

    # Ensure unique fingerprint index exists for existing databases.
    try:
        conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_fingerprint_unique
                ON alerts (application_id, detection_fingerprint)
                WHERE detection_fingerprint IS NOT NULL
            """
        )
    except sqlite3.IntegrityError:
        pass
    return added


def utc_now() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def create_connection(db_path: str) -> sqlite3.Connection:
    """Create a configured SQLite connection safe for concurrent access."""
    if db_path != ":memory:":
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(
        db_path,
        timeout=10.0,
        detect_types=sqlite3.PARSE_DECLTYPES,
        isolation_level=None,  # Explicit transaction control
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    if db_path != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
    return conn


def get_db() -> sqlite3.Connection:
    """Get or create the SQLite connection bound to the current Flask request."""
    if "db" not in g:
        g.db = create_connection(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(_error: BaseException | None = None) -> None:
    """Close the request-scoped SQLite connection at the end of a request."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Execute a block inside an explicit SQLite IMMEDIATE transaction.

    Commits on normal exit and rolls back automatically on any exception.
    Supports nested calls gracefully using SAVEPOINT.
    """
    if conn.in_transaction:
        savepoint = "sp_deployguard"
        conn.execute(f"SAVEPOINT {savepoint}")
        try:
            yield conn
            conn.execute(f"RELEASE SAVEPOINT {savepoint}")
        except BaseException:
            conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
            conn.execute(f"RELEASE SAVEPOINT {savepoint}")
            raise
    else:
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise


@contextmanager
def standalone_db(db_path: str) -> Iterator[sqlite3.Connection]:
    """Open and close an independent SQLite connection for background workers or scripts."""
    conn = create_connection(db_path)
    try:
        yield conn
    finally:
        conn.close()


def _table_ddl(conn: sqlite3.Connection, table_name: str) -> str:
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    return str(row["sql"]) if row and row["sql"] else ""


def migrate_stage7_tables(conn: sqlite3.Connection) -> list[str]:
    """Upgrade legacy alerts and audit_logs tables for Stage 7 without losing data.

    Rebuilds tables only when their existing CHECK constraints or columns predate
    Stage 7. Must be called outside an active transaction so PRAGMA foreign_keys
    can be toggled safely during table replacement.
    """
    migrated: list[str] = []
    alerts_ddl = _table_ddl(conn, "alerts")
    audit_ddl = _table_ddl(conn, "audit_logs")

    needs_alerts = bool(alerts_ddl) and (
        "INVESTIGATING" not in alerts_ddl or "detection_count" not in alerts_ddl
    )
    needs_audit = bool(audit_ddl) and (
        "ALERT_CREATED" not in audit_ddl or "CONTAINMENT_ACTIVATED" not in audit_ddl
    )

    if not needs_alerts and not needs_audit:
        return migrated

    fk_was_on = conn.execute("PRAGMA foreign_keys").fetchone()[0]
    conn.execute("PRAGMA foreign_keys = OFF;")
    try:
        with transaction(conn):
            if needs_alerts:
                existing_cols = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(alerts)").fetchall()
                }
                severity_expr = (
                    "severity"
                    if "severity" in existing_cols
                    else "CASE WHEN change_type = 'ADDED' THEN 'MEDIUM' ELSE 'HIGH' END"
                )
                count_expr = (
                    "detection_count" if "detection_count" in existing_cols else "1"
                )
                notes_expr = (
                    "investigation_notes"
                    if "investigation_notes" in existing_cols
                    else "''"
                )
                upd_by_expr = (
                    "status_updated_by"
                    if "status_updated_by" in existing_cols
                    else "NULL"
                )
                upd_at_expr = (
                    "status_updated_at"
                    if "status_updated_at" in existing_cols
                    else "NULL"
                )

                conn.execute("DROP INDEX IF EXISTS idx_alerts_open_unique")
                conn.execute("DROP INDEX IF EXISTS idx_alerts_active_unique")
                conn.execute("DROP INDEX IF EXISTS idx_alerts_status_detected")
                conn.execute("DROP INDEX IF EXISTS idx_alerts_app_status")
                conn.execute(
                    """
                    CREATE TABLE alerts_stage7_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        application_id INTEGER NOT NULL,
                        scan_id INTEGER,
                        file_name TEXT NOT NULL,
                        relative_path TEXT NOT NULL,
                        change_type TEXT NOT NULL CHECK (change_type IN ('MODIFIED', 'ADDED', 'DELETED')),
                        severity TEXT NOT NULL DEFAULT 'HIGH' CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH')),
                        previous_hash TEXT,
                        current_hash TEXT,
                        status TEXT NOT NULL DEFAULT 'OPEN' CHECK (
                            status IN ('OPEN', 'INVESTIGATING', 'RESOLVED', 'APPROVED', 'REJECTED')
                        ),
                        detection_count INTEGER NOT NULL DEFAULT 1,
                        investigation_notes TEXT NOT NULL DEFAULT '',
                        status_updated_by INTEGER,
                        status_updated_at TEXT,
                        detected_at TEXT NOT NULL,
                        last_seen_at TEXT NOT NULL,
                        resolved_at TEXT,
                        FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE,
                        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL,
                        FOREIGN KEY (status_updated_by) REFERENCES users(id) ON DELETE SET NULL
                    )
                    """
                )
                conn.execute(
                    f"""
                    INSERT INTO alerts_stage7_new (
                        id, application_id, scan_id, file_name, relative_path,
                        change_type, severity, previous_hash, current_hash,
                        status, detection_count, investigation_notes,
                        status_updated_by, status_updated_at,
                        detected_at, last_seen_at, resolved_at
                    )
                    SELECT
                        id, application_id, scan_id, file_name, relative_path,
                        change_type, {severity_expr}, previous_hash, current_hash,
                        status, {count_expr}, {notes_expr},
                        {upd_by_expr}, {upd_at_expr},
                        detected_at, last_seen_at, resolved_at
                    FROM alerts
                    """
                )
                conn.execute("DROP TABLE alerts")
                conn.execute("ALTER TABLE alerts_stage7_new RENAME TO alerts")
                conn.execute(
                    """
                    CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_active_unique
                        ON alerts (application_id, relative_path, change_type)
                        WHERE status IN ('OPEN', 'INVESTIGATING')
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_alerts_status_detected
                        ON alerts (status, detected_at DESC)
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_alerts_app_status
                        ON alerts (application_id, status, last_seen_at DESC)
                    """
                )
                migrated.append("alerts")

            if needs_audit:
                conn.execute("DROP INDEX IF EXISTS idx_audit_logs_created")
                conn.execute("DROP INDEX IF EXISTS idx_audit_logs_alert")
                conn.execute(
                    """
                    CREATE TABLE audit_logs_stage7_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        alert_id INTEGER,
                        application_id INTEGER,
                        user_id INTEGER,
                        action TEXT NOT NULL CHECK (
                            action IN (
                                'APPROVED',
                                'REJECTED',
                                'BASELINE_CREATED',
                                'APP_REGISTERED',
                                'APP_REMOVED',
                                'SETTINGS_UPDATED',
                                'ALERT_CREATED',
                                'ALERT_STATUS_CHANGED',
                                'ALERT_NOTE_ADDED',
                                'ALERT_RESOLVED',
                                'ALERT_REJECTED',
                                'CONTAINMENT_ACTIVATED',
                                'CONTAINMENT_RELEASED'
                            )
                        ),
                        relative_path TEXT,
                        explanation TEXT NOT NULL DEFAULT '',
                        previous_hash TEXT,
                        new_hash TEXT,
                        created_at TEXT NOT NULL,
                        FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE SET NULL,
                        FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE,
                        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
                    )
                    """
                )
                conn.execute(
                    """
                    INSERT INTO audit_logs_stage7_new (
                        id, alert_id, application_id, user_id, action,
                        relative_path, explanation, previous_hash, new_hash, created_at
                    )
                    SELECT
                        id, alert_id, application_id, user_id, action,
                        relative_path, explanation, previous_hash, new_hash, created_at
                    FROM audit_logs
                    """
                )
                conn.execute("DROP TABLE audit_logs")
                conn.execute("ALTER TABLE audit_logs_stage7_new RENAME TO audit_logs")
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_audit_logs_created
                        ON audit_logs (created_at DESC)
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_audit_logs_alert
                        ON audit_logs (alert_id, created_at DESC)
                    """
                )
                migrated.append("audit_logs")
    finally:
        if fk_was_on:
            conn.execute("PRAGMA foreign_keys = ON;")

    return migrated


def init_db(
    conn: sqlite3.Connection,
    default_scan_interval: int = 300,
    admin_username: str | None = None,
    admin_password: str | None = None,
) -> None:
    """Initialize all tables, indexes, default settings, and optional bootstrap admin."""
    with transaction(conn):
        for statement in SCHEMA_SQL.strip().split(";"):
            stmt = statement.strip()
            if stmt:
                conn.execute(stmt)

        now = utc_now()
        default_settings = {
            "scan_interval_seconds": str(max(10, int(default_scan_interval))),
            "exclusion_rules": json.dumps(DEFAULT_EXCLUSION_RULES),
            "auto_monitoring_enabled": "true",
            "max_file_size_mb": "50",
        }
        for key, value in default_settings.items():
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
                (key, value, now),
            )

        migrate_schema(conn)

        if admin_username and admin_password:
            existing = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            if existing["cnt"] == 0:
                conn.execute(
                    """
                    INSERT INTO users (username, password_hash, role, created_at, updated_at)
                    VALUES (?, ?, 'admin', ?, ?)
                    """,
                    (admin_username.strip(), hash_password(admin_password), now, now),
                )

    if not conn.in_transaction:
        migrate_stage7_tables(conn)


def init_app_db(app: Flask) -> None:
    """Register database teardown and initialize schema for a Flask application."""
    app.teardown_appcontext(close_db)
    db_path = app.config["DATABASE_PATH"]

    if db_path == ":memory:":
        # Keep in-memory DB initialization per-request or test fixture managed.
        return

    with standalone_db(db_path) as conn:
        init_db(
            conn,
            default_scan_interval=app.config.get("DEFAULT_SCAN_INTERVAL", 300),
            admin_username=app.config.get("ADMIN_USERNAME"),
            admin_password=app.config.get("ADMIN_PASSWORD"),
        )
