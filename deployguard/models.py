"""Data-access layer for DeployGuard SQLite entities."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from typing import Any

from deployguard.database import DEFAULT_EXCLUSION_RULES, transaction, utc_now
from deployguard.security import (
    hash_password,
    validate_password_strength,
    verify_password,
)


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------


def create_admin_user(
    conn: sqlite3.Connection, username: str, plain_password: str
) -> int:
    """Create a new administrator user and return its ID."""
    cleaned_username = username.strip()
    if not cleaned_username:
        raise ValueError("Username cannot be empty.")

    now = utc_now()
    pwd_hash = hash_password(plain_password)
    with transaction(conn):
        cursor = conn.execute(
            """
            INSERT INTO users (username, password_hash, role, created_at, updated_at)
            VALUES (?, ?, 'admin', ?, ?)
            """,
            (cleaned_username, pwd_hash, now, now),
        )
        return int(cursor.lastrowid)


def get_user_by_username(
    conn: sqlite3.Connection, username: str
) -> sqlite3.Row | None:
    """Fetch a user row by username."""
    return conn.execute(
        "SELECT * FROM users WHERE username = ?", (username.strip(),)
    ).fetchone()


def get_user_by_id(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row | None:
    """Fetch a user row by primary key."""
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def authenticate_user(
    conn: sqlite3.Connection, username: str, plain_password: str
) -> sqlite3.Row | None:
    """Verify credentials and update last_login_at on success."""
    user = get_user_by_username(conn, username)
    if user is None:
        return None
    if not verify_password(user["password_hash"], plain_password):
        return None

    now = utc_now()
    with transaction(conn):
        conn.execute(
            "UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?",
            (now, now, user["id"]),
        )
    return get_user_by_id(conn, user["id"])


def update_user_password(
    conn: sqlite3.Connection, user_id: int, new_plain_password: str
) -> None:
    """Update an administrator's password hash."""
    now = utc_now()
    pwd_hash = hash_password(new_plain_password)
    with transaction(conn):
        conn.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
            (pwd_hash, now, user_id),
        )


def change_user_password(
    conn: sqlite3.Connection,
    user_id: int,
    current_password: str,
    new_password: str,
) -> tuple[bool, str | None]:
    """Change an administrator's password after verifying the current password."""
    user = get_user_by_id(conn, user_id)
    if user is None:
        return False, "Administrator account not found."
    if not verify_password(user["password_hash"], current_password):
        return False, "Current password is incorrect."

    ok, err = validate_password_strength(new_password)
    if not ok:
        return False, err

    update_user_password(conn, user_id, new_password)
    return True, None


# ---------------------------------------------------------------------------
# Applications
# ---------------------------------------------------------------------------


def create_application(
    conn: sqlite3.Connection,
    name: str,
    description: str,
    root_path: str,
    monitoring_enabled: bool = True,
    user_id: int | None = None,
) -> int:
    """Register a monitored application and record an audit entry atomically."""
    now = utc_now()
    with transaction(conn):
        cursor = conn.execute(
            """
            INSERT INTO applications (
                name, description, root_path, monitoring_enabled,
                baseline_status, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, 'pending', ?, ?)
            """,
            (
                name.strip(),
                description.strip(),
                root_path,
                1 if monitoring_enabled else 0,
                now,
                now,
            ),
        )
        app_id = int(cursor.lastrowid)
        conn.execute(
            """
            INSERT INTO audit_logs (
                application_id, user_id, action, explanation, created_at
            )
            VALUES (?, ?, 'APP_REGISTERED', ?, ?)
            """,
            (app_id, user_id, f"Registered application '{name.strip()}' at {root_path}", now),
        )
        return app_id


def list_applications(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """Return all registered applications ordered by creation date descending."""
    return conn.execute(
        "SELECT * FROM applications ORDER BY created_at DESC, id DESC"
    ).fetchall()


def get_application(conn: sqlite3.Connection, app_id: int) -> sqlite3.Row | None:
    """Fetch a single application by ID."""
    return conn.execute(
        "SELECT * FROM applications WHERE id = ?", (app_id,)
    ).fetchone()


def get_application_by_name(
    conn: sqlite3.Connection, name: str
) -> sqlite3.Row | None:
    """Fetch an application by name (case-insensitive)."""
    return conn.execute(
        "SELECT * FROM applications WHERE LOWER(name) = LOWER(?)",
        (name.strip(),),
    ).fetchone()


def get_application_by_path(
    conn: sqlite3.Connection, canonical_path: str
) -> sqlite3.Row | None:
    """Fetch an application by canonical directory path (case-insensitive on Windows)."""
    if os.name == "nt":
        return conn.execute(
            "SELECT * FROM applications WHERE LOWER(root_path) = LOWER(?)",
            (canonical_path,),
        ).fetchone()
    return conn.execute(
        "SELECT * FROM applications WHERE root_path = ?",
        (canonical_path,),
    ).fetchone()


def get_application_counts(conn: sqlite3.Connection) -> dict[str, int]:
    """Return real counts of total, enabled, disabled, and contained applications."""
    row = conn.execute(
        """
        SELECT
            COUNT(*) AS total,
            COALESCE(SUM(CASE WHEN monitoring_enabled = 1 THEN 1 ELSE 0 END), 0) AS enabled,
            COALESCE(SUM(CASE WHEN monitoring_enabled = 0 THEN 1 ELSE 0 END), 0) AS disabled,
            COALESCE(SUM(CASE WHEN containment_active = 1 THEN 1 ELSE 0 END), 0) AS in_containment
        FROM applications
        """
    ).fetchone()
    return {
        "total": int(row["total"]),
        "enabled": int(row["enabled"]),
        "disabled": int(row["disabled"]),
        "in_containment": int(row["in_containment"]),
    }


def set_application_monitoring(
    conn: sqlite3.Connection, app_id: int, enabled: bool
) -> bool:
    """Enable or disable monitoring for an application. Returns True if updated."""
    now = utc_now()
    with transaction(conn):
        cursor = conn.execute(
            "UPDATE applications SET monitoring_enabled = ?, updated_at = ? WHERE id = ?",
            (1 if enabled else 0, now, app_id),
        )
        return cursor.rowcount > 0


def delete_application(
    conn: sqlite3.Connection, app_id: int, user_id: int | None = None
) -> bool:
    """Delete an application and cascade-delete its related database records.

    Never deletes any files or directories on disk. Optionally records an
    APP_REMOVED audit entry with application_id = NULL so removal history persists.
    """
    now = utc_now()
    with transaction(conn):
        existing = conn.execute(
            "SELECT id, name, root_path FROM applications WHERE id = ?", (app_id,)
        ).fetchone()
        if existing is None:
            return False

        if user_id is not None:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    application_id, user_id, action, explanation, created_at
                )
                VALUES (NULL, ?, 'APP_REMOVED', ?, ?)
                """,
                (
                    user_id,
                    f"Removed application '{existing['name']}' ({existing['root_path']})",
                    now,
                ),
            )

        cursor = conn.execute("DELETE FROM applications WHERE id = ?", (app_id,))
        return cursor.rowcount > 0


# ---------------------------------------------------------------------------
# Baseline Files
# ---------------------------------------------------------------------------


def replace_application_baseline(
    conn: sqlite3.Connection,
    app_id: int,
    files: list[dict[str, Any]],
    user_id: int | None = None,
) -> int:
    """Store the initial trusted baseline for an application atomically.

    Intended only for initial baseline creation or an explicit admin reset.
    """
    now = utc_now()
    with transaction(conn):
        conn.execute(
            "DELETE FROM baseline_files WHERE application_id = ?", (app_id,)
        )
        for item in files:
            conn.execute(
                """
                INSERT INTO baseline_files (
                    application_id, relative_path, file_name, sha256_hash,
                    file_size, file_mtime, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    app_id,
                    item["relative_path"],
                    item["file_name"],
                    item["sha256_hash"],
                    int(item.get("file_size", 0)),
                    item.get("file_mtime"),
                    now,
                    now,
                ),
            )
        conn.execute(
            """
            UPDATE applications
            SET baseline_status = 'ready',
                baseline_created_at = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (now, now, app_id),
        )
        conn.execute(
            """
            INSERT INTO audit_logs (
                application_id, user_id, action, explanation, created_at
            )
            VALUES (?, ?, 'BASELINE_CREATED', ?, ?)
            """,
            (app_id, user_id, f"Created trusted baseline with {len(files)} file(s).", now),
        )
    return len(files)


class BaselineError(Exception):
    """Base error for baseline creation problems with a user-safe message."""


class BaselineExistsError(BaselineError):
    """Raised when a trusted baseline already exists and must not be replaced."""


class BaselineNotAllowedError(BaselineError):
    """Raised when baseline creation is not permitted for an application."""


def store_initial_baseline(
    conn: sqlite3.Connection,
    app_id: int,
    files: list[dict[str, Any]],
    *,
    included_count: int,
    excluded_count: int,
    failed_count: int,
    details: dict[str, Any],
    user_id: int | None = None,
) -> int:
    """Store the first trusted baseline for an application in one transaction.

    Refuses to run if a baseline already exists or monitoring is disabled, so an
    existing trusted baseline is never silently overwritten.
    """
    now = utc_now()
    with transaction(conn):
        app_row = conn.execute(
            """
            SELECT id, monitoring_enabled, baseline_status, containment_active
            FROM applications WHERE id = ?
            """,
            (app_id,),
        ).fetchone()
        if app_row is None:
            raise LookupError(f"Application {app_id} not found.")
        if app_row["containment_active"]:
            raise BaselineNotAllowedError(
                "Baseline updates are frozen while this application is in containment mode."
            )
        if not app_row["monitoring_enabled"]:
            raise BaselineNotAllowedError(
                "Baseline creation is only available for applications with monitoring enabled."
            )
        unresolved = conn.execute(
            """
            SELECT COUNT(*) AS cnt FROM alerts
            WHERE application_id = ? AND status IN ('OPEN', 'INVESTIGATING')
            """,
            (app_id,),
        ).fetchone()["cnt"]
        if unresolved > 0:
            raise BaselineNotAllowedError(
                "Cannot create or replace a baseline while unresolved security alerts exist."
            )
        existing_rows = conn.execute(
            "SELECT COUNT(*) AS cnt FROM baseline_files WHERE application_id = ?",
            (app_id,),
        ).fetchone()["cnt"]
        if app_row["baseline_status"] == "ready" or existing_rows > 0:
            raise BaselineExistsError(
                "A trusted baseline already exists for this application and was not replaced."
            )

        conn.executemany(
            """
            INSERT INTO baseline_files (
                application_id, relative_path, file_name, sha256_hash,
                file_size, file_mtime, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    app_id,
                    item["relative_path"],
                    item["file_name"],
                    item["sha256_hash"],
                    int(item.get("file_size", 0)),
                    item.get("file_mtime"),
                    now,
                    now,
                )
                for item in files
            ],
        )
        conn.execute(
            """
            UPDATE applications
            SET baseline_status = 'ready',
                baseline_created_at = ?,
                baseline_included_count = ?,
                baseline_hashed_count = ?,
                baseline_excluded_count = ?,
                baseline_failed_count = ?,
                baseline_details = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                now,
                int(included_count),
                len(files),
                int(excluded_count),
                int(failed_count),
                json.dumps(details),
                now,
                app_id,
            ),
        )
        conn.execute(
            """
            INSERT INTO audit_logs (
                application_id, user_id, action, explanation, created_at
            )
            VALUES (?, ?, 'BASELINE_CREATED', ?, ?)
            """,
            (
                app_id,
                user_id,
                (
                    f"Created trusted baseline: {len(files)} file(s) hashed, "
                    f"{int(excluded_count)} excluded, {int(failed_count)} failed."
                ),
                now,
            ),
        )
    return len(files)


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def get_baseline_files_page(
    conn: sqlite3.Connection,
    app_id: int,
    query: str = "",
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[sqlite3.Row], int]:
    """Return a filtered page of baseline records and the total matching count."""
    where = "application_id = ?"
    params: list[Any] = [app_id]
    if query:
        pattern = f"%{_escape_like(query)}%"
        where += (
            " AND (relative_path LIKE ? ESCAPE '\\' OR sha256_hash LIKE ? ESCAPE '\\')"
        )
        params.extend([pattern, pattern])

    total = conn.execute(
        f"SELECT COUNT(*) AS cnt FROM baseline_files WHERE {where}", params
    ).fetchone()["cnt"]
    rows = conn.execute(
        f"""
        SELECT * FROM baseline_files
        WHERE {where}
        ORDER BY relative_path ASC
        LIMIT ? OFFSET ?
        """,
        [*params, int(limit), int(offset)],
    ).fetchall()
    return rows, int(total)


def get_baseline_files(
    conn: sqlite3.Connection, app_id: int
) -> list[sqlite3.Row]:
    """Return all trusted baseline records for an application."""
    return conn.execute(
        """
        SELECT * FROM baseline_files
        WHERE application_id = ?
        ORDER BY relative_path ASC
        """,
        (app_id,),
    ).fetchall()


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------


class ScanError(Exception):
    """Base error for integrity scan problems with a user-safe message."""


class ScanNotAllowedError(ScanError):
    """Raised when an integrity scan is not permitted for an application."""


class ScanInProgressError(ScanError):
    """Raised when an integrity scan is already running for an application."""


def create_scan(
    conn: sqlite3.Connection,
    app_id: int,
    trigger_type: str,
    started_at: str | None = None,
) -> int:
    """Create a new running scan record and return its ID."""
    now = started_at or utc_now()
    with transaction(conn):
        cursor = conn.execute(
            """
            INSERT INTO scans (application_id, trigger_type, status, started_at)
            VALUES (?, ?, 'running', ?)
            """,
            (app_id, trigger_type, now),
        )
        return int(cursor.lastrowid)


def start_scan_if_idle(
    conn: sqlite3.Connection,
    app_id: int,
    trigger_type: str = "manual",
    started_at: str | None = None,
) -> int:
    """Atomically create a running scan record only if no scan is already running."""
    now = started_at or utc_now()
    with transaction(conn):
        running = conn.execute(
            """
            SELECT id FROM scans
            WHERE application_id = ? AND status = 'running'
            LIMIT 1
            """,
            (app_id,),
        ).fetchone()
        if running is not None:
            raise ScanInProgressError(
                "An integrity scan is already in progress for this application."
            )
        cursor = conn.execute(
            """
            INSERT INTO scans (application_id, trigger_type, status, started_at)
            VALUES (?, ?, 'running', ?)
            """,
            (app_id, trigger_type, now),
        )
        return int(cursor.lastrowid)


def complete_scan(
    conn: sqlite3.Connection,
    scan_id: int,
    app_id: int,
    *,
    status: str = "completed",
    files_scanned: int = 0,
    unchanged_count: int = 0,
    modified_count: int = 0,
    added_count: int = 0,
    deleted_count: int = 0,
    excluded_count: int = 0,
    error_count: int = 0,
    error_summary: str = "",
    duration_ms: int = 0,
    scan_details: dict[str, Any] | None = None,
    completed_at: str | None = None,
) -> None:
    """Finalize a scan record and update the application's last_scan_at on success."""
    now = completed_at or utc_now()
    details_json = json.dumps(scan_details or {})
    with transaction(conn):
        conn.execute(
            """
            UPDATE scans
            SET status = ?,
                files_scanned = ?,
                unchanged_count = ?,
                modified_count = ?,
                added_count = ?,
                deleted_count = ?,
                excluded_count = ?,
                error_count = ?,
                error_summary = ?,
                duration_ms = ?,
                scan_details = ?,
                completed_at = ?
            WHERE id = ?
            """,
            (
                status,
                int(files_scanned),
                int(unchanged_count),
                int(modified_count),
                int(added_count),
                int(deleted_count),
                int(excluded_count),
                int(error_count),
                error_summary,
                max(0, int(duration_ms)),
                details_json,
                now,
                scan_id,
            ),
        )
        if status == "completed":
            conn.execute(
                "UPDATE applications SET last_scan_at = ?, updated_at = ? WHERE id = ?",
                (now, now, app_id),
            )


def complete_scan_with_results(
    conn: sqlite3.Connection,
    scan_id: int,
    app_id: int,
    *,
    results: list[dict[str, Any]],
    files_scanned: int = 0,
    unchanged_count: int = 0,
    modified_count: int = 0,
    added_count: int = 0,
    deleted_count: int = 0,
    excluded_count: int = 0,
    error_count: int = 0,
    error_summary: str = "",
    duration_ms: int = 0,
    scan_details: dict[str, Any] | None = None,
    completed_at: str | None = None,
) -> None:
    """Persist per-file scan results and finalize the scan record atomically."""
    now = completed_at or utc_now()
    details_json = json.dumps(scan_details or {})
    with transaction(conn):
        if results:
            conn.executemany(
                """
                INSERT INTO scan_results (
                    scan_id, application_id, relative_path, file_name,
                    change_type, baseline_hash, current_hash, detected_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        scan_id,
                        app_id,
                        item["relative_path"],
                        item["file_name"],
                        item["change_type"],
                        item.get("baseline_hash"),
                        item.get("current_hash"),
                        item.get("detected_at") or now,
                    )
                    for item in results
                ],
            )
        conn.execute(
            """
            UPDATE scans
            SET status = 'completed',
                files_scanned = ?,
                unchanged_count = ?,
                modified_count = ?,
                added_count = ?,
                deleted_count = ?,
                excluded_count = ?,
                error_count = ?,
                error_summary = ?,
                duration_ms = ?,
                scan_details = ?,
                completed_at = ?
            WHERE id = ?
            """,
            (
                int(files_scanned),
                int(unchanged_count),
                int(modified_count),
                int(added_count),
                int(deleted_count),
                int(excluded_count),
                int(error_count),
                error_summary,
                max(0, int(duration_ms)),
                details_json,
                now,
                scan_id,
            ),
        )
        conn.execute(
            "UPDATE applications SET last_scan_at = ?, updated_at = ? WHERE id = ?",
            (now, now, app_id),
        )


def get_scan(conn: sqlite3.Connection, scan_id: int) -> sqlite3.Row | None:
    """Fetch a single scan record by ID."""
    return conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()


def get_latest_scan(
    conn: sqlite3.Connection, trigger_type: str | None = None
) -> sqlite3.Row | None:
    """Return the most recent scan across all applications, joined with app name."""
    if trigger_type:
        return conn.execute(
            """
            SELECT s.*, app.name AS application_name
            FROM scans s
            JOIN applications app ON app.id = s.application_id
            WHERE s.trigger_type = ?
            ORDER BY s.started_at DESC, s.id DESC
            LIMIT 1
            """,
            (trigger_type,),
        ).fetchone()
    return conn.execute(
        """
        SELECT s.*, app.name AS application_name
        FROM scans s
        JOIN applications app ON app.id = s.application_id
        ORDER BY s.started_at DESC, s.id DESC
        LIMIT 1
        """
    ).fetchone()


def count_alerts_for_scan(conn: sqlite3.Connection, scan_id: int) -> int:
    """Return the number of alerts currently associated with a scan ID."""
    row = conn.execute(
        "SELECT COUNT(*) AS cnt FROM alerts WHERE scan_id = ?", (scan_id,)
    ).fetchone()
    return int(row["cnt"]) if row is not None else 0


def list_scans_for_application(
    conn: sqlite3.Connection, app_id: int, limit: int = 10
) -> list[sqlite3.Row]:
    """Return recent scan records for an application, newest first."""
    return conn.execute(
        """
        SELECT * FROM scans
        WHERE application_id = ?
        ORDER BY started_at DESC, id DESC
        LIMIT ?
        """,
        (app_id, int(limit)),
    ).fetchall()


def get_scan_results(conn: sqlite3.Connection, scan_id: int) -> list[sqlite3.Row]:
    """Return all detected file changes for a scan, ordered by path."""
    return conn.execute(
        """
        SELECT * FROM scan_results
        WHERE scan_id = ?
        ORDER BY
            CASE change_type
                WHEN 'MODIFIED' THEN 1
                WHEN 'ADDED' THEN 2
                WHEN 'DELETED' THEN 3
                ELSE 4
            END,
            relative_path ASC
        """,
        (scan_id,),
    ).fetchall()


# ---------------------------------------------------------------------------
# Alerts and Explicit Administrator Review
# ---------------------------------------------------------------------------


def compute_detection_fingerprint(
    app_id: int,
    relative_path: str,
    change_type: str,
    previous_hash: str | None,
    current_hash: str | None,
) -> str:
    """Compute a deterministic SHA-256 fingerprint for a file-change finding."""
    normalized_type = (change_type or "").strip().upper()
    norm_prev = None if normalized_type == "ADDED" else previous_hash
    norm_curr = None if normalized_type == "DELETED" else current_hash
    payload = json.dumps(
        [int(app_id), relative_path, normalized_type, norm_prev, norm_curr],
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def upsert_open_alert(
    conn: sqlite3.Connection,
    *,
    app_id: int,
    scan_id: int | None,
    file_name: str,
    relative_path: str,
    change_type: str,
    previous_hash: str | None,
    current_hash: str | None,
    severity: str | None = None,
    detected_at: str | None = None,
    user_id: int | None = None,
    record_audit: bool = False,
) -> tuple[int, bool]:
    """Create a new OPEN alert or deduplicate against an existing finding.

    Deduplicates persistently by detection fingerprint across all statuses
    (including REJECTED, RESOLVED, and APPROVED) so unchanged findings are
    never recreated or reopened. Also updates any existing OPEN/INVESTIGATING
    alert for the same file and change_type. Returns (alert_id, created_new).
    """
    now = detected_at or utc_now()
    resolved_severity = (
        severity.upper()
        if severity
        else ("MEDIUM" if change_type == "ADDED" else "HIGH")
    )
    fingerprint = compute_detection_fingerprint(
        app_id, relative_path, change_type, previous_hash, current_hash
    )
    with transaction(conn):
        existing_fp = conn.execute(
            """
            SELECT id, status FROM alerts
            WHERE application_id = ?
              AND detection_fingerprint = ?
            LIMIT 1
            """,
            (app_id, fingerprint),
        ).fetchone()

        if existing_fp is not None:
            if existing_fp["status"] in ("OPEN", "INVESTIGATING"):
                conn.execute(
                    """
                    UPDATE alerts
                    SET scan_id = ?,
                        file_name = ?,
                        previous_hash = ?,
                        current_hash = ?,
                        last_seen_at = ?,
                        detection_count = detection_count + 1
                    WHERE id = ?
                    """,
                    (
                        scan_id,
                        file_name,
                        previous_hash,
                        current_hash,
                        now,
                        existing_fp["id"],
                    ),
                )
            return int(existing_fp["id"]), False

        existing_active = conn.execute(
            """
            SELECT id FROM alerts
            WHERE application_id = ?
              AND relative_path = ?
              AND change_type = ?
              AND status IN ('OPEN', 'INVESTIGATING')
            LIMIT 1
            """,
            (app_id, relative_path, change_type),
        ).fetchone()

        if existing_active is not None:
            conn.execute(
                """
                UPDATE alerts
                SET scan_id = ?,
                    file_name = ?,
                    previous_hash = ?,
                    current_hash = ?,
                    detection_fingerprint = ?,
                    last_seen_at = ?,
                    detection_count = detection_count + 1
                WHERE id = ?
                """,
                (
                    scan_id,
                    file_name,
                    previous_hash,
                    current_hash,
                    fingerprint,
                    now,
                    existing_active["id"],
                ),
            )
            return int(existing_active["id"]), False

        try:
            cursor = conn.execute(
                """
                INSERT INTO alerts (
                    application_id, scan_id, file_name, relative_path,
                    change_type, severity, previous_hash, current_hash,
                    status, detection_count, detected_at, last_seen_at,
                    detection_fingerprint
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', 1, ?, ?, ?)
                """,
                (
                    app_id,
                    scan_id,
                    file_name,
                    relative_path,
                    change_type,
                    resolved_severity,
                    previous_hash,
                    current_hash,
                    now,
                    now,
                    fingerprint,
                ),
            )
        except sqlite3.IntegrityError:
            concurrent = conn.execute(
                """
                SELECT id FROM alerts
                WHERE application_id = ?
                  AND detection_fingerprint = ?
                LIMIT 1
                """,
                (app_id, fingerprint),
            ).fetchone()
            if concurrent is not None:
                return int(concurrent["id"]), False
            raise
        alert_id = int(cursor.lastrowid)
        if record_audit:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    alert_id, application_id, user_id, action, relative_path,
                    explanation, previous_hash, new_hash, created_at
                )
                VALUES (?, ?, ?, 'ALERT_CREATED', ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    app_id,
                    user_id,
                    relative_path,
                    f"Alert created for {change_type} file '{relative_path}' (severity: {resolved_severity}).",
                    previous_hash,
                    current_hash,
                    now,
                ),
            )
        return alert_id, True


def get_alert(conn: sqlite3.Connection, alert_id: int) -> sqlite3.Row | None:
    """Fetch a single alert by ID."""
    return conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()


def get_alert_detail(conn: sqlite3.Connection, alert_id: int) -> sqlite3.Row | None:
    """Fetch an alert joined with application and status-updater metadata."""
    return conn.execute(
        """
        SELECT
            a.*,
            app.name AS application_name,
            app.root_path AS application_root_path,
            u.username AS status_updated_by_username
        FROM alerts a
        JOIN applications app ON app.id = a.application_id
        LEFT JOIN users u ON u.id = a.status_updated_by
        WHERE a.id = ?
        """,
        (alert_id,),
    ).fetchone()


def list_alerts_page(
    conn: sqlite3.Connection,
    *,
    query: str = "",
    status: str = "all",
    severity: str = "all",
    change_type: str = "all",
    app_id: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[sqlite3.Row], int]:
    """Return a filtered page of alerts with application names and total count."""
    conditions: list[str] = ["1 = 1"]
    params: list[Any] = []

    if app_id is not None:
        conditions.append("a.application_id = ?")
        params.append(int(app_id))

    if status and status.lower() != "all":
        conditions.append("a.status = ?")
        params.append(status.upper())

    if severity and severity.lower() != "all":
        conditions.append("a.severity = ?")
        params.append(severity.upper())

    if change_type and change_type.lower() != "all":
        conditions.append("a.change_type = ?")
        params.append(change_type.upper())

    if query:
        pattern = f"%{_escape_like(query)}%"
        conditions.append(
            "(app.name LIKE ? ESCAPE '\\' OR a.relative_path LIKE ? ESCAPE '\\')"
        )
        params.extend([pattern, pattern])

    where_sql = " AND ".join(conditions)
    total = conn.execute(
        f"""
        SELECT COUNT(*) AS cnt
        FROM alerts a
        JOIN applications app ON app.id = a.application_id
        WHERE {where_sql}
        """,
        params,
    ).fetchone()["cnt"]

    rows = conn.execute(
        f"""
        SELECT
            a.*,
            app.name AS application_name
        FROM alerts a
        JOIN applications app ON app.id = a.application_id
        WHERE {where_sql}
        ORDER BY
            CASE a.status
                WHEN 'OPEN' THEN 1
                WHEN 'INVESTIGATING' THEN 2
                ELSE 3
            END,
            a.last_seen_at DESC,
            a.id DESC
        LIMIT ? OFFSET ?
        """,
        [*params, int(limit), int(offset)],
    ).fetchall()
    return rows, int(total)


def get_alert_counts(conn: sqlite3.Connection) -> dict[str, int]:
    """Return real summary counts of alerts across statuses and severities."""
    row = conn.execute(
        """
        SELECT
            COUNT(*) AS total,
            COALESCE(SUM(CASE WHEN status = 'OPEN' THEN 1 ELSE 0 END), 0) AS open_total,
            COALESCE(SUM(CASE WHEN status = 'OPEN' AND severity = 'HIGH' THEN 1 ELSE 0 END), 0) AS high_open,
            COALESCE(SUM(CASE WHEN status = 'INVESTIGATING' THEN 1 ELSE 0 END), 0) AS investigating,
            COALESCE(SUM(CASE WHEN status = 'RESOLVED' THEN 1 ELSE 0 END), 0) AS resolved,
            COALESCE(SUM(CASE WHEN status = 'REJECTED' THEN 1 ELSE 0 END), 0) AS rejected
        FROM alerts
        """
    ).fetchone()
    return {
        "total": int(row["total"]),
        "open_total": int(row["open_total"]),
        "high_open": int(row["high_open"]),
        "investigating": int(row["investigating"]),
        "resolved": int(row["resolved"]),
        "rejected": int(row["rejected"]),
    }


def list_recent_alerts(
    conn: sqlite3.Connection, limit: int = 5
) -> list[sqlite3.Row]:
    """Return the most recently detected alerts joined with application name."""
    return conn.execute(
        """
        SELECT
            a.*,
            app.name AS application_name
        FROM alerts a
        JOIN applications app ON app.id = a.application_id
        ORDER BY a.last_seen_at DESC, a.id DESC
        LIMIT ?
        """,
        (int(limit),),
    ).fetchall()


def count_unresolved_alerts_for_application(
    conn: sqlite3.Connection, app_id: int
) -> int:
    """Return the number of unresolved (OPEN or INVESTIGATING) alerts for an app."""
    row = conn.execute(
        """
        SELECT COUNT(*) AS cnt FROM alerts
        WHERE application_id = ? AND status IN ('OPEN', 'INVESTIGATING')
        """,
        (app_id,),
    ).fetchone()
    return int(row["cnt"]) if row is not None else 0


def list_alert_notes(
    conn: sqlite3.Connection, alert_id: int
) -> list[sqlite3.Row]:
    """Return all investigation notes for an alert, newest first."""
    return conn.execute(
        """
        SELECT n.*, u.username AS author_username
        FROM alert_notes n
        LEFT JOIN users u ON u.id = n.user_id
        WHERE n.alert_id = ?
        ORDER BY n.created_at DESC, n.id DESC
        """,
        (alert_id,),
    ).fetchall()


def list_alert_audit_history(
    conn: sqlite3.Connection, alert_id: int
) -> list[sqlite3.Row]:
    """Return audit history entries for a specific alert, newest first."""
    return conn.execute(
        """
        SELECT l.*, u.username AS actor_username
        FROM audit_logs l
        LEFT JOIN users u ON u.id = l.user_id
        WHERE l.alert_id = ?
        ORDER BY l.created_at DESC, l.id DESC
        """,
        (alert_id,),
    ).fetchall()


def approve_alert_and_update_baseline(
    conn: sqlite3.Connection,
    alert_id: int,
    user_id: int,
    explanation: str,
    file_size: int = 0,
    file_mtime: str | None = None,
) -> sqlite3.Row:
    """Explicitly approve an OPEN alert and update the trusted baseline atomically.

    - MODIFIED / ADDED: inserts or updates the file's hash in baseline_files.
    - DELETED: removes the file from baseline_files.
    - Marks alert APPROVED and writes an audit_logs entry in the same transaction.
    """
    cleaned_note = explanation.strip()
    if not cleaned_note:
        raise ValueError("An explanation is required when approving a change.")

    now = utc_now()
    with transaction(conn):
        alert = conn.execute(
            "SELECT * FROM alerts WHERE id = ?", (alert_id,)
        ).fetchone()
        if alert is None:
            raise LookupError(f"Alert {alert_id} not found.")
        if alert["status"] != "OPEN":
            raise ValueError(f"Alert {alert_id} is already {alert['status']}.")

        change_type = alert["change_type"]
        if change_type in ("MODIFIED", "ADDED"):
            if not alert["current_hash"]:
                raise ValueError(
                    "Cannot approve MODIFIED or ADDED alert without a current SHA-256 hash."
                )
            conn.execute(
                """
                INSERT INTO baseline_files (
                    application_id, relative_path, file_name, sha256_hash,
                    file_size, file_mtime, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(application_id, relative_path) DO UPDATE SET
                    file_name = excluded.file_name,
                    sha256_hash = excluded.sha256_hash,
                    file_size = excluded.file_size,
                    file_mtime = excluded.file_mtime,
                    updated_at = excluded.updated_at
                """,
                (
                    alert["application_id"],
                    alert["relative_path"],
                    alert["file_name"],
                    alert["current_hash"],
                    int(file_size),
                    file_mtime,
                    now,
                    now,
                ),
            )
        elif change_type == "DELETED":
            conn.execute(
                """
                DELETE FROM baseline_files
                WHERE application_id = ? AND relative_path = ?
                """,
                (alert["application_id"], alert["relative_path"]),
            )

        conn.execute(
            """
            UPDATE alerts
            SET status = 'APPROVED', resolved_at = ?
            WHERE id = ?
            """,
            (now, alert_id),
        )

        conn.execute(
            """
            INSERT INTO audit_logs (
                alert_id, application_id, user_id, action, relative_path,
                explanation, previous_hash, new_hash, created_at
            )
            VALUES (?, ?, ?, 'APPROVED', ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                alert["application_id"],
                user_id,
                alert["relative_path"],
                cleaned_note,
                alert["previous_hash"],
                alert["current_hash"],
                now,
            ),
        )

    return get_alert(conn, alert_id)


def reject_alert(
    conn: sqlite3.Connection,
    alert_id: int,
    user_id: int,
    explanation: str,
) -> sqlite3.Row:
    """Reject an OPEN alert and record an audit log without modifying the baseline."""
    cleaned_note = explanation.strip()
    if not cleaned_note:
        raise ValueError("An explanation is required when rejecting a change.")

    now = utc_now()
    with transaction(conn):
        alert = conn.execute(
            "SELECT * FROM alerts WHERE id = ?", (alert_id,)
        ).fetchone()
        if alert is None:
            raise LookupError(f"Alert {alert_id} not found.")
        if alert["status"] != "OPEN":
            raise ValueError(f"Alert {alert_id} is already {alert['status']}.")

        conn.execute(
            """
            UPDATE alerts
            SET status = 'REJECTED', resolved_at = ?
            WHERE id = ?
            """,
            (now, alert_id),
        )

        conn.execute(
            """
            INSERT INTO audit_logs (
                alert_id, application_id, user_id, action, relative_path,
                explanation, previous_hash, new_hash, created_at
            )
            VALUES (?, ?, ?, 'REJECTED', ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                alert["application_id"],
                user_id,
                alert["relative_path"],
                cleaned_note,
                alert["previous_hash"],
                alert["current_hash"],
                now,
            ),
        )

    return get_alert(conn, alert_id)


# ---------------------------------------------------------------------------
# Audit Logs and Settings
# ---------------------------------------------------------------------------


def list_audit_logs(
    conn: sqlite3.Connection, app_id: int | None = None, limit: int = 100
) -> list[sqlite3.Row]:
    """Fetch recent audit log records, optionally filtered by application."""
    if app_id is not None:
        return conn.execute(
            """
            SELECT * FROM audit_logs
            WHERE application_id = ?
            ORDER BY created_at DESC, id DESC
            LIMIT ?
            """,
            (app_id, limit),
        ).fetchall()
    return conn.execute(
        """
        SELECT * FROM audit_logs
        ORDER BY created_at DESC, id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()


def get_setting(
    conn: sqlite3.Connection, key: str, default: str | None = None
) -> str | None:
    """Read a setting value by key."""
    row = conn.execute(
        "SELECT value FROM settings WHERE key = ?", (key,)
    ).fetchone()
    return row["value"] if row is not None else default


def set_setting(
    conn: sqlite3.Connection,
    key: str,
    value: str,
    user_id: int | None = None,
) -> None:
    """Insert or update a setting and optionally log the change."""
    now = utc_now()
    with transaction(conn):
        conn.execute(
            """
            INSERT INTO settings (key, value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                updated_at = excluded.updated_at
            """,
            (key, value, now),
        )
        if user_id is not None:
            conn.execute(
                """
                INSERT INTO audit_logs (user_id, action, explanation, created_at)
                VALUES (?, 'SETTINGS_UPDATED', ?, ?)
                """,
                (user_id, f"Updated setting '{key}'.", now),
            )


def get_exclusion_rules(conn: sqlite3.Connection) -> list[str]:
    """Return the configured file/directory exclusion patterns."""
    raw = get_setting(conn, "exclusion_rules")
    if not raw:
        return list(DEFAULT_EXCLUSION_RULES)
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(item).strip() for item in parsed if str(item).strip()]
    except json.JSONDecodeError:
        pass
    return list(DEFAULT_EXCLUSION_RULES)


def set_exclusion_rules(
    conn: sqlite3.Connection, rules: list[str], user_id: int | None = None
) -> None:
    """Persist cleaned exclusion patterns as JSON."""
    cleaned = [str(item).strip() for item in rules if str(item).strip()]
    set_setting(conn, "exclusion_rules", json.dumps(cleaned), user_id=user_id)
