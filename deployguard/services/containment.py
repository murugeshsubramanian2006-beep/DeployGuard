"""Intelligent Containment Mode and guarded single-file baseline approval.

Logical containment only:
- Never moves, deletes, modifies, restores, or locks monitored files on disk.
- Freezes baseline replacement while unresolved suspicious changes exist.
- Continues allowing manual and scheduled integrity scans during containment.
- Verifies live disk state before approving any individual file change so stale
  scan hashes can never poison the trusted baseline.
- Releases containment only when zero unresolved alerts remain and an
  authenticated administrator explicitly confirms release.
"""

from __future__ import annotations

import logging
import os
import sqlite3

from deployguard.database import transaction, utc_now
from deployguard.models import (
    count_unresolved_alerts_for_application,
    get_alert,
    get_alert_detail,
    get_application,
)
from deployguard.security import validate_monitoring_directory
from deployguard.services.alerts import (
    MAX_NOTE_LENGTH,
    AlertError,
    AlertNotFoundError,
    AlertTransitionError,
)
from deployguard.services.hasher import FileHashError, hash_file_safely, is_within_root

logger = logging.getLogger("deployguard.containment")


class ContainmentError(Exception):
    """Base error for containment operations with a user-safe message."""


class StaleAlertError(ContainmentError):
    """Raised when the live file on disk no longer matches the detected alert."""


def activate_containment_if_needed(
    conn: sqlite3.Connection,
    app_id: int,
    *,
    reason: str,
    user_id: int | None = None,
    activated_at: str | None = None,
) -> bool:
    """Activate logical containment mode for an application if not already active.

    Returns True if containment transitioned from inactive to active, False if
    it was already active. Preserves the original activation timestamp.
    """
    now = activated_at or utc_now()
    cleaned_reason = (reason or "Suspicious file integrity change detected.").strip()

    with transaction(conn):
        app_row = get_application(conn, app_id)
        if app_row is None:
            raise LookupError(f"Application {app_id} not found.")

        if app_row["containment_active"]:
            return False

        conn.execute(
            """
            UPDATE applications
            SET containment_active = 1,
                containment_activated_at = ?,
                containment_reason = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (now, cleaned_reason, now, app_id),
        )
        conn.execute(
            """
            INSERT INTO audit_logs (
                application_id, user_id, action, explanation, created_at
            )
            VALUES (?, ?, 'CONTAINMENT_ACTIVATED', ?, ?)
            """,
            (app_id, user_id, cleaned_reason, now),
        )

    logger.warning(
        "Containment activated for application id=%d: %s", app_id, cleaned_reason
    )
    return True


def approve_alert_change(
    conn: sqlite3.Connection,
    alert_id: int,
    user_id: int,
    explanation: str = "",
    *,
    allowed_roots: list[str] | None = None,
) -> sqlite3.Row:
    """Explicitly approve a legitimate file change after verifying live disk state.

    - Only unresolved alerts (OPEN or INVESTIGATING) may be approved.
    - Re-verifies the current file on disk against the alert's detected state
      so stale scan results can never be approved into the trusted baseline.
    - Updates ONLY the single approved file's baseline entry (or removes it for
      DELETED) inside a single transaction with alert status and audit log.
    - Does NOT automatically release containment.
    """
    cleaned_note = (explanation or "").strip()
    if len(cleaned_note) > MAX_NOTE_LENGTH:
        raise AlertError(
            f"Approval explanation must be {MAX_NOTE_LENGTH} characters or fewer."
        )

    alert = get_alert(conn, alert_id)
    if alert is None:
        raise AlertNotFoundError(f"Alert #{alert_id} was not found.")

    current_status = alert["status"]
    if current_status not in ("OPEN", "INVESTIGATING"):
        raise AlertTransitionError(
            f"Alert #{alert_id} is already {current_status} and cannot be approved."
        )

    app_row = get_application(conn, alert["application_id"])
    if app_row is None:
        raise LookupError(f"Application {alert['application_id']} not found.")

    is_valid, canonical_root, error = validate_monitoring_directory(
        app_row["root_path"], allowed_roots=allowed_roots
    )
    if not is_valid or canonical_root is None:
        raise ContainmentError(
            f"Cannot verify file before approval: {error or 'registered directory unavailable.'}"
        )
    if os.path.normcase(canonical_root) != os.path.normcase(app_row["root_path"]):
        raise ContainmentError(
            "The registered directory resolves to a different location. Approval was stopped."
        )

    rel_path = alert["relative_path"]
    candidate = os.path.join(canonical_root, *rel_path.split("/"))
    if not is_within_root(os.path.realpath(canonical_root), candidate):
        raise ContainmentError(
            "Alert file path resolves outside the registered application directory."
        )

    change_type = alert["change_type"]
    live_size = 0
    live_mtime: str | None = None

    if change_type in ("MODIFIED", "ADDED"):
        if not alert["current_hash"]:
            raise StaleAlertError(
                "Alert has no recorded current hash. Run a fresh integrity scan before approving."
            )
        try:
            live_hash, live_size, live_mtime = hash_file_safely(candidate)
        except FileHashError:
            raise StaleAlertError(
                "The file on disk is missing, unreadable, or changed since detection. "
                "Run a fresh integrity scan and re-investigate before approving."
            ) from None

        if live_hash != alert["current_hash"]:
            raise StaleAlertError(
                "The file has changed again since this alert was detected (stale hash). "
                "Run a fresh integrity scan and re-investigate before approving."
            )
    elif change_type == "DELETED":
        if os.path.lexists(candidate):
            raise StaleAlertError(
                "The deleted file has reappeared on disk since detection. "
                "Run a fresh integrity scan and re-investigate before approving."
            )
    else:
        raise ContainmentError(f"Unsupported change type '{change_type}'.")

    now = utc_now()
    audit_explanation = (
        f"Approved legitimate {change_type} change for '{rel_path}'."
        if not cleaned_note
        else f"Approved legitimate {change_type} change for '{rel_path}'. Note: {cleaned_note}"
    )

    with transaction(conn):
        # Re-verify status inside transaction to prevent duplicate/conflicting decisions.
        fresh_alert = get_alert(conn, alert_id)
        if fresh_alert is None:
            raise AlertNotFoundError(f"Alert #{alert_id} was not found.")
        if fresh_alert["status"] not in ("OPEN", "INVESTIGATING"):
            raise AlertTransitionError(
                f"Alert #{alert_id} is already {fresh_alert['status']} and cannot be approved."
            )

        app_id = int(fresh_alert["application_id"])
        if change_type in ("MODIFIED", "ADDED"):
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
                    app_id,
                    rel_path,
                    fresh_alert["file_name"],
                    fresh_alert["current_hash"],
                    int(live_size),
                    live_mtime,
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
                (app_id, rel_path),
            )

        # Keep stored baseline file count aligned without altering any other baseline row.
        new_count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM baseline_files WHERE application_id = ?",
            (app_id,),
        ).fetchone()["cnt"]
        conn.execute(
            """
            UPDATE applications
            SET baseline_hashed_count = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (int(new_count), now, app_id),
        )

        if cleaned_note:
            conn.execute(
                """
                UPDATE alerts
                SET status = 'APPROVED',
                    status_updated_by = ?,
                    status_updated_at = ?,
                    resolved_at = ?,
                    investigation_notes = ?
                WHERE id = ?
                """,
                (user_id, now, now, cleaned_note, alert_id),
            )
            conn.execute(
                """
                INSERT INTO alert_notes (alert_id, user_id, note, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (alert_id, user_id, cleaned_note, now),
            )
        else:
            conn.execute(
                """
                UPDATE alerts
                SET status = 'APPROVED',
                    status_updated_by = ?,
                    status_updated_at = ?,
                    resolved_at = ?
                WHERE id = ?
                """,
                (user_id, now, now, alert_id),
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
                app_id,
                user_id,
                rel_path,
                audit_explanation,
                fresh_alert["previous_hash"],
                fresh_alert["current_hash"],
                now,
            ),
        )

    logger.info(
        "Alert id=%d (%s %s) approved by user_id=%d; baseline updated for that file only.",
        alert_id,
        change_type,
        rel_path,
        user_id,
    )
    return get_alert_detail(conn, alert_id)


def release_containment(
    conn: sqlite3.Connection,
    app_id: int,
    user_id: int,
    note: str = "",
) -> sqlite3.Row:
    """Explicitly release containment mode once zero unresolved alerts remain.

    Never alters the trusted baseline or monitored files.
    """
    cleaned_note = (note or "").strip()
    if len(cleaned_note) > MAX_NOTE_LENGTH:
        raise ContainmentError(
            f"Release note must be {MAX_NOTE_LENGTH} characters or fewer."
        )

    now = utc_now()
    with transaction(conn):
        app_row = get_application(conn, app_id)
        if app_row is None:
            raise LookupError(f"Application {app_id} not found.")

        if not app_row["containment_active"]:
            raise ContainmentError(
                "This application is not currently in containment mode."
            )

        unresolved = count_unresolved_alerts_for_application(conn, app_id)
        if unresolved > 0:
            raise ContainmentError(
                f"Cannot release containment: {unresolved} unresolved alert(s) "
                "must be approved, resolved, or rejected first."
            )

        conn.execute(
            """
            UPDATE applications
            SET containment_active = 0,
                containment_released_at = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (now, now, app_id),
        )

        explanation = (
            "Administrator explicitly released containment mode after all alerts were addressed."
            if not cleaned_note
            else f"Administrator released containment mode. Note: {cleaned_note}"
        )
        conn.execute(
            """
            INSERT INTO audit_logs (
                application_id, user_id, action, explanation, created_at
            )
            VALUES (?, ?, 'CONTAINMENT_RELEASED', ?, ?)
            """,
            (app_id, user_id, explanation, now),
        )

    logger.info(
        "Containment released for application id=%d by user_id=%d.", app_id, user_id
    )
    return get_application(conn, app_id)
