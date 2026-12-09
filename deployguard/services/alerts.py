"""Security alert generation, severity classification, and lifecycle management.

Severity represents investigation priority (not proof of an attack).
Alert actions (investigating, adding notes, resolving, rejecting) NEVER modify
trusted baseline hashes or files on disk.
"""

from __future__ import annotations

import sqlite3
from typing import Iterable

from deployguard.database import transaction, utc_now
from deployguard.models import get_alert, get_alert_detail, upsert_open_alert

# Centralized severity classification (investigation priority, not proof of attack).
DEFAULT_SEVERITY_MAP: dict[str, str] = {
    "MODIFIED": "HIGH",
    "ADDED": "MEDIUM",
    "DELETED": "HIGH",
}

VALID_ALERT_STATUSES: tuple[str, ...] = (
    "OPEN",
    "INVESTIGATING",
    "RESOLVED",
    "REJECTED",
)

VALID_SEVERITIES: tuple[str, ...] = ("HIGH", "MEDIUM", "LOW")

VALID_CHANGE_TYPES: tuple[str, ...] = ("MODIFIED", "ADDED", "DELETED")

ALLOWED_STATUS_TRANSITIONS: dict[str, set[str]] = {
    "OPEN": {"INVESTIGATING", "RESOLVED", "REJECTED"},
    "INVESTIGATING": {"RESOLVED", "REJECTED"},
    "RESOLVED": set(),
    "REJECTED": set(),
    "APPROVED": set(),
}

MAX_NOTE_LENGTH = 2000


class AlertError(Exception):
    """Base error for alert operations with a user-safe message."""


class AlertNotFoundError(AlertError):
    """Raised when the requested alert does not exist."""


class AlertTransitionError(AlertError):
    """Raised when a requested alert status transition is not permitted."""


def classify_severity(change_type: str) -> str:
    """Return the centralized investigation-priority severity for a detection type."""
    normalized = (change_type or "").strip().upper()
    return DEFAULT_SEVERITY_MAP.get(normalized, "HIGH")


def generate_alerts_for_scan(
    conn: sqlite3.Connection,
    app_id: int,
    scan_id: int,
    changes: Iterable[object],
    *,
    detected_at: str | None = None,
    user_id: int | None = None,
) -> tuple[int, int]:
    """Create or update security alerts for all detected changes from a scan.

    Returns (created_count, updated_count). Only processes MODIFIED, ADDED, and
    DELETED changes; never generates alerts for unchanged, excluded, or failed
    files, and never modifies baseline records.
    """
    timestamp = detected_at or utc_now()
    created_count = 0
    updated_count = 0

    with transaction(conn):
        for change in changes:
            change_type = getattr(change, "change_type", None) or change["change_type"]
            if change_type not in VALID_CHANGE_TYPES:
                continue

            relative_path = (
                getattr(change, "relative_path", None) or change["relative_path"]
            )
            file_name = getattr(change, "file_name", None) or change["file_name"]
            baseline_hash = (
                getattr(change, "baseline_hash", None)
                if hasattr(change, "baseline_hash")
                else change.get("baseline_hash")
            )
            current_hash = (
                getattr(change, "current_hash", None)
                if hasattr(change, "current_hash")
                else change.get("current_hash")
            )
            change_detected_at = (
                getattr(change, "detected_at", None)
                if hasattr(change, "detected_at")
                else change.get("detected_at")
            ) or timestamp

            severity = classify_severity(change_type)
            _, created = upsert_open_alert(
                conn,
                app_id=app_id,
                scan_id=scan_id,
                file_name=file_name,
                relative_path=relative_path,
                change_type=change_type,
                previous_hash=baseline_hash,
                current_hash=current_hash,
                severity=severity,
                detected_at=change_detected_at,
                user_id=user_id,
                record_audit=True,
            )
            if created:
                created_count += 1
            else:
                updated_count += 1

    return created_count, updated_count


def transition_alert_status(
    conn: sqlite3.Connection,
    alert_id: int,
    new_status: str,
    user_id: int,
    note: str = "",
) -> sqlite3.Row:
    """Validate and apply an administrator status change to an alert.

    Records who changed the status and when, optionally persists an
    investigation note, and writes an audit_logs entry. Never modifies the
    trusted baseline or any monitored file.
    """
    target = (new_status or "").strip().upper()
    if target not in VALID_ALERT_STATUSES:
        raise AlertTransitionError(f"Unsupported alert status '{new_status}'.")

    cleaned_note = (note or "").strip()
    if len(cleaned_note) > MAX_NOTE_LENGTH:
        raise AlertError(
            f"Investigation note must be {MAX_NOTE_LENGTH} characters or fewer."
        )

    now = utc_now()
    with transaction(conn):
        alert = get_alert(conn, alert_id)
        if alert is None:
            raise AlertNotFoundError(f"Alert #{alert_id} was not found.")

        current_status = alert["status"]
        allowed = ALLOWED_STATUS_TRANSITIONS.get(current_status, set())
        if target not in allowed:
            raise AlertTransitionError(
                f"Cannot change alert status from {current_status} to {target}."
            )

        resolved_at = now if target in ("RESOLVED", "REJECTED") else alert["resolved_at"]

        if cleaned_note:
            conn.execute(
                """
                UPDATE alerts
                SET status = ?,
                    status_updated_by = ?,
                    status_updated_at = ?,
                    resolved_at = ?,
                    investigation_notes = ?
                WHERE id = ?
                """,
                (target, user_id, now, resolved_at, cleaned_note, alert_id),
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
                SET status = ?,
                    status_updated_by = ?,
                    status_updated_at = ?,
                    resolved_at = ?
                WHERE id = ?
                """,
                (target, user_id, now, resolved_at, alert_id),
            )

        if target == "RESOLVED":
            action = "ALERT_RESOLVED"
        elif target == "REJECTED":
            action = "ALERT_REJECTED"
        else:
            action = "ALERT_STATUS_CHANGED"

        explanation = f"Status changed from {current_status} to {target}."
        if cleaned_note:
            explanation = f"{explanation} Note: {cleaned_note}"

        conn.execute(
            """
            INSERT INTO audit_logs (
                alert_id, application_id, user_id, action, relative_path,
                explanation, previous_hash, new_hash, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                alert["application_id"],
                user_id,
                action,
                alert["relative_path"],
                explanation,
                alert["previous_hash"],
                alert["current_hash"],
                now,
            ),
        )

    return get_alert_detail(conn, alert_id)


def add_investigation_note(
    conn: sqlite3.Connection,
    alert_id: int,
    user_id: int,
    note: str,
) -> int:
    """Persist an administrator investigation note on an alert and log it."""
    cleaned = (note or "").strip()
    if not cleaned:
        raise AlertError("Investigation note cannot be empty.")
    if len(cleaned) > MAX_NOTE_LENGTH:
        raise AlertError(
            f"Investigation note must be {MAX_NOTE_LENGTH} characters or fewer."
        )

    now = utc_now()
    with transaction(conn):
        alert = get_alert(conn, alert_id)
        if alert is None:
            raise AlertNotFoundError(f"Alert #{alert_id} was not found.")

        cursor = conn.execute(
            """
            INSERT INTO alert_notes (alert_id, user_id, note, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (alert_id, user_id, cleaned, now),
        )
        note_id = int(cursor.lastrowid)
        conn.execute(
            "UPDATE alerts SET investigation_notes = ? WHERE id = ?",
            (cleaned, alert_id),
        )
        conn.execute(
            """
            INSERT INTO audit_logs (
                alert_id, application_id, user_id, action, relative_path,
                explanation, previous_hash, new_hash, created_at
            )
            VALUES (?, ?, ?, 'ALERT_NOTE_ADDED', ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                alert["application_id"],
                user_id,
                alert["relative_path"],
                f"Investigation note added: {cleaned}",
                alert["previous_hash"],
                alert["current_hash"],
                now,
            ),
        )
        return note_id
