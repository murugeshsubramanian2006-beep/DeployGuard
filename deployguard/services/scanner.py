"""File integrity scanning and change detection service for DeployGuard.

Strictly read-only with respect to both the monitored application directory and
the stored trusted baseline. Compares current SHA-256 hashes against baseline
records by relative path to detect MODIFIED, ADDED, and DELETED files.
"""

from __future__ import annotations

import logging
import os
import sqlite3
import threading
import time
from dataclasses import dataclass, field

from deployguard.database import utc_now
from deployguard.models import (
    ScanError,
    ScanInProgressError,
    ScanNotAllowedError,
    complete_scan,
    complete_scan_with_results,
    get_application,
    get_baseline_files,
    get_exclusion_rules,
    start_scan_if_idle,
)
from deployguard.security import validate_monitoring_directory
from deployguard.services.alerts import generate_alerts_for_scan
from deployguard.services.baseline import MAX_STORED_FAILURES, _max_file_size_bytes
from deployguard.services.containment import activate_containment_if_needed
from deployguard.services.hasher import (
    CollectionResult,
    FileFailure,
    collect_baseline_files,
)

_active_scans_lock = threading.Lock()
_active_scans: set[int] = set()
logger = logging.getLogger("deployguard.scanner")


@dataclass
class DetectedChange:
    relative_path: str
    file_name: str
    change_type: str  # 'MODIFIED' | 'ADDED' | 'DELETED'
    baseline_hash: str | None
    current_hash: str | None
    detected_at: str

    def as_dict(self) -> dict:
        return {
            "relative_path": self.relative_path,
            "file_name": self.file_name,
            "change_type": self.change_type,
            "baseline_hash": self.baseline_hash,
            "current_hash": self.current_hash,
            "detected_at": self.detected_at,
        }


@dataclass
class ScanReport:
    scan_id: int
    application_id: int
    trigger_type: str
    status: str
    started_at: str
    completed_at: str
    duration_ms: int
    files_checked: int
    unchanged_count: int
    modified_count: int
    added_count: int
    deleted_count: int
    excluded_count: int
    failed_count: int
    excluded_dirs: int = 0
    excluded_files: int = 0
    skipped_links: int = 0
    oversized_files: int = 0
    alerts_created: int = 0
    alerts_updated: int = 0
    containment_activated: bool = False
    changes: list[DetectedChange] = field(default_factory=list)
    failures: list[FileFailure] = field(default_factory=list)

    @property
    def total_changes(self) -> int:
        return self.modified_count + self.added_count + self.deleted_count


def _is_under_failed_path(relative_path: str, failed_paths: set[str]) -> bool:
    """Return True if relative_path failed directly or lives inside a failed directory."""
    if "." in failed_paths or relative_path in failed_paths:
        return True
    parts = relative_path.split("/")
    for idx in range(1, len(parts)):
        if "/".join(parts[:idx]) in failed_paths:
            return True
    return False


def compare_against_baseline(
    baseline_rows: list[sqlite3.Row],
    collection: CollectionResult,
    detected_at: str,
) -> tuple[list[DetectedChange], int]:
    """Compare a directory scan collection against stored baseline records.

    Returns (changes, unchanged_count). Files that failed to hash or lived
    inside an unreadable directory are not falsely reported as DELETED.
    """
    baseline_by_path = {row["relative_path"]: row for row in baseline_rows}
    current_by_path = {record.relative_path: record for record in collection.files}
    failed_paths = {failure.relative_path for failure in collection.failures}

    changes: list[DetectedChange] = []
    unchanged_count = 0

    for rel_path, base_row in baseline_by_path.items():
        current = current_by_path.get(rel_path)
        if current is not None:
            if current.sha256_hash == base_row["sha256_hash"]:
                unchanged_count += 1
            else:
                changes.append(
                    DetectedChange(
                        relative_path=rel_path,
                        file_name=current.file_name,
                        change_type="MODIFIED",
                        baseline_hash=base_row["sha256_hash"],
                        current_hash=current.sha256_hash,
                        detected_at=detected_at,
                    )
                )
        elif not _is_under_failed_path(rel_path, failed_paths):
            changes.append(
                DetectedChange(
                    relative_path=rel_path,
                    file_name=base_row["file_name"],
                    change_type="DELETED",
                    baseline_hash=base_row["sha256_hash"],
                    current_hash=None,
                    detected_at=detected_at,
                )
            )

    for rel_path, current in current_by_path.items():
        if rel_path not in baseline_by_path:
            changes.append(
                DetectedChange(
                    relative_path=rel_path,
                    file_name=current.file_name,
                    change_type="ADDED",
                    baseline_hash=None,
                    current_hash=current.sha256_hash,
                    detected_at=detected_at,
                )
            )

    type_order = {"MODIFIED": 1, "ADDED": 2, "DELETED": 3}
    changes.sort(key=lambda c: (type_order.get(c.change_type, 9), c.relative_path))
    return changes, unchanged_count


def _acquire_app_scan_lock(app_id: int) -> bool:
    with _active_scans_lock:
        if app_id in _active_scans:
            return False
        _active_scans.add(app_id)
        return True


def _release_app_scan_lock(app_id: int) -> None:
    with _active_scans_lock:
        _active_scans.discard(app_id)


def run_integrity_scan(
    conn: sqlite3.Connection,
    app_id: int,
    *,
    trigger_type: str = "manual",
    allowed_roots: list[str] | None = None,
    user_id: int | None = None,
) -> ScanReport:
    """Run a read-only SHA-256 integrity scan for a registered application.

    Compares the current directory contents against the stored trusted baseline,
    persists the scan summary and per-file change records in SQLite, and never
    modifies the trusted baseline or any file on disk.
    """
    app_row = get_application(conn, app_id)
    if app_row is None:
        raise LookupError(f"Application {app_id} not found.")
    if not app_row["monitoring_enabled"]:
        raise ScanNotAllowedError(
            "Integrity scanning is only available for applications with monitoring enabled."
        )
    if app_row["baseline_status"] != "ready":
        raise ScanNotAllowedError(
            "A trusted baseline must be created before running an integrity scan."
        )

    is_valid, canonical, error = validate_monitoring_directory(
        app_row["root_path"], allowed_roots=allowed_roots
    )
    if not is_valid or canonical is None:
        raise ScanError(
            f"The registered directory is not available: {error or 'invalid path.'}"
        )
    if os.path.normcase(canonical) != os.path.normcase(app_row["root_path"]):
        raise ScanError(
            "The registered directory now resolves to a different location. Scan was stopped."
        )

    if not _acquire_app_scan_lock(app_id):
        raise ScanInProgressError(
            "An integrity scan is already in progress for this application."
        )

    scan_id: int | None = None
    t0 = time.perf_counter()
    started_at = utc_now()
    try:
        scan_id = start_scan_if_idle(
            conn, app_id, trigger_type=trigger_type, started_at=started_at
        )
        logger.info(
            "Scan started: scan_id=%d app_id=%d trigger=%s",
            scan_id,
            app_id,
            trigger_type,
        )

        baseline_rows = get_baseline_files(conn, app_id)
        rules = get_exclusion_rules(conn)
        max_bytes = _max_file_size_bytes(conn)

        collection = collect_baseline_files(canonical, rules, max_bytes)
        completed_at = utc_now()
        duration_ms = max(0, int(round((time.perf_counter() - t0) * 1000)))

        changes, unchanged_count = compare_against_baseline(
            baseline_rows, collection, detected_at=completed_at
        )

        modified_count = sum(1 for c in changes if c.change_type == "MODIFIED")
        added_count = sum(1 for c in changes if c.change_type == "ADDED")
        deleted_count = sum(1 for c in changes if c.change_type == "DELETED")
        files_checked = (
            unchanged_count + modified_count + added_count + deleted_count
        )

        details = {
            "excluded_dirs": collection.excluded_dirs,
            "excluded_files": collection.excluded_files,
            "skipped_links": collection.skipped_links,
            "oversized_files": collection.oversized_files,
            "failures": [
                {"relative_path": f.relative_path, "reason": f.reason}
                for f in collection.failures[:MAX_STORED_FAILURES]
            ],
            "failures_truncated": collection.failed_count > MAX_STORED_FAILURES,
        }
        error_summary = (
            f"{collection.failed_count} file(s) could not be read during scanning."
            if collection.failed_count
            else ""
        )

        complete_scan_with_results(
            conn,
            scan_id,
            app_id,
            results=[c.as_dict() for c in changes],
            files_scanned=files_checked,
            unchanged_count=unchanged_count,
            modified_count=modified_count,
            added_count=added_count,
            deleted_count=deleted_count,
            excluded_count=collection.excluded_count,
            error_count=collection.failed_count,
            error_summary=error_summary,
            duration_ms=duration_ms,
            scan_details=details,
            completed_at=completed_at,
        )

        alerts_created, alerts_updated = generate_alerts_for_scan(
            conn,
            app_id=app_id,
            scan_id=scan_id,
            changes=changes,
            detected_at=completed_at,
            user_id=user_id,
        )

        containment_activated = False
        if changes:
            reason = (
                f"Integrity scan #{scan_id} ({trigger_type}) detected "
                f"{modified_count} modified, {added_count} added, and "
                f"{deleted_count} deleted file(s)."
            )
            containment_activated = activate_containment_if_needed(
                conn,
                app_id,
                reason=reason,
                user_id=user_id,
                activated_at=completed_at,
            )

        logger.info(
            "Scan completed: scan_id=%d app_id=%d trigger=%s checked=%d modified=%d "
            "added=%d deleted=%d failed=%d alerts_created=%d alerts_updated=%d duration_ms=%d",
            scan_id,
            app_id,
            trigger_type,
            files_checked,
            modified_count,
            added_count,
            deleted_count,
            collection.failed_count,
            alerts_created,
            alerts_updated,
            duration_ms,
        )

        return ScanReport(
            scan_id=scan_id,
            application_id=app_id,
            trigger_type=trigger_type,
            status="completed",
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            files_checked=files_checked,
            unchanged_count=unchanged_count,
            modified_count=modified_count,
            added_count=added_count,
            deleted_count=deleted_count,
            excluded_count=collection.excluded_count,
            failed_count=collection.failed_count,
            excluded_dirs=collection.excluded_dirs,
            excluded_files=collection.excluded_files,
            skipped_links=collection.skipped_links,
            oversized_files=collection.oversized_files,
            alerts_created=alerts_created,
            alerts_updated=alerts_updated,
            containment_activated=containment_activated,
            changes=changes,
            failures=collection.failures,
        )
    except (ScanError, LookupError):
        raise
    except Exception as exc:
        logger.exception(
            "Scan failed: scan_id=%s app_id=%d trigger=%s",
            scan_id,
            app_id,
            trigger_type,
        )
        if scan_id is not None:
            elapsed_ms = max(0, int(round((time.perf_counter() - t0) * 1000)))
            complete_scan(
                conn,
                scan_id,
                app_id,
                status="failed",
                error_summary="An unexpected error occurred during scanning.",
                duration_ms=elapsed_ms,
            )
        raise ScanError("Integrity scan failed unexpectedly.") from exc
    finally:
        _release_app_scan_lock(app_id)
