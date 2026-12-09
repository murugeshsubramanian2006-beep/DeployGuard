"""Trusted SHA-256 baseline creation workflow for registered applications."""

from __future__ import annotations

import os
import sqlite3

from deployguard.models import (
    BaselineError,
    BaselineExistsError,
    BaselineNotAllowedError,
    count_unresolved_alerts_for_application,
    get_application,
    get_exclusion_rules,
    get_setting,
    store_initial_baseline,
)
from deployguard.security import validate_monitoring_directory
from deployguard.services.hasher import CollectionResult, collect_baseline_files

MAX_STORED_FAILURES = 100


def _max_file_size_bytes(conn: sqlite3.Connection) -> int | None:
    raw = get_setting(conn, "max_file_size_mb")
    try:
        value = float(raw) if raw is not None else 0.0
    except ValueError:
        return None
    if value <= 0:
        return None
    return int(value * 1024 * 1024)


def create_baseline_for_application(
    conn: sqlite3.Connection,
    app_id: int,
    user_id: int | None,
    allowed_roots: list[str] | None = None,
) -> CollectionResult:
    """Hash all eligible files of an application and store the initial baseline.

    Raises LookupError, BaselineNotAllowedError, BaselineExistsError or
    BaselineError. Never replaces an existing trusted baseline.
    """
    app_row = get_application(conn, app_id)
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
    if count_unresolved_alerts_for_application(conn, app_id) > 0:
        raise BaselineNotAllowedError(
            "Cannot create or replace a baseline while unresolved security alerts exist."
        )
    if app_row["baseline_status"] == "ready":
        raise BaselineExistsError(
            "A trusted baseline already exists for this application and was not replaced."
        )

    is_valid, canonical, error = validate_monitoring_directory(
        app_row["root_path"], allowed_roots=allowed_roots
    )
    if not is_valid or canonical is None:
        raise BaselineError(
            f"The registered directory is not available: {error or 'invalid path.'}"
        )
    if os.path.normcase(canonical) != os.path.normcase(app_row["root_path"]):
        raise BaselineError(
            "The registered directory now resolves to a different location. Baseline creation was stopped."
        )

    rules = get_exclusion_rules(conn)
    result = collect_baseline_files(canonical, rules, _max_file_size_bytes(conn))

    details = {
        "excluded_files": result.excluded_files,
        "excluded_dirs": result.excluded_dirs,
        "skipped_links": result.skipped_links,
        "oversized_files": result.oversized_files,
        "exclusion_rules": rules,
        "failures": [
            {"relative_path": f.relative_path, "reason": f.reason}
            for f in result.failures[:MAX_STORED_FAILURES]
        ],
        "failures_truncated": result.failed_count > MAX_STORED_FAILURES,
    }

    store_initial_baseline(
        conn,
        app_id,
        [record.as_dict() for record in result.files],
        included_count=result.included_count,
        excluded_count=result.excluded_count,
        failed_count=result.failed_count,
        details=details,
        user_id=user_id,
    )
    return result
