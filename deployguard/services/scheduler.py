"""Automated periodic integrity monitoring scheduler for DeployGuard.

Runs read-only scheduled integrity scans for all eligible applications
(monitoring enabled + trusted baseline ready) on a configurable interval.
Uses Python's standard threading primitives and coordinates with DeployGuard's
process-level scheduler slot guard so duplicate scheduler instances are never
started under Flask's debug reloader.
"""

from __future__ import annotations

import atexit
import logging
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from flask import Flask

from deployguard.database import standalone_db, utc_now
from deployguard.models import (
    ScanError,
    ScanInProgressError,
    ScanNotAllowedError,
    get_setting,
    list_applications,
    set_setting,
)
from deployguard.services.scanner import ScanReport, run_integrity_scan

logger = logging.getLogger("deployguard.scheduler")

DEFAULT_SCAN_INTERVAL_SECONDS = 300  # 5 minutes
MIN_SCAN_INTERVAL_SECONDS = 30
MAX_SCAN_INTERVAL_SECONDS = 86400  # 24 hours


@dataclass
class CycleReport:
    started_at: str
    completed_at: str
    scanned_apps: int = 0
    skipped_disabled: int = 0
    skipped_no_baseline: int = 0
    skipped_in_progress: int = 0
    failed_apps: int = 0
    alerts_created: int = 0
    alerts_updated: int = 0
    skipped_reason: str | None = None
    app_reports: list[ScanReport] = field(default_factory=list)


def parse_bool_setting(raw: str | None, default: bool = True) -> bool:
    if raw is None:
        return default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def validate_scan_interval(raw_value: Any) -> int:
    """Validate and return a scan interval in seconds within safe bounds."""
    try:
        interval = int(str(raw_value).strip())
    except (TypeError, ValueError):
        raise ValueError(
            f"Scan interval must be a whole number between {MIN_SCAN_INTERVAL_SECONDS} "
            f"and {MAX_SCAN_INTERVAL_SECONDS} seconds."
        ) from None
    if interval < MIN_SCAN_INTERVAL_SECONDS or interval > MAX_SCAN_INTERVAL_SECONDS:
        raise ValueError(
            f"Scan interval must be between {MIN_SCAN_INTERVAL_SECONDS} "
            f"and {MAX_SCAN_INTERVAL_SECONDS} seconds."
        )
    return interval


def get_monitoring_config(conn: sqlite3.Connection) -> dict[str, Any]:
    """Read current automated monitoring settings from SQLite."""
    enabled = parse_bool_setting(
        get_setting(conn, "auto_monitoring_enabled"), default=True
    )
    raw_interval = get_setting(
        conn, "scan_interval_seconds", str(DEFAULT_SCAN_INTERVAL_SECONDS)
    )
    try:
        interval = validate_scan_interval(raw_interval)
    except ValueError:
        interval = DEFAULT_SCAN_INTERVAL_SECONDS
    return {
        "auto_monitoring_enabled": enabled,
        "scan_interval_seconds": interval,
    }


def update_monitoring_config(
    conn: sqlite3.Connection,
    *,
    auto_monitoring_enabled: bool,
    scan_interval_seconds: Any,
    user_id: int | None = None,
) -> dict[str, Any]:
    """Validate and persist automated monitoring settings to SQLite."""
    interval = validate_scan_interval(scan_interval_seconds)
    enabled_flag = bool(auto_monitoring_enabled)
    set_setting(
        conn,
        "auto_monitoring_enabled",
        "true" if enabled_flag else "false",
        user_id=user_id,
    )
    set_setting(
        conn,
        "scan_interval_seconds",
        str(interval),
        user_id=user_id,
    )
    return {
        "auto_monitoring_enabled": enabled_flag,
        "scan_interval_seconds": interval,
    }


def run_scheduled_cycle(
    db_path: str,
    *,
    allowed_roots: list[str] | None = None,
    ignore_enabled_flag: bool = False,
) -> CycleReport:
    """Execute one scheduled scan cycle across all eligible registered applications.

    - Skips disabled applications and applications without a trusted baseline.
    - Skips applications that already have an active scan in progress.
    - Isolates per-application failures so one failure never stops other apps.
    - Strictly read-only with respect to baselines and monitored directories.
    """
    started_at = utc_now()
    report = CycleReport(started_at=started_at, completed_at=started_at)

    with standalone_db(db_path) as conn:
        config = get_monitoring_config(conn)
        if not ignore_enabled_flag and not config["auto_monitoring_enabled"]:
            report.skipped_reason = "disabled"
            report.completed_at = utc_now()
            return report

        apps = list_applications(conn)
        logger.info(
            "Starting scheduled monitoring cycle for %d registered application(s).",
            len(apps),
        )

        for app_row in apps:
            app_id = int(app_row["id"])
            app_name = app_row["name"]

            if not app_row["monitoring_enabled"]:
                report.skipped_disabled += 1
                continue

            if app_row["baseline_status"] != "ready":
                report.skipped_no_baseline += 1
                continue

            try:
                scan_report = run_integrity_scan(
                    conn,
                    app_id,
                    trigger_type="scheduled",
                    allowed_roots=allowed_roots,
                )
            except ScanInProgressError:
                report.skipped_in_progress += 1
                logger.warning(
                    "Skipping scheduled scan for application id=%d ('%s'): scan already in progress.",
                    app_id,
                    app_name,
                )
            except (ScanNotAllowedError, ScanError, LookupError) as exc:
                report.failed_apps += 1
                logger.error(
                    "Scheduled scan failed for application id=%d ('%s'): %s",
                    app_id,
                    app_name,
                    exc,
                )
            except Exception:
                report.failed_apps += 1
                logger.exception(
                    "Unexpected error during scheduled scan for application id=%d ('%s').",
                    app_id,
                    app_name,
                )
            else:
                report.scanned_apps += 1
                report.alerts_created += scan_report.alerts_created
                report.alerts_updated += scan_report.alerts_updated
                report.app_reports.append(scan_report)

    report.completed_at = utc_now()
    logger.info(
        "Completed scheduled monitoring cycle: scanned=%d, skipped_disabled=%d, "
        "skipped_no_baseline=%d, skipped_in_progress=%d, failed=%d, "
        "alerts_created=%d, alerts_updated=%d.",
        report.scanned_apps,
        report.skipped_disabled,
        report.skipped_no_baseline,
        report.skipped_in_progress,
        report.failed_apps,
        report.alerts_created,
        report.alerts_updated,
    )
    return report


class MonitoringScheduler:
    """Single-instance background scheduler thread for periodic integrity scans."""

    def __init__(
        self,
        db_path: str,
        allowed_roots: list[str] | None = None,
        *,
        claim_slot_fn=None,
        release_slot_fn=None,
    ) -> None:
        self.db_path = db_path
        self.allowed_roots = allowed_roots
        self._claim_slot = claim_slot_fn
        self._release_slot = release_slot_fn

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._owns_slot = False

        self._last_cycle_at: str | None = None
        self._next_run_at: str | None = None
        self._last_cycle_report: CycleReport | None = None

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            running = self._thread is not None and self._thread.is_alive()
            return {
                "running": running,
                "last_cycle_at": self._last_cycle_at,
                "next_run_at": self._next_run_at if running else None,
                "last_cycle_report": self._last_cycle_report,
            }

    def start(self) -> bool:
        """Start the background scheduler thread if not already running.

        Returns True if started, False if already running or slot already claimed.
        """
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            if self._claim_slot is not None and not self._claim_slot():
                logger.info(
                    "Scheduler slot already claimed for this process; skipping duplicate start."
                )
                return False

            self._owns_slot = self._claim_slot is not None
            self._stop_event.clear()
            self._wake_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="deployguard-monitoring-scheduler",
                daemon=True,
            )
            self._thread.start()
            logger.info("DeployGuard automated monitoring scheduler started.")
            return True

    def notify_settings_changed(self) -> None:
        """Wake the scheduler so updated interval or enable/disable settings apply immediately."""
        self._wake_event.set()

    def stop(self, timeout: float = 5.0) -> None:
        """Signal the scheduler thread to exit cleanly and release the process slot."""
        with self._lock:
            thread = self._thread
            self._stop_event.set()
            self._wake_event.set()

        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

        with self._lock:
            self._thread = None
            self._next_run_at = None
            if self._owns_slot and self._release_slot is not None:
                self._release_slot()
                self._owns_slot = False
        logger.info("DeployGuard automated monitoring scheduler stopped.")

    def _read_config_safe(self) -> dict[str, Any]:
        try:
            with standalone_db(self.db_path) as conn:
                return get_monitoring_config(conn)
        except Exception:
            logger.exception("Failed to read monitoring settings from SQLite.")
            return {
                "auto_monitoring_enabled": False,
                "scan_interval_seconds": DEFAULT_SCAN_INTERVAL_SECONDS,
            }

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            config = self._read_config_safe()
            enabled = config["auto_monitoring_enabled"]
            interval = config["scan_interval_seconds"]

            if enabled:
                next_dt = datetime.now(timezone.utc) + timedelta(seconds=interval)
                with self._lock:
                    self._next_run_at = next_dt.isoformat()
                wait_seconds = float(interval)
            else:
                with self._lock:
                    self._next_run_at = None
                wait_seconds = 60.0

            woken = self._wake_event.wait(timeout=wait_seconds)
            if self._stop_event.is_set():
                break
            if woken:
                # Settings changed; recalculate schedule immediately.
                self._wake_event.clear()
                continue

            if not enabled:
                continue

            try:
                cycle = run_scheduled_cycle(
                    self.db_path, allowed_roots=self.allowed_roots
                )
            except Exception:
                logger.exception("Scheduled monitoring cycle encountered an unexpected error.")
            else:
                with self._lock:
                    self._last_cycle_at = cycle.completed_at
                    self._last_cycle_report = cycle


def start_scheduler_for_app(
    app: Flask,
    *,
    should_start_fn,
    claim_slot_fn,
    release_slot_fn,
) -> MonitoringScheduler | None:
    """Create and optionally start the background scheduler bound to a Flask app."""
    db_path = app.config.get("DATABASE_PATH")
    if not db_path or db_path == ":memory:":
        return None

    scheduler = MonitoringScheduler(
        db_path=str(db_path),
        allowed_roots=app.config.get("ALLOWED_MONITORING_ROOTS"),
        claim_slot_fn=claim_slot_fn,
        release_slot_fn=release_slot_fn,
    )
    app.extensions["monitoring_scheduler"] = scheduler

    if should_start_fn(app):
        if scheduler.start():
            atexit.register(scheduler.stop)
    return scheduler
