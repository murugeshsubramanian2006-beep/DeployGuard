"""Tests for Stage 8: Automated Periodic Integrity Monitoring."""

from __future__ import annotations

import logging
import re
from pathlib import Path

import pytest

from deployguard import (
    claim_scheduler_slot,
    create_app,
    release_scheduler_slot,
)
from deployguard.database import standalone_db
from deployguard.models import (
    create_scan,
    get_application_by_name,
    get_baseline_files,
    list_alerts_page,
    list_scans_for_application,
)
from deployguard.services.scheduler import (
    DEFAULT_SCAN_INTERVAL_SECONDS,
    MonitoringScheduler,
    get_monitoring_config,
    run_scheduled_cycle,
    update_monitoring_config,
    validate_scan_interval,
)

ADMIN_USER = "admin"
ADMIN_PASS = "AdminPassword!2026"


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "CSRF token input not found in HTML"
    return match.group(1)


@pytest.fixture()
def app(tmp_path: Path):
    return create_app(
        "testing",
        config_overrides={
            "DATABASE_PATH": str(tmp_path / "stage8.db"),
            "ADMIN_USERNAME": ADMIN_USER,
            "ADMIN_PASSWORD": ADMIN_PASS,
        },
    )


@pytest.fixture()
def auth_client(app):
    client = app.test_client()
    csrf = _extract_csrf(client.get("/login").get_data(as_text=True))
    resp = client.post(
        "/login",
        data={"csrf_token": csrf, "username": ADMIN_USER, "password": ADMIN_PASS},
    )
    assert resp.status_code == 302
    return client


def _csrf(client) -> str:
    return _extract_csrf(client.get("/applications/new").get_data(as_text=True))


def _make_sample_app(base: Path, name: str) -> Path:
    root = base / name
    root.mkdir(parents=True)
    (root / "app.py").write_bytes(b"print('v1')\n")
    (root / "index.html").write_bytes(b"<html>OK</html>")
    return root


def _register(app, client, directory: Path, name: str, with_baseline: bool = True) -> int:
    resp = client.post(
        "/applications/new",
        data={
            "csrf_token": _csrf(client),
            "name": name,
            "description": "Stage 8 test app",
            "root_path": str(directory),
        },
    )
    assert resp.status_code == 302
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        app_id = int(get_application_by_name(conn, name)["id"])
    if with_baseline:
        b_resp = client.post(
            f"/applications/{app_id}/baseline",
            data={"csrf_token": _csrf(client)},
            follow_redirects=True,
        )
        assert b_resp.status_code == 200
    return app_id


# ---------------------------------------------------------------------------
# Scheduled cycle eligibility, detection, alerts, and baseline protection
# ---------------------------------------------------------------------------


def test_scheduled_scan_detects_changes_generates_alerts_and_preserves_baseline(
    app, auth_client, tmp_path: Path, caplog
):
    root = _make_sample_app(tmp_path, "EligibleApp")
    app_id = _register(app, auth_client, root, "Eligible App", with_baseline=True)

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        baseline_before = [tuple(r) for r in get_baseline_files(conn, app_id)]

    # Introduce MODIFIED, ADDED, and DELETED changes
    mod_bytes = b"print('tampered scheduled')\n"
    add_bytes = b"extra = 1\n"
    (root / "app.py").write_bytes(mod_bytes)
    (root / "new_file.py").write_bytes(add_bytes)
    (root / "index.html").unlink()

    with caplog.at_level(logging.INFO, logger="deployguard"):
        cycle = run_scheduled_cycle(app.config["DATABASE_PATH"])

    assert cycle.scanned_apps == 1
    assert cycle.failed_apps == 0
    assert cycle.alerts_created == 3
    assert cycle.alerts_updated == 0

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        scans = list_scans_for_application(conn, app_id)
        assert len(scans) == 1
        assert scans[0]["trigger_type"] == "scheduled"
        assert scans[0]["modified_count"] == 1
        assert scans[0]["added_count"] == 1
        assert scans[0]["deleted_count"] == 1

        alerts, total = list_alerts_page(conn, app_id=app_id)
        assert total == 3
        assert {a["change_type"] for a in alerts} == {"MODIFIED", "ADDED", "DELETED"}

        # Trusted baseline MUST remain untouched
        baseline_after = [tuple(r) for r in get_baseline_files(conn, app_id)]
        assert baseline_after == baseline_before

    # Disk files MUST remain untouched
    assert (root / "app.py").read_bytes() == mod_bytes
    assert (root / "new_file.py").read_bytes() == add_bytes
    assert not (root / "index.html").exists()

    # Logs include start, completion, and trigger=scheduled
    log_text = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "trigger=scheduled" in log_text
    assert "Scan started" in log_text
    assert "Scan completed" in log_text


def test_disabled_and_no_baseline_applications_are_skipped(
    app, auth_client, tmp_path: Path
):
    dir_disabled = _make_sample_app(tmp_path, "DisabledApp")
    dir_no_base = _make_sample_app(tmp_path, "NoBaseApp")
    dir_ready = _make_sample_app(tmp_path, "ReadyApp")

    id_disabled = _register(app, auth_client, dir_disabled, "Disabled App", with_baseline=True)
    id_no_base = _register(app, auth_client, dir_no_base, "No Baseline App", with_baseline=False)
    id_ready = _register(app, auth_client, dir_ready, "Ready App", with_baseline=True)

    # Disable monitoring on id_disabled
    auth_client.post(
        f"/applications/{id_disabled}/toggle",
        data={"csrf_token": _csrf(auth_client)},
    )

    cycle = run_scheduled_cycle(app.config["DATABASE_PATH"])
    assert cycle.scanned_apps == 1
    assert cycle.skipped_disabled == 1
    assert cycle.skipped_no_baseline == 1

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        assert list_scans_for_application(conn, id_disabled) == []
        assert list_scans_for_application(conn, id_no_base) == []
        ready_scans = list_scans_for_application(conn, id_ready)
        assert len(ready_scans) == 1
        assert ready_scans[0]["trigger_type"] == "scheduled"


# ---------------------------------------------------------------------------
# Failure isolation, overlapping scans, and manual scan coexistence
# ---------------------------------------------------------------------------


def test_one_application_failure_does_not_stop_other_scheduled_scans(
    app, auth_client, tmp_path: Path
):
    dir_broken = _make_sample_app(tmp_path, "BrokenApp")
    dir_healthy = _make_sample_app(tmp_path, "HealthyApp")

    id_broken = _register(app, auth_client, dir_broken, "Broken App", with_baseline=True)
    id_healthy = _register(app, auth_client, dir_healthy, "Healthy App", with_baseline=True)

    # Remove dir_broken completely so its scheduled scan fails validation
    for child in dir_broken.iterdir():
        child.unlink()
    dir_broken.rmdir()

    cycle = run_scheduled_cycle(app.config["DATABASE_PATH"])
    assert cycle.failed_apps == 1
    assert cycle.scanned_apps == 1

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        assert list_scans_for_application(conn, id_broken) == []
        healthy_scans = list_scans_for_application(conn, id_healthy)
        assert len(healthy_scans) == 1
        assert healthy_scans[0]["status"] == "completed"


def test_overlapping_scans_are_prevented_and_manual_scan_still_works(
    app, auth_client, tmp_path: Path
):
    dir_busy = _make_sample_app(tmp_path, "BusyApp")
    dir_free = _make_sample_app(tmp_path, "FreeApp")

    id_busy = _register(app, auth_client, dir_busy, "Busy App", with_baseline=True)
    id_free = _register(app, auth_client, dir_free, "Free App", with_baseline=True)

    # Simulate an active running scan on id_busy
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        create_scan(conn, id_busy, "manual")

    cycle = run_scheduled_cycle(app.config["DATABASE_PATH"])
    assert cycle.skipped_in_progress == 1
    assert cycle.scanned_apps == 1

    # Manual scan on id_free continues to work cleanly alongside scheduled scans
    resp = auth_client.post(
        f"/applications/{id_free}/scan",
        data={"csrf_token": _csrf(auth_client)},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert "Integrity scan completed for" in resp.get_data(as_text=True)

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        free_scans = list_scans_for_application(conn, id_free)
        triggers = {s["trigger_type"] for s in free_scans}
        assert triggers == {"scheduled", "manual"}


# ---------------------------------------------------------------------------
# Duplicate scheduler prevention & clean shutdown
# ---------------------------------------------------------------------------


def test_scheduler_prevents_duplicate_instances_and_stops_cleanly(tmp_path: Path):
    db_file = tmp_path / "sched_guard.db"
    flask_app = create_app(
        "testing",
        config_overrides={
            "DATABASE_PATH": str(db_file),
            "ADMIN_USERNAME": ADMIN_USER,
            "ADMIN_PASSWORD": ADMIN_PASS,
        },
    )
    release_scheduler_slot()
    sched1 = MonitoringScheduler(
        db_path=str(db_file),
        claim_slot_fn=claim_scheduler_slot,
        release_slot_fn=release_scheduler_slot,
    )
    sched2 = MonitoringScheduler(
        db_path=str(db_file),
        claim_slot_fn=claim_scheduler_slot,
        release_slot_fn=release_scheduler_slot,
    )
    try:
        assert sched1.start() is True
        assert sched1.is_running is True
        # Duplicate start on same instance or second instance MUST be blocked
        assert sched1.start() is False
        assert sched2.start() is False
        assert sched2.is_running is False
    finally:
        sched1.stop()
        sched2.stop()
        release_scheduler_slot()

    assert sched1.is_running is False
    assert flask_app.extensions.get("monitoring_scheduler") is not None


# ---------------------------------------------------------------------------
# Settings persistence, validation, auth, CSRF, and dashboard display
# ---------------------------------------------------------------------------


def test_scheduler_settings_validation_persistence_and_dashboard_ui(
    app, auth_client
):
    # Default 5-minute interval (300s) and enabled=True
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        cfg = get_monitoring_config(conn)
        assert cfg["scan_interval_seconds"] == DEFAULT_SCAN_INTERVAL_SECONDS == 300
        assert cfg["auto_monitoring_enabled"] is True

    with pytest.raises(ValueError):
        validate_scan_interval(5)  # below 30s minimum
    with pytest.raises(ValueError):
        validate_scan_interval(999999)  # above 24h maximum
    with pytest.raises(ValueError):
        validate_scan_interval("abc")

    # Unauthenticated user cannot update settings
    anon = app.test_client()
    anon_csrf = _extract_csrf(anon.get("/login").get_data(as_text=True))
    assert (
        anon.post(
            "/monitoring/settings",
            data={
                "csrf_token": anon_csrf,
                "auto_monitoring_enabled": "false",
                "scan_interval_seconds": "60",
            },
        ).status_code
        == 302
    )

    # Missing CSRF rejected
    assert (
        auth_client.post(
            "/monitoring/settings",
            data={"auto_monitoring_enabled": "false", "scan_interval_seconds": "60"},
        ).status_code
        == 400
    )

    csrf = _csrf(auth_client)

    # Invalid interval rejected with 400
    bad_resp = auth_client.post(
        "/monitoring/settings",
        data={
            "csrf_token": csrf,
            "auto_monitoring_enabled": "true",
            "scan_interval_seconds": "10",
        },
    )
    assert bad_resp.status_code == 400
    assert "between 30 and 86400 seconds" in bad_resp.get_data(as_text=True)

    # Valid update disables automatic monitoring and sets 120s interval
    ok_resp = auth_client.post(
        "/monitoring/settings",
        data={
            "csrf_token": csrf,
            "auto_monitoring_enabled": "false",
            "scan_interval_seconds": "120",
        },
        follow_redirects=True,
    )
    assert ok_resp.status_code == 200
    html = ok_resp.get_data(as_text=True)
    assert "Automatic Scanning Disabled" in html
    assert "120s" in html

    # When disabled, scheduled cycle skips scanning
    cycle = run_scheduled_cycle(app.config["DATABASE_PATH"])
    assert cycle.skipped_reason == "disabled"
    assert cycle.scanned_apps == 0

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        cfg_after = get_monitoring_config(conn)
        assert cfg_after["auto_monitoring_enabled"] is False
        assert cfg_after["scan_interval_seconds"] == 120
        update_monitoring_config(
            conn, auto_monitoring_enabled=True, scan_interval_seconds=300
        )
        assert get_monitoring_config(conn)["auto_monitoring_enabled"] is True
