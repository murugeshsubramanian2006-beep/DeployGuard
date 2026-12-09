"""Tests for Stage 7: Security Alerts and Alert Management."""

from __future__ import annotations

import hashlib
import re
import sqlite3
import time
from pathlib import Path

import pytest

from deployguard import create_app
from deployguard.database import create_connection, init_db, standalone_db
from deployguard.models import (
    get_alert,
    get_alert_counts,
    get_application_by_name,
    get_baseline_files,
    list_alert_audit_history,
    list_alert_notes,
    list_alerts_page,
)
from deployguard.services import hasher
from deployguard.services.alerts import (
    AlertTransitionError,
    classify_severity,
    transition_alert_status,
)
from deployguard.services.scanner import run_integrity_scan

ADMIN_USER = "admin"
ADMIN_PASS = "AdminPassword!2026"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "CSRF token input not found in HTML"
    return match.group(1)


@pytest.fixture()
def app(tmp_path: Path):
    return create_app(
        "testing",
        config_overrides={
            "DATABASE_PATH": str(tmp_path / "stage7.db"),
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


def _make_sample_app(base: Path, folder: str = "AlertTestApp") -> Path:
    root = base / folder
    (root / "static").mkdir(parents=True)
    (root / "app.py").write_bytes(b"print('v1')\n")
    (root / "index.html").write_bytes(b"<html><body>OK</body></html>")
    (root / "static" / "site.css").write_bytes(b"body { color: #fff; }")
    return root


def _register_and_baseline(app, client, directory: Path, name: str) -> int:
    resp = client.post(
        "/applications/new",
        data={
            "csrf_token": _csrf(client),
            "name": name,
            "description": "Stage 7 test app",
            "root_path": str(directory),
        },
    )
    assert resp.status_code == 302
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        app_id = int(get_application_by_name(conn, name)["id"])
    b_resp = client.post(
        f"/applications/{app_id}/baseline",
        data={"csrf_token": _csrf(client)},
        follow_redirects=True,
    )
    assert b_resp.status_code == 200
    return app_id


# ---------------------------------------------------------------------------
# Alert generation & severity classification
# ---------------------------------------------------------------------------


def test_modified_added_deleted_generate_alerts_with_expected_severity(
    app, auth_client, tmp_path: Path
):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Gen Alerts App")

    orig_app_hash = _sha((root / "app.py").read_bytes())
    orig_css_hash = _sha((root / "static" / "site.css").read_bytes())

    mod_bytes = b"print('v2 tampered')\n"
    add_bytes = b"injected = True\n"
    (root / "app.py").write_bytes(mod_bytes)
    (root / "extra.py").write_bytes(add_bytes)
    (root / "static" / "site.css").unlink()

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report = run_integrity_scan(conn, app_id)
        assert report.alerts_created == 3
        assert report.alerts_updated == 0

        alerts, total = list_alerts_page(conn, app_id=app_id)
        assert total == 3

    by_path = {a["relative_path"]: a for a in alerts}
    assert set(by_path) == {"app.py", "extra.py", "static/site.css"}

    # MODIFIED -> HIGH, both hashes present
    assert by_path["app.py"]["change_type"] == "MODIFIED"
    assert by_path["app.py"]["severity"] == "HIGH"
    assert by_path["app.py"]["status"] == "OPEN"
    assert by_path["app.py"]["previous_hash"] == orig_app_hash
    assert by_path["app.py"]["current_hash"] == _sha(mod_bytes)
    assert by_path["app.py"]["detection_count"] == 1

    # ADDED -> MEDIUM, baseline hash None
    assert by_path["extra.py"]["change_type"] == "ADDED"
    assert by_path["extra.py"]["severity"] == "MEDIUM"
    assert by_path["extra.py"]["previous_hash"] is None
    assert by_path["extra.py"]["current_hash"] == _sha(add_bytes)

    # DELETED -> HIGH, current hash None
    assert by_path["static/site.css"]["change_type"] == "DELETED"
    assert by_path["static/site.css"]["severity"] == "HIGH"
    assert by_path["static/site.css"]["previous_hash"] == orig_css_hash
    assert by_path["static/site.css"]["current_hash"] is None

    # Centralized classifier check
    assert classify_severity("MODIFIED") == "HIGH"
    assert classify_severity("ADDED") == "MEDIUM"
    assert classify_severity("DELETED") == "HIGH"


def test_unchanged_and_failed_files_do_not_generate_alerts(
    app, auth_client, tmp_path: Path, monkeypatch
):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "No Alerts App")

    # Clean scan -> zero alerts
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report = run_integrity_scan(conn, app_id)
        assert report.alerts_created == 0
        _, total = list_alerts_page(conn, app_id=app_id)
        assert total == 0

    # Unreadable file -> failure recorded, still zero alerts
    real_open = hasher._open_for_read

    def fake_open(path: str):
        if path.endswith("app.py"):
            raise PermissionError("locked")
        return real_open(path)

    monkeypatch.setattr(hasher, "_open_for_read", fake_open)
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report2 = run_integrity_scan(conn, app_id)
        assert report2.failed_count == 1
        assert report2.alerts_created == 0
        _, total2 = list_alerts_page(conn, app_id=app_id)
        assert total2 == 0


# ---------------------------------------------------------------------------
# Duplicate alert prevention & detection-type transitions
# ---------------------------------------------------------------------------


def test_repeated_detections_update_existing_alert_without_duplicating(
    app, auth_client, tmp_path: Path
):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Dedup App")

    (root / "app.py").write_bytes(b"print('changed once')\n")
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        r1 = run_integrity_scan(conn, app_id)
        alerts1, total1 = list_alerts_page(conn, app_id=app_id)
        assert r1.alerts_created == 1
        assert total1 == 1
        first_id = alerts1[0]["id"]
        first_detected = alerts1[0]["detected_at"]
        first_last_seen = alerts1[0]["last_seen_at"]

    time.sleep(0.02)
    (root / "app.py").write_bytes(b"print('changed twice')\n")
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        r2 = run_integrity_scan(conn, app_id)
        alerts2, total2 = list_alerts_page(conn, app_id=app_id)
        assert r2.alerts_created == 0
        assert r2.alerts_updated == 1
        assert total2 == 1
        updated = alerts2[0]
        assert updated["id"] == first_id
        assert updated["detection_count"] == 2
        assert updated["detected_at"] == first_detected
        assert updated["last_seen_at"] >= first_last_seen
        assert updated["scan_id"] == r2.scan_id
        assert updated["current_hash"] == _sha(b"print('changed twice')\n")


def test_changed_detection_type_creates_new_alert(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Type Change App")

    # First scan: app.py is MODIFIED
    (root / "app.py").write_bytes(b"print('modified before delete')\n")
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        r1 = run_integrity_scan(conn, app_id)
        assert r1.alerts_created == 1

    # Second scan: app.py is now DELETED -> must create a new DELETED alert
    (root / "app.py").unlink()
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        r2 = run_integrity_scan(conn, app_id)
        assert r2.alerts_created == 1
        alerts, total = list_alerts_page(conn, app_id=app_id)
        assert total == 2
        types = {a["change_type"] for a in alerts}
        assert types == {"MODIFIED", "DELETED"}


# ---------------------------------------------------------------------------
# Routes, filtering, detail view, dashboard, auth, and CSRF
# ---------------------------------------------------------------------------


def test_alert_listing_filtering_detail_and_dashboard_integration(
    app, auth_client, tmp_path: Path
):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Filter App")

    (root / "app.py").write_bytes(b"print('mod')\n")
    (root / "newfile.txt").write_bytes(b"hello")
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id)
        alerts, _ = list_alerts_page(conn, app_id=app_id)
        mod_alert = next(a for a in alerts if a["relative_path"] == "app.py")

    # Listing page
    list_html = auth_client.get("/alerts").get_data(as_text=True)
    assert "app.py" in list_html
    assert "newfile.txt" in list_html
    assert "Filter App" in list_html

    # Filter by severity=MEDIUM -> only newfile.txt (ADDED)
    med_html = auth_client.get("/alerts?severity=MEDIUM").get_data(as_text=True)
    assert "newfile.txt" in med_html
    assert "app.py" not in med_html

    # Filter by type=MODIFIED -> only app.py
    mod_html = auth_client.get("/alerts?type=MODIFIED").get_data(as_text=True)
    assert "app.py" in mod_html
    assert "newfile.txt" not in mod_html

    # Search by file path
    q_html = auth_client.get("/alerts?q=newfile").get_data(as_text=True)
    assert "newfile.txt" in q_html
    assert "app.py" not in q_html

    # Detail page displays full info and hashes
    detail_html = auth_client.get(f"/alerts/{mod_alert['id']}").get_data(as_text=True)
    assert f"Security Alert #{mod_alert['id']}" in detail_html
    assert mod_alert["previous_hash"] in detail_html
    assert mod_alert["current_hash"] in detail_html
    assert "Start Investigation" in detail_html
    assert "Resolve Alert" in detail_html
    assert "Reject Alert" in detail_html

    # Dashboard shows real alert counts and recently detected alerts
    dash_html = auth_client.get("/dashboard").get_data(as_text=True)
    assert "Total Open Alerts" in dash_html
    assert "High-Severity Open Alerts" in dash_html
    assert "Recently Detected Alerts" in dash_html
    assert "app.py" in dash_html

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        counts = get_alert_counts(conn)
        assert counts["open_total"] == 2
        assert counts["high_open"] == 1
        assert counts["investigating"] == 0


def test_unauthenticated_users_cannot_access_alert_routes(
    app, auth_client, tmp_path: Path
):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Auth Alert App")
    (root / "app.py").write_bytes(b"changed")
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id)
        alert_id = list_alerts_page(conn, app_id=app_id)[0][0]["id"]

    anon = app.test_client()
    assert anon.get("/alerts").status_code == 302
    assert anon.get(f"/alerts/{alert_id}").status_code == 302

    csrf = _extract_csrf(anon.get("/login").get_data(as_text=True))
    assert (
        anon.post(
            f"/alerts/{alert_id}/status",
            data={"csrf_token": csrf, "status": "INVESTIGATING"},
        ).status_code
        == 302
    )
    assert (
        anon.post(
            f"/alerts/{alert_id}/notes",
            data={"csrf_token": csrf, "note": "unauthorized"},
        ).status_code
        == 302
    )


def test_missing_or_invalid_csrf_tokens_are_rejected_on_alert_actions(
    app, auth_client, tmp_path: Path
):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "CSRF Alert App")
    (root / "app.py").write_bytes(b"changed")
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id)
        alert_id = list_alerts_page(conn, app_id=app_id)[0][0]["id"]

    assert (
        auth_client.post(
            f"/alerts/{alert_id}/status", data={"status": "INVESTIGATING"}
        ).status_code
        == 400
    )
    assert (
        auth_client.post(
            f"/alerts/{alert_id}/status",
            data={"csrf_token": "bad-token", "status": "INVESTIGATING"},
        ).status_code
        == 400
    )
    assert (
        auth_client.post(
            f"/alerts/{alert_id}/notes", data={"note": "missing csrf"}
        ).status_code
        == 400
    )

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        assert get_alert(conn, alert_id)["status"] == "OPEN"


# ---------------------------------------------------------------------------
# Status lifecycle, notes, audit trail, history, and baseline protection
# ---------------------------------------------------------------------------


def test_lifecycle_notes_audit_history_and_baseline_protection(
    app, auth_client, tmp_path: Path
):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Lifecycle App")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        baseline_before = [tuple(r) for r in get_baseline_files(conn, app_id)]

    tampered_bytes = b"print('suspected change')\n"
    (root / "app.py").write_bytes(tampered_bytes)
    (root / "extra.txt").write_bytes(b"extra")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id)
        alerts, _ = list_alerts_page(conn, app_id=app_id)
        alert_mod = next(a for a in alerts if a["relative_path"] == "app.py")
        alert_add = next(a for a in alerts if a["relative_path"] == "extra.txt")

    csrf = _csrf(auth_client)

    # 1. OPEN -> INVESTIGATING
    r_inv = auth_client.post(
        f"/alerts/{alert_mod['id']}/status",
        data={"csrf_token": csrf, "status": "INVESTIGATING"},
        follow_redirects=True,
    )
    assert r_inv.status_code == 200
    assert "INVESTIGATING" in r_inv.get_data(as_text=True)

    # 2. Add investigation note
    r_note = auth_client.post(
        f"/alerts/{alert_mod['id']}/notes",
        data={
            "csrf_token": csrf,
            "note": "Checked deployment logs; investigating source commit.",
        },
        follow_redirects=True,
    )
    assert r_note.status_code == 200
    assert "Checked deployment logs" in r_note.get_data(as_text=True)

    # 3. INVESTIGATING -> RESOLVED
    r_res = auth_client.post(
        f"/alerts/{alert_mod['id']}/status",
        data={"csrf_token": csrf, "status": "RESOLVED"},
        follow_redirects=True,
    )
    assert r_res.status_code == 200
    assert "RESOLVED" in r_res.get_data(as_text=True)

    # 4. Invalid transition: RESOLVED -> OPEN must be rejected with 400
    r_bad = auth_client.post(
        f"/alerts/{alert_mod['id']}/status",
        data={"csrf_token": csrf, "status": "OPEN"},
    )
    assert r_bad.status_code == 400
    assert "Cannot change alert status from RESOLVED to OPEN" in r_bad.get_data(
        as_text=True
    )

    # 5. Reject second alert (OPEN -> REJECTED)
    r_rej = auth_client.post(
        f"/alerts/{alert_add['id']}/status",
        data={"csrf_token": csrf, "status": "REJECTED"},
        follow_redirects=True,
    )
    assert r_rej.status_code == 200
    assert "REJECTED" in r_rej.get_data(as_text=True)

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        # Both resolved and rejected alerts remain in history
        mod_row = get_alert(conn, alert_mod["id"])
        add_row = get_alert(conn, alert_add["id"])
        assert mod_row["status"] == "RESOLVED"
        assert mod_row["resolved_at"] is not None
        assert mod_row["status_updated_by"] is not None
        assert add_row["status"] == "REJECTED"
        assert add_row["resolved_at"] is not None

        # Investigation note persisted
        notes = list_alert_notes(conn, alert_mod["id"])
        assert len(notes) == 1
        assert "Checked deployment logs" in notes[0]["note"]
        assert notes[0]["author_username"] == ADMIN_USER

        # Audit trail contains creation, status change, note, resolution, rejection
        mod_actions = [h["action"] for h in list_alert_audit_history(conn, alert_mod["id"])]
        assert "ALERT_CREATED" in mod_actions
        assert "ALERT_STATUS_CHANGED" in mod_actions
        assert "ALERT_NOTE_ADDED" in mod_actions
        assert "ALERT_RESOLVED" in mod_actions

        add_actions = [h["action"] for h in list_alert_audit_history(conn, alert_add["id"])]
        assert "ALERT_CREATED" in add_actions
        assert "ALERT_REJECTED" in add_actions

        # Service-level invalid transition check
        with pytest.raises(AlertTransitionError):
            transition_alert_status(conn, alert_add["id"], "INVESTIGATING", user_id=1)

        # Trusted baseline hashes MUST remain completely unchanged
        baseline_after = [tuple(r) for r in get_baseline_files(conn, app_id)]
        assert baseline_after == baseline_before

    # Monitored application files on disk MUST remain completely unchanged
    assert (root / "app.py").read_bytes() == tampered_bytes
    assert (root / "extra.txt").read_bytes() == b"extra"


def test_stage7_migration_preserves_legacy_alerts_and_audit_records(tmp_path: Path):
    db_file = tmp_path / "legacy_stage6.db"
    legacy = sqlite3.connect(db_file)
    legacy.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'admin',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            last_login_at TEXT
        );
        CREATE TABLE applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL DEFAULT '',
            root_path TEXT NOT NULL UNIQUE,
            monitoring_enabled INTEGER NOT NULL DEFAULT 1,
            baseline_status TEXT NOT NULL DEFAULT 'ready',
            baseline_created_at TEXT,
            last_scan_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            application_id INTEGER NOT NULL,
            trigger_type TEXT NOT NULL,
            status TEXT NOT NULL,
            files_scanned INTEGER NOT NULL DEFAULT 0,
            modified_count INTEGER NOT NULL DEFAULT 0,
            added_count INTEGER NOT NULL DEFAULT 0,
            deleted_count INTEGER NOT NULL DEFAULT 0,
            error_count INTEGER NOT NULL DEFAULT 0,
            error_summary TEXT NOT NULL DEFAULT '',
            started_at TEXT NOT NULL,
            completed_at TEXT
        );
        CREATE TABLE alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            application_id INTEGER NOT NULL,
            scan_id INTEGER,
            file_name TEXT NOT NULL,
            relative_path TEXT NOT NULL,
            change_type TEXT NOT NULL CHECK (change_type IN ('MODIFIED', 'ADDED', 'DELETED')),
            previous_hash TEXT,
            current_hash TEXT,
            status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'APPROVED', 'REJECTED')),
            detected_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            resolved_at TEXT
        );
        CREATE UNIQUE INDEX idx_alerts_open_unique
            ON alerts (application_id, relative_path)
            WHERE status = 'OPEN';
        CREATE TABLE audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER,
            application_id INTEGER,
            user_id INTEGER,
            action TEXT NOT NULL CHECK (
                action IN ('APPROVED', 'REJECTED', 'BASELINE_CREATED', 'APP_REGISTERED', 'APP_REMOVED', 'SETTINGS_UPDATED')
            ),
            relative_path TEXT,
            explanation TEXT NOT NULL DEFAULT '',
            previous_hash TEXT,
            new_hash TEXT,
            created_at TEXT NOT NULL
        );
        INSERT INTO users (username, password_hash, created_at, updated_at)
        VALUES ('admin', 'hash', '2026-01-01', '2026-01-01');
        INSERT INTO applications (name, root_path, created_at, updated_at)
        VALUES ('Legacy App', 'A:\\Legacy', '2026-01-01', '2026-01-01');
        INSERT INTO alerts (application_id, file_name, relative_path, change_type, status, detected_at, last_seen_at)
        VALUES (1, 'app.py', 'app.py', 'MODIFIED', 'OPEN', '2026-01-02', '2026-01-02');
        INSERT INTO audit_logs (application_id, user_id, action, explanation, created_at)
        VALUES (1, 1, 'APP_REGISTERED', 'Legacy registration', '2026-01-01');
        """
    )
    legacy.commit()
    legacy.close()

    conn = create_connection(str(db_file))
    try:
        init_db(conn)
        init_db(conn)  # Safe to run more than once (idempotent)

        alert = conn.execute("SELECT * FROM alerts WHERE id = 1").fetchone()
        assert alert is not None
        assert alert["severity"] == "HIGH"
        assert alert["detection_count"] == 1
        assert alert["relative_path"] == "app.py"

        # New Stage 7 statuses and audit actions now work on migrated DB
        updated = transition_alert_status(conn, 1, "INVESTIGATING", user_id=1, note="Migrated check")
        assert updated["status"] == "INVESTIGATING"

        audit_rows = conn.execute("SELECT action FROM audit_logs").fetchall()
        actions = {r["action"] for r in audit_rows}
        assert "APP_REGISTERED" in actions
        assert "ALERT_STATUS_CHANGED" in actions
    finally:
        conn.close()
