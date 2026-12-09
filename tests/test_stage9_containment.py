"""Tests for Stage 9: Intelligent Containment Mode."""

from __future__ import annotations

import hashlib
import re
import sqlite3
from pathlib import Path

import pytest

from deployguard import create_app
from deployguard.database import create_connection, init_db, standalone_db
from deployguard.models import (
    BaselineNotAllowedError,
    get_alert,
    get_application,
    get_application_by_name,
    get_application_counts,
    get_baseline_files,
    list_alerts_page,
    list_audit_logs,
    list_scans_for_application,
)
from deployguard.services.baseline import create_baseline_for_application
from deployguard.services.containment import (
    ContainmentError,
    StaleAlertError,
    approve_alert_change,
    release_containment,
)
from deployguard.services.scanner import run_integrity_scan
from deployguard.services.scheduler import run_scheduled_cycle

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
            "DATABASE_PATH": str(tmp_path / "stage9.db"),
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


def _make_sample_app(base: Path, folder: str = "ContainmentApp") -> Path:
    root = base / folder
    root.mkdir(parents=True)
    (root / "app.py").write_bytes(b"print('trusted v1')\n")
    (root / "index.html").write_bytes(b"<html><body>Trusted</body></html>")
    (root / "config.json").write_bytes(b'{"mode": "prod"}')
    return root


def _register_and_baseline(app, client, directory: Path, name: str) -> int:
    resp = client.post(
        "/applications/new",
        data={
            "csrf_token": _csrf(client),
            "name": name,
            "description": "Stage 9 test app",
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
# Containment activation (MODIFIED, ADDED, DELETED) & deduplication
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("change_kind", ["MODIFIED", "ADDED", "DELETED"])
def test_modified_added_deleted_activate_containment(
    app, auth_client, tmp_path: Path, change_kind: str
):
    root = _make_sample_app(tmp_path, f"App_{change_kind}")
    app_id = _register_and_baseline(app, auth_client, root, f"App {change_kind}")

    if change_kind == "MODIFIED":
        (root / "app.py").write_bytes(b"print('tampered')\n")
    elif change_kind == "ADDED":
        (root / "extra.py").write_bytes(b"x = 1\n")
    else:
        (root / "config.json").unlink()

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report = run_integrity_scan(conn, app_id)
        assert report.containment_activated is True
        app_row = get_application(conn, app_id)
        assert app_row["containment_active"] == 1
        assert app_row["containment_activated_at"] is not None
        assert change_kind.lower() in app_row["containment_reason"].lower()

        counts = get_application_counts(conn)
        assert counts["in_containment"] == 1

        actions = [r["action"] for r in list_audit_logs(conn, app_id=app_id)]
        assert "CONTAINMENT_ACTIVATED" in actions

    # Dashboard and app detail page clearly display containment state
    dash_html = auth_client.get("/dashboard").get_data(as_text=True)
    assert "Applications in Containment" in dash_html
    assert "Contained" in dash_html

    detail_html = auth_client.get(f"/applications/{app_id}").get_data(as_text=True)
    assert "Intelligent Containment Mode" in detail_html
    assert "Containment Active:" in detail_html


def test_multiple_changes_no_duplicate_alerts_and_scans_continue_during_containment(
    app, auth_client, tmp_path: Path
):
    root = _make_sample_app(tmp_path, "MultiContained")
    app_id = _register_and_baseline(app, auth_client, root, "Multi Contained App")

    (root / "app.py").write_bytes(b"print('mod1')\n")
    (root / "added.txt").write_bytes(b"new file")
    (root / "config.json").unlink()

    # First manual scan activates containment and creates 3 alerts
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        r1 = run_integrity_scan(conn, app_id, trigger_type="manual")
        assert r1.containment_activated is True
        assert r1.alerts_created == 3

        # Baseline replacement is frozen while in containment
        with pytest.raises(BaselineNotAllowedError):
            create_baseline_for_application(conn, app_id, user_id=1)

    # Second manual scan continues during containment without duplicating unresolved alerts
    resp_manual = auth_client.post(
        f"/applications/{app_id}/scan",
        data={"csrf_token": _csrf(auth_client)},
        follow_redirects=True,
    )
    assert resp_manual.status_code == 200
    assert "Integrity scan completed for" in resp_manual.get_data(as_text=True)

    # Scheduled scan also continues during containment
    cycle = run_scheduled_cycle(app.config["DATABASE_PATH"])
    assert cycle.scanned_apps == 1
    assert cycle.alerts_created == 0
    assert cycle.alerts_updated == 3

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        alerts, total = list_alerts_page(conn, app_id=app_id)
        assert total == 3
        assert all(a["detection_count"] == 3 for a in alerts)
        scans = list_scans_for_application(conn, app_id)
        assert len(scans) == 3
        assert {s["trigger_type"] for s in scans} == {"manual", "scheduled"}


# ---------------------------------------------------------------------------
# Approval of MODIFIED, ADDED, DELETED, Rejection, and Stale-Hash Protection
# ---------------------------------------------------------------------------


def test_approve_modified_added_deleted_updates_only_target_file_and_reject_preserves_baseline(
    app, auth_client, tmp_path: Path
):
    root = _make_sample_app(tmp_path, "DecisionsApp")
    app_id = _register_and_baseline(app, auth_client, root, "Decisions App")

    orig_index_hash = _sha((root / "index.html").read_bytes())
    mod_app_bytes = b"print('approved v2')\n"
    added_bytes = b"legit_module = True\n"
    sus_index_bytes = b"<html><body>Suspicious Edit</body></html>"

    (root / "app.py").write_bytes(mod_app_bytes)
    (root / "legit.py").write_bytes(added_bytes)
    (root / "config.json").unlink()
    (root / "index.html").write_bytes(sus_index_bytes)

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id)
        alerts, total = list_alerts_page(conn, app_id=app_id)
        assert total == 4
        by_path = {a["relative_path"]: a for a in alerts}

    csrf = _csrf(auth_client)

    # 1. Approve MODIFIED app.py -> updates ONLY app.py in baseline
    r_mod = auth_client.post(
        f"/alerts/{by_path['app.py']['id']}/approve",
        data={"csrf_token": csrf, "application_id": str(app_id), "note": "Approved release"},
        follow_redirects=True,
    )
    assert r_mod.status_code == 200
    assert "updated for" in r_mod.get_data(as_text=True)

    # Containment MUST remain active because 3 unresolved alerts still exist!
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        assert get_application(conn, app_id)["containment_active"] == 1
        with pytest.raises(ContainmentError):
            release_containment(conn, app_id, user_id=1)

    # HTTP release attempt must be rejected with 400 while alerts remain unresolved
    r_early = auth_client.post(
        f"/applications/{app_id}/containment/release",
        data={"csrf_token": csrf},
    )
    assert r_early.status_code == 400
    assert "unresolved alert" in r_early.get_data(as_text=True)

    # 2. Approve ADDED legit.py -> adds ONLY legit.py to baseline
    r_add = auth_client.post(
        f"/alerts/{by_path['legit.py']['id']}/approve",
        data={"csrf_token": csrf, "application_id": str(app_id)},
        follow_redirects=True,
    )
    assert r_add.status_code == 200

    # 3. Approve DELETED config.json -> removes ONLY config.json from baseline
    r_del = auth_client.post(
        f"/alerts/{by_path['config.json']['id']}/approve",
        data={"csrf_token": csrf, "application_id": str(app_id)},
        follow_redirects=True,
    )
    assert r_del.status_code == 200

    # 4. Reject suspicious MODIFIED index.html -> baseline hash for index.html MUST NOT change
    r_rej = auth_client.post(
        f"/alerts/{by_path['index.html']['id']}/status",
        data={"csrf_token": csrf, "application_id": str(app_id), "status": "REJECTED"},
        follow_redirects=True,
    )
    assert r_rej.status_code == 200

    # Verify exact baseline state before releasing containment
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        bmap = {r["relative_path"]: r["sha256_hash"] for r in get_baseline_files(conn, app_id)}
        assert bmap["app.py"] == _sha(mod_app_bytes)
        assert bmap["legit.py"] == _sha(added_bytes)
        assert "config.json" not in bmap
        assert bmap["index.html"] == orig_index_hash  # Rejected -> unchanged!
        # Containment is STILL active until explicitly released
        assert get_application(conn, app_id)["containment_active"] == 1

    # 5. Explicitly release containment now that 0 unresolved alerts remain
    r_rel = auth_client.post(
        f"/applications/{app_id}/containment/release",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    assert r_rel.status_code == 200
    assert "Containment mode released" in r_rel.get_data(as_text=True)

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        app_row = get_application(conn, app_id)
        assert app_row["containment_active"] == 0
        assert app_row["containment_released_at"] is not None

        # Audit log records activation, approvals, rejection, and release
        actions = [r["action"] for r in list_audit_logs(conn, app_id=app_id)]
        assert "CONTAINMENT_ACTIVATED" in actions
        assert "APPROVED" in actions
        assert "ALERT_REJECTED" in actions
        assert "CONTAINMENT_RELEASED" in actions


def test_stale_file_changes_cannot_be_approved(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path, "StaleApp")
    app_id = _register_and_baseline(app, auth_client, root, "Stale App")

    orig_app_hash = _sha((root / "app.py").read_bytes())
    orig_cfg_hash = _sha((root / "config.json").read_bytes())

    (root / "app.py").write_bytes(b"print('change 1')\n")
    (root / "config.json").unlink()

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id)
        alerts, _ = list_alerts_page(conn, app_id=app_id)
        by_path = {a["relative_path"]: a for a in alerts}

    # File changes AGAIN after detection (stale MODIFIED) and deleted file reappears (stale DELETED)
    (root / "app.py").write_bytes(b"print('change 2 after detection')\n")
    (root / "config.json").write_bytes(b'{"reappeared": true}')

    csrf = _csrf(auth_client)
    r_stale_mod = auth_client.post(
        f"/alerts/{by_path['app.py']['id']}/approve",
        data={"csrf_token": csrf, "application_id": str(app_id)},
    )
    assert r_stale_mod.status_code == 400
    assert "fresh integrity scan" in r_stale_mod.get_data(as_text=True)

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        with pytest.raises(StaleAlertError):
            approve_alert_change(conn, by_path["config.json"]["id"], user_id=1)

        # Neither alert was approved and baseline hashes remain original
        assert get_alert(conn, by_path["app.py"]["id"])["status"] == "OPEN"
        assert get_alert(conn, by_path["config.json"]["id"])["status"] == "OPEN"
        bmap = {r["relative_path"]: r["sha256_hash"] for r in get_baseline_files(conn, app_id)}
        assert bmap["app.py"] == orig_app_hash
        assert bmap["config.json"] == orig_cfg_hash


# ---------------------------------------------------------------------------
# Authorization, CSRF protection, and Stage 9 non-destructive migration
# ---------------------------------------------------------------------------


def test_unauthorized_and_missing_csrf_containment_actions_are_rejected(
    app, auth_client, tmp_path: Path
):
    root = _make_sample_app(tmp_path, "SecApp")
    app_id = _register_and_baseline(app, auth_client, root, "Security App")
    (root / "app.py").write_bytes(b"print('changed')\n")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id)
        alert_id = list_alerts_page(conn, app_id=app_id)[0][0]["id"]

    # Unauthenticated user redirected to /login
    anon = app.test_client()
    anon_csrf = _extract_csrf(anon.get("/login").get_data(as_text=True))
    assert (
        anon.post(
            f"/alerts/{alert_id}/approve", data={"csrf_token": anon_csrf}
        ).status_code
        == 302
    )
    assert (
        anon.post(
            f"/applications/{app_id}/containment/release",
            data={"csrf_token": anon_csrf},
        ).status_code
        == 302
    )

    # Missing or invalid CSRF rejected with 400
    assert auth_client.post(f"/alerts/{alert_id}/approve", data={}).status_code == 400
    assert (
        auth_client.post(
            f"/alerts/{alert_id}/approve", data={"csrf_token": "forged"}
        ).status_code
        == 400
    )
    assert (
        auth_client.post(f"/applications/{app_id}/containment/release", data={}).status_code
        == 400
    )
    assert (
        auth_client.post(
            f"/applications/{app_id}/containment/release",
            data={"csrf_token": "forged"},
        ).status_code
        == 400
    )


def test_stage9_migration_preserves_existing_data(tmp_path: Path):
    db_file = tmp_path / "legacy_stage8.db"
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
        CREATE TABLE audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER,
            application_id INTEGER,
            user_id INTEGER,
            action TEXT NOT NULL CHECK (
                action IN (
                    'APPROVED', 'REJECTED', 'BASELINE_CREATED', 'APP_REGISTERED',
                    'APP_REMOVED', 'SETTINGS_UPDATED', 'ALERT_CREATED',
                    'ALERT_STATUS_CHANGED', 'ALERT_NOTE_ADDED', 'ALERT_RESOLVED', 'ALERT_REJECTED'
                )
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
        VALUES ('Legacy Stage 8 App', 'A:\\Legacy8', '2026-01-01', '2026-01-01');
        INSERT INTO audit_logs (application_id, user_id, action, explanation, created_at)
        VALUES (1, 1, 'APP_REGISTERED', 'Registered before Stage 9', '2026-01-01');
        """
    )
    legacy.commit()
    legacy.close()

    conn = create_connection(str(db_file))
    try:
        init_db(conn)
        init_db(conn)  # idempotent
        app_cols = {r["name"] for r in conn.execute("PRAGMA table_info(applications)")}
        assert {
            "containment_active",
            "containment_activated_at",
            "containment_reason",
            "containment_released_at",
        }.issubset(app_cols)

        row = conn.execute("SELECT * FROM applications WHERE id = 1").fetchone()
        assert row is not None
        assert row["containment_active"] == 0

        # New CONTAINMENT_ACTIVATED audit action works on migrated DB
        conn.execute(
            """
            INSERT INTO audit_logs (application_id, user_id, action, explanation, created_at)
            VALUES (1, 1, 'CONTAINMENT_ACTIVATED', 'Test activation', '2026-01-02')
            """
        )
        actions = {r["action"] for r in conn.execute("SELECT action FROM audit_logs")}
        assert {"APP_REGISTERED", "CONTAINMENT_ACTIVATED"}.issubset(actions)
    finally:
        conn.close()
