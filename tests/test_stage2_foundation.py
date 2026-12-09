"""Unit tests for Stage 2: Backend Foundation, Database, Security, and Data-Access."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import pytest

from deployguard import (
    claim_scheduler_slot,
    create_app,
    release_scheduler_slot,
    should_start_scheduler,
)
from deployguard.database import create_connection, init_db, transaction
from deployguard.models import (
    approve_alert_and_update_baseline,
    authenticate_user,
    complete_scan,
    create_admin_user,
    create_application,
    create_scan,
    delete_application,
    get_alert,
    get_application,
    get_baseline_files,
    get_exclusion_rules,
    get_setting,
    list_applications,
    list_audit_logs,
    reject_alert,
    replace_application_baseline,
    set_application_monitoring,
    set_exclusion_rules,
    set_setting,
    update_user_password,
    upsert_open_alert,
)
from deployguard.security import (
    generate_csrf_token,
    hash_password,
    is_safe_subpath,
    validate_monitoring_directory,
    validate_password_strength,
    verify_password,
)


@pytest.fixture()
def db_conn(tmp_path: Path) -> sqlite3.Connection:
    """Provide an initialized file-backed SQLite database in a temporary directory."""
    db_file = tmp_path / "test_deployguard.db"
    conn = create_connection(str(db_file))
    init_db(
        conn,
        default_scan_interval=120,
        admin_username="admin",
        admin_password="InitialSecurePassword1!",
    )
    yield conn
    conn.close()


# ---------------------------------------------------------------------------
# 1. Database Initialization and Schema Tests
# ---------------------------------------------------------------------------


def test_init_db_creates_all_required_tables_and_defaults(db_conn: sqlite3.Connection):
    rows = db_conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'"
    ).fetchall()
    table_names = {row["name"] for row in rows}
    expected = {
        "users",
        "applications",
        "baseline_files",
        "scans",
        "alerts",
        "audit_logs",
        "settings",
    }
    assert expected.issubset(table_names)
    assert get_setting(db_conn, "scan_interval_seconds") == "120"
    assert ".git" in get_exclusion_rules(db_conn)
    assert db_conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_init_db_is_idempotent_and_does_not_duplicate_admin(db_conn: sqlite3.Connection):
    init_db(
        db_conn,
        default_scan_interval=999,
        admin_username="admin2",
        admin_password="AnotherPassword123!",
    )
    users = db_conn.execute("SELECT * FROM users").fetchall()
    assert len(users) == 1
    assert users[0]["username"] == "admin"
    # Existing settings should remain unchanged on re-init
    assert get_setting(db_conn, "scan_interval_seconds") == "120"


def test_transaction_rolls_back_on_error(db_conn: sqlite3.Connection):
    with pytest.raises(RuntimeError):
        with transaction(db_conn):
            db_conn.execute(
                "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
                ("temp_key", "temp_value", "2026-01-01T00:00:00+00:00"),
            )
            raise RuntimeError("Simulated failure")

    assert get_setting(db_conn, "temp_key") is None


# ---------------------------------------------------------------------------
# 2. Authentication & Security Utility Tests
# ---------------------------------------------------------------------------


def test_password_hashing_and_verification():
    hashed = hash_password("StrongPass!2026")
    assert hashed != "StrongPass!2026"
    assert hashed.startswith("pbkdf2:sha256:")
    assert verify_password(hashed, "StrongPass!2026") is True
    assert verify_password(hashed, "WrongPassword") is False

    ok, err = validate_password_strength("short")
    assert ok is False and err is not None
    ok2, err2 = validate_password_strength("LongEnough123")
    assert ok2 is True and err2 is None


def test_authenticate_user_and_password_update(db_conn: sqlite3.Connection):
    user = authenticate_user(db_conn, "admin", "InitialSecurePassword1!")
    assert user is not None
    assert user["username"] == "admin"
    assert user["last_login_at"] is not None

    assert authenticate_user(db_conn, "admin", "wrong-password") is None
    assert authenticate_user(db_conn, "nonexistent", "InitialSecurePassword1!") is None

    update_user_password(db_conn, user["id"], "RotatedPassword99!")
    assert authenticate_user(db_conn, "admin", "InitialSecurePassword1!") is None
    assert authenticate_user(db_conn, "admin", "RotatedPassword99!") is not None


def test_csrf_token_generation():
    t1 = generate_csrf_token()
    t2 = generate_csrf_token()
    assert len(t1) >= 32
    assert t1 != t2


def test_validate_monitoring_directory_handles_valid_and_invalid_paths(tmp_path: Path):
    valid_dir = tmp_path / "demo_app"
    valid_dir.mkdir()

    ok, resolved, err = validate_monitoring_directory(str(valid_dir))
    assert ok is True
    assert err is None
    assert resolved == str(valid_dir.resolve())

    # Empty path
    ok_empty, _, err_empty = validate_monitoring_directory("   ")
    assert ok_empty is False and err_empty is not None

    # Non-existent path
    ok_missing, _, err_missing = validate_monitoring_directory(str(tmp_path / "missing"))
    assert ok_missing is False and err_missing is not None

    # File instead of directory
    file_path = tmp_path / "not_a_dir.txt"
    file_path.write_text("hello", encoding="utf-8")
    ok_file, _, err_file = validate_monitoring_directory(str(file_path))
    assert ok_file is False and err_file is not None

    # Safe subpath check
    inside_file = valid_dir / "index.py"
    inside_file.write_text("print('ok')", encoding="utf-8")
    assert is_safe_subpath(str(valid_dir), str(inside_file)) is True
    assert is_safe_subpath(str(valid_dir), str(file_path)) is False


# ---------------------------------------------------------------------------
# 3. Application, Baseline, Alert Deduplication, Approval, Rejection Tests
# ---------------------------------------------------------------------------


def test_application_crud_and_cascade_delete(db_conn: sqlite3.Connection, tmp_path: Path):
    admin = authenticate_user(db_conn, "admin", "InitialSecurePassword1!")
    app_dir = tmp_path / "web_app"
    app_dir.mkdir()

    app_id = create_application(
        db_conn,
        name="Portal",
        description="Company web portal",
        root_path=str(app_dir),
        user_id=admin["id"],
    )
    apps = list_applications(db_conn)
    assert len(apps) == 1
    assert apps[0]["name"] == "Portal"
    assert apps[0]["monitoring_enabled"] == 1

    assert set_application_monitoring(db_conn, app_id, False) is True
    assert get_application(db_conn, app_id)["monitoring_enabled"] == 0

    replace_application_baseline(
        db_conn,
        app_id,
        [
            {
                "relative_path": "app.py",
                "file_name": "app.py",
                "sha256_hash": "a" * 64,
                "file_size": 128,
                "file_mtime": "2026-01-01T00:00:00+00:00",
            }
        ],
        user_id=admin["id"],
    )
    assert len(get_baseline_files(db_conn, app_id)) == 1
    assert get_application(db_conn, app_id)["baseline_status"] == "ready"

    assert delete_application(db_conn, app_id) is True
    assert get_application(db_conn, app_id) is None
    assert get_baseline_files(db_conn, app_id) == []


def test_duplicate_open_alerts_are_prevented(db_conn: sqlite3.Connection, tmp_path: Path):
    app_id = create_application(
        db_conn,
        name="Billing",
        description="Billing service",
        root_path=str(tmp_path),
    )
    scan1 = create_scan(db_conn, app_id, "manual")
    alert_id_1, created_1 = upsert_open_alert(
        db_conn,
        app_id=app_id,
        scan_id=scan1,
        file_name="config.py",
        relative_path="config.py",
        change_type="MODIFIED",
        previous_hash="1" * 64,
        current_hash="2" * 64,
    )
    assert created_1 is True

    # Repeated scan detects the same unresolved file change
    scan2 = create_scan(db_conn, app_id, "scheduled")
    alert_id_2, created_2 = upsert_open_alert(
        db_conn,
        app_id=app_id,
        scan_id=scan2,
        file_name="config.py",
        relative_path="config.py",
        change_type="MODIFIED",
        previous_hash="1" * 64,
        current_hash="3" * 64,
    )
    assert created_2 is False
    assert alert_id_2 == alert_id_1

    alert = get_alert(db_conn, alert_id_1)
    assert alert["current_hash"] == "3" * 64
    assert alert["scan_id"] == scan2

    complete_scan(db_conn, scan2, app_id, status="completed", files_scanned=10, modified_count=1)
    assert get_application(db_conn, app_id)["last_scan_at"] is not None


def test_approve_updates_baseline_and_reject_preserves_baseline(
    db_conn: sqlite3.Connection, tmp_path: Path
):
    admin = authenticate_user(db_conn, "admin", "InitialSecurePassword1!")
    app_id = create_application(
        db_conn,
        name="Inventory",
        description="Inventory API",
        root_path=str(tmp_path),
        user_id=admin["id"],
    )
    replace_application_baseline(
        db_conn,
        app_id,
        [
            {
                "relative_path": "main.py",
                "file_name": "main.py",
                "sha256_hash": "a" * 64,
                "file_size": 100,
            },
            {
                "relative_path": "legacy.py",
                "file_name": "legacy.py",
                "sha256_hash": "b" * 64,
                "file_size": 50,
            },
        ],
        user_id=admin["id"],
    )

    # 1. REJECT a suspicious modification: baseline MUST remain unchanged
    mod_alert_id, _ = upsert_open_alert(
        db_conn,
        app_id=app_id,
        scan_id=None,
        file_name="main.py",
        relative_path="main.py",
        change_type="MODIFIED",
        previous_hash="a" * 64,
        current_hash="f" * 64,
    )
    rejected = reject_alert(
        db_conn, mod_alert_id, admin["id"], "Unauthorized edit on production host."
    )
    assert rejected["status"] == "REJECTED"
    baseline_map = {
        row["relative_path"]: row["sha256_hash"]
        for row in get_baseline_files(db_conn, app_id)
    }
    assert baseline_map["main.py"] == "a" * 64

    # 2. APPROVE a legitimate modification: baseline MUST update atomically
    mod_alert_id_2, _ = upsert_open_alert(
        db_conn,
        app_id=app_id,
        scan_id=None,
        file_name="main.py",
        relative_path="main.py",
        change_type="MODIFIED",
        previous_hash="a" * 64,
        current_hash="c" * 64,
    )
    approved = approve_alert_and_update_baseline(
        db_conn,
        mod_alert_id_2,
        admin["id"],
        "Verified hotfix release v1.2.1.",
        file_size=140,
    )
    assert approved["status"] == "APPROVED"

    # 3. APPROVE a deletion: file MUST be removed from baseline
    del_alert_id, _ = upsert_open_alert(
        db_conn,
        app_id=app_id,
        scan_id=None,
        file_name="legacy.py",
        relative_path="legacy.py",
        change_type="DELETED",
        previous_hash="b" * 64,
        current_hash=None,
    )
    approve_alert_and_update_baseline(
        db_conn, del_alert_id, admin["id"], "Removed deprecated module."
    )

    baseline_map_after = {
        row["relative_path"]: row["sha256_hash"]
        for row in get_baseline_files(db_conn, app_id)
    }
    assert baseline_map_after["main.py"] == "c" * 64
    assert "legacy.py" not in baseline_map_after

    logs = list_audit_logs(db_conn, app_id=app_id)
    actions = [row["action"] for row in logs]
    assert "REJECTED" in actions
    assert "APPROVED" in actions


def test_settings_and_exclusion_rules_persistence(db_conn: sqlite3.Connection):
    admin = authenticate_user(db_conn, "admin", "InitialSecurePassword1!")
    set_setting(db_conn, "scan_interval_seconds", "60", user_id=admin["id"])
    assert get_setting(db_conn, "scan_interval_seconds") == "60"

    set_exclusion_rules(db_conn, [".git", "*.tmp", "build"], user_id=admin["id"])
    assert get_exclusion_rules(db_conn) == [".git", "*.tmp", "build"]


# ---------------------------------------------------------------------------
# 4. Flask App Factory & Scheduler Multi-Instance Guard Tests
# ---------------------------------------------------------------------------


def test_flask_app_factory_health_and_session_config(tmp_path: Path):
    db_file = tmp_path / "factory.db"
    app = create_app(
        "testing",
        config_overrides={"DATABASE_PATH": str(db_file)},
    )
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"

    client = app.test_client()
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok", "service": "DeployGuard"}


def test_scheduler_guard_prevents_multiple_instances(monkeypatch):
    release_scheduler_slot()

    test_app = create_app("testing")
    assert should_start_scheduler(test_app) is False

    dev_app = create_app(
        "development",
        config_overrides={"DATABASE_PATH": ":memory:", "ENABLE_SCHEDULER": True},
    )
    monkeypatch.delenv("WERKZEUG_RUN_MAIN", raising=False)
    assert should_start_scheduler(dev_app) is False

    monkeypatch.setenv("WERKZEUG_RUN_MAIN", "true")
    assert should_start_scheduler(dev_app) is True

    # Process-level slot can only be claimed once
    assert claim_scheduler_slot() is True
    assert claim_scheduler_slot() is False
    release_scheduler_slot()
    assert claim_scheduler_slot() is True
    release_scheduler_slot()
