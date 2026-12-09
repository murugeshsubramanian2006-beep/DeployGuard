"""Tests for the `flask reset-admin-password` CLI command."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from deployguard import create_app
from deployguard.database import standalone_db
from deployguard.models import (
    create_admin_user,
    create_application,
    create_scan,
    get_user_by_username,
    replace_application_baseline,
    upsert_open_alert,
)
from deployguard.security import verify_password

ORIGINAL_PASSWORD = "OriginalAdminPass!2026"
NEW_PASSWORD = "ResetAdminPass!2026"

TABLES = ("users", "applications", "baseline_files", "scans", "alerts", "audit_logs", "settings")


@pytest.fixture()
def app(tmp_path: Path):
    db_file = tmp_path / "reset_test.db"
    flask_app = create_app(
        "testing",
        config_overrides={
            "DATABASE_PATH": str(db_file),
            "ADMIN_USERNAME": "secadmin",
            "ADMIN_PASSWORD": ORIGINAL_PASSWORD,
        },
    )

    # Seed realistic data that must survive a password reset untouched.
    app_dir = tmp_path / "monitored_app"
    app_dir.mkdir()
    with standalone_db(str(db_file)) as conn:
        admin = get_user_by_username(conn, "secadmin")
        create_admin_user(conn, "secondadmin", "SecondAdminPass!2026")
        app_id = create_application(
            conn, "Demo App", "demo", str(app_dir), user_id=admin["id"]
        )
        replace_application_baseline(
            conn,
            app_id,
            [
                {
                    "relative_path": "index.html",
                    "file_name": "index.html",
                    "sha256_hash": "a" * 64,
                    "file_size": 10,
                }
            ],
            user_id=admin["id"],
        )
        scan_id = create_scan(conn, app_id, "manual")
        upsert_open_alert(
            conn,
            app_id=app_id,
            scan_id=scan_id,
            file_name="index.html",
            relative_path="index.html",
            change_type="MODIFIED",
            previous_hash="a" * 64,
            current_hash="b" * 64,
        )
    return flask_app


def _snapshot(db_path: str, exclude_user_password: bool = True) -> dict[str, list[tuple]]:
    """Capture every row of every table (excluding mutable password columns)."""
    snapshot: dict[str, list[tuple]] = {}
    with standalone_db(db_path) as conn:
        for table in TABLES:
            rows = conn.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
            if table == "users" and exclude_user_password:
                snapshot[table] = [
                    tuple(
                        row[key]
                        for key in row.keys()
                        if key not in ("password_hash", "updated_at")
                    )
                    for row in rows
                ]
            else:
                snapshot[table] = [tuple(row) for row in rows]
    return snapshot


def _user(db_path: str, username: str):
    with standalone_db(db_path) as conn:
        return get_user_by_username(conn, username)


def test_reset_admin_password_success_preserves_all_data(app):
    db_path = app.config["DATABASE_PATH"]
    before = _snapshot(db_path)
    before_admin = _user(db_path, "secadmin")
    before_other = _user(db_path, "secondadmin")
    assert before["applications"] and before["baseline_files"]
    assert before["alerts"] and before["audit_logs"]

    runner = app.test_cli_runner()
    result = runner.invoke(
        args=["reset-admin-password", "--username", "secadmin"],
        input=f"{NEW_PASSWORD}\n{NEW_PASSWORD}\n",
    )

    assert result.exit_code == 0, result.output
    assert "reset successfully" in result.output
    # The password must never be echoed back.
    assert NEW_PASSWORD not in result.output

    after_admin = _user(db_path, "secadmin")
    assert after_admin["id"] == before_admin["id"]
    assert after_admin["created_at"] == before_admin["created_at"]
    assert after_admin["password_hash"] != before_admin["password_hash"]
    assert after_admin["password_hash"].startswith("pbkdf2:sha256:600000$")
    assert verify_password(after_admin["password_hash"], NEW_PASSWORD) is True
    assert verify_password(after_admin["password_hash"], ORIGINAL_PASSWORD) is False

    # Other administrators are untouched.
    after_other = _user(db_path, "secondadmin")
    assert tuple(after_other) == tuple(before_other)

    # Every other record is preserved exactly.
    assert _snapshot(db_path) == before

    # The new password works through the real login flow.
    client = app.test_client()
    page = client.get("/login").get_data(as_text=True)
    csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', page).group(1)
    resp = client.post(
        "/login",
        data={"csrf_token": csrf, "username": "secadmin", "password": NEW_PASSWORD},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/dashboard")


def test_reset_admin_password_rejects_mismatched_confirmation(app):
    db_path = app.config["DATABASE_PATH"]
    before = _snapshot(db_path, exclude_user_password=False)

    runner = app.test_cli_runner()
    result = runner.invoke(
        args=["reset-admin-password", "--username", "secadmin"],
        input=f"{NEW_PASSWORD}\nDifferentPass!2026\n",
    )

    assert result.exit_code != 0
    assert "do not match" in result.output
    assert NEW_PASSWORD not in result.output
    assert _snapshot(db_path, exclude_user_password=False) == before
    assert verify_password(_user(db_path, "secadmin")["password_hash"], ORIGINAL_PASSWORD)


def test_reset_admin_password_rejects_password_violating_policy(app):
    db_path = app.config["DATABASE_PATH"]
    before = _snapshot(db_path, exclude_user_password=False)

    runner = app.test_cli_runner()
    result = runner.invoke(
        args=["reset-admin-password", "--username", "secadmin"],
        input="short\nshort\n",
    )

    assert result.exit_code != 0
    assert "at least 8 characters" in result.output
    assert _snapshot(db_path, exclude_user_password=False) == before
    assert verify_password(_user(db_path, "secadmin")["password_hash"], ORIGINAL_PASSWORD)


def test_reset_admin_password_rejects_unknown_username(app):
    db_path = app.config["DATABASE_PATH"]
    before = _snapshot(db_path, exclude_user_password=False)

    runner = app.test_cli_runner()
    result = runner.invoke(
        args=["reset-admin-password", "--username", "ghostadmin"],
        input=f"{NEW_PASSWORD}\n{NEW_PASSWORD}\n",
    )

    assert result.exit_code != 0
    assert "not found" in result.output
    # Fails before prompting, so no password prompt or account creation occurs.
    assert "New password" not in result.output
    assert _user(db_path, "ghostadmin") is None
    assert _snapshot(db_path, exclude_user_password=False) == before
