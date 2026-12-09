"""Unit and integration tests for Stage 4: Application Registration and Management."""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from deployguard import create_app
from deployguard.database import standalone_db
from deployguard.models import get_application, list_audit_logs
from deployguard.security import validate_monitoring_directory


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "CSRF token input not found in HTML"
    return match.group(1)


@pytest.fixture()
def app(tmp_path: Path):
    db_file = tmp_path / "stage4_test.db"
    flask_app = create_app(
        "testing",
        config_overrides={
            "DATABASE_PATH": str(db_file),
            "ADMIN_USERNAME": "admin",
            "ADMIN_PASSWORD": "AdminPassword!2026",
        },
    )
    return flask_app


@pytest.fixture()
def auth_client(app):
    client = app.test_client()
    login_page = client.get("/login")
    csrf = _extract_csrf(login_page.get_data(as_text=True))
    resp = client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "username": "admin",
            "password": "AdminPassword!2026",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302
    return client


def test_unauthenticated_users_cannot_access_application_routes(app):
    client = app.test_client()
    assert client.get("/applications", follow_redirects=False).status_code == 302
    assert client.get("/applications/new", follow_redirects=False).status_code == 302
    assert client.get("/applications/1", follow_redirects=False).status_code == 302


def test_path_validation_blocks_drive_roots_and_system_directories(tmp_path: Path):
    if os.name == "nt":
        system_drive = os.environ.get("SystemDrive", "C:")
        ok_root, _, err_root = validate_monitoring_directory(f"{system_drive}\\")
        assert ok_root is False
        assert "Drive root" in (err_root or "")

        windows_dir = os.environ.get("SystemRoot", f"{system_drive}\\Windows")
        ok_win, _, err_win = validate_monitoring_directory(windows_dir)
        assert ok_win is False
        assert "system directories" in (err_win or "").lower()

        users_root = f"{system_drive}\\Users"
        if Path(users_root).exists():
            ok_users, _, err_users = validate_monitoring_directory(users_root)
            assert ok_users is False
            assert err_users is not None

    # Allowed roots scope enforcement
    allowed_root = tmp_path / "allowed"
    allowed_root.mkdir()
    inside = allowed_root / "my_app"
    inside.mkdir()
    outside = tmp_path / "outside_app"
    outside.mkdir()

    ok_in, resolved_in, err_in = validate_monitoring_directory(
        str(inside), allowed_roots=[str(allowed_root)]
    )
    assert ok_in is True and err_in is None and resolved_in == str(inside.resolve())

    ok_out, _, err_out = validate_monitoring_directory(
        str(outside), allowed_roots=[str(allowed_root)]
    )
    assert ok_out is False
    assert "permitted monitoring scope" in (err_out or "").lower()


def test_applications_empty_state_and_registration_flow(auth_client, tmp_path: Path):
    # Empty state when no applications are registered
    empty_resp = auth_client.get("/applications")
    assert empty_resp.status_code == 200
    assert "No applications registered yet" in empty_resp.get_data(as_text=True)

    app_dir = tmp_path / "MyWebApp"
    app_dir.mkdir()
    (app_dir / "index.py").write_text("print('hello')", encoding="utf-8")

    # Register valid application using a non-canonical path containing '..'
    new_page = auth_client.get("/applications/new")
    assert new_page.status_code == 200
    csrf = _extract_csrf(new_page.get_data(as_text=True))

    non_canonical_path = str(app_dir / ".." / "MyWebApp")
    reg_resp = auth_client.post(
        "/applications/new",
        data={
            "csrf_token": csrf,
            "name": "My Web Application",
            "description": "Main company web application",
            "root_path": non_canonical_path,
        },
        follow_redirects=True,
    )
    assert reg_resp.status_code == 200
    detail_html = reg_resp.get_data(as_text=True)
    assert "My Web Application" in detail_html
    assert str(app_dir.resolve()) in detail_html
    assert "Enabled" in detail_html

    # Duplicate canonical path is rejected
    dup_resp = auth_client.post(
        "/applications/new",
        data={
            "csrf_token": csrf,
            "name": "Different Name Same Path",
            "description": "Duplicate path attempt",
            "root_path": str(app_dir),
        },
    )
    assert dup_resp.status_code == 400
    assert "already registered" in dup_resp.get_data(as_text=True).lower()

    # Duplicate application name is rejected
    other_dir = tmp_path / "OtherApp"
    other_dir.mkdir()
    dup_name_resp = auth_client.post(
        "/applications/new",
        data={
            "csrf_token": csrf,
            "name": "My Web Application",
            "description": "Duplicate name attempt",
            "root_path": str(other_dir),
        },
    )
    assert dup_name_resp.status_code == 400
    assert "already registered" in dup_name_resp.get_data(as_text=True).lower()


def test_toggle_monitoring_and_filter_and_dashboard_integration(
    auth_client, tmp_path: Path
):
    app_dir = tmp_path / "PortalApp"
    app_dir.mkdir()

    new_page = auth_client.get("/applications/new")
    csrf = _extract_csrf(new_page.get_data(as_text=True))

    auth_client.post(
        "/applications/new",
        data={
            "csrf_token": csrf,
            "name": "Portal App",
            "description": "Customer portal",
            "root_path": str(app_dir),
        },
        follow_redirects=True,
    )

    # Toggle monitoring to Disabled
    toggle_resp = auth_client.post(
        "/applications/1/toggle",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    assert toggle_resp.status_code == 200
    assert "Disabled" in toggle_resp.get_data(as_text=True)

    # Filter by disabled finds it, filter by enabled excludes it
    disabled_list = auth_client.get("/applications?status=disabled")
    assert "Portal App" in disabled_list.get_data(as_text=True)

    enabled_list = auth_client.get("/applications?status=enabled")
    assert "No matching applications" in enabled_list.get_data(as_text=True)

    # Dashboard reflects real counts and registered app
    dash = auth_client.get("/dashboard")
    dash_html = dash.get_data(as_text=True)
    assert dash.status_code == 200
    assert "Portal App" in dash_html
    assert "Total Registered Applications" in dash_html


def test_delete_application_requires_csrf_and_preserves_local_files(
    app, auth_client, tmp_path: Path
):
    app_dir = tmp_path / "KeepMyFilesApp"
    app_dir.mkdir()
    important_file = app_dir / "keep.txt"
    important_file.write_text("do not delete", encoding="utf-8")

    new_page = auth_client.get("/applications/new")
    csrf = _extract_csrf(new_page.get_data(as_text=True))

    auth_client.post(
        "/applications/new",
        data={
            "csrf_token": csrf,
            "name": "Keep Files App",
            "description": "Verify disk safety on delete",
            "root_path": str(app_dir),
        },
        follow_redirects=True,
    )

    # Missing CSRF token is rejected with 400
    no_csrf = auth_client.post("/applications/1/delete", data={})
    assert no_csrf.status_code == 400

    # Valid POST with CSRF removes DB record only
    del_resp = auth_client.post(
        "/applications/1/delete",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    assert del_resp.status_code == 200
    assert "Local files on disk were not modified" in del_resp.get_data(as_text=True)

    # Verify DB record is gone and APP_REMOVED audit log exists
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        assert get_application(conn, 1) is None
        logs = list_audit_logs(conn)
        assert any(row["action"] == "APP_REMOVED" for row in logs)

    # CRITICAL: Local directory and files on disk must still exist untouched
    assert app_dir.exists()
    assert important_file.exists()
    assert important_file.read_text(encoding="utf-8") == "do not delete"
