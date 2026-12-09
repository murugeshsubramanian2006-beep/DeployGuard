"""Unit and integration tests for Stage 3: Administrator Authentication."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from deployguard import create_app
from deployguard.database import standalone_db
from deployguard.models import change_user_password, get_user_by_username
from deployguard.security import verify_password


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "CSRF token input not found in HTML"
    return match.group(1)


@pytest.fixture()
def app(tmp_path: Path):
    db_file = tmp_path / "auth_test.db"
    flask_app = create_app(
        "testing",
        config_overrides={
            "DATABASE_PATH": str(db_file),
            "ADMIN_USERNAME": "secadmin",
            "ADMIN_PASSWORD": "StrongAdminPass!2026",
            "PERMANENT_SESSION_LIFETIME": timedelta(minutes=30),
        },
    )
    return flask_app


@pytest.fixture()
def client(app):
    return app.test_client()


def test_unauthenticated_access_redirects_to_login_and_json_returns_401(client):
    resp = client.get("/dashboard", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]

    resp_root = client.get("/", follow_redirects=False)
    assert resp_root.status_code == 302
    assert "/login" in resp_root.headers["Location"]

    resp_json = client.get("/dashboard", headers={"Accept": "application/json"})
    assert resp_json.status_code == 401


def test_public_registration_is_not_available(client):
    assert client.get("/register").status_code == 404


def test_valid_login_and_logout_flow(client):
    login_page = client.get("/login")
    assert login_page.status_code == 200
    csrf_token = _extract_csrf(login_page.get_data(as_text=True))

    resp = client.post(
        "/login",
        data={
            "csrf_token": csrf_token,
            "username": "secadmin",
            "password": "StrongAdminPass!2026",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "Security Operations Dashboard" in body
    assert "secadmin" in body

    # Logout using the fresh rotated CSRF token from the authenticated page
    logout_csrf = _extract_csrf(body)
    assert logout_csrf != csrf_token

    logout_resp = client.post(
        "/logout",
        data={"csrf_token": logout_csrf},
        follow_redirects=True,
    )
    assert logout_resp.status_code == 200
    assert "You have been signed out." in logout_resp.get_data(as_text=True)

    # Protected route is blocked again after logout
    after_logout = client.get("/dashboard", follow_redirects=False)
    assert after_logout.status_code == 302
    assert "/login" in after_logout.headers["Location"]


def test_invalid_password_and_invalid_username_return_identical_generic_error(client):
    page = client.get("/login")
    csrf = _extract_csrf(page.get_data(as_text=True))

    bad_pw = client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "username": "secadmin",
            "password": "WrongPassword999!",
        },
    )
    assert bad_pw.status_code == 401
    bad_pw_html = bad_pw.get_data(as_text=True)
    assert "Invalid username or password." in bad_pw_html

    bad_user = client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "username": "does_not_exist",
            "password": "StrongAdminPass!2026",
        },
    )
    assert bad_user.status_code == 401
    bad_user_html = bad_user.get_data(as_text=True)
    assert "Invalid username or password." in bad_user_html

    # Confirm no session was established
    assert client.get("/dashboard", follow_redirects=False).status_code == 302


def test_csrf_validation_blocks_missing_or_invalid_token(client):
    # Missing CSRF token on login
    resp_missing = client.post(
        "/login",
        data={"username": "secadmin", "password": "StrongAdminPass!2026"},
    )
    assert resp_missing.status_code == 400

    # Invalid CSRF token on login
    client.get("/login")
    resp_invalid = client.post(
        "/login",
        data={
            "csrf_token": "tampered-token",
            "username": "secadmin",
            "password": "StrongAdminPass!2026",
        },
    )
    assert resp_invalid.status_code == 400


def test_session_expiration_enforces_reauthentication(client):
    page = client.get("/login")
    csrf = _extract_csrf(page.get_data(as_text=True))
    resp = client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "username": "secadmin",
            "password": "StrongAdminPass!2026",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302

    # Simulate an expired session timestamp beyond the 30-minute lifetime
    with client.session_transaction() as sess:
        expired_time = datetime.now(timezone.utc) - timedelta(minutes=45)
        sess["last_activity"] = expired_time.isoformat()

    expired_resp = client.get("/dashboard", follow_redirects=True)
    assert expired_resp.status_code == 200
    html = expired_resp.get_data(as_text=True)
    assert "Your session has expired. Please sign in again." in html
    assert "Administrator Sign In" in html


def test_open_redirect_is_prevented_on_login(client):
    page = client.get("/login?next=https://evil.example.com/phish")
    csrf = _extract_csrf(page.get_data(as_text=True))

    resp = client.post(
        "/login?next=https://evil.example.com/phish",
        data={
            "csrf_token": csrf,
            "username": "secadmin",
            "password": "StrongAdminPass!2026",
            "next": "https://evil.example.com/phish",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/dashboard")


def test_password_hashing_and_change_password_requires_current_password(app):
    db_path = app.config["DATABASE_PATH"]
    with standalone_db(db_path) as conn:
        user = get_user_by_username(conn, "secadmin")
        assert user is not None
        assert user["password_hash"] != "StrongAdminPass!2026"
        assert verify_password(user["password_hash"], "StrongAdminPass!2026") is True

        # Wrong current password is rejected
        ok_wrong, err_wrong = change_user_password(
            conn, user["id"], "NotTheCurrentPass", "BrandNewPass!2026"
        )
        assert ok_wrong is False
        assert err_wrong == "Current password is incorrect."

        # Weak new password is rejected
        ok_weak, err_weak = change_user_password(
            conn, user["id"], "StrongAdminPass!2026", "short"
        )
        assert ok_weak is False
        assert err_weak is not None

        # Valid change succeeds
        ok_valid, err_valid = change_user_password(
            conn, user["id"], "StrongAdminPass!2026", "RotatedAdminPass!2026"
        )
        assert ok_valid is True
        assert err_valid is None

        refreshed = get_user_by_username(conn, "secadmin")
        assert verify_password(refreshed["password_hash"], "RotatedAdminPass!2026") is True


def test_cli_create_admin_command_controlled_setup(tmp_path: Path):
    db_file = tmp_path / "cli_test.db"
    flask_app = create_app(
        "testing",
        config_overrides={
            "DATABASE_PATH": str(db_file),
            "ADMIN_USERNAME": "admin",
            "ADMIN_PASSWORD": "",  # No bootstrap password configured
        },
    )
    runner = flask_app.test_cli_runner()

    # Rejects weak password
    weak_res = runner.invoke(
        args=["create-admin", "--username", "opsadmin"],
        input="short\nshort\n",
    )
    assert weak_res.exit_code != 0

    # Creates admin with strong password
    ok_res = runner.invoke(
        args=["create-admin", "--username", "opsadmin"],
        input="OperatorPass!2026\nOperatorPass!2026\n",
    )
    assert ok_res.exit_code == 0
    assert "created successfully" in ok_res.output

    # Rejects duplicate admin username
    dup_res = runner.invoke(
        args=["create-admin", "--username", "opsadmin"],
        input="OperatorPass!2026\nOperatorPass!2026\n",
    )
    assert dup_res.exit_code != 0


def test_legal_pages_are_accessible(client):
    terms_resp = client.get("/terms")
    assert terms_resp.status_code == 200
    assert "Terms of Service" in terms_resp.get_data(as_text=True)

    privacy_resp = client.get("/privacy")
    assert privacy_resp.status_code == 200
    assert "Privacy Policy" in privacy_resp.get_data(as_text=True)
