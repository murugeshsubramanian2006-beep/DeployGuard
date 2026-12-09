"""Tests for Stage 6: File Integrity Scanning and Change Detection."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
from pathlib import Path

import pytest

from deployguard import create_app
from deployguard.database import create_connection, init_db, standalone_db
from deployguard.models import (
    ScanInProgressError,
    create_scan,
    get_application,
    get_application_by_name,
    get_baseline_files,
    get_scan,
    get_scan_results,
    list_scans_for_application,
    set_setting,
)
from deployguard.services import hasher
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
            "DATABASE_PATH": str(tmp_path / "stage6.db"),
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


def _register_and_baseline(app, client, directory: Path, name: str) -> int:
    resp = client.post(
        "/applications/new",
        data={
            "csrf_token": _csrf(client),
            "name": name,
            "description": "Stage 6 test app",
            "root_path": str(directory),
        },
    )
    assert resp.status_code == 302, resp.get_data(as_text=True)
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        app_id = int(get_application_by_name(conn, name)["id"])
    b_resp = client.post(
        f"/applications/{app_id}/baseline",
        data={"csrf_token": _csrf(client)},
        follow_redirects=True,
    )
    assert b_resp.status_code == 200
    assert "Baseline created for" in b_resp.get_data(as_text=True)
    return app_id


def _make_sample_app(base: Path, folder: str = "SampleApp") -> Path:
    root = base / folder
    (root / "static").mkdir(parents=True)
    (root / "app.py").write_bytes(b"print('original v1')\n")
    (root / "index.html").write_bytes(b"<html><body>DeployGuard</body></html>")
    (root / "static" / "site.css").write_bytes(b"body { color: #E5E7EB; }")
    return root


# ---------------------------------------------------------------------------
# Core change detection tests
# ---------------------------------------------------------------------------


def test_unchanged_files_are_identified_correctly(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Clean App")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report = run_integrity_scan(conn, app_id)

    assert report.status == "completed"
    assert report.files_checked == 3
    assert report.unchanged_count == 3
    assert report.modified_count == 0
    assert report.added_count == 0
    assert report.deleted_count == 0
    assert report.failed_count == 0
    assert report.changes == []
    assert report.started_at
    assert report.completed_at
    assert report.duration_ms >= 0


def test_deliberately_modified_app_py_fixture_detected_as_modified(
    app, auth_client, tmp_path: Path
):
    """Mirrors DeployGuard_Test_App (app.py + index.html) with modified app.py."""
    root = tmp_path / "DeployGuard_Test_App_Fixture"
    root.mkdir()
    original_app_py = b"from flask import Flask\napp = Flask(__name__)\n"
    original_index = b"<!doctype html><html><body>Test App</body></html>"
    (root / "app.py").write_bytes(original_app_py)
    (root / "index.html").write_bytes(original_index)

    app_id = _register_and_baseline(app, auth_client, root, "DeployGuard Test Fixture")

    # Deliberately modify app.py after baseline creation while leaving index.html intact.
    modified_app_py = original_app_py + b"# unauthorized modification\n"
    (root / "app.py").write_bytes(modified_app_py)

    resp = auth_client.post(
        f"/applications/{app_id}/scan",
        data={"csrf_token": _csrf(auth_client)},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "1 modified, 0 added, 0 deleted, 1 unchanged" in html
    assert "MODIFIED" in html
    assert _sha(original_app_py) in html
    assert _sha(modified_app_py) in html

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        scans = list_scans_for_application(conn, app_id)
        assert len(scans) == 1
        results = get_scan_results(conn, scans[0]["id"])
        assert len(results) == 1
        assert results[0]["relative_path"] == "app.py"
        assert results[0]["change_type"] == "MODIFIED"
        assert results[0]["baseline_hash"] == _sha(original_app_py)
        assert results[0]["current_hash"] == _sha(modified_app_py)


def test_modified_file_is_identified_correctly(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Modified App")

    old_hash = _sha((root / "index.html").read_bytes())
    new_bytes = b"<html><body>Tampered!</body></html>"
    (root / "index.html").write_bytes(new_bytes)

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report = run_integrity_scan(conn, app_id)

    assert report.modified_count == 1
    assert report.added_count == 0
    assert report.deleted_count == 0
    assert report.unchanged_count == 2
    assert report.files_checked == 3
    change = report.changes[0]
    assert change.relative_path == "index.html"
    assert change.change_type == "MODIFIED"
    assert change.baseline_hash == old_hash
    assert change.current_hash == _sha(new_bytes)


def test_added_file_is_identified_correctly(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Added App")

    added_bytes = b"backdoor = True\n"
    (root / "static" / "extra.js").write_bytes(added_bytes)

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report = run_integrity_scan(conn, app_id)

    assert report.added_count == 1
    assert report.modified_count == 0
    assert report.deleted_count == 0
    assert report.unchanged_count == 3
    assert report.files_checked == 4
    change = report.changes[0]
    assert change.relative_path == "static/extra.js"
    assert change.change_type == "ADDED"
    assert change.baseline_hash is None
    assert change.current_hash == _sha(added_bytes)


def test_deleted_file_is_identified_correctly(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Deleted App")

    deleted_hash = _sha((root / "static" / "site.css").read_bytes())
    (root / "static" / "site.css").unlink()

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report = run_integrity_scan(conn, app_id)

    assert report.deleted_count == 1
    assert report.modified_count == 0
    assert report.added_count == 0
    assert report.unchanged_count == 2
    assert report.files_checked == 3
    change = report.changes[0]
    assert change.relative_path == "static/site.css"
    assert change.change_type == "DELETED"
    assert change.baseline_hash == deleted_hash
    assert change.current_hash is None


def test_multiple_change_types_detected_in_one_scan(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Multi Change App")

    (root / "app.py").write_bytes(b"print('modified')\n")
    (root / "new_module.py").write_bytes(b"x = 42\n")
    (root / "static" / "site.css").unlink()

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report = run_integrity_scan(conn, app_id)

    assert report.modified_count == 1
    assert report.added_count == 1
    assert report.deleted_count == 1
    assert report.unchanged_count == 1  # index.html
    assert report.files_checked == 4

    by_path = {c.relative_path: c for c in report.changes}
    assert by_path["app.py"].change_type == "MODIFIED"
    assert by_path["new_module.py"].change_type == "ADDED"
    assert by_path["new_module.py"].baseline_hash is None
    assert by_path["static/site.css"].change_type == "DELETED"
    assert by_path["static/site.css"].current_hash is None

    # UI renders Unavailable for missing hashes
    page = auth_client.get(f"/applications/{app_id}").get_data(as_text=True)
    assert "MODIFIED" in page
    assert "ADDED" in page
    assert "DELETED" in page
    assert "Unavailable" in page


# ---------------------------------------------------------------------------
# Exclusions, size limits, symlinks, boundary, and error handling
# ---------------------------------------------------------------------------


def test_excluded_files_are_not_reported_as_added(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Excluded App")

    # Add excluded directories and files after baseline creation
    (root / "__pycache__").mkdir()
    (root / "__pycache__" / "app.cpython-312.pyc").write_bytes(b"\x00\x01")
    (root / "debug.log").write_text("log entry", encoding="utf-8")
    (root / "temp.tmp").write_text("temp", encoding="utf-8")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report = run_integrity_scan(conn, app_id)

    assert report.added_count == 0
    assert report.modified_count == 0
    assert report.deleted_count == 0
    assert report.unchanged_count == 3
    assert report.excluded_dirs == 1
    assert report.excluded_files == 2
    assert report.excluded_count == 3


def test_large_excluded_files_are_handled_correctly(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Oversized App")

    # Set max_file_size_mb to ~1 KB (0.001 MB = 1048 bytes)
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        set_setting(conn, "max_file_size_mb", "0.001")

    (root / "huge.bin").write_bytes(b"X" * 4096)

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report = run_integrity_scan(conn, app_id)

    assert report.added_count == 0
    assert report.oversized_files == 1
    assert report.excluded_count >= 1
    assert report.unchanged_count == 3


def test_symlinks_and_junctions_are_not_followed_during_scan(
    app, auth_client, tmp_path: Path
):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Symlink App")

    outside = tmp_path / "outside_secret"
    outside.mkdir()
    (outside / "secret.txt").write_text("do not scan", encoding="utf-8")

    created = 0
    try:
        os.symlink(outside / "secret.txt", root / "link_secret.txt")
        created += 1
    except (OSError, NotImplementedError):
        pass
    try:
        os.symlink(outside, root / "link_dir", target_is_directory=True)
        created += 1
    except (OSError, NotImplementedError):
        if os.name == "nt":
            try:
                import _winapi

                _winapi.CreateJunction(str(outside), str(root / "link_dir"))
                created += 1
            except (ImportError, OSError, AttributeError):
                pass
    if created == 0:
        pytest.skip("This environment cannot create symbolic links or junctions.")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report = run_integrity_scan(conn, app_id)

    assert report.skipped_links == created
    assert report.added_count == 0
    assert report.unchanged_count == 3
    assert all("secret" not in c.relative_path for c in report.changes)


def test_unreadable_and_disappearing_files_are_handled_safely(
    app, auth_client, tmp_path: Path, monkeypatch
):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Unreadable App")

    (root / "vanishing.txt").write_text("soon gone", encoding="utf-8")
    real_open = hasher._open_for_read

    def fake_open(path: str):
        if path.endswith("app.py"):
            raise PermissionError("locked by another process")
        if path.endswith("vanishing.txt"):
            raise FileNotFoundError("removed mid-scan")
        return real_open(path)

    monkeypatch.setattr(hasher, "_open_for_read", fake_open)

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report = run_integrity_scan(conn, app_id)

    assert report.status == "completed"
    assert report.failed_count == 2
    failed_paths = {f.relative_path for f in report.failures}
    assert failed_paths == {"app.py", "vanishing.txt"}
    # Crucially, unreadable baseline file app.py must NOT be falsely reported as DELETED.
    assert report.deleted_count == 0
    assert report.added_count == 0
    assert report.unchanged_count == 2


def test_files_outside_registered_directory_are_never_scanned(
    app, auth_client, tmp_path: Path
):
    root = _make_sample_app(tmp_path, folder="MonitoredApp")
    sibling = tmp_path / "MonitoredApp-sibling"
    sibling.mkdir()
    (sibling / "outside.py").write_text("outside = True\n", encoding="utf-8")
    (tmp_path / "parent_file.txt").write_text("parent", encoding="utf-8")

    app_id = _register_and_baseline(app, auth_client, root, "Boundary App")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report = run_integrity_scan(conn, app_id)

    assert report.files_checked == 3
    assert report.added_count == 0
    assert report.unchanged_count == 3


# ---------------------------------------------------------------------------
# Preconditions, authorization, CSRF, concurrency, persistence, protection
# ---------------------------------------------------------------------------


def test_disabled_application_cannot_be_scanned(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Disabled Scan App")

    csrf = _csrf(auth_client)
    auth_client.post(f"/applications/{app_id}/toggle", data={"csrf_token": csrf})

    resp = auth_client.post(
        f"/applications/{app_id}/scan",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    assert "only available for applications with monitoring enabled" in resp.get_data(
        as_text=True
    )
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        assert list_scans_for_application(conn, app_id) == []


def test_application_without_baseline_cannot_be_scanned(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    resp = auth_client.post(
        "/applications/new",
        data={
            "csrf_token": _csrf(auth_client),
            "name": "No Baseline App",
            "description": "no baseline",
            "root_path": str(root),
        },
    )
    assert resp.status_code == 302
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        app_id = int(get_application_by_name(conn, "No Baseline App")["id"])

    scan_resp = auth_client.post(
        f"/applications/{app_id}/scan",
        data={"csrf_token": _csrf(auth_client)},
        follow_redirects=True,
    )
    assert "trusted baseline must be created before running an integrity scan" in scan_resp.get_data(
        as_text=True
    )
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        assert list_scans_for_application(conn, app_id) == []


def test_unauthenticated_users_cannot_trigger_scans(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Auth Scan App")

    anon = app.test_client()
    csrf = _extract_csrf(anon.get("/login").get_data(as_text=True))
    resp = anon.post(f"/applications/{app_id}/scan", data={"csrf_token": csrf})
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        assert list_scans_for_application(conn, app_id) == []


def test_missing_or_invalid_csrf_tokens_are_rejected(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "CSRF Scan App")

    assert auth_client.post(f"/applications/{app_id}/scan", data={}).status_code == 400
    assert (
        auth_client.post(
            f"/applications/{app_id}/scan", data={"csrf_token": "forged-token"}
        ).status_code
        == 400
    )
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        assert list_scans_for_application(conn, app_id) == []


def test_duplicate_simultaneous_scan_is_rejected(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Concurrent Scan App")

    # Simulate an already-running scan in SQLite
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        create_scan(conn, app_id, "manual")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        with pytest.raises(ScanInProgressError):
            run_integrity_scan(conn, app_id)

    resp = auth_client.post(
        f"/applications/{app_id}/scan",
        data={"csrf_token": _csrf(auth_client)},
        follow_redirects=True,
    )
    assert "already in progress" in resp.get_data(as_text=True)


def test_scan_results_persist_in_sqlite_across_app_restart(tmp_path: Path):
    db_file = tmp_path / "persist.db"
    root = _make_sample_app(tmp_path)

    app1 = create_app(
        "testing",
        config_overrides={
            "DATABASE_PATH": str(db_file),
            "ADMIN_USERNAME": ADMIN_USER,
            "ADMIN_PASSWORD": ADMIN_PASS,
        },
    )
    client1 = app1.test_client()
    csrf = _extract_csrf(client1.get("/login").get_data(as_text=True))
    client1.post(
        "/login",
        data={"csrf_token": csrf, "username": ADMIN_USER, "password": ADMIN_PASS},
    )
    app_id = _register_and_baseline(app1, client1, root, "Persistent App")

    (root / "app.py").write_bytes(b"print('changed before restart')\n")
    client1.post(
        f"/applications/{app_id}/scan",
        data={"csrf_token": _csrf(client1)},
        follow_redirects=True,
    )

    # Create a brand new Flask app instance pointing to the same SQLite DB
    app2 = create_app(
        "testing",
        config_overrides={
            "DATABASE_PATH": str(db_file),
            "ADMIN_USERNAME": ADMIN_USER,
            "ADMIN_PASSWORD": ADMIN_PASS,
        },
    )
    with standalone_db(str(db_file)) as conn:
        scans = list_scans_for_application(conn, app_id)
        assert len(scans) == 1
        scan = get_scan(conn, scans[0]["id"])
        assert scan["status"] == "completed"
        assert scan["modified_count"] == 1
        assert scan["unchanged_count"] == 2
        results = get_scan_results(conn, scan["id"])
        assert len(results) == 1
        assert results[0]["relative_path"] == "app.py"
        assert results[0]["change_type"] == "MODIFIED"
        assert get_application(conn, app_id)["last_scan_at"] is not None

    client2 = app2.test_client()
    csrf2 = _extract_csrf(client2.get("/login").get_data(as_text=True))
    client2.post(
        "/login",
        data={"csrf_token": csrf2, "username": ADMIN_USER, "password": ADMIN_PASS},
    )
    page = client2.get(f"/applications/{app_id}").get_data(as_text=True)
    assert "Changes Detected" in page
    assert "app.py" in page
    assert "MODIFIED" in page


def test_baseline_hashes_and_disk_files_remain_unchanged_after_scan(
    app, auth_client, tmp_path: Path
):
    root = _make_sample_app(tmp_path)
    app_id = _register_and_baseline(app, auth_client, root, "Immutable Baseline App")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        baseline_before = [tuple(r) for r in get_baseline_files(conn, app_id)]

    tampered_bytes = b"print('tampered content')\n"
    added_bytes = b"added content\n"
    (root / "app.py").write_bytes(tampered_bytes)
    (root / "added.txt").write_bytes(added_bytes)
    (root / "index.html").unlink()

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        report = run_integrity_scan(conn, app_id)
        baseline_after = [tuple(r) for r in get_baseline_files(conn, app_id)]

    assert report.modified_count == 1
    assert report.added_count == 1
    assert report.deleted_count == 1
    # Trusted baseline rows must be byte-for-byte identical.
    assert baseline_after == baseline_before
    # Files on disk must not be modified, deleted, or restored by the scanner.
    assert (root / "app.py").read_bytes() == tampered_bytes
    assert (root / "added.txt").read_bytes() == added_bytes
    assert not (root / "index.html").exists()


def test_stage6_migration_preserves_existing_scans_and_creates_scan_results(
    tmp_path: Path,
):
    db_file = tmp_path / "legacy_stage5.db"
    legacy = sqlite3.connect(db_file)
    legacy.executescript(
        """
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
        INSERT INTO applications (name, root_path, created_at, updated_at)
        VALUES ('Existing App', 'A:\\Existing', '2026-01-01', '2026-01-01');
        INSERT INTO scans (application_id, trigger_type, status, files_scanned, started_at)
        VALUES (1, 'manual', 'completed', 5, '2026-01-02T00:00:00+00:00');
        """
    )
    legacy.commit()
    legacy.close()

    conn = create_connection(str(db_file))
    try:
        init_db(conn)
        init_db(conn)  # idempotent
        scan_cols = {r["name"] for r in conn.execute("PRAGMA table_info(scans)")}
        assert {"unchanged_count", "excluded_count", "duration_ms", "scan_details"}.issubset(
            scan_cols
        )
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        assert "scan_results" in tables
        existing_scan = conn.execute("SELECT * FROM scans WHERE id = 1").fetchone()
        assert existing_scan is not None
        assert existing_scan["files_scanned"] == 5
        assert existing_scan["unchanged_count"] == 0
    finally:
        conn.close()
