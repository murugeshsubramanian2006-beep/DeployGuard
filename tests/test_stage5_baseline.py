"""Tests for Stage 5: SHA-256 Baseline Creation."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path

import pytest

from deployguard import create_app
from deployguard.database import DEFAULT_EXCLUSION_RULES, create_connection, init_db, standalone_db
from deployguard.models import get_application, get_application_by_name, get_baseline_files
from deployguard.services import hasher
from deployguard.services.hasher import (
    CHUNK_SIZE,
    FileHashError,
    collect_baseline_files,
    compute_sha256,
    hash_file_safely,
    is_excluded,
    is_within_root,
)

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
            "DATABASE_PATH": str(tmp_path / "stage5.db"),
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


def _register(app, client, directory: Path, name: str) -> int:
    resp = client.post(
        "/applications/new",
        data={
            "csrf_token": _csrf(client),
            "name": name,
            "description": "Stage 5 test app",
            "root_path": str(directory),
        },
    )
    assert resp.status_code == 302, resp.get_data(as_text=True)
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        return int(get_application_by_name(conn, name)["id"])


def _make_sample_app(base: Path) -> Path:
    root = base / "SampleApp"
    (root / "static").mkdir(parents=True)
    (root / "index.html").write_bytes(b"<html>DeployGuard</html>")
    (root / "app.py").write_bytes(b"print('hello')\n")
    (root / "config.json").write_bytes(b'{"debug": false}')
    (root / "static" / "site.css").write_bytes(b"body { color: #E5E7EB; }")
    return root


# ---------------------------------------------------------------------------
# Hashing unit tests
# ---------------------------------------------------------------------------


def test_sha256_matches_hashlib_including_multi_chunk_files(tmp_path: Path):
    small = tmp_path / "small.txt"
    small.write_bytes(b"DeployGuard integrity")
    assert compute_sha256(str(small)) == _sha(b"DeployGuard integrity")

    large_data = os.urandom(CHUNK_SIZE * 3 + 123)
    large = tmp_path / "large.bin"
    large.write_bytes(large_data)
    digest, size, mtime = hash_file_safely(str(large))
    assert digest == _sha(large_data)
    assert size == len(large_data)
    assert mtime.endswith("+00:00")
    assert re.fullmatch(r"[0-9a-f]{64}", digest)


def test_empty_file_is_hashed_correctly(tmp_path: Path):
    empty = tmp_path / "empty.txt"
    empty.write_bytes(b"")
    digest, size, _ = hash_file_safely(str(empty))
    assert digest == _sha(b"")
    assert size == 0


def test_file_contents_determine_hash_not_metadata(tmp_path: Path):
    a = tmp_path / "a.txt"
    b = tmp_path / "b.txt"
    a.write_bytes(b"version-1")
    b.write_bytes(b"version-2")  # same size, same extension, different content
    assert compute_sha256(str(a)) != compute_sha256(str(b))

    c = tmp_path / "renamed.dat"
    c.write_bytes(b"version-1")  # different name and extension, same content
    assert compute_sha256(str(c)) == compute_sha256(str(a))


def test_collect_multiple_files_relative_paths_and_sizes(tmp_path: Path):
    root = _make_sample_app(tmp_path)
    result = collect_baseline_files(str(root), list(DEFAULT_EXCLUSION_RULES))

    by_path = {r.relative_path: r for r in result.files}
    assert set(by_path) == {"app.py", "config.json", "index.html", "static/site.css"}
    assert by_path["static/site.css"].file_name == "site.css"
    for rel, record in by_path.items():
        data = (root / Path(rel)).read_bytes()
        assert record.sha256_hash == _sha(data)
        assert record.file_size == len(data)
        assert not os.path.isabs(record.relative_path)
        assert ".." not in record.relative_path.split("/")
    assert len({r.sha256_hash for r in result.files}) == 4
    assert result.failed_count == 0


def test_exclusion_rules_are_respected(tmp_path: Path):
    root = _make_sample_app(tmp_path)
    for excluded_dir in (".git", "__pycache__", ".venv"):
        (root / excluded_dir).mkdir()
        (root / excluded_dir / "inner.txt").write_text("x", encoding="utf-8")
    (root / "module.pyc").write_bytes(b"\x00\x01")
    (root / "scratch.tmp").write_text("tmp", encoding="utf-8")
    (root / "secrets").mkdir()
    (root / "secrets" / "server.key").write_text("key", encoding="utf-8")
    (root / "secrets" / "readme.md").write_text("docs", encoding="utf-8")
    (root / "big.bin").write_bytes(b"0" * 2048)

    rules = list(DEFAULT_EXCLUSION_RULES) + ["secrets/*.key"]
    result = collect_baseline_files(str(root), rules, max_file_size_bytes=1024)
    paths = {r.relative_path for r in result.files}

    assert {"app.py", "config.json", "index.html", "static/site.css", "secrets/readme.md"} == paths
    assert result.excluded_dirs == 3
    assert result.excluded_files == 3  # module.pyc, scratch.tmp, secrets/server.key
    assert result.oversized_files == 1
    assert result.excluded_count == 7

    assert is_excluded("__pycache__", "src/__pycache__", rules)
    assert not is_excluded("app.py", "app.py", rules)


def test_symbolic_links_and_junctions_are_not_followed(tmp_path: Path):
    root = _make_sample_app(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("top secret", encoding="utf-8")

    created = 0
    try:
        os.symlink(outside / "secret.txt", root / "link_file.txt")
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

    result = collect_baseline_files(str(root), list(DEFAULT_EXCLUSION_RULES))
    paths = {r.relative_path for r in result.files}
    assert not any("secret" in p or p.startswith("link_") for p in paths)
    assert result.skipped_links == created
    assert paths == {"app.py", "config.json", "index.html", "static/site.css"}


def test_directory_traversal_is_prevented(tmp_path: Path):
    root = _make_sample_app(tmp_path)
    root_real = os.path.realpath(root)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")

    assert is_within_root(root_real, str(root / "app.py"))
    assert is_within_root(root_real, str(root / "static" / "site.css"))
    assert not is_within_root(root_real, str(root / ".." / "outside.txt"))
    assert not is_within_root(root_real, str(outside))
    # Sibling directory sharing a name prefix must not be treated as inside.
    sibling = tmp_path / "SampleApp-evil"
    sibling.mkdir()
    assert not is_within_root(root_real, str(sibling / "x.txt"))


def test_unreadable_disappearing_and_changing_files_are_handled(tmp_path: Path, monkeypatch):
    with pytest.raises(FileHashError) as missing:
        hash_file_safely(str(tmp_path / "missing.txt"))
    assert "disappeared" in missing.value.reason

    root = _make_sample_app(tmp_path)
    (root / "locked.txt").write_text("locked", encoding="utf-8")
    (root / "vanishing.txt").write_text("gone soon", encoding="utf-8")
    (root / "growing.log.txt").write_text("start", encoding="utf-8")

    real_open = hasher._open_for_read

    def fake_open(path: str):
        if path.endswith("locked.txt"):
            raise PermissionError("denied")
        if path.endswith("vanishing.txt"):
            raise FileNotFoundError("gone")
        handle = real_open(path)
        if path.endswith("growing.log.txt"):
            with open(path, "ab") as writer:
                writer.write(b" appended during hashing")
        return handle

    monkeypatch.setattr(hasher, "_open_for_read", fake_open)
    result = collect_baseline_files(str(root), list(DEFAULT_EXCLUSION_RULES))

    failures = {f.relative_path: f.reason for f in result.failures}
    assert "permission denied" in failures["locked.txt"]
    assert "disappeared" in failures["vanishing.txt"]
    assert "changed while being hashed" in failures["growing.log.txt"]
    assert {r.relative_path for r in result.files} == {
        "app.py",
        "config.json",
        "index.html",
        "static/site.css",
    }


# ---------------------------------------------------------------------------
# Migration test
# ---------------------------------------------------------------------------


def test_migration_adds_columns_without_losing_existing_data(tmp_path: Path):
    db_file = tmp_path / "legacy.db"
    legacy = sqlite3.connect(db_file)
    legacy.executescript(
        """
        CREATE TABLE applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL DEFAULT '',
            root_path TEXT NOT NULL UNIQUE,
            monitoring_enabled INTEGER NOT NULL DEFAULT 1,
            baseline_status TEXT NOT NULL DEFAULT 'pending',
            baseline_created_at TEXT,
            last_scan_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        INSERT INTO applications (name, root_path, created_at, updated_at)
        VALUES ('Legacy App', 'A:\\Legacy', '2026-01-01', '2026-01-01');
        """
    )
    legacy.commit()
    legacy.close()

    conn = create_connection(str(db_file))
    try:
        init_db(conn)
        init_db(conn)  # idempotent
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(applications)")}
        assert {
            "baseline_included_count",
            "baseline_hashed_count",
            "baseline_excluded_count",
            "baseline_failed_count",
            "baseline_details",
        }.issubset(columns)
        row = conn.execute("SELECT * FROM applications WHERE name = 'Legacy App'").fetchone()
        assert row is not None
        assert row["baseline_hashed_count"] == 0
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Route and integration tests
# ---------------------------------------------------------------------------


def test_unauthenticated_users_cannot_create_baselines(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register(app, auth_client, root, "Auth Check App")

    anon = app.test_client()
    csrf = _extract_csrf(anon.get("/login").get_data(as_text=True))
    resp = anon.post(f"/applications/{app_id}/baseline", data={"csrf_token": csrf})
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]
    assert anon.get(f"/applications/{app_id}/baseline-files").status_code == 302

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        assert get_baseline_files(conn, app_id) == []


def test_csrf_protection_blocks_baseline_creation(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register(app, auth_client, root, "CSRF App")

    assert auth_client.post(f"/applications/{app_id}/baseline", data={}).status_code == 400
    assert (
        auth_client.post(
            f"/applications/{app_id}/baseline", data={"csrf_token": "forged"}
        ).status_code
        == 400
    )
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        assert get_baseline_files(conn, app_id) == []
        assert get_application(conn, app_id)["baseline_status"] == "pending"


def test_disabled_application_cannot_create_baseline(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register(app, auth_client, root, "Disabled App")
    csrf = _csrf(auth_client)
    auth_client.post(f"/applications/{app_id}/toggle", data={"csrf_token": csrf})

    resp = auth_client.post(
        f"/applications/{app_id}/baseline",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    assert "only available for applications with monitoring enabled" in resp.get_data(as_text=True)
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        assert get_baseline_files(conn, app_id) == []
        assert get_application(conn, app_id)["baseline_status"] == "pending"


def test_unknown_application_returns_404(auth_client):
    csrf = _csrf(auth_client)
    assert auth_client.post("/applications/999/baseline", data={"csrf_token": csrf}).status_code == 404
    assert auth_client.get("/applications/999/baseline-files").status_code == 404


def test_baseline_records_stored_and_details_page_reflects_status(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    (root / "__pycache__").mkdir()
    (root / "__pycache__" / "x.pyc").write_bytes(b"\x00")
    (root / "empty.txt").write_bytes(b"")
    app_id = _register(app, auth_client, root, "Stored App")

    before = auth_client.get(f"/applications/{app_id}").get_data(as_text=True)
    assert "Not Created" in before
    assert "Create Baseline" in before

    resp = auth_client.post(
        f"/applications/{app_id}/baseline",
        data={"csrf_token": _csrf(auth_client)},
        follow_redirects=True,
    )
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "Baseline created for" in html
    assert "5 file(s) hashed, 1 excluded, 0 failed" in html
    assert "Created" in html
    assert "View Baseline Files" in html

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        rows = get_baseline_files(conn, app_id)
        stored = {r["relative_path"]: r for r in rows}
        assert set(stored) == {"app.py", "config.json", "empty.txt", "index.html", "static/site.css"}
        for rel, row in stored.items():
            data = (root / Path(rel)).read_bytes()
            assert row["sha256_hash"] == _sha(data)
            assert row["file_size"] == len(data)
            assert row["file_mtime"]
            assert row["created_at"]
            assert not os.path.isabs(row["relative_path"])

        app_row = get_application(conn, app_id)
        assert app_row["baseline_status"] == "ready"
        assert app_row["baseline_created_at"]
        assert app_row["baseline_included_count"] == 5
        assert app_row["baseline_hashed_count"] == 5
        assert app_row["baseline_excluded_count"] == 1
        assert app_row["baseline_failed_count"] == 0
        details = json.loads(app_row["baseline_details"])
        assert details["excluded_dirs"] == 1

        actions = [r["action"] for r in conn.execute("SELECT action FROM audit_logs")]
        assert "BASELINE_CREATED" in actions

    files_page = auth_client.get(f"/applications/{app_id}/baseline-files").get_data(as_text=True)
    assert "static/site.css" in files_page
    assert _sha((root / "app.py").read_bytes()) in files_page

    search_page = auth_client.get(
        f"/applications/{app_id}/baseline-files?q=site"
    ).get_data(as_text=True)
    assert "static/site.css" in search_page
    assert "config.json" not in search_page


def test_existing_baseline_is_not_silently_overwritten(app, auth_client, tmp_path: Path):
    root = _make_sample_app(tmp_path)
    app_id = _register(app, auth_client, root, "Protected App")
    csrf = _csrf(auth_client)
    auth_client.post(f"/applications/{app_id}/baseline", data={"csrf_token": csrf})

    original_hash = _sha((root / "app.py").read_bytes())
    (root / "app.py").write_bytes(b"print('tampered')\n")
    (root / "new_file.py").write_bytes(b"x = 1\n")

    resp = auth_client.post(
        f"/applications/{app_id}/baseline",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    assert "already exists" in resp.get_data(as_text=True)

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        stored = {r["relative_path"]: r["sha256_hash"] for r in get_baseline_files(conn, app_id)}
        assert stored["app.py"] == original_hash
        assert "new_file.py" not in stored
        audit_count = conn.execute(
            "SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'BASELINE_CREATED'"
        ).fetchone()["c"]
        assert audit_count == 1


def test_missing_directory_fails_safely_without_baseline(app, auth_client, tmp_path: Path):
    root = tmp_path / "Temporary"
    root.mkdir()
    (root / "a.txt").write_text("a", encoding="utf-8")
    app_id = _register(app, auth_client, root, "Vanished App")
    (root / "a.txt").unlink()
    root.rmdir()

    resp = auth_client.post(
        f"/applications/{app_id}/baseline",
        data={"csrf_token": _csrf(auth_client)},
        follow_redirects=True,
    )
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "Baseline creation failed" in html
    assert "does not exist" in html
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        assert get_baseline_files(conn, app_id) == []
        assert get_application(conn, app_id)["baseline_status"] == "pending"
