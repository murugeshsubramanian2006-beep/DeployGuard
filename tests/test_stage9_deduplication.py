"""Tests for Stage 9 Bug Fix: Persistent Alert Deduplication."""

from __future__ import annotations

from pathlib import Path

import pytest

from deployguard import create_app
from deployguard.database import standalone_db
from deployguard.models import (
    count_unresolved_alerts_for_application,
    create_application,
    get_alert,
    get_application,
    get_user_by_username,
)
from deployguard.services.alerts import transition_alert_status
from deployguard.services.baseline import create_baseline_for_application
from deployguard.services.containment import (
    ContainmentError,
    approve_alert_change,
    release_containment,
)
from deployguard.services.scanner import run_integrity_scan
from deployguard.services.scheduler import run_scheduled_cycle

ADMIN_USER = "admin"
ADMIN_PASS = "AdminPassword!2026"


@pytest.fixture()
def app(tmp_path: Path):
    return create_app(
        "testing",
        config_overrides={
            "DATABASE_PATH": str(tmp_path / "dedup.db"),
            "ADMIN_USERNAME": ADMIN_USER,
            "ADMIN_PASSWORD": ADMIN_PASS,
        },
    )


def _setup_app_and_baseline(app, tmp_path: Path) -> tuple[Path, int, int]:
    app_dir = tmp_path / "monitored_app"
    app_dir.mkdir(parents=True, exist_ok=True)
    (app_dir / "app.py").write_text("print('v1')\n", encoding="utf-8")
    (app_dir / "index.html").write_text("<h1>v1</h1>\n", encoding="utf-8")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        user = get_user_by_username(conn, ADMIN_USER)
        assert user is not None
        user_id = int(user["id"])
        app_id = create_application(
            conn,
            name="dedup-app",
            description="Dedup test app",
            root_path=str(app_dir),
            monitoring_enabled=True,
            user_id=user_id,
        )
        create_baseline_for_application(conn, app_id, user_id=user_id)
    return app_dir, app_id, user_id


def _count_alerts(app, app_id: int) -> int:
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM alerts WHERE application_id = ?",
            (app_id,),
        ).fetchone()
        return int(row["cnt"])


def test_open_alert_not_duplicated_by_repeated_scans(app, tmp_path: Path) -> None:
    app_dir, app_id, user_id = _setup_app_and_baseline(app, tmp_path)
    (app_dir / "app.py").write_text("print('tampered')\n", encoding="utf-8")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id, trigger_type="manual", user_id=user_id)
        run_integrity_scan(conn, app_id, trigger_type="manual", user_id=user_id)

    assert _count_alerts(app, app_id) == 1


def test_investigating_alert_not_duplicated(app, tmp_path: Path) -> None:
    app_dir, app_id, user_id = _setup_app_and_baseline(app, tmp_path)
    (app_dir / "app.py").write_text("print('tampered')\n", encoding="utf-8")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id, trigger_type="manual", user_id=user_id)
        alert_id = int(
            conn.execute(
                "SELECT id FROM alerts WHERE application_id = ?", (app_id,)
            ).fetchone()["id"]
        )
        transition_alert_status(conn, alert_id, "INVESTIGATING", user_id, "Checking")
        run_integrity_scan(conn, app_id, trigger_type="manual", user_id=user_id)

        alert = get_alert(conn, alert_id)
        assert alert is not None
        assert alert["status"] == "INVESTIGATING"
    assert _count_alerts(app, app_id) == 1


def test_rejected_alert_not_recreated_for_unchanged_finding(
    app, tmp_path: Path
) -> None:
    app_dir, app_id, user_id = _setup_app_and_baseline(app, tmp_path)
    (app_dir / "app.py").write_text("print('tampered')\n", encoding="utf-8")
    (app_dir / "new_test.txt").write_text("new file\n", encoding="utf-8")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id, trigger_type="scheduled")
        rows = conn.execute(
            "SELECT id FROM alerts WHERE application_id = ? ORDER BY id", (app_id,)
        ).fetchall()
        assert len(rows) == 2
        for r in rows:
            transition_alert_status(conn, int(r["id"]), "REJECTED", user_id, "Rejected")

        run_integrity_scan(conn, app_id, trigger_type="scheduled")
        rows_after = conn.execute(
            "SELECT id, status FROM alerts WHERE application_id = ? ORDER BY id",
            (app_id,),
        ).fetchall()
        assert len(rows_after) == 2
        assert all(r["status"] == "REJECTED" for r in rows_after)


def test_resolved_alert_not_recreated_for_unchanged_finding(
    app, tmp_path: Path
) -> None:
    app_dir, app_id, user_id = _setup_app_and_baseline(app, tmp_path)
    (app_dir / "app.py").write_text("print('tampered')\n", encoding="utf-8")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id, trigger_type="scheduled")
        alert_id = int(
            conn.execute(
                "SELECT id FROM alerts WHERE application_id = ?", (app_id,)
            ).fetchone()["id"]
        )
        transition_alert_status(conn, alert_id, "RESOLVED", user_id, "Resolved")
        run_integrity_scan(conn, app_id, trigger_type="scheduled")

        alert = get_alert(conn, alert_id)
        assert alert is not None
        assert alert["status"] == "RESOLVED"
    assert _count_alerts(app, app_id) == 1


def test_approved_finding_not_recreated_for_same_state(app, tmp_path: Path) -> None:
    app_dir, app_id, user_id = _setup_app_and_baseline(app, tmp_path)
    (app_dir / "app.py").write_text("print('v2')\n", encoding="utf-8")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id, trigger_type="scheduled")
        alert_id = int(
            conn.execute(
                "SELECT id FROM alerts WHERE application_id = ?", (app_id,)
            ).fetchone()["id"]
        )
        approve_alert_change(conn, alert_id, user_id, "Approved v2")
        run_integrity_scan(conn, app_id, trigger_type="scheduled")

        alert = get_alert(conn, alert_id)
        assert alert is not None
        assert alert["status"] == "APPROVED"
    assert _count_alerts(app, app_id) == 1


def test_different_current_hash_creates_new_modified_alert(
    app, tmp_path: Path
) -> None:
    app_dir, app_id, user_id = _setup_app_and_baseline(app, tmp_path)
    (app_dir / "app.py").write_text("print('tamper-1')\n", encoding="utf-8")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id, trigger_type="scheduled")
        alert_id = int(
            conn.execute(
                "SELECT id FROM alerts WHERE application_id = ?", (app_id,)
            ).fetchone()["id"]
        )
        transition_alert_status(conn, alert_id, "REJECTED", user_id, "Rejected v1")

        (app_dir / "app.py").write_text("print('tamper-2')\n", encoding="utf-8")
        run_integrity_scan(conn, app_id, trigger_type="scheduled")

    assert _count_alerts(app, app_id) == 2


def test_newly_added_file_with_different_hash_creates_new_finding(
    app, tmp_path: Path
) -> None:
    app_dir, app_id, user_id = _setup_app_and_baseline(app, tmp_path)
    (app_dir / "extra.txt").write_text("extra-1\n", encoding="utf-8")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id, trigger_type="scheduled")
        alert_id = int(
            conn.execute(
                "SELECT id FROM alerts WHERE application_id = ?", (app_id,)
            ).fetchone()["id"]
        )
        transition_alert_status(conn, alert_id, "REJECTED", user_id, "Rejected extra-1")

        (app_dir / "extra.txt").write_text("extra-2\n", encoding="utf-8")
        run_integrity_scan(conn, app_id, trigger_type="scheduled")

    assert _count_alerts(app, app_id) == 2


def test_deleted_file_restored_with_new_baseline_and_deleted_again_creates_new_finding(
    app, tmp_path: Path
) -> None:
    app_dir, app_id, user_id = _setup_app_and_baseline(app, tmp_path)
    (app_dir / "index.html").unlink()

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id, trigger_type="scheduled")
        alert_id = int(
            conn.execute(
                "SELECT id FROM alerts WHERE application_id = ?", (app_id,)
            ).fetchone()["id"]
        )
        transition_alert_status(conn, alert_id, "RESOLVED", user_id, "Restoring file")

    (app_dir / "index.html").write_text("<h1>v2</h1>\n", encoding="utf-8")
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id, trigger_type="scheduled")
        mod_alert_id = int(
            conn.execute(
                "SELECT id FROM alerts WHERE application_id = ? AND change_type = 'MODIFIED'",
                (app_id,),
            ).fetchone()["id"]
        )
        approve_alert_change(conn, mod_alert_id, user_id, "Approved restored v2")

    (app_dir / "index.html").unlink()
    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id, trigger_type="scheduled")
        del_alerts = conn.execute(
            "SELECT id FROM alerts WHERE application_id = ? AND change_type = 'DELETED'",
            (app_id,),
        ).fetchall()
        assert len(del_alerts) == 2


def test_repeated_scheduled_scans_do_not_create_duplicate_alerts(
    app, tmp_path: Path
) -> None:
    app_dir, app_id, user_id = _setup_app_and_baseline(app, tmp_path)
    (app_dir / "app.py").write_text("print('changed')\n", encoding="utf-8")

    db_path = app.config["DATABASE_PATH"]
    run_scheduled_cycle(db_path)
    with standalone_db(db_path) as conn:
        alert_id = int(
            conn.execute(
                "SELECT id FROM alerts WHERE application_id = ?", (app_id,)
            ).fetchone()["id"]
        )
        transition_alert_status(conn, alert_id, "REJECTED", user_id, "Known")

    run_scheduled_cycle(db_path)
    run_scheduled_cycle(db_path)
    assert _count_alerts(app, app_id) == 1


def test_unresolved_alert_counts_exclude_terminal_statuses(
    app, tmp_path: Path
) -> None:
    app_dir, app_id, user_id = _setup_app_and_baseline(app, tmp_path)
    (app_dir / "app.py").write_text("print('changed')\n", encoding="utf-8")
    (app_dir / "index.html").write_text("<h1>changed</h1>\n", encoding="utf-8")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id, trigger_type="scheduled")
        assert count_unresolved_alerts_for_application(conn, app_id) == 2

        rows = conn.execute(
            "SELECT id FROM alerts WHERE application_id = ? ORDER BY id", (app_id,)
        ).fetchall()
        transition_alert_status(conn, int(rows[0]["id"]), "REJECTED", user_id, "Reject")
        assert count_unresolved_alerts_for_application(conn, app_id) == 1

        transition_alert_status(conn, int(rows[1]["id"]), "RESOLVED", user_id, "Resolve")
        assert count_unresolved_alerts_for_application(conn, app_id) == 0


def test_containment_cannot_be_released_while_unresolved_alerts_exist(
    app, tmp_path: Path
) -> None:
    app_dir, app_id, user_id = _setup_app_and_baseline(app, tmp_path)
    (app_dir / "app.py").write_text("print('changed')\n", encoding="utf-8")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id, trigger_type="scheduled")
        app_row = get_application(conn, app_id)
        assert app_row is not None
        assert app_row["containment_active"] == 1

        with pytest.raises(ContainmentError):
            release_containment(conn, app_id, user_id, "Attempt premature release")


def test_containment_can_be_released_when_all_alerts_are_terminal(
    app, tmp_path: Path
) -> None:
    app_dir, app_id, user_id = _setup_app_and_baseline(app, tmp_path)
    (app_dir / "app.py").write_text("print('changed')\n", encoding="utf-8")

    with standalone_db(app.config["DATABASE_PATH"]) as conn:
        run_integrity_scan(conn, app_id, trigger_type="scheduled")
        alert_id = int(
            conn.execute(
                "SELECT id FROM alerts WHERE application_id = ?", (app_id,)
            ).fetchone()["id"]
        )
        transition_alert_status(conn, alert_id, "REJECTED", user_id, "Rejected")

        released = release_containment(conn, app_id, user_id, "Safe to release")
        assert released["containment_active"] == 0
