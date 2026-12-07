"""
Regression and coverage tests for DriveSyncManager, MitreMapper rules, and Windows sensor utilities.
"""
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from backend.database.db import get_conn, init_db
from backend.services.drive_sync import DriveSyncManager
from backend.services.mitre_mapping import MitreMapper
from sensor import windows_sensor


@pytest.fixture
def temp_db(tmp_path):
    db_file = tmp_path / "drive_sync_test.db"
    init_db(str(db_file))
    return str(db_file)


def test_drive_sync_manager_batch_lifecycle(temp_db, tmp_path):
    relay_root = tmp_path / "relay"
    outgoing = relay_root / "dev-drive-1" / "outgoing"
    outgoing.mkdir(parents=True)

    # Empty and invalid batch files should be safely skipped
    (outgoing / "empty.json").write_text("", encoding="utf-8")
    (outgoing / "invalid.json").write_text(json.dumps({"events": []}), encoding="utf-8")
    (outgoing / "pending.tmp").write_text("{}", encoding="utf-8")

    batch_payload = {
        "batch_id": "batch-001",
        "device_id": "dev-drive-1",
        "events": [
            {
                "event_id": 4688,
                "record_id": 101,
                "channel": "Security",
                "computer": "HOST-DRIVE",
                "process_name": "powershell.exe",
                "command_line": "powershell.exe -enc SQBFAFgA",
                "event_timestamp": "2026-12-07T10:00:00Z",
            }
        ],
    }
    batch_file = outgoing / "batch_001.json"
    batch_file.write_text(json.dumps(batch_payload), encoding="utf-8")

    with get_conn(temp_db) as conn:
        conn.execute(
            "INSERT INTO devices (id, ip_address, hostname, auth_status) VALUES (?, ?, ?, ?)",
            ("dev-drive-1", "10.0.0.50", "HOST-DRIVE", "AUTHORIZED"),
        )

    mgr = DriveSyncManager()
    results = mgr.sync_local_relay(sync_dir=str(relay_root), db_path=temp_db)
    assert any(r.get("status") == "processed" and r.get("processed_events") == 1 for r in results)
    assert not batch_file.exists()
    assert (relay_root / "dev-drive-1" / "processed" / "batch_001.json").exists()

    # Re-delivering the same batch_id should be ignored as duplicate_ignored
    (outgoing / "batch_001_dup.json").write_text(json.dumps(batch_payload), encoding="utf-8")
    dup_results = mgr.sync_local_relay(sync_dir=str(relay_root), db_path=temp_db)
    assert any(r.get("status") == "duplicate_ignored" for r in dup_results)


def test_drive_sync_revoked_and_pending_devices(temp_db, tmp_path):
    relay_root = tmp_path / "relay_gate"
    for idx, (dev_id, status) in enumerate([("dev-rev", "REVOKED"), ("dev-pend", "PENDING")], start=51):
        with get_conn(temp_db) as conn:
            conn.execute(
                "INSERT INTO devices (id, ip_address, hostname, auth_status) VALUES (?, ?, ?, ?)",
                (dev_id, f"10.0.0.{idx}", dev_id, status),
            )
        out = relay_root / dev_id / "outgoing"
        out.mkdir(parents=True)
        (out / f"{dev_id}.json").write_text(
            json.dumps({"batch_id": f"b-{dev_id}", "device_id": dev_id, "events": []}),
            encoding="utf-8",
        )

    mgr = DriveSyncManager()
    results = mgr.sync_local_relay(sync_dir=str(relay_root), db_path=temp_db)
    statuses = {r.get("device_id"): r.get("status") for r in results}
    assert statuses["dev-rev"] == "rejected_revoked"
    assert statuses["dev-pend"] == "deferred_pending"


@pytest.mark.parametrize(
    "event,signals,expected_id",
    [
        ({"process_name": "powershell.exe", "command_line": "powershell -enc AAA"}, None, "T1059.001"),
        ({"process_name": "cmd.exe", "command_line": "cmd.exe /c certutil -urlcache"}, None, "T1059.003"),
        ({"event_id": 10, "details": {"target_process": "lsass.exe", "granted_access": "0x1010"}}, None, "T1003.001"),
        ({"process_name": "sc.exe", "command_line": "sc.exe create evil binPath= C:\\evil.exe"}, None, "T1543.003"),
        ({"process_name": "wevtutil.exe", "command_line": "wevtutil cl Security"}, None, "T1070.001"),
        ({"event_id": 3}, ["PORT_SCAN_DETECTED"], "T1046"),
        ({"process_name": "systeminfo.exe", "command_line": "systeminfo.exe"}, None, "T1082"),
        ({"event_id": 3, "details": {"bytes_sent": 6_000_000, "destination_port": 4444}}, None, "T1041"),
        ({"event_id": 4698}, None, "T1053.005"),
        ({"process_name": "net.exe", "command_line": "net user backdoor P@ss /add"}, None, "T1136.001"),
        ({"process_name": "net.exe", "command_line": "net localgroup administrators backdoor /add"}, None, "T1098"),
    ],
)
def test_mitre_mapper_all_rules(event, signals, expected_id):
    res = MitreMapper.evaluate(event, behavioral_signals=signals)
    assert res is not None
    assert res["technique_id"] == expected_id


def test_windows_sensor_drive_batch_and_url_validation(tmp_path, monkeypatch):
    assert windows_sensor.validate_and_normalize_server_url("http://127.0.0.1:5000/") == "http://127.0.0.1:5000"
    with pytest.raises(ValueError):
        windows_sensor.validate_and_normalize_server_url("http://169.254.169.254/latest/meta-data")
    with pytest.raises(ValueError):
        windows_sensor.validate_and_normalize_server_url("ftp://127.0.0.1:5000")

    drive_dir = tmp_path / "drive"
    staging_dir = drive_dir / "dev-s1" / "staging"
    staging_dir.mkdir(parents=True)
    stale = staging_dir / "old.tmp"
    stale.write_text("stale", encoding="utf-8")
    windows_sensor.cleanup_stale_staging(drive_dir, "dev-s1", max_age_seconds=-1)
    assert not stale.exists()

    ok, batch_id = windows_sensor.write_crash_safe_drive_batch(
        drive_dir,
        "dev-s1",
        [{"record_id": 1, "event_id": 4688}],
        batch_id="batch-test-1",
    )
    assert ok is True
    assert batch_id == "batch-test-1"
    assert (drive_dir / "dev-s1" / "outgoing" / "batch-test-1.json").exists()

    monkeypatch.setattr(
        windows_sensor.requests,
        "get",
        MagicMock(return_value=MagicMock(status_code=200, json=lambda: {"status": "ok"})),
    )
    assert windows_sensor.probe_transport("http://127.0.0.1:5000") is True


def test_windows_sensor_send_event_status_branches(monkeypatch):
    ev = {"device_id": "dev-s1", "record_id": 42, "event_id": 4688}
    for code, expected in [(201, "sent"), (409, "duplicate"), (401, "unauthorized"), (403, "forbidden"), (500, "failed")]:
        monkeypatch.setattr(
            windows_sensor.requests,
            "post",
            MagicMock(return_value=MagicMock(status_code=code, text="err")),
        )
        assert windows_sensor.send_event("http://127.0.0.1:5000", ev, token="tok") == expected
