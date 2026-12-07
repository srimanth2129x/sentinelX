"""
Regression tests for Stage C remediation (Python backend & Windows sensor).
"""
import ast
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from backend.app import create_app
from backend.api.auth import generate_jwt
from backend.database.db import get_conn, init_db
from backend.services.cyber_twin.simulator import run_propagation_simulation
from backend.services.detection.signal_correlator import SignalCorrelator
from backend.services.event_processing.processor import ingest_event, normalize_event
from backend.services.mitre_mapping import MitreMapper
from backend.services.risk.scorer import calculate_device_risk, calculate_risk_summary
from sensor import windows_sensor


@pytest.fixture
def temp_db(tmp_path):
    db_file = tmp_path / "stage_c_test.db"
    init_db(str(db_file))
    return str(db_file)


def test_jwt_query_string_rejected(temp_db, monkeypatch):
    monkeypatch.setenv("SENTINEL_DB_PATH", temp_db)
    app = create_app(db_path=temp_db)
    client = app.test_client()
    token = generate_jwt(1, "admin", "Administrator")

    # Query-string token must be rejected
    r_qs = client.get(f"/api/devices?token={token}")
    assert r_qs.status_code == 401

    # Bearer header must still succeed
    r_hdr = client.get("/api/devices", headers={"Authorization": f"Bearer {token}"})
    assert r_hdr.status_code == 200


def test_sqlite_foreign_keys_enabled(temp_db):
    with get_conn(temp_db) as conn:
        fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
    assert fk == 1


def test_signal_correlator_thread_safe():
    correlator = SignalCorrelator(window_seconds=60)

    def worker(idx: int):
        for j in range(30):
            correlator.record_signal(
                entity_id=f"dev-{idx % 3}",
                signal_type="logon",
                event={"event_id": 4625 if j % 2 == 0 else 4624},
            )
            correlator.evaluate_correlation(f"dev-{idx % 3}")

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(worker, i) for i in range(8)]
        for f in futures:
            f.result()


def test_cyber_twin_simulator_works(temp_db):
    with get_conn(temp_db) as conn:
        conn.execute(
            "INSERT INTO devices (id, ip_address, hostname, device_type) VALUES ('dev-1', '10.0.0.1', 'host1', 'Workstation')"
        )
        conn.execute(
            "INSERT INTO devices (id, ip_address, hostname, device_type) VALUES ('dev-2', '10.0.0.2', 'srv1', 'Server')"
        )
        conn.execute(
            "INSERT INTO topology_edges (source, target, confidence) VALUES ('dev-1', 'dev-2', 0.9)"
        )

    res = run_propagation_simulation("dev-1", db_path=temp_db)
    assert res["reachable_devices"] == 2
    assert res["critical_asset_count"] == 1
    assert res["worst_path"] == ["dev-1", "dev-2"]


def test_risk_scorer_uses_db_path_and_counts_open_alerts(temp_db):
    with get_conn(temp_db) as conn:
        conn.execute(
            "INSERT INTO devices (id, ip_address, hostname, device_type, sensor_connected) VALUES ('dev-r1', '10.0.0.10', 'r1', 'Workstation', 1)"
        )
        conn.execute(
            """
            INSERT INTO alerts (device_id, title, severity, category, status, description, created_at, timestamp, risk_points)
            VALUES ('dev-r1', 'High Alert', 'High', 'Test', 'Open', 'desc', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 50)
            """
        )

    score, level = calculate_device_risk("dev-r1", db_path=temp_db)
    assert score == 30.0
    assert level == "SUSPICIOUS"

    summary = calculate_risk_summary(db_path=temp_db)
    assert summary["total_monitored_devices"] == 1
    assert summary["average_network_risk"] == 30.0


def test_mitre_mapping_normalization_and_schtasks_sc():
    norm = normalize_event(
        {
            "event_id": 10,
            "device_id": "dev-m1",
            "process_name": "procdump.exe",
            "details": {"target_process": "lsass.exe", "granted_access": "0x1010"},
        }
    )
    assert norm is not None
    assert norm["event_type"] == "unknown"
    matched = MitreMapper.evaluate(norm)
    assert matched is not None
    assert matched["technique_id"] == "T1003.001"

    # Read-only schtasks query must not trigger persistence
    assert (
        MitreMapper.evaluate(
            {"process_name": "schtasks.exe", "command_line": "schtasks /query /fo LIST"}
        )
        is None
    )

    # schtasks /create must map to T1053.005, not T1543.003
    sched = MitreMapper.evaluate(
        {
            "process_name": "schtasks.exe",
            "command_line": "schtasks /create /tn Updater /tr calc.exe /sc daily",
        }
    )
    assert sched is not None
    assert sched["technique_id"] == "T1053.005"

    # details=None must not crash
    assert MitreMapper.evaluate({"event_id": 4688, "details": None}) is None


def test_duplicate_event_does_not_corrupt_cyberdna(temp_db):
    ev = {
        "event_id": 4688,
        "record_id": 9001,
        "channel": "Security",
        "device_id": "dev-dup-1",
        "computer": "HOST-DUP",
        "process_name": "whoami.exe",
        "command_line": "whoami",
    }
    res1 = ingest_event(ev, db_path=temp_db)
    assert res1["status"] == "success"

    res2 = ingest_event(ev, db_path=temp_db)
    assert res2["status"] == "duplicate_ignored"

    with get_conn(temp_db) as conn:
        row = conn.execute(
            "SELECT sample_count FROM cyberdna_baselines WHERE entity_id = 'dev-dup-1' AND metric_key = 'evt_4688_freq'"
        ).fetchone()
        assert row is not None
        assert row["sample_count"] == 1


def test_sensor_offline_queue_drain_accepts_202_and_drive_path_defined(tmp_path):
    qfile = tmp_path / "offline_queue.json"
    qfile.write_text('[{"event_id": 4688, "record_id": 1}]', encoding="utf-8")

    mock_session = MagicMock()
    mock_resp = MagicMock()
    mock_resp.status_code = 202
    mock_session.post.return_value = mock_resp

    drained = windows_sensor.drain_offline_queue(
        "http://127.0.0.1:8080",
        "DEV-1",
        "tok-1",
        session=mock_session,
        queue_file=qfile,
    )
    assert drained == 1
    assert not qfile.exists()

    # Verify drive_path is assigned inside windows_sensor.run()
    src = Path(windows_sensor.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)
    run_fn = next(
        n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "run"
    )
    assigned_names = {
        t.id
        for node in ast.walk(run_fn)
        if isinstance(node, ast.Assign)
        for t in node.targets
        if isinstance(t, ast.Name)
    }
    assert "drive_path" in assigned_names
