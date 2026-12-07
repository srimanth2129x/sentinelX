"""
End-to-end connectivity, authentication, event collection, and offline recovery tests
for the SentinelTwin Python backend and Windows sensor.
"""
import json
import threading
from pathlib import Path

import pytest
from werkzeug.serving import make_server

from backend.app import create_app
from backend.config import Config
from backend.database.db import get_conn, init_db
from sensor import windows_sensor


class _ServerHandle:
    def __init__(self, app, host="127.0.0.1", port=0):
        self.srv = make_server(host, port, app, threaded=True)
        self.port = self.srv.server_port
        self.url = f"http://{host}:{self.port}"
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=3)


def test_backend_host_binding_config(monkeypatch):
    monkeypatch.delenv("HOST", raising=False)
    monkeypatch.delenv("SENTINEL_BIND_HOST", raising=False)
    cfg = Config()
    assert cfg.HOST == "127.0.0.1"

    monkeypatch.setenv("SENTINEL_BIND_HOST", "0.0.0.0")
    cfg.reload()
    assert cfg.HOST == "0.0.0.0"

    monkeypatch.setenv("HOST", "127.0.0.1")
    cfg.reload()
    assert cfg.HOST == "127.0.0.1"


def test_packaged_sensor_config_points_to_localhost():
    cfg_path = Path(__file__).resolve().parents[2] / "release" / "SentinelTwin-Sensor" / "sentinel_sensor.json"
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert data["server"] == "http://127.0.0.1:5000"
    assert data["interval"] == 5


def test_sensor_registration_auth_and_states(tmp_path):
    db_path = str(tmp_path / "conn_auth.db")
    init_db(db_path)
    app = create_app(db_path=db_path)
    srv = _ServerHandle(app)
    dev_file = tmp_path / "sensor_device.json"

    try:
        assert windows_sensor.probe_transport(srv.url) is True

        # 1. Initial local registration -> AUTHORIZED + token persisted
        dev_id = "ST-DEVICE-TEST0001"
        status, tok = windows_sensor.register_with_server(srv.url, dev_id, device_file=dev_file)
        assert status == "AUTHORIZED"
        assert tok and tok.startswith("st-tok-")
        saved = json.loads(dev_file.read_text(encoding="utf-8"))
        assert saved["device_id"] == dev_id
        assert saved["token"] == tok

        # 2. Restart / re-registration with persisted token + X-Device-Id -> AUTHORIZED
        status2, tok2 = windows_sensor.register_with_server(
            srv.url, dev_id, device_file=dev_file, token=tok
        )
        assert status2 == "AUTHORIZED"
        assert tok2 == tok

        # 3. Wrong token -> AUTHENTICATION_FAILED (401)
        bad_status, _ = windows_sensor.register_with_server(
            srv.url, dev_id, device_file=dev_file, token="wrong-token"
        )
        assert bad_status == windows_sensor.ConnectivityState.AUTHENTICATION_FAILED

        # 4. Revoked device -> REVOKED (403)
        with get_conn(db_path) as conn:
            conn.execute("UPDATE devices SET auth_status = 'REVOKED' WHERE id = ?", (dev_id,))
        rev_status, _ = windows_sensor.register_with_server(
            srv.url, dev_id, device_file=dev_file, token=tok
        )
        assert rev_status == windows_sensor.ConnectivityState.REVOKED

        # 5. Pending device -> PENDING
        with get_conn(db_path) as conn:
            conn.execute("UPDATE devices SET auth_status = 'PENDING' WHERE id = ?", (dev_id,))
        pend_status, _ = windows_sensor.register_with_server(
            srv.url, dev_id, device_file=dev_file, token=tok
        )
        assert pend_status == "PENDING"
    finally:
        srv.stop()


def test_offline_queue_stop_start_recovery_and_dedup(tmp_path):
    db_path = str(tmp_path / "recovery.db")
    init_db(db_path)
    app = create_app(db_path=db_path)
    srv1 = _ServerHandle(app)
    port = srv1.port
    url = srv1.url
    dev_file = tmp_path / "sensor_device.json"
    qfile = tmp_path / "sensor_offline_queue.json"

    dev_id = "ST-DEVICE-RECOV01"
    status, tok = windows_sensor.register_with_server(url, dev_id, device_file=dev_file)
    assert status == "AUTHORIZED"
    assert tok

    # 1. Stop backend
    srv1.stop()
    assert windows_sensor.probe_transport(url, timeout=0.5) is False

    # 2. Buffer controlled events offline while backend is down
    ev1 = {
        "event_id": 4688,
        "record_id": 88001,
        "channel": "Security",
        "device_id": dev_id,
        "computer": "TEST-HOST",
        "process_name": "whoami.exe",
        "command_line": "whoami",
        "timestamp": "2026-12-04T14:30:00Z",
    }
    ev2 = {
        "event_id": 4624,
        "record_id": 88002,
        "channel": "Security",
        "device_id": dev_id,
        "computer": "TEST-HOST",
        "username": "tester",
        "timestamp": "2026-12-04T14:30:05Z",
    }
    windows_sensor.enqueue_offline([ev1, ev2], queue_file=qfile)
    assert qfile.exists()
    assert len(json.loads(qfile.read_text(encoding="utf-8"))) == 2

    # 3. Restart backend on same port
    app2 = create_app(db_path=db_path)
    srv2 = _ServerHandle(app2, port=port)
    try:
        assert windows_sensor.probe_transport(url) is True

        # 4. Drain offline queue -> uploaded, acked, queue file removed
        drained = windows_sensor.drain_offline_queue(url, dev_id, tok, queue_file=qfile)
        assert drained == 2
        assert not qfile.exists()

        # 5. Verify DB persistence
        with get_conn(db_path) as conn:
            rows = conn.execute(
                "SELECT record_id, event_id FROM events WHERE device_id = ? ORDER BY record_id",
                (dev_id,),
            ).fetchall()
            assert [(r["record_id"], r["event_id"]) for r in rows] == [(88001, 4688), (88002, 4624)]

        # 6. Duplicate delivery -> 409 duplicate, no extra row
        dup_status = windows_sensor.send_event(url, ev1, token=tok)
        assert dup_status == "duplicate"
        with get_conn(db_path) as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM events WHERE device_id = ?", (dev_id,)).fetchone()[0]
            assert cnt == 2
    finally:
        srv2.stop()


def test_windows_event_channel_read_and_backoff():
    # Controlled read of Windows Security and Sysmon channels (must not crash even if Sysmon absent)
    sec_events, sec_newest = windows_sensor.read_channel_events(
        "Security", last_checkpoint=None, device_id="ST-TEST-WIN", max_events=25
    )
    assert isinstance(sec_events, list)
    assert isinstance(sec_newest, int)

    sys_events, sys_newest = windows_sensor.read_channel_events(
        "Microsoft-Windows-Sysmon/Operational",
        last_checkpoint=None,
        device_id="ST-TEST-WIN",
        max_events=25,
    )
    assert isinstance(sys_events, list)
    assert isinstance(sys_newest, int)

    assert windows_sensor.compute_backoff_delay(5, 0) == 5.0
    assert windows_sensor.compute_backoff_delay(5, 1) == 10.0
    assert windows_sensor.compute_backoff_delay(5, 10) == 60.0
