"""GridPulse OT — Entry Point, Database Seeder, Self-Test Suite & Server Launcher.

Zero-dependency Python 3 standard library implementation.
Usage:
  python3 run.py                 # Seed (if empty) and serve on http://127.0.0.1:8103
  python3 run.py --reseed        # Rebuild gridpulse_ot.db with fresh baseline + incidents
  python3 run.py --self-test     # Run protocol, invariant, DB, and HTTP API verification
"""

from __future__ import annotations

import argparse
import json
import math
import random
import tempfile
import threading
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from ot_analyzer import (
    FC_READ_HOLDING_REGISTERS,
    FC_READ_INPUT_REGISTERS,
    FC_WRITE_MULTIPLE_REGISTERS,
    FC_WRITE_SINGLE_REGISTER,
    REG_FLOW,
    REG_PRESSURE,
    REG_PUMP_HZ,
    REG_SETPOINT,
    REG_VALVE,
    build_modbus_tcp_frame,
    decode_register_value,
    encode_register_value,
    expected_flow_m3h,
    parse_modbus_tcp_frame,
)
from server import DEFAULT_DB_PATH, OTStateStore, create_server, get_connection


def seed_database(store: OTStateStore, force_reseed: bool = False) -> int:
    """Populate SQLite with diurnal industrial control telemetry and embedded OT incidents.

    If the telemetry table already has rows and `force_reseed` is False, leaves existing data intact.
    Returns the number of seeded telemetry samples.
    """
    with store.lock:
        conn = get_connection(store.db_path)
        try:
            existing = conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0]
            if existing > 0 and not force_reseed:
                return 0

            if force_reseed:
                conn.execute("DELETE FROM alerts")
                conn.execute("DELETE FROM telemetry")
                conn.commit()

            rng = random.Random(2026)
            total_steps = 120
            start_dt = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=total_steps * 2)

            for i in range(total_steps):
                ts = (start_dt + timedelta(minutes=i * 2)).isoformat().replace("+00:00", "Z")
                phase = (2.0 * math.pi * i) / 72.0  # smooth diurnal demand wave

                # Nominal industrial control loop values
                setpoint = round(5.05 + 0.55 * math.sin(phase), 2)
                valve = round(62.0 + 14.0 * math.sin(phase - 0.15) + rng.uniform(-1.0, 1.0), 2)
                pump_hz = round(43.5 + 4.8 * math.sin(phase) + rng.uniform(-0.3, 0.3), 2)
                pressure = round(setpoint + rng.uniform(-0.09, 0.09), 2)
                flow = round(expected_flow_m3h(valve, pump_hz, pressure) + rng.uniform(-2.8, 2.8), 2)

                unit_id = 1
                src_ip = "10.20.4.10"
                fc = FC_READ_HOLDING_REGISTERS if i % 2 == 0 else FC_READ_INPUT_REGISTERS
                reg_addr = REG_PRESSURE
                is_resp = True
                maint_mode = 0
                scenario = "diurnal_baseline"

                values = [
                    encode_register_value(REG_PRESSURE, pressure),
                    encode_register_value(REG_FLOW, flow),
                    encode_register_value(REG_VALVE, valve),
                    encode_register_value(REG_SETPOINT, setpoint),
                    encode_register_value(REG_PUMP_HZ, pump_hz),
                ]
                frame = build_modbus_tcp_frame(
                    transaction_id=100 + i,
                    unit_id=unit_id,
                    function_code=fc,
                    register_addr=reg_addr,
                    values=values,
                    is_response=True,
                )

                # Incident 1: Unsafe Setpoint Jump via FC 0x06 from unauthorized host (step 42)
                if i == 42:
                    setpoint = 9.35
                    pressure = 8.92
                    pump_hz = 56.5
                    flow = round(expected_flow_m3h(valve, pump_hz, pressure) * 0.92, 2)
                    src_ip = "192.168.99.44"
                    is_resp = False
                    scenario = "unsafe_setpoint"
                    frame = build_modbus_tcp_frame(
                        transaction_id=100 + i,
                        unit_id=unit_id,
                        function_code=FC_WRITE_SINGLE_REGISTER,
                        register_addr=REG_SETPOINT,
                        values=[encode_register_value(REG_SETPOINT, setpoint)],
                        is_response=False,
                    )

                # Incident 2: Unauthorized Write Burst via FC 0x10 (steps 68..71)
                elif 68 <= i <= 71:
                    offset = i - 67
                    src_ip = "172.16.88.203"
                    is_resp = False
                    scenario = "write_burst"
                    valve = round(max(22.0, 64.0 - offset * 9.5), 2)
                    setpoint = round(5.60 + offset * 0.65, 2)
                    pump_hz = round(47.0 + offset * 2.2, 2)
                    pressure = round(setpoint - 0.15, 2)
                    flow = round(expected_flow_m3h(valve, pump_hz, pressure), 2)
                    frame = build_modbus_tcp_frame(
                        transaction_id=100 + i,
                        unit_id=unit_id,
                        function_code=FC_WRITE_MULTIPLE_REGISTERS,
                        register_addr=REG_VALVE,
                        values=[
                            encode_register_value(REG_VALVE, valve),
                            encode_register_value(REG_SETPOINT, setpoint),
                        ],
                        is_response=False,
                    )

                # Incident 3: Physical-Invariant Violation / Deadhead + Spoofed Flow (step 92)
                elif i == 92:
                    valve = 14.5
                    pump_hz = 54.0
                    pressure = 8.10
                    flow = 192.0  # Impossible flow through 14.5% valve at 8.10 bar
                    scenario = "invariant_violation"
                    frame = build_modbus_tcp_frame(
                        transaction_id=100 + i,
                        unit_id=unit_id,
                        function_code=FC_READ_INPUT_REGISTERS,
                        register_addr=REG_PRESSURE,
                        values=[
                            encode_register_value(REG_PRESSURE, pressure),
                            encode_register_value(REG_FLOW, flow),
                            encode_register_value(REG_VALVE, valve),
                            encode_register_value(REG_SETPOINT, setpoint),
                            encode_register_value(REG_PUMP_HZ, pump_hz),
                        ],
                        is_response=True,
                    )

                # Incident 4: Gradual Pressure Sensor Drift (steps 106..109)
                elif 106 <= i <= 109:
                    drift = (i - 105) * 0.45
                    pressure = round(setpoint + 0.85 + drift, 2)
                    flow = round(expected_flow_m3h(valve, pump_hz, setpoint) - (18.0 + drift * 12.0), 2)
                    scenario = "sensor_drift"
                    frame = build_modbus_tcp_frame(
                        transaction_id=100 + i,
                        unit_id=unit_id,
                        function_code=FC_READ_HOLDING_REGISTERS,
                        register_addr=REG_PRESSURE,
                        values=[
                            encode_register_value(REG_PRESSURE, pressure),
                            encode_register_value(REG_FLOW, flow),
                            encode_register_value(REG_VALVE, valve),
                            encode_register_value(REG_SETPOINT, setpoint),
                            encode_register_value(REG_PUMP_HZ, pump_hz),
                        ],
                        is_response=True,
                    )

                store.record_event(
                    conn=conn,
                    timestamp=ts,
                    unit_id=unit_id,
                    src_ip=src_ip,
                    frame_bytes=frame,
                    is_response=is_resp,
                    pressure_bar=pressure,
                    flow_m3h=flow,
                    valve_pct=valve,
                    setpoint_bar=setpoint,
                    pump_hz=pump_hz,
                    maint_mode=maint_mode,
                    scenario=scenario,
                )

            conn.commit()
            return total_steps
        finally:
            conn.close()


def run_self_test() -> None:
    """Execute zero-dependency verification of Modbus codec, anomaly engine, DB seeding, and HTTP API."""
    print("[1/4] Testing Modbus-TCP pure-struct ADU/PDU codec...")
    raw_sp = encode_register_value(REG_SETPOINT, 6.45)
    assert decode_register_value(REG_SETPOINT, raw_sp) == 6.45
    write_frame = build_modbus_tcp_frame(
        transaction_id=0x1A2B,
        unit_id=1,
        function_code=FC_WRITE_SINGLE_REGISTER,
        register_addr=REG_SETPOINT,
        values=[raw_sp],
    )
    decoded_w = parse_modbus_tcp_frame(write_frame, is_response=False)
    assert decoded_w.valid is True
    assert decoded_w.transaction_id == 0x1A2B
    assert decoded_w.function_code == FC_WRITE_SINGLE_REGISTER
    assert decoded_w.register_addr == REG_SETPOINT
    assert decoded_w.values == [raw_sp]
    assert decoded_w.is_write is True

    # Malformed MBAP length check
    bad_frame = b"\x00\x01\x00\x00\x00\x20\x01\x03\x00\x00\x00\x01"
    decoded_bad = parse_modbus_tcp_frame(bad_frame)
    assert decoded_bad.valid is False and "MBAP length mismatch" in (decoded_bad.error or "")

    print("[2/4] Testing physical-invariant model & SQLite seeding...")
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_db = Path(tmpdir) / "test_gridpulse.db"
        store = OTStateStore(tmp_db)
        inserted = seed_database(store, force_reseed=True)
        assert inserted == 120, f"Expected 120 seeded rows, got {inserted}"

        health = store.get_health()
        assert health["telemetry_count"] == 120
        assert health["alerts_total"] >= 4, "Expected seeded incident alerts"

        print("[3/4] Testing HTTP REST endpoints via ephemeral ThreadingHTTPServer...")
        srv = create_server(host="127.0.0.1", port=0, db_path=tmp_db)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            base_url = f"http://127.0.0.1:{port}"

            with urllib.request.urlopen(f"{base_url}/api/health", timeout=5) as resp:
                assert resp.status == 200
                h_json = json.loads(resp.read().decode("utf-8"))
                assert h_json["status"] == "ok"

            with urllib.request.urlopen(f"{base_url}/api/telemetry?limit=50", timeout=5) as resp:
                assert resp.status == 200
                t_json = json.loads(resp.read().decode("utf-8"))
                assert t_json["count"] == 50

            req = urllib.request.Request(
                f"{base_url}/api/telemetry/simulate",
                data=json.dumps({"scenario": "unsafe_setpoint", "setpoint_bar": 9.6}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                assert resp.status == 201
                s_json = json.loads(resp.read().decode("utf-8"))
                assert s_json["latest_event"]["status"] == "CRITICAL"
                assert len(s_json["latest_event"]["alerts_generated"]) >= 1

            with urllib.request.urlopen(f"{base_url}/api/alerts?limit=20", timeout=5) as resp:
                assert resp.status == 200
                a_json = json.loads(resp.read().decode("utf-8"))
                assert a_json["count"] > 0

            with urllib.request.urlopen(f"{base_url}/api/analytics/invariants", timeout=5) as resp:
                assert resp.status == 200
                inv_json = json.loads(resp.read().decode("utf-8"))
                assert "posture_score" in inv_json and len(inv_json["residuals"]) > 0

            with urllib.request.urlopen(f"{base_url}/", timeout=5) as resp:
                assert resp.status == 200
                html_text = resp.read().decode("utf-8")
                assert "GridPulse OT" in html_text
        finally:
            srv.shutdown()
            srv.server_close()

    print("[4/4] All GridPulse OT self-tests PASSED.")


def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="GridPulse OT — SCADA & Modbus-TCP Anomaly Workbench")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8103, help="Bind port (default: 8103)")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="SQLite database path")
    parser.add_argument("--reseed", action="store_true", help="Clear and reseed baseline + incident telemetry")
    parser.add_argument("--self-test", action="store_true", help="Run built-in verification suite and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        run_self_test()
        return

    db_path = Path(args.db)
    store = OTStateStore(db_path=db_path)
    seeded = seed_database(store, force_reseed=args.reseed)
    if seeded:
        print(f"[GridPulse OT] Seeded {seeded} telemetry records into {db_path.name}")
    else:
        print(f"[GridPulse OT] Loaded existing database {db_path.name}")

    srv = create_server(host=args.host, port=args.port, db_path=db_path)
    print(f"[GridPulse OT] Control Workbench live at http://{args.host}:{args.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[GridPulse OT] Shutting down cleanly...")
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    main()
