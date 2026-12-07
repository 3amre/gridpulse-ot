"""GridPulse OT — Zero-Dependency HTTP Server & SCADA REST API.

Uses only Python 3 standard library (`http.server`, `sqlite3`, `json`, `urllib`, `threading`, `time`, `random`).
Serves the static SCADA web workbench from `./web` and exposes:
  - GET  /api/health
  - GET  /api/telemetry
  - POST /api/telemetry/simulate
  - GET  /api/alerts
  - POST /api/alerts/ack
  - GET  /api/analytics/invariants
"""

from __future__ import annotations

import json
import mimetypes
import os
import random
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from ot_analyzer import (
    AUTHORIZED_HMI_IPS,
    FC_READ_HOLDING_REGISTERS,
    FC_READ_INPUT_REGISTERS,
    FC_WRITE_MULTIPLE_REGISTERS,
    FC_WRITE_SINGLE_REGISTER,
    FUNCTION_CODES,
    REG_FLOW,
    REG_MAINT_MODE,
    REG_PRESSURE,
    REG_PUMP_HZ,
    REG_SETPOINT,
    REG_VALVE,
    REGISTER_CATALOG,
    WRITE_FUNCTION_CODES,
    build_modbus_tcp_frame,
    encode_register_value,
    expected_flow_m3h,
    inspect_telemetry_event,
    parse_modbus_tcp_frame,
    utc_now_iso,
)

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
DEFAULT_DB_PATH = BASE_DIR / "gridpulse_ot.db"


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS telemetry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    unit_id INTEGER NOT NULL,
    src_ip TEXT NOT NULL,
    function_code INTEGER NOT NULL,
    function_name TEXT NOT NULL,
    register_addr INTEGER,
    pressure_bar REAL NOT NULL,
    flow_m3h REAL NOT NULL,
    valve_pct REAL NOT NULL,
    setpoint_bar REAL NOT NULL,
    pump_hz REAL NOT NULL,
    maint_mode INTEGER NOT NULL DEFAULT 0,
    expected_flow_m3h REAL NOT NULL,
    invariant_residual REAL NOT NULL,
    z_pressure REAL NOT NULL,
    z_flow REAL NOT NULL,
    anomaly_score REAL NOT NULL,
    status TEXT NOT NULL,
    raw_frame_hex TEXT NOT NULL,
    scenario TEXT NOT NULL DEFAULT 'baseline'
);

CREATE INDEX IF NOT EXISTS idx_telemetry_ts ON telemetry(id DESC);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    telemetry_id INTEGER,
    timestamp TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    unit_id INTEGER NOT NULL,
    src_ip TEXT NOT NULL,
    function_code INTEGER NOT NULL,
    register_addr INTEGER,
    raw_frame_hex TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (telemetry_id) REFERENCES telemetry(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(severity, id DESC);
"""


def get_connection(db_path: Path) -> sqlite3.Connection:
    """Open a thread-safe SQLite connection with Row factory enabled."""
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_schema(db_path: Path) -> None:
    """Create database tables and indexes if they do not exist."""
    conn = get_connection(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        conn.commit()
    finally:
        conn.close()


class OTStateStore:
    """Thread-safe SQLite datastore and live simulation controller."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.lock = threading.Lock()
        self.started_at = time.time()
        self._tx_counter = 1000
        self._rng = random.Random(42)
        init_schema(self.db_path)

    def _next_tx_id(self) -> int:
        self._tx_counter = (self._tx_counter + 1) % 65535
        return self._tx_counter or 1

    def _fetch_history(self, conn: sqlite3.Connection, limit: int = 40) -> List[Dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT * FROM telemetry
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def record_event(
        self,
        *,
        conn: sqlite3.Connection,
        timestamp: str,
        unit_id: int,
        src_ip: str,
        frame_bytes: bytes,
        is_response: bool,
        pressure_bar: float,
        flow_m3h: float,
        valve_pct: float,
        setpoint_bar: float,
        pump_hz: float,
        maint_mode: int,
        scenario: str = "live",
    ) -> Dict[str, Any]:
        """Analyze one Modbus-TCP frame + process state and persist telemetry & alerts."""
        history = self._fetch_history(conn, limit=40)
        inspection = inspect_telemetry_event(
            timestamp=timestamp,
            unit_id=unit_id,
            src_ip=src_ip,
            frame_bytes=frame_bytes,
            is_response=is_response,
            pressure_bar=pressure_bar,
            flow_m3h=flow_m3h,
            valve_pct=valve_pct,
            setpoint_bar=setpoint_bar,
            pump_hz=pump_hz,
            maint_mode=maint_mode,
            history=history,
        )
        decoded = inspection["decoded_frame"]

        cur = conn.execute(
            """
            INSERT INTO telemetry (
                timestamp, unit_id, src_ip, function_code, function_name, register_addr,
                pressure_bar, flow_m3h, valve_pct, setpoint_bar, pump_hz, maint_mode,
                expected_flow_m3h, invariant_residual, z_pressure, z_flow,
                anomaly_score, status, raw_frame_hex, scenario
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                unit_id,
                src_ip,
                decoded["function_code"],
                decoded["function_name"],
                decoded["register_addr"],
                round(pressure_bar, 2),
                round(flow_m3h, 2),
                round(valve_pct, 2),
                round(setpoint_bar, 2),
                round(pump_hz, 2),
                int(maint_mode),
                inspection["invariant_expected_flow"],
                inspection["invariant_residual"],
                inspection["z_pressure"],
                inspection["z_flow"],
                inspection["anomaly_score"],
                inspection["status"],
                decoded["raw_hex"],
                scenario,
            ),
        )
        telemetry_id = cur.lastrowid

        inserted_alerts: List[Dict[str, Any]] = []
        for finding in inspection["findings"]:
            a_cur = conn.execute(
                """
                INSERT INTO alerts (
                    telemetry_id, timestamp, severity, category, title, detail,
                    unit_id, src_ip, function_code, register_addr, raw_frame_hex, acknowledged
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    telemetry_id,
                    timestamp,
                    finding["severity"],
                    finding["category"],
                    finding["title"],
                    finding["detail"],
                    unit_id,
                    src_ip,
                    decoded["function_code"],
                    decoded["register_addr"],
                    decoded["raw_hex"],
                ),
            )
            inserted_alerts.append(
                {
                    "id": a_cur.lastrowid,
                    "telemetry_id": telemetry_id,
                    "timestamp": timestamp,
                    **finding,
                }
            )

        return {
            "telemetry_id": telemetry_id,
            "timestamp": timestamp,
            "unit_id": unit_id,
            "src_ip": src_ip,
            "pressure_bar": round(pressure_bar, 2),
            "flow_m3h": round(flow_m3h, 2),
            "valve_pct": round(valve_pct, 2),
            "setpoint_bar": round(setpoint_bar, 2),
            "pump_hz": round(pump_hz, 2),
            "maint_mode": int(maint_mode),
            "scenario": scenario,
            **inspection,
            "alerts_generated": inserted_alerts,
        }

    def get_health(self) -> Dict[str, Any]:
        """Return service health, DB counts, and uptime summary."""
        with self.lock:
            conn = get_connection(self.db_path)
            try:
                t_count = conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0]
                a_total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
                a_unack = conn.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0").fetchone()[0]
                a_crit = conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0 AND severity = 'CRITICAL'"
                ).fetchone()[0]
                latest = conn.execute("SELECT timestamp, status, anomaly_score FROM telemetry ORDER BY id DESC LIMIT 1").fetchone()
            finally:
                conn.close()

        return {
            "status": "ok",
            "service": "GridPulse OT",
            "version": "1.0.0",
            "uptime_sec": round(time.time() - self.started_at, 1),
            "db_path": self.db_path.name,
            "telemetry_count": t_count,
            "alerts_total": a_total,
            "alerts_unacknowledged": a_unack,
            "critical_unacknowledged": a_crit,
            "latest_sample": dict(latest) if latest else None,
            "authorized_hmis": sorted(AUTHORIZED_HMI_IPS),
            "register_count": len(REGISTER_CATALOG),
        }

    def get_telemetry(self, limit: int = 120, unit_id: Optional[int] = None) -> Dict[str, Any]:
        """Return ordered telemetry series and current operational summary."""
        limit = max(1, min(500, limit))
        with self.lock:
            conn = get_connection(self.db_path)
            try:
                if unit_id is not None:
                    rows = conn.execute(
                        "SELECT * FROM telemetry WHERE unit_id = ? ORDER BY id DESC LIMIT ?",
                        (unit_id, limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM telemetry ORDER BY id DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
            finally:
                conn.close()

        series = [dict(r) for r in reversed(rows)]
        latest = series[-1] if series else None
        # Enrich latest decoded frame if present
        latest_decoded = None
        if latest and latest.get("raw_frame_hex"):
            try:
                raw_bytes = bytes.fromhex(latest["raw_frame_hex"])
                is_resp = latest["function_code"] in (FC_READ_HOLDING_REGISTERS, FC_READ_INPUT_REGISTERS)
                latest_decoded = parse_modbus_tcp_frame(raw_bytes, is_response=is_resp).to_dict()
            except ValueError:
                latest_decoded = None

        return {
            "count": len(series),
            "latest": latest,
            "latest_decoded_frame": latest_decoded,
            "register_catalog": {
                str(k): v for k, v in REGISTER_CATALOG.items()
            },
            "series": series,
        }

    def get_alerts(self, limit: int = 100, severity: Optional[str] = None) -> Dict[str, Any]:
        """Return recent OT security and physical-invariant alerts."""
        limit = max(1, min(300, limit))
        with self.lock:
            conn = get_connection(self.db_path)
            try:
                if severity and severity.upper() in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                    rows = conn.execute(
                        "SELECT * FROM alerts WHERE severity = ? ORDER BY id DESC LIMIT ?",
                        (severity.upper(), limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
                counts = {
                    r["severity"]: r["cnt"]
                    for r in conn.execute(
                        "SELECT severity, COUNT(*) AS cnt FROM alerts WHERE acknowledged = 0 GROUP BY severity"
                    ).fetchall()
                }
            finally:
                conn.close()

        return {
            "count": len(rows),
            "unacknowledged_by_severity": counts,
            "alerts": [dict(r) for r in rows],
        }

    def acknowledge_alerts(self, alert_id: Optional[int] = None) -> Dict[str, Any]:
        """Acknowledge one alert by ID or all unacknowledged alerts."""
        with self.lock:
            conn = get_connection(self.db_path)
            try:
                if alert_id is not None:
                    cur = conn.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
                else:
                    cur = conn.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0")
                conn.commit()
                updated = cur.rowcount
            finally:
                conn.close()
        return {"acknowledged_count": updated, "alert_id": alert_id}

    def get_analytics_invariants(self) -> Dict[str, Any]:
        """Compute physical-invariant metrics, FC distribution, and OT posture score."""
        with self.lock:
            conn = get_connection(self.db_path)
            try:
                rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM telemetry ORDER BY id DESC LIMIT 120"
                    ).fetchall()
                ]
                fc_rows = conn.execute(
                    "SELECT function_code, function_name, COUNT(*) AS cnt FROM telemetry GROUP BY function_code, function_name ORDER BY cnt DESC"
                ).fetchall()
                cat_rows = conn.execute(
                    "SELECT category, COUNT(*) AS cnt FROM alerts GROUP BY category ORDER BY cnt DESC"
                ).fetchall()
                unack_crit = conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0 AND severity = 'CRITICAL'"
                ).fetchone()[0]
                unack_high = conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0 AND severity = 'HIGH'"
                ).fetchone()[0]
            finally:
                conn.close()

        rows.reverse()
        if not rows:
            return {"count": 0, "posture_score": 100.0, "residuals": [], "function_codes": [], "alert_categories": []}

        abs_residuals = [abs(float(r["invariant_residual"])) for r in rows]
        mean_abs_res = round(sum(abs_residuals) / len(abs_residuals), 2)
        max_abs_res = round(max(abs_residuals), 2)
        normal_cnt = sum(1 for r in rows if r["status"] == "NORMAL")
        compliance_pct = round(100.0 * normal_cnt / len(rows), 1)
        unauthorized_writes = sum(
            1 for r in rows if int(r["function_code"]) in WRITE_FUNCTION_CODES and r["src_ip"] not in AUTHORIZED_HMI_IPS
        )

        # Posture score blends recent envelope compliance and unacknowledged critical/high findings
        recent_scores = [float(r["anomaly_score"]) for r in rows[-20:]]
        avg_recent_anomaly = sum(recent_scores) / len(recent_scores)
        posture_score = max(
            0.0,
            round(100.0 - avg_recent_anomaly * 0.55 - unack_crit * 5.0 - unack_high * 2.0, 1),
        )

        residuals = [
            {
                "id": r["id"],
                "timestamp": r["timestamp"],
                "flow_m3h": r["flow_m3h"],
                "expected_flow_m3h": r["expected_flow_m3h"],
                "invariant_residual": r["invariant_residual"],
                "z_pressure": r["z_pressure"],
                "z_flow": r["z_flow"],
                "anomaly_score": r["anomaly_score"],
                "status": r["status"],
            }
            for r in rows[-60:]
        ]

        return {
            "count": len(rows),
            "posture_score": posture_score,
            "envelope_compliance_pct": compliance_pct,
            "mean_abs_residual_m3h": mean_abs_res,
            "max_abs_residual_m3h": max_abs_res,
            "unauthorized_write_frames": unauthorized_writes,
            "function_codes": [dict(r) for r in fc_rows],
            "alert_categories": [dict(r) for r in cat_rows],
            "residuals": residuals,
        }

    def simulate(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Inject a simulated OT telemetry step, attack scenario, or custom Modbus frame."""
        scenario = str(payload.get("scenario", "normal_step")).strip().lower()
        unit_id = int(payload.get("unit_id", 1))
        events_out: List[Dict[str, Any]] = []

        with self.lock:
            conn = get_connection(self.db_path)
            try:
                hist = self._fetch_history(conn, limit=15)
                last = hist[-1] if hist else {
                    "pressure_bar": 5.10,
                    "flow_m3h": 148.0,
                    "valve_pct": 64.0,
                    "setpoint_bar": 5.10,
                    "pump_hz": 44.5,
                    "maint_mode": 0,
                }
                base_ts = datetime.now(timezone.utc).replace(microsecond=0)

                if scenario == "unsafe_setpoint":
                    sp = float(payload.get("setpoint_bar", 9.45))
                    pressure = min(9.85, max(float(last["pressure_bar"]) + 2.4, sp - 0.3))
                    valve = float(last["valve_pct"])
                    pump = min(59.0, float(last["pump_hz"]) + 9.0)
                    flow = expected_flow_m3h(valve, pump, pressure) * 0.88
                    frame = build_modbus_tcp_frame(
                        transaction_id=self._next_tx_id(),
                        unit_id=unit_id,
                        function_code=FC_WRITE_SINGLE_REGISTER,
                        register_addr=REG_SETPOINT,
                        values=[encode_register_value(REG_SETPOINT, sp)],
                    )
                    ev = self.record_event(
                        conn=conn,
                        timestamp=base_ts.isoformat().replace("+00:00", "Z"),
                        unit_id=unit_id,
                        src_ip=str(payload.get("src_ip", "192.168.99.44")),
                        frame_bytes=frame,
                        is_response=False,
                        pressure_bar=pressure,
                        flow_m3h=flow,
                        valve_pct=valve,
                        setpoint_bar=sp,
                        pump_hz=pump,
                        maint_mode=0,
                        scenario="unsafe_setpoint",
                    )
                    events_out.append(ev)

                elif scenario == "write_burst":
                    rogue_ip = str(payload.get("src_ip", "172.16.88.203"))
                    burst_steps = 4
                    for i in range(burst_steps):
                        ts = (base_ts + timedelta(seconds=i * 2)).isoformat().replace("+00:00", "Z")
                        sp = round(5.8 + i * 0.75, 2)
                        valve = max(20.0, float(last["valve_pct"]) - i * 8.0)
                        pump = min(57.0, float(last["pump_hz"]) + i * 2.5)
                        pressure = round(float(last["pressure_bar"]) + i * 0.65, 2)
                        flow = expected_flow_m3h(valve, pump, pressure)
                        frame = build_modbus_tcp_frame(
                            transaction_id=self._next_tx_id(),
                            unit_id=unit_id,
                            function_code=FC_WRITE_MULTIPLE_REGISTERS,
                            register_addr=REG_VALVE,
                            values=[
                                encode_register_value(REG_VALVE, valve),
                                encode_register_value(REG_SETPOINT, sp),
                            ],
                        )
                        ev = self.record_event(
                            conn=conn,
                            timestamp=ts,
                            unit_id=unit_id,
                            src_ip=rogue_ip,
                            frame_bytes=frame,
                            is_response=False,
                            pressure_bar=pressure,
                            flow_m3h=flow,
                            valve_pct=valve,
                            setpoint_bar=sp,
                            pump_hz=pump,
                            maint_mode=0,
                            scenario="write_burst",
                        )
                        events_out.append(ev)

                elif scenario == "invariant_violation":
                    # Valve pinched nearly shut + pump at 54 Hz -> surge pressure, yet spoofed/collapsed flow mismatch
                    valve = 14.0
                    pump = 54.0
                    pressure = 8.15
                    setpoint = float(last["setpoint_bar"])
                    # Spoofed sensor reports high flow (or ruptured bypass) contradicting pinched valve
                    flow = 195.0
                    frame = build_modbus_tcp_frame(
                        transaction_id=self._next_tx_id(),
                        unit_id=unit_id,
                        function_code=FC_READ_INPUT_REGISTERS,
                        register_addr=REG_PRESSURE,
                        values=[
                            encode_register_value(REG_PRESSURE, pressure),
                            encode_register_value(REG_FLOW, flow),
                            encode_register_value(REG_VALVE, valve),
                            encode_register_value(REG_SETPOINT, setpoint),
                            encode_register_value(REG_PUMP_HZ, pump),
                        ],
                        is_response=True,
                    )
                    ev = self.record_event(
                        conn=conn,
                        timestamp=base_ts.isoformat().replace("+00:00", "Z"),
                        unit_id=unit_id,
                        src_ip="10.20.4.10",
                        frame_bytes=frame,
                        is_response=True,
                        pressure_bar=pressure,
                        flow_m3h=flow,
                        valve_pct=valve,
                        setpoint_bar=setpoint,
                        pump_hz=pump,
                        maint_mode=0,
                        scenario="invariant_violation",
                    )
                    events_out.append(ev)

                elif scenario == "sensor_drift":
                    # Inject 3 progressive drift steps that stay near bounds initially while tripping Z-score
                    for i in range(3):
                        ts = (base_ts + timedelta(seconds=i * 5)).isoformat().replace("+00:00", "Z")
                        valve = float(last["valve_pct"])
                        pump = float(last["pump_hz"])
                        setpoint = float(last["setpoint_bar"])
                        pressure = round(setpoint + 0.95 + i * 0.42, 2)
                        flow = round(expected_flow_m3h(valve, pump, setpoint) - (22.0 + i * 10.0), 2)
                        frame = build_modbus_tcp_frame(
                            transaction_id=self._next_tx_id(),
                            unit_id=unit_id,
                            function_code=FC_READ_HOLDING_REGISTERS,
                            register_addr=REG_PRESSURE,
                            values=[
                                encode_register_value(REG_PRESSURE, pressure),
                                encode_register_value(REG_FLOW, flow),
                                encode_register_value(REG_VALVE, valve),
                                encode_register_value(REG_SETPOINT, setpoint),
                                encode_register_value(REG_PUMP_HZ, pump),
                            ],
                            is_response=True,
                        )
                        ev = self.record_event(
                            conn=conn,
                            timestamp=ts,
                            unit_id=unit_id,
                            src_ip="10.20.4.10",
                            frame_bytes=frame,
                            is_response=True,
                            pressure_bar=pressure,
                            flow_m3h=flow,
                            valve_pct=valve,
                            setpoint_bar=setpoint,
                            pump_hz=pump,
                            maint_mode=0,
                            scenario="sensor_drift",
                        )
                        events_out.append(ev)

                elif scenario == "malformed_frame":
                    # Corrupt MBAP length to test protocol parser resilience
                    bad_frame = b"\x04\xd2\x00\x00\x00\x19\x01\x03\x00\x00\x00\x05"
                    ev = self.record_event(
                        conn=conn,
                        timestamp=base_ts.isoformat().replace("+00:00", "Z"),
                        unit_id=unit_id,
                        src_ip=str(payload.get("src_ip", "192.168.55.77")),
                        frame_bytes=bad_frame,
                        is_response=False,
                        pressure_bar=float(last["pressure_bar"]),
                        flow_m3h=float(last["flow_m3h"]),
                        valve_pct=float(last["valve_pct"]),
                        setpoint_bar=float(last["setpoint_bar"]),
                        pump_hz=float(last["pump_hz"]),
                        maint_mode=0,
                        scenario="malformed_frame",
                    )
                    events_out.append(ev)

                else:
                    # Normal control-loop cycle step gently relaxing back toward nominal setpoint
                    setpoint = 5.10 + self._rng.uniform(-0.12, 0.12)
                    pressure = setpoint + self._rng.uniform(-0.08, 0.08)
                    valve = 64.0 + self._rng.uniform(-2.0, 2.0)
                    pump = 44.5 + self._rng.uniform(-0.8, 0.8)
                    flow = expected_flow_m3h(valve, pump, pressure) + self._rng.uniform(-2.5, 2.5)
                    frame = build_modbus_tcp_frame(
                        transaction_id=self._next_tx_id(),
                        unit_id=unit_id,
                        function_code=FC_READ_HOLDING_REGISTERS,
                        register_addr=REG_PRESSURE,
                        values=[
                            encode_register_value(REG_PRESSURE, pressure),
                            encode_register_value(REG_FLOW, flow),
                            encode_register_value(REG_VALVE, valve),
                            encode_register_value(REG_SETPOINT, setpoint),
                            encode_register_value(REG_PUMP_HZ, pump),
                        ],
                        is_response=True,
                    )
                    ev = self.record_event(
                        conn=conn,
                        timestamp=base_ts.isoformat().replace("+00:00", "Z"),
                        unit_id=unit_id,
                        src_ip="10.20.4.10",
                        frame_bytes=frame,
                        is_response=True,
                        pressure_bar=pressure,
                        flow_m3h=flow,
                        valve_pct=valve,
                        setpoint_bar=setpoint,
                        pump_hz=pump,
                        maint_mode=0,
                        scenario="normal_step",
                    )
                    events_out.append(ev)

                conn.commit()
            finally:
                conn.close()

        return {
            "scenario": scenario,
            "events_recorded": len(events_out),
            "latest_event": events_out[-1] if events_out else None,
            "events": events_out,
        }


# ---------------------------------------------------------------------------
# HTTP Request Handler
# ---------------------------------------------------------------------------

def make_handler(store: OTStateStore, web_dir: Path = WEB_DIR) -> type[BaseHTTPRequestHandler]:
    """Bind an OTStateStore and static directory to a BaseHTTPRequestHandler subclass."""

    class GridPulseHandler(BaseHTTPRequestHandler):
        server_version = "GridPulseOT/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep console logs clean and structured
            pass

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_file(self, file_path: Path) -> None:
            if not file_path.is_file():
                self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
                return
            mime, _ = mimetypes.guess_type(str(file_path))
            if file_path.suffix == ".js":
                mime = "application/javascript; charset=utf-8"
            elif file_path.suffix == ".css":
                mime = "text/css; charset=utf-8"
            elif file_path.suffix == ".html":
                mime = "text/html; charset=utf-8"
            data = file_path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mime or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 65536))
            if not raw:
                return {}
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/api/health":
                self._send_json(store.get_health())
                return

            if path == "/api/telemetry":
                limit = int(qs.get("limit", ["120"])[0])
                unit_raw = qs.get("unit_id", [None])[0]
                unit_id = int(unit_raw) if unit_raw is not None else None
                self._send_json(store.get_telemetry(limit=limit, unit_id=unit_id))
                return

            if path == "/api/alerts":
                limit = int(qs.get("limit", ["100"])[0])
                severity = qs.get("severity", [None])[0]
                self._send_json(store.get_alerts(limit=limit, severity=severity))
                return

            if path == "/api/analytics/invariants":
                self._send_json(store.get_analytics_invariants())
                return

            # Static UI serving with traversal guard
            rel = "index.html" if path in ("", "/") else path.lstrip("/")
            candidate = (web_dir / rel).resolve()
            try:
                candidate.relative_to(web_dir.resolve())
            except ValueError:
                self._send_json({"error": "Forbidden"}, status=HTTPStatus.FORBIDDEN)
                return
            self._send_file(candidate)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                body = self._read_json_body()
            except (ValueError, UnicodeDecodeError) as exc:
                self._send_json({"error": f"Invalid JSON payload: {exc}"}, status=HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/telemetry/simulate":
                try:
                    result = store.simulate(body)
                except (ValueError, TypeError) as exc:
                    self._send_json({"error": f"Simulation parameter error: {exc}"}, status=HTTPStatus.BAD_REQUEST)
                    return
                self._send_json(result, status=HTTPStatus.CREATED)
                return

            if path == "/api/alerts/ack":
                alert_id = body.get("alert_id")
                result = store.acknowledge_alerts(int(alert_id) if alert_id is not None else None)
                self._send_json(result)
                return

            self._send_json({"error": "Endpoint not found"}, status=HTTPStatus.NOT_FOUND)

    return GridPulseHandler


def create_server(host: str = "127.0.0.1", port: int = 8103, db_path: Path = DEFAULT_DB_PATH) -> ThreadingHTTPServer:
    """Instantiate the GridPulse OT ThreadingHTTPServer bound to host:port."""
    store = OTStateStore(db_path=db_path)
    handler_cls = make_handler(store, WEB_DIR)
    server = ThreadingHTTPServer((host, port), handler_cls)
    server.daemon_threads = True
    return server


if __name__ == "__main__":
    srv = create_server()
    print("GridPulse OT server listening on http://127.0.0.1:8103")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
        srv.server_close()
