"""GridPulse OT — Modbus-TCP ADU/PDU Codec & Physical-Invariant Anomaly Analyzer.

Zero-dependency implementation using only the Python 3 standard library.
Handles:
  - Pure `struct`-based Modbus-TCP MBAP + PDU frame encoding and decoding
  - Process register scaling between raw 16-bit PLC words and engineering units
  - Protocol policy enforcement (unauthorized writes, write bursts, malformed ADUs)
  - Physical safety envelope bounds & rate-of-change (RoC) limits
  - Rolling Z-score residual drift & hydraulic physical-invariant cross-checks
"""

from __future__ import annotations

import math
import statistics
import struct
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# Modbus-TCP Constants & Register Map
# ---------------------------------------------------------------------------

MODBUS_PROTOCOL_ID = 0x0000
MBAP_STRUCT = struct.Struct(">HHHB")  # tx_id, proto_id, length, unit_id (7 bytes)

FC_READ_COILS = 0x01
FC_READ_DISCRETE_INPUTS = 0x02
FC_READ_HOLDING_REGISTERS = 0x03
FC_READ_INPUT_REGISTERS = 0x04
FC_WRITE_SINGLE_COIL = 0x05
FC_WRITE_SINGLE_REGISTER = 0x06
FC_WRITE_MULTIPLE_REGISTERS = 0x10

FUNCTION_CODES: Dict[int, str] = {
    0x01: "Read Coils",
    0x02: "Read Discrete Inputs",
    0x03: "Read Holding Registers",
    0x04: "Read Input Registers",
    0x05: "Write Single Coil",
    0x06: "Write Single Register",
    0x10: "Write Multiple Registers",
}

WRITE_FUNCTION_CODES = {FC_WRITE_SINGLE_COIL, FC_WRITE_SINGLE_REGISTER, FC_WRITE_MULTIPLE_REGISTERS}

EXCEPTION_CODES: Dict[int, str] = {
    0x01: "Illegal Function",
    0x02: "Illegal Data Address",
    0x03: "Illegal Data Value",
    0x04: "Slave Device Failure",
}

# Process Register Map (0-based Modbus PDU addresses corresponding to 40001..40006)
REG_PRESSURE = 0x0000      # 40001: Line pressure (bar * 100)
REG_FLOW = 0x0001          # 40002: Volumetric flow (m3/h * 10)
REG_VALVE = 0x0002         # 40003: Control valve opening (% * 100)
REG_SETPOINT = 0x0003      # 40004: Pressure setpoint (bar * 100)
REG_PUMP_HZ = 0x0004       # 40005: Pump VFD frequency (Hz * 100)
REG_MAINT_MODE = 0x0005    # 40006: Maintenance authorization (0=Locked, 1=Maint)

REGISTER_CATALOG: Dict[int, Dict[str, Any]] = {
    REG_PRESSURE: {
        "logical": 40001,
        "name": "Line Pressure",
        "unit": "bar",
        "scale": 100.0,
        "safe_min": 2.00,
        "safe_max": 8.50,
        "max_roc": 1.35,  # max bar change per step
    },
    REG_FLOW: {
        "logical": 40002,
        "name": "Volumetric Flow Rate",
        "unit": "m3/h",
        "scale": 10.0,
        "safe_min": 20.0,
        "safe_max": 260.0,
        "max_roc": 42.0,  # max m3/h change per step
    },
    REG_VALVE: {
        "logical": 40003,
        "name": "Control Valve Position",
        "unit": "%",
        "scale": 100.0,
        "safe_min": 10.0,
        "safe_max": 98.0,
        "max_roc": 25.0,  # max % change per step
    },
    REG_SETPOINT: {
        "logical": 40004,
        "name": "Pressure Setpoint",
        "unit": "bar",
        "scale": 100.0,
        "safe_min": 3.20,
        "safe_max": 6.80,
        "max_roc": 0.90,  # max setpoint jump per step
    },
    REG_PUMP_HZ: {
        "logical": 40005,
        "name": "Pump VFD Speed",
        "unit": "Hz",
        "scale": 100.0,
        "safe_min": 18.0,
        "safe_max": 58.0,
        "max_roc": 10.0,
    },
    REG_MAINT_MODE: {
        "logical": 40006,
        "name": "Maintenance Authorization",
        "unit": "flag",
        "scale": 1.0,
        "safe_min": 0.0,
        "safe_max": 1.0,
        "max_roc": 1.0,
    },
}

AUTHORIZED_HMI_IPS = {"10.20.4.10", "10.20.4.11"}


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class DecodedModbusFrame:
    """Structured representation of a decoded Modbus-TCP ADU/PDU frame."""

    valid: bool
    transaction_id: int
    protocol_id: int
    length_field: int
    unit_id: int
    function_code: int
    function_name: str
    is_write: bool
    is_exception: bool
    is_response: bool
    register_addr: Optional[int]
    quantity: Optional[int]
    values: List[int]
    exception_code: Optional[int]
    raw_hex: str
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Serialize frame fields for JSON API responses."""
        data = asdict(self)
        if self.register_addr is not None:
            reg_info = REGISTER_CATALOG.get(self.register_addr)
            data["logical_register"] = reg_info["logical"] if reg_info else 40001 + self.register_addr
            data["register_name"] = reg_info["name"] if reg_info else f"Register 0x{self.register_addr:04X}"
        else:
            data["logical_register"] = None
            data["register_name"] = None
        return data


@dataclass
class AnomalyFinding:
    """Individual rule or invariant violation produced during frame evaluation."""

    severity: str       # LOW | MEDIUM | HIGH | CRITICAL
    category: str       # UNSAFE_SETPOINT | UNAUTHORIZED_WRITE | WRITE_BURST | INVARIANT_VIOLATION | SENSOR_DRIFT | PROTOCOL_FAULT
    title: str
    detail: str
    score_delta: float


# ---------------------------------------------------------------------------
# Modbus-TCP Pure-Struct Codec
# ---------------------------------------------------------------------------

def encode_register_value(register_addr: int, engineering_value: float) -> int:
    """Convert an engineering unit float to an unsigned 16-bit Modbus register integer."""
    meta = REGISTER_CATALOG.get(register_addr)
    scale = meta["scale"] if meta else 1.0
    raw = int(round(engineering_value * scale))
    return max(0, min(65535, raw))


def decode_register_value(register_addr: int, raw_value: int) -> float:
    """Convert an unsigned 16-bit Modbus register integer into engineering units."""
    meta = REGISTER_CATALOG.get(register_addr)
    scale = meta["scale"] if meta else 1.0
    return round(raw_value / scale, 3)


def format_hex(frame_bytes: bytes) -> str:
    """Format raw bytes as uppercase space-separated hexadecimal string."""
    return " ".join(f"{b:02X}" for b in frame_bytes)


def build_modbus_tcp_frame(
    transaction_id: int,
    unit_id: int,
    function_code: int,
    register_addr: int = 0,
    values: Optional[Sequence[int]] = None,
    quantity: Optional[int] = None,
    is_response: bool = False,
    protocol_id: int = MODBUS_PROTOCOL_ID,
) -> bytes:
    """Construct a binary Modbus-TCP ADU (7-byte MBAP + PDU) using pure `struct`.

    Supports FC 0x03/0x04 requests & responses, FC 0x06 Write Single Register,
    and FC 0x10 Write Multiple Registers.
    """
    tx = transaction_id & 0xFFFF
    proto = protocol_id & 0xFFFF
    uid = unit_id & 0xFF
    fc = function_code & 0xFF
    vals = [int(v) & 0xFFFF for v in (values or [])]

    if fc in (FC_READ_HOLDING_REGISTERS, FC_READ_INPUT_REGISTERS):
        if is_response:
            byte_count = len(vals) * 2
            pdu = struct.pack(f">BB{len(vals)}H", fc, byte_count, *vals)
        else:
            qty = quantity if quantity is not None else max(1, len(vals))
            pdu = struct.pack(">BHH", fc, register_addr & 0xFFFF, qty & 0xFFFF)
    elif fc == FC_WRITE_SINGLE_REGISTER:
        val = vals[0] if vals else 0
        pdu = struct.pack(">BHH", fc, register_addr & 0xFFFF, val)
    elif fc == FC_WRITE_MULTIPLE_REGISTERS:
        qty = len(vals) if vals else (quantity or 1)
        if not vals:
            vals = [0] * qty
        byte_count = qty * 2
        if is_response:
            pdu = struct.pack(">BHH", fc, register_addr & 0xFFFF, qty & 0xFFFF)
        else:
            pdu = struct.pack(f">BHHB{qty}H", fc, register_addr & 0xFFFF, qty & 0xFFFF, byte_count, *vals)
    elif fc in (FC_READ_COILS, FC_READ_DISCRETE_INPUTS, FC_WRITE_SINGLE_COIL):
        val = vals[0] if vals else (quantity or 1)
        pdu = struct.pack(">BHH", fc, register_addr & 0xFFFF, val & 0xFFFF)
    else:
        # Fallback diagnostic/unknown FC frame so the analyzer can test protocol faults
        payload = struct.pack(f">{len(vals)}H", *vals) if vals else b""
        pdu = struct.pack(">B", fc) + payload

    mbap_len = 1 + len(pdu)  # Unit ID (1 byte) + PDU
    mbap = MBAP_STRUCT.pack(tx, proto, mbap_len, uid)
    return mbap + pdu


def parse_modbus_tcp_frame(frame_bytes: bytes, is_response: bool = False) -> DecodedModbusFrame:
    """Parse and validate raw Modbus-TCP ADU bytes using `struct`.

    Performs MBAP length verification, protocol ID verification, and PDU field unpacking.
    """
    raw_hex = format_hex(frame_bytes)
    if len(frame_bytes) < 8:
        return DecodedModbusFrame(
            valid=False,
            transaction_id=0,
            protocol_id=0,
            length_field=0,
            unit_id=0,
            function_code=0,
            function_name="Malformed Frame",
            is_write=False,
            is_exception=False,
            is_response=is_response,
            register_addr=None,
            quantity=None,
            values=[],
            exception_code=None,
            raw_hex=raw_hex,
            error=f"Frame too short ({len(frame_bytes)} bytes; minimum 8 bytes required)",
        )

    tx_id, proto_id, length_field, unit_id = MBAP_STRUCT.unpack_from(frame_bytes, 0)
    pdu = frame_bytes[7:]
    fc_raw = pdu[0]

    expected_total = 6 + length_field
    if proto_id != MODBUS_PROTOCOL_ID:
        return DecodedModbusFrame(
            valid=False,
            transaction_id=tx_id,
            protocol_id=proto_id,
            length_field=length_field,
            unit_id=unit_id,
            function_code=fc_raw,
            function_name=FUNCTION_CODES.get(fc_raw, f"Unknown (0x{fc_raw:02X})"),
            is_write=fc_raw in WRITE_FUNCTION_CODES,
            is_exception=False,
            is_response=is_response,
            register_addr=None,
            quantity=None,
            values=[],
            exception_code=None,
            raw_hex=raw_hex,
            error=f"Invalid Modbus Protocol ID 0x{proto_id:04X} (expected 0x0000)",
        )

    if expected_total != len(frame_bytes):
        return DecodedModbusFrame(
            valid=False,
            transaction_id=tx_id,
            protocol_id=proto_id,
            length_field=length_field,
            unit_id=unit_id,
            function_code=fc_raw,
            function_name=FUNCTION_CODES.get(fc_raw, f"Unknown (0x{fc_raw:02X})"),
            is_write=fc_raw in WRITE_FUNCTION_CODES,
            is_exception=False,
            is_response=is_response,
            register_addr=None,
            quantity=None,
            values=[],
            exception_code=None,
            raw_hex=raw_hex,
            error=f"MBAP length mismatch: header declares {expected_total}B, received {len(frame_bytes)}B",
        )

    # Exception PDU: [FC | 0x80][ExceptionCode]
    if fc_raw & 0x80:
        base_fc = fc_raw & 0x7F
        exc_code = pdu[1] if len(pdu) >= 2 else 0
        exc_name = EXCEPTION_CODES.get(exc_code, f"Code 0x{exc_code:02X}")
        return DecodedModbusFrame(
            valid=True,
            transaction_id=tx_id,
            protocol_id=proto_id,
            length_field=length_field,
            unit_id=unit_id,
            function_code=base_fc,
            function_name=f"{FUNCTION_CODES.get(base_fc, f'FC 0x{base_fc:02X}')} (Exception: {exc_name})",
            is_write=base_fc in WRITE_FUNCTION_CODES,
            is_exception=True,
            is_response=True,
            register_addr=None,
            quantity=None,
            values=[],
            exception_code=exc_code,
            raw_hex=raw_hex,
        )

    if fc_raw not in FUNCTION_CODES:
        return DecodedModbusFrame(
            valid=False,
            transaction_id=tx_id,
            protocol_id=proto_id,
            length_field=length_field,
            unit_id=unit_id,
            function_code=fc_raw,
            function_name=f"Unsupported FC 0x{fc_raw:02X}",
            is_write=False,
            is_exception=False,
            is_response=is_response,
            register_addr=None,
            quantity=None,
            values=[],
            exception_code=None,
            raw_hex=raw_hex,
            error=f"Unsupported or illegal Modbus function code 0x{fc_raw:02X}",
        )

    fc_name = FUNCTION_CODES[fc_raw]
    is_write = fc_raw in WRITE_FUNCTION_CODES
    reg_addr: Optional[int] = None
    qty: Optional[int] = None
    values: List[int] = []

    try:
        if fc_raw in (FC_READ_HOLDING_REGISTERS, FC_READ_INPUT_REGISTERS):
            if is_response and len(pdu) >= 2:
                byte_count = pdu[1]
                expected_pdu_len = 2 + byte_count
                if len(pdu) != expected_pdu_len or byte_count % 2 != 0:
                    raise ValueError("Invalid Read Register response byte count")
                qty = byte_count // 2
                values = list(struct.unpack_from(f">{qty}H", pdu, 2))
            else:
                if len(pdu) != 5:
                    raise ValueError("Read Register request PDU must be 5 bytes")
                reg_addr, qty = struct.unpack_from(">HH", pdu, 1)
        elif fc_raw == FC_WRITE_SINGLE_REGISTER:
            if len(pdu) != 5:
                raise ValueError("Write Single Register PDU must be 5 bytes")
            reg_addr, val = struct.unpack_from(">HH", pdu, 1)
            values = [val]
            qty = 1
        elif fc_raw == FC_WRITE_MULTIPLE_REGISTERS:
            if is_response and len(pdu) == 5:
                reg_addr, qty = struct.unpack_from(">HH", pdu, 1)
            else:
                if len(pdu) < 6:
                    raise ValueError("Write Multiple Registers PDU too short")
                reg_addr, qty, byte_count = struct.unpack_from(">HHB", pdu, 1)
                if byte_count != qty * 2 or len(pdu) != 6 + byte_count:
                    raise ValueError("Write Multiple Registers byte count mismatch")
                values = list(struct.unpack_from(f">{qty}H", pdu, 6))
        elif fc_raw in (FC_READ_COILS, FC_READ_DISCRETE_INPUTS, FC_WRITE_SINGLE_COIL):
            if len(pdu) != 5:
                raise ValueError("Coil PDU must be 5 bytes")
            reg_addr, val = struct.unpack_from(">HH", pdu, 1)
            values = [val]
            qty = 1
    except (struct.error, ValueError) as exc:
        return DecodedModbusFrame(
            valid=False,
            transaction_id=tx_id,
            protocol_id=proto_id,
            length_field=length_field,
            unit_id=unit_id,
            function_code=fc_raw,
            function_name=fc_name,
            is_write=is_write,
            is_exception=False,
            is_response=is_response,
            register_addr=reg_addr,
            quantity=qty,
            values=values,
            exception_code=None,
            raw_hex=raw_hex,
            error=str(exc),
        )

    return DecodedModbusFrame(
        valid=True,
        transaction_id=tx_id,
        protocol_id=proto_id,
        length_field=length_field,
        unit_id=unit_id,
        function_code=fc_raw,
        function_name=fc_name,
        is_write=is_write,
        is_exception=False,
        is_response=is_response,
        register_addr=reg_addr,
        quantity=qty,
        values=values,
        exception_code=None,
        raw_hex=raw_hex,
    )


# ---------------------------------------------------------------------------
# Physical-Invariant Model & Statistical Drift Detection
# ---------------------------------------------------------------------------

def expected_flow_m3h(valve_pct: float, pump_hz: float, pressure_bar: float) -> float:
    """Compute physics-based expected volumetric flow (m3/h) from actuator state.

    Simplified centrifugal pump + control valve characteristic curve:
      - Flow scales roughly linearly with pump VFD ratio (pump_hz / 50 Hz)
        and nonlinearly with valve opening (equal-percentage/square-root trim)
      - Backpressure slightly reduces net delivery at fixed speed.
    """
    speed_ratio = max(0.0, pump_hz) / 50.0
    valve_cv = math.pow(max(0.0, min(100.0, valve_pct)) / 100.0, 0.72)
    pressure_factor = max(0.45, 1.18 - 0.055 * max(0.0, pressure_bar))
    q_hat = 228.0 * speed_ratio * valve_cv * pressure_factor
    return round(q_hat, 2)


def compute_z_score(value: float, history: Sequence[float]) -> float:
    """Compute rolling Z-score using Python's `statistics` module with safe floor."""
    if len(history) < 8:
        return 0.0
    mu = statistics.mean(history)
    sigma = statistics.pstdev(history)
    # Prevent division by near-zero when loop is steady-state
    effective_sigma = max(sigma, 0.08 if abs(mu) < 20.0 else 2.5)
    return round((value - mu) / effective_sigma, 3)


def inspect_telemetry_event(
    *,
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
    history: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """Run full OT protocol, bounds, RoC, Z-score, and physical-invariant analysis.

    Returns a structured inspection dict containing:
      - decoded_frame: DecodedModbusFrame dictionary
      - invariant_expected_flow: float
      - invariant_residual: float (flow_m3h - expected_flow)
      - z_pressure, z_flow: float
      - anomaly_score: float (0..100)
      - status: NORMAL | WARNING | CRITICAL
      - findings: list of AnomalyFinding dicts
    """
    decoded = parse_modbus_tcp_frame(frame_bytes, is_response=is_response)
    findings: List[AnomalyFinding] = []

    # 1. Protocol & Framing Integrity
    if not decoded.valid:
        findings.append(
            AnomalyFinding(
                severity="HIGH",
                category="PROTOCOL_FAULT",
                title="Malformed Modbus-TCP ADU/PDU Frame",
                detail=decoded.error or "Protocol structure validation failed",
                score_delta=40.0,
            )
        )

    # 2. Unauthorized Write & Write-Burst Policy
    if decoded.is_write:
        if src_ip not in AUTHORIZED_HMI_IPS:
            findings.append(
                AnomalyFinding(
                    severity="CRITICAL",
                    category="UNAUTHORIZED_WRITE",
                    title="Unauthorized Modbus Write from Rogue Source",
                    detail=(
                        f"Source IP {src_ip} issued FC 0x{decoded.function_code:02X} "
                        f"({decoded.function_name}) to Unit {unit_id} outside authorized HMI allowlist."
                    ),
                    score_delta=55.0,
                )
            )
        elif maint_mode == 0:
            findings.append(
                AnomalyFinding(
                    severity="HIGH",
                    category="UNAUTHORIZED_WRITE",
                    title="Modbus Register Write Outside Maintenance Window",
                    detail=(
                        f"Write FC 0x{decoded.function_code:02X} targeting register "
                        f"{decoded.register_addr if decoded.register_addr is not None else '?'} "
                        f"while maintenance lock (40006) = 0."
                    ),
                    score_delta=38.0,
                )
            )

        recent_writes = sum(1 for row in history[-8:] if int(row.get("function_code", 3)) in WRITE_FUNCTION_CODES)
        if recent_writes >= 3:
            findings.append(
                AnomalyFinding(
                    severity="CRITICAL",
                    category="WRITE_BURST",
                    title="Modbus Write-Command Burst Detected",
                    detail=(
                        f"{recent_writes + 1} write commands observed within the last 9 polling intervals "
                        f"on PLC Unit {unit_id} (possible replay/flooding or automated setpoint tampering)."
                    ),
                    score_delta=45.0,
                )
            )

    # 3. Physical Safety Bounds & Rate-of-Change (RoC)
    prev = history[-1] if history else None
    checks = [
        (REG_PRESSURE, pressure_bar, "pressure_bar"),
        (REG_FLOW, flow_m3h, "flow_m3h"),
        (REG_VALVE, valve_pct, "valve_pct"),
        (REG_SETPOINT, setpoint_bar, "setpoint_bar"),
        (REG_PUMP_HZ, pump_hz, "pump_hz"),
    ]

    for reg_addr, val, key in checks:
        meta = REGISTER_CATALOG[reg_addr]
        if val < meta["safe_min"] or val > meta["safe_max"]:
            is_setpoint = reg_addr == REG_SETPOINT
            cat = "UNSAFE_SETPOINT" if is_setpoint else "INVARIANT_VIOLATION"
            sev = "CRITICAL" if (is_setpoint or val > meta["safe_max"] * 1.05 or val < meta["safe_min"] * 0.7) else "HIGH"
            findings.append(
                AnomalyFinding(
                    severity=sev,
                    category=cat,
                    title=f"{meta['name']} Out of Safe Envelope",
                    detail=(
                        f"{meta['name']} ({meta['logical']}) = {val:.2f} {meta['unit']} "
                        f"breached safe band [{meta['safe_min']:.2f}, {meta['safe_max']:.2f}] {meta['unit']}."
                    ),
                    score_delta=45.0 if sev == "CRITICAL" else 28.0,
                )
            )

        if prev is not None and key in prev:
            delta = abs(val - float(prev[key]))
            if delta > meta["max_roc"]:
                is_sp_jump = reg_addr == REG_SETPOINT
                findings.append(
                    AnomalyFinding(
                        severity="CRITICAL" if is_sp_jump else "HIGH",
                        category="UNSAFE_SETPOINT" if is_sp_jump else "INVARIANT_VIOLATION",
                        title=f"Abrupt {meta['name']} Step Jump",
                        detail=(
                            f"|Δ{meta['name']}| = {delta:.2f} {meta['unit']}/step exceeds RoC limit "
                            f"{meta['max_roc']:.2f} {meta['unit']}/step (prev {float(prev[key]):.2f} -> {val:.2f})."
                        ),
                        score_delta=38.0 if is_sp_jump else 26.0,
                    )
                )

    # 4. Physical-Invariant Cross-Check (Hydraulic Coupling & Deadhead Detection)
    q_hat = expected_flow_m3h(valve_pct=valve_pct, pump_hz=pump_hz, pressure_bar=pressure_bar)
    residual = round(flow_m3h - q_hat, 2)
    if abs(residual) > 35.0:
        findings.append(
            AnomalyFinding(
                severity="CRITICAL" if abs(residual) > 60.0 else "HIGH",
                category="INVARIANT_VIOLATION",
                title="Hydraulic Physical-Invariant Violation",
                detail=(
                    f"Measured flow {flow_m3h:.1f} m3/h diverges from physics model expectation "
                    f"{q_hat:.1f} m3/h (residual {residual:+.1f} m3/h at valve {valve_pct:.1f}%, "
                    f"pump {pump_hz:.1f} Hz, pressure {pressure_bar:.2f} bar)."
                ),
                score_delta=46.0 if abs(residual) > 60.0 else 30.0,
            )
        )

    # Deadhead condition: high pump speed with pinched valve and elevated pressure
    if pump_hz >= 45.0 and valve_pct <= 18.0 and pressure_bar >= 7.2:
        findings.append(
            AnomalyFinding(
                severity="CRITICAL",
                category="INVARIANT_VIOLATION",
                title="Pump Deadhead / Overpressure Risk",
                detail=(
                    f"Pump running at {pump_hz:.1f} Hz against nearly closed valve ({valve_pct:.1f}%) "
                    f"with line pressure {pressure_bar:.2f} bar."
                ),
                score_delta=50.0,
            )
        )

    # 5. Rolling Z-Score & Residual Drift
    normal_hist = [r for r in history[-30:] if r.get("status", "NORMAL") == "NORMAL"]
    if len(normal_hist) < 8:
        normal_hist = list(history[-30:])

    p_hist = [float(r["pressure_bar"]) for r in normal_hist]
    f_hist = [float(r["flow_m3h"]) for r in normal_hist]
    z_pressure = compute_z_score(pressure_bar, p_hist)
    z_flow = compute_z_score(flow_m3h, f_hist)

    if abs(z_pressure) >= 3.2 or abs(z_flow) >= 3.2:
        # Check whether this is sustained drift vs already flagged critical bounds
        sev = "HIGH" if max(abs(z_pressure), abs(z_flow)) >= 4.0 else "MEDIUM"
        findings.append(
            AnomalyFinding(
                severity=sev,
                category="SENSOR_DRIFT",
                title="Rolling Statistical Drift / Spoofing Signature",
                detail=(
                    f"Rolling Z-score exceeded threshold: Z(pressure)={z_pressure:+.2f}, "
                    f"Z(flow)={z_flow:+.2f} against recent baseline (n={len(normal_hist)})."
                ),
                score_delta=24.0 if sev == "MEDIUM" else 34.0,
            )
        )

    raw_score = sum(f.score_delta for f in findings)
    anomaly_score = round(min(100.0, raw_score), 1)
    if any(f.severity == "CRITICAL" for f in findings) or anomaly_score >= 60.0:
        status = "CRITICAL"
    elif findings or anomaly_score >= 20.0:
        status = "WARNING"
    else:
        status = "NORMAL"

    return {
        "timestamp": timestamp,
        "decoded_frame": decoded.to_dict(),
        "invariant_expected_flow": q_hat,
        "invariant_residual": residual,
        "z_pressure": z_pressure,
        "z_flow": z_flow,
        "anomaly_score": anomaly_score,
        "status": status,
        "findings": [asdict(f) for f in findings],
    }


def utc_now_iso() -> str:
    """Return current UTC ISO-8601 timestamp with second precision."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
