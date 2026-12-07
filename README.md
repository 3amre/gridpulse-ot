# GridPulse OT — Industrial Modbus-TCP & SCADA Telemetry Anomaly Workbench

**GridPulse OT** is a zero-dependency Operational Technology (OT) / Industrial Control System (ICS) telemetry and Modbus-TCP anomaly workbench built purely with the **Python 3 standard library** and **vanilla HTML5 / CSS3 / ES6+ JavaScript** with custom `<svg>` process charts.

Designed for critical infrastructure control loops (water desalination & distribution, power substations, port terminal automation, and continuous manufacturing), GridPulse OT pairs deep protocol byte inspection with **physics-based invariant verification** to detect both cyber command tampering and silent sensor spoofing.

---

## Key Capabilities

- **Zero External Dependencies**: No `pip install`, `npm install`, `yarn`, or third-party runtime packages. Runs out of the box on any standard Python 3 environment (`http.server`, `sqlite3`, `struct`, `statistics`, `json`, `math`, `threading`, `random`).
- **Pure-`struct` Modbus-TCP ADU/PDU Codec (`ot_analyzer.py`)**:
  - Encodes and decodes 7-byte **MBAP headers** (`>HHHB`: Transaction ID, Protocol ID, Length, Unit ID) and **PDU payloads** for Function Codes `0x01`–`0x06`, `0x10`, and exception responses (`FC | 0x80`).
  - Validates MBAP framing length, protocol ID (`0x0000`), and PDU byte counts against malformed or fuzzed packets.
- **Multi-Layer Anomaly & Physical-Invariant Engine (`ot_analyzer.py`)**:
  1. **OT Access & Command Policy**: Detects unauthorized write commands (`0x05`, `0x06`, `0x10`) from non-allowlisted HMI IPs (`10.20.4.10`, `10.20.4.11`), writes executed outside maintenance lock (`40006 == 0`), and sliding-window write bursts.
  2. **Safety Envelope & Rate-of-Change (RoC)**: Enforces hard physical limits and per-step delta thresholds across holding registers `40001`–`40006` (Line Pressure, Flow Rate, Control Valve %, Pressure Setpoint, Pump VFD Hz, Maintenance Mode).
  3. **Hydraulic Physical Invariant**: Models expected flow $\hat{Q}$ from pump speed, valve trim opening, and backpressure to catch deadhead conditions or spoofed sensor telemetry when $|Q - \hat{Q}|$ exceeds tolerance.
  4. **Rolling Statistical Drift**: Computes sliding-window Z-scores (`statistics.mean` / `statistics.pstdev`) to flag gradual calibration tampering or stealthy drift.
- **SQLite Persistence & REST API (`run.py`, `server.py`)**:
  - `GET /api/health` — Database health, active alert counters, uptime.
  - `GET /api/telemetry` — Time-ordered PLC telemetry series, register catalog, and latest decoded Modbus frame.
  - `POST /api/telemetry/simulate` — Injects `normal_step`, `unsafe_setpoint`, `write_burst`, `invariant_violation`, `sensor_drift`, or `malformed_frame`.
  - `GET /api/alerts` & `POST /api/alerts/ack` — Filterable OT alert stream and operator acknowledgment.
  - `GET /api/analytics/invariants` — Physical-invariant residuals, function-code distribution, and OT security posture score.
- **SCADA Web Workbench (`web/`)**:
  - Custom `<svg>` Process Telemetry & Anomaly Timeline with safe-envelope shading and clickable inspection markers.
  - Custom `<svg>` Physical-Invariant chart (`Q` vs $\hat{Q}$).
  - Byte-level MBAP/PDU hex frame decoder and live holding register table (`40001`–`40006`).

---

## Project Structure

```text
.
├── run.py                    # CLI entry point, SQLite seeding, --self-test, server launcher
├── server.py                 # ThreadingHTTPServer, REST API endpoints, static file server
├── ot_analyzer.py            # Pure-struct Modbus-TCP codec & physical-invariant engine
├── gridpulse_ot.db           # Auto-created SQLite database on first launch
├── web/
│   ├── index.html            # SCADA workbench layout
│   ├── css/style.css         # Industrial dark control-room theme
│   └── js/app.js             # Custom SVG charts, API client, and Modbus hex decoder
├── README.md                 # English documentation
├── README_FR.md              # French documentation
└── INTERVIEW_GUIDE_EN_FR.md  # Bilingual technical & critical-infrastructure pitch guide
```

---

## Quick Start

1. **Verify syntax & run built-in self-test**:
   ```bash
   python3 -m py_compile ot_analyzer.py server.py run.py
   python3 run.py --self-test
   ```
2. **Launch the workbench** (seeds 120 baseline + incident frames on first run):
   ```bash
   python3 run.py
   ```
   Open [http://127.0.0.1:8103](http://127.0.0.1:8103) in your browser.
3. **Optional flags**:
   ```bash
   python3 run.py --reseed           # Reset gridpulse_ot.db with fresh baseline + incidents
   python3 run.py --port 8105        # Run on a custom local port
   ```
