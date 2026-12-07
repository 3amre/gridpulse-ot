(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  const state = {
    telemetry: [],
    registerCatalog: {},
    alerts: [],
    analytics: null,
    health: null,
    selectedPoint: null,
    severityFilter: "",
    pollTimer: null,
  };

  const $ = (id) => document.getElementById(id);

  function svgEl(tag, attrs = {}, text = null) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      el.setAttribute(k, String(v));
    }
    if (text !== null) el.textContent = text;
    return el;
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function apiJson(url, options = {}) {
    const res = await fetch(url, options);
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function formatUtcShort(iso) {
    if (!iso) return "--";
    return iso.replace("T", " ").replace("Z", "");
  }

  function decodeRawModbusHex(hexStr) {
    const tokens = (hexStr || "").trim().split(/\s+/).filter(Boolean);
    const bytes = tokens.map((t) => parseInt(t, 16));
    if (bytes.length < 8) {
      return { valid: false, tokens, error: "Frame shorter than 8 bytes" };
    }
    const txId = (bytes[0] << 8) | bytes[1];
    const protoId = (bytes[2] << 8) | bytes[3];
    const lenField = (bytes[4] << 8) | bytes[5];
    const unitId = bytes[6];
    const fc = bytes[7];
    const validLen = 6 + lenField === bytes.length && protoId === 0;
    let regAddr = null;
    if ((fc === 0x06 || fc === 0x10) && bytes.length >= 10) {
      regAddr = (bytes[8] << 8) | bytes[9];
    } else if ((fc === 0x03 || fc === 0x04) && bytes.length === 12) {
      regAddr = (bytes[8] << 8) | bytes[9];
    }
    return {
      valid: validLen,
      tokens,
      txId,
      protoId,
      lenField,
      unitId,
      fc,
      regAddr,
    };
  }

  function renderKpis() {
    const health = state.health || {};
    const analytics = state.analytics || {};
    const latest = state.telemetry[state.telemetry.length - 1];

    const posture = analytics.posture_score ?? 100;
    const postureEl = $("kpi-posture");
    postureEl.textContent = `${posture.toFixed(1)} / 100`;
    postureEl.className = "kpi-value " + (posture >= 85 ? "text-ok" : posture >= 65 ? "text-warn" : "text-crit");
    $("kpi-posture-sub").textContent = posture >= 85 ? "Control loop within safe posture" : "Active OT policy / invariant pressure";

    const unack = health.alerts_unacknowledged ?? 0;
    const crit = health.critical_unacknowledged ?? 0;
    const alertsEl = $("kpi-alerts");
    alertsEl.textContent = String(unack);
    alertsEl.className = "kpi-value " + (crit > 0 ? "text-crit" : unack > 0 ? "text-warn" : "text-ok");
    $("kpi-alerts-sub").textContent = `${crit} critical unacknowledged`;

    if (latest) {
      const res = Number(latest.invariant_residual || 0);
      const resEl = $("kpi-residual");
      resEl.textContent = `${res >= 0 ? "+" : ""}${res.toFixed(1)} m³/h`;
      resEl.className = "kpi-value " + (Math.abs(res) > 35 ? "text-crit" : Math.abs(res) > 18 ? "text-warn" : "text-ok");
      $("kpi-residual-sub").textContent = `Z(P)=${Number(latest.z_pressure).toFixed(2)} | Z(Q)=${Number(latest.z_flow).toFixed(2)}`;

      const pEl = $("kpi-pressure");
      pEl.textContent = `${Number(latest.pressure_bar).toFixed(2)} / ${Number(latest.setpoint_bar).toFixed(2)} bar`;
      pEl.className = "kpi-value " + (latest.status === "CRITICAL" ? "text-crit" : latest.status === "WARNING" ? "text-warn" : "text-ok");
    }

    const comp = analytics.envelope_compliance_pct ?? 100;
    $("kpi-compliance").textContent = `${comp.toFixed(1)}%`;
    $("kpi-writes-sub").textContent = `${analytics.unauthorized_write_frames ?? 0} rogue write frames observed`;

    const led = $("conn-led");
    const cText = $("conn-text");
    if (crit > 0) {
      led.className = "led led-crit";
      cText.textContent = `ALERT (${crit} CRITICAL)`;
    } else if (unack > 0) {
      led.className = "led led-warn";
      cText.textContent = `WATCH (${unack} ACTIVE)`;
    } else {
      led.className = "led led-ok";
      cText.textContent = "NOMINAL LOOP";
    }
  }

  function renderTelemetryChart() {
    const svg = $("telemetry-svg");
    svg.innerHTML = "";
    const data = state.telemetry;
    if (!data.length) return;

    const W = 920;
    const H = 290;
    const pad = { l: 52, r: 52, t: 18, b: 32 };
    const plotW = W - pad.l - pad.r;
    const plotH = H - pad.t - pad.b;

    const pMin = 0;
    const pMax = 11.0; // bar scale
    const xAt = (idx) => pad.l + (data.length === 1 ? plotW / 2 : (idx / (data.length - 1)) * plotW);
    const yBar = (bar) => pad.t + plotH - ((Math.max(pMin, Math.min(pMax, bar)) - pMin) / (pMax - pMin)) * plotH;
    const yPct = (pct) => pad.t + plotH - (Math.max(0, Math.min(100, pct)) / 100) * plotH;

    // Safe pressure envelope shading [2.0, 8.5] bar
    const ySafeTop = yBar(8.5);
    const ySafeBot = yBar(2.0);
    svg.appendChild(
      svgEl("rect", {
        x: pad.l,
        y: ySafeTop,
        width: plotW,
        height: ySafeBot - ySafeTop,
        fill: "rgba(34, 197, 94, 0.06)",
      })
    );

    // Horizontal gridlines & axis labels
    for (const tick of [0, 2, 4, 6, 8.5, 10]) {
      const y = yBar(tick);
      svg.appendChild(
        svgEl("line", {
          x1: pad.l,
          y1: y,
          x2: W - pad.r,
          y2: y,
          stroke: tick === 8.5 || tick === 2 ? "rgba(245, 158, 11, 0.35)" : "#162235",
          "stroke-dasharray": tick === 8.5 || tick === 2 ? "4 4" : "0",
          "stroke-width": 1,
        })
      );
      svg.appendChild(
        svgEl("text", { x: pad.l - 8, y: y + 4, fill: "#8ea1bc", "font-size": 10, "text-anchor": "end", "font-family": "monospace" }, `${tick.toFixed(1)}b`)
      );
    }

    // Right axis labels for Valve %
    for (const pct of [0, 50, 100]) {
      const y = yPct(pct);
      svg.appendChild(
        svgEl("text", { x: W - pad.r + 8, y: y + 4, fill: "#4ade80", "font-size": 10, "text-anchor": "start", "font-family": "monospace" }, `${pct}%`)
      );
    }

    const buildPath = (fn) =>
      data.map((d, i) => `${i === 0 ? "M" : "L"}${xAt(i).toFixed(1)},${fn(d).toFixed(1)}`).join(" ");

    svg.appendChild(svgEl("path", { d: buildPath((d) => yPct(Number(d.valve_pct))), fill: "none", stroke: "#22c55e", "stroke-width": 1.6, opacity: 0.72 }));
    svg.appendChild(svgEl("path", { d: buildPath((d) => yBar(Number(d.setpoint_bar))), fill: "none", stroke: "#a78bfa", "stroke-width": 1.8, "stroke-dasharray": "5 3" }));
    svg.appendChild(svgEl("path", { d: buildPath((d) => yBar(Number(d.pressure_bar))), fill: "none", stroke: "#38bdf8", "stroke-width": 2.3 }));

    // Anomaly points + interactive hit targets
    const tooltip = $("telemetry-tooltip");
    data.forEach((d, i) => {
      const cx = xAt(i);
      const cy = yBar(Number(d.pressure_bar));

      if (d.status !== "NORMAL") {
        const color = d.status === "CRITICAL" ? "#ef4444" : "#f59e0b";
        svg.appendChild(svgEl("circle", { cx, cy, r: d.status === "CRITICAL" ? 5.2 : 4.2, fill: color, stroke: "#080d14", "stroke-width": 1.5 }));
      }

      const hit = svgEl("circle", {
        cx,
        cy,
        r: 7,
        fill: "transparent",
        style: "cursor:pointer",
      });
      hit.addEventListener("mouseenter", () => {
        tooltip.hidden = false;
        tooltip.innerHTML =
          `<div><strong>${escapeHtml(formatUtcShort(d.timestamp))}</strong> [${escapeHtml(d.status)}]</div>` +
          `<div>Pressure: ${Number(d.pressure_bar).toFixed(2)} bar (SP ${Number(d.setpoint_bar).toFixed(2)})</div>` +
          `<div>Flow: ${Number(d.flow_m3h).toFixed(1)} m³/h (Q̂ ${Number(d.expected_flow_m3h).toFixed(1)})</div>` +
          `<div>Valve: ${Number(d.valve_pct).toFixed(1)}% | Pump: ${Number(d.pump_hz).toFixed(1)} Hz</div>` +
          `<div>FC 0x${Number(d.function_code).toString(16).padStart(2, "0").toUpperCase()} · ${escapeHtml(d.src_ip)}</div>`;
      });
      hit.addEventListener("mouseleave", () => {
        tooltip.hidden = true;
      });
      hit.addEventListener("click", () => {
        state.selectedPoint = d;
        renderDecoder(d);
      });
      svg.appendChild(hit);
    });

    // Time ticks
    const stepIdx = [0, Math.floor(data.length / 2), data.length - 1];
    stepIdx.forEach((idx) => {
      const d = data[idx];
      if (!d) return;
      const t = (d.timestamp || "").slice(11, 19);
      svg.appendChild(
        svgEl("text", { x: xAt(idx), y: H - 10, fill: "#8ea1bc", "font-size": 10, "text-anchor": "middle", "font-family": "monospace" }, t)
      );
    });
  }

  function renderInvariantChart() {
    const svg = $("invariant-svg");
    svg.innerHTML = "";
    const residuals = state.analytics?.residuals || [];
    if (!residuals.length) return;

    const W = 600;
    const H = 240;
    const pad = { l: 48, r: 16, t: 16, b: 28 };
    const plotW = W - pad.l - pad.r;
    const plotH = H - pad.t - pad.b;

    const vals = residuals.flatMap((r) => [Number(r.flow_m3h), Number(r.expected_flow_m3h)]);
    const minV = Math.max(0, Math.floor((Math.min(...vals) - 20) / 20) * 20);
    const maxV = Math.ceil((Math.max(...vals) + 20) / 20) * 20;

    const xAt = (i) => pad.l + (residuals.length === 1 ? plotW / 2 : (i / (residuals.length - 1)) * plotW);
    const yAt = (v) => pad.t + plotH - ((v - minV) / Math.max(1, maxV - minV)) * plotH;

    for (let k = 0; k <= 4; k++) {
      const v = minV + ((maxV - minV) * k) / 4;
      const y = yAt(v);
      svg.appendChild(svgEl("line", { x1: pad.l, y1: y, x2: W - pad.r, y2: y, stroke: "#162235", "stroke-width": 1 }));
      svg.appendChild(svgEl("text", { x: pad.l - 6, y: y + 4, fill: "#8ea1bc", "font-size": 10, "text-anchor": "end", "font-family": "monospace" }, `${Math.round(v)}`));
    }

    const expectedPath = residuals.map((r, i) => `${i === 0 ? "M" : "L"}${xAt(i).toFixed(1)},${yAt(Number(r.expected_flow_m3h)).toFixed(1)}`).join(" ");
    const actualPath = residuals.map((r, i) => `${i === 0 ? "M" : "L"}${xAt(i).toFixed(1)},${yAt(Number(r.flow_m3h)).toFixed(1)}`).join(" ");

    svg.appendChild(svgEl("path", { d: expectedPath, fill: "none", stroke: "#f59e0b", "stroke-width": 1.8, "stroke-dasharray": "4 3" }));
    svg.appendChild(svgEl("path", { d: actualPath, fill: "none", stroke: "#38bdf8", "stroke-width": 2.1 }));

    residuals.forEach((r, i) => {
      if (Math.abs(Number(r.invariant_residual)) > 35) {
        svg.appendChild(svgEl("circle", { cx: xAt(i), cy: yAt(Number(r.flow_m3h)), r: 4.5, fill: "#ef4444", stroke: "#080d14", "stroke-width": 1.3 }));
      }
    });
  }

  function renderFunctionCodeBars() {
    const container = $("fc-bars");
    const fcs = state.analytics?.function_codes || [];
    if (!fcs.length) {
      container.innerHTML = '<span class="mono-dim">No frames recorded</span>';
      return;
    }
    const maxCnt = Math.max(...fcs.map((f) => Number(f.cnt)), 1);
    container.innerHTML = fcs
      .map((f) => {
        const fcHex = `0x${Number(f.function_code).toString(16).padStart(2, "0").toUpperCase()}`;
        const pct = Math.round((Number(f.cnt) / maxCnt) * 100);
        return `
          <div class="bar-row">
            <span class="mono-dim">${fcHex} ${escapeHtml(f.function_name.split(" (")[0])}</span>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
            <span class="mono-dim">${f.cnt}</span>
          </div>
        `;
      })
      .join("");
  }

  function renderDecoder(point) {
    const target = point || state.selectedPoint || state.telemetry[state.telemetry.length - 1];
    if (!target) return;

    const parsed = decodeRawModbusHex(target.raw_frame_hex);
    $("decoder-subtitle").textContent = `${formatUtcShort(target.timestamp)} · Source ${target.src_ip} · Scenario: ${target.scenario}`;
    const badge = $("decoder-status-badge");
    badge.textContent = target.status;
    badge.className = `badge badge-${target.status}`;

    const fcHex = `0x${Number(target.function_code).toString(16).padStart(2, "0").toUpperCase()}`;
    const regDisplay = target.register_addr !== null && target.register_addr !== undefined
      ? `0x${Number(target.register_addr).toString(16).padStart(4, "0").toUpperCase()} (${40001 + Number(target.register_addr)})`
      : "Response / N/A";

    const cells = [
      ["Transaction ID", parsed.txId !== undefined ? `0x${parsed.txId.toString(16).padStart(4, "0").toUpperCase()}` : "--"],
      ["Protocol ID", parsed.protoId !== undefined ? `0x${parsed.protoId.toString(16).padStart(4, "0").toUpperCase()}` : "--"],
      ["MBAP Length", parsed.lenField !== undefined ? `${parsed.lenField} B (${parsed.valid ? "OK" : "ERR"})` : "--"],
      ["Unit ID", `PLC-${String(target.unit_id).padStart(2, "0")}`],
      ["Function Code", `${fcHex} · ${target.function_name}`],
      ["Target Register", regDisplay],
    ];

    $("mbap-grid").innerHTML = cells
      .map(([lbl, val]) => `<div class="mbap-cell"><span>${escapeHtml(lbl)}</span><strong>${escapeHtml(val)}</strong></div>`)
      .join("");

    const mbapHex = parsed.tokens.slice(0, 7).join(" ");
    const pduHex = parsed.tokens.slice(7).join(" ");
    $("hex-byte-len").textContent = `${parsed.tokens.length} bytes`;
    $("hex-stream").innerHTML = `<span class="hex-mbap" title="MBAP Header (7B)">${escapeHtml(mbapHex)}</span> <span class="hex-pdu" title="PDU">${escapeHtml(pduHex)}</span>`;

    // Render PLC Register Bank 40001-40006
    const regValues = [
      [0, "40001", "Line Pressure", target.pressure_bar, "bar", 100, 2.0, 8.5],
      [1, "40002", "Flow Rate", target.flow_m3h, "m³/h", 10, 20.0, 260.0],
      [2, "40003", "Control Valve", target.valve_pct, "%", 100, 10.0, 98.0],
      [3, "40004", "Pressure Setpoint", target.setpoint_bar, "bar", 100, 3.2, 6.8],
      [4, "40005", "Pump VFD Speed", target.pump_hz, "Hz", 100, 18.0, 58.0],
      [5, "40006", "Maint Mode", target.maint_mode, "flag", 1, 0, 1],
    ];

    $("register-tbody").innerHTML = regValues
      .map(([, logical, name, val, unit, scale, minV, maxV]) => {
        const num = Number(val);
        const rawInt = Math.max(0, Math.min(65535, Math.round(num * scale)));
        const rawHex = `0x${rawInt.toString(16).padStart(4, "0").toUpperCase()}`;
        const inBand = num >= minV && num <= maxV;
        return `
          <tr>
            <td>${logical}</td>
            <td>${escapeHtml(name)}</td>
            <td>${num.toFixed(scale === 1 ? 0 : 2)} ${unit}</td>
            <td>${rawHex}</td>
            <td><span class="badge ${inBand ? "badge-ok" : "badge-CRITICAL"}">${inBand ? "OK" : "BREACH"}</span></td>
          </tr>
        `;
      })
      .join("");
  }

  function renderAlerts() {
    const tbody = $("alerts-tbody");
    const alerts = state.alerts.filter((a) => !state.severityFilter || a.severity === state.severityFilter);
    if (!alerts.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="mono-dim">No alerts match the current filter.</td></tr>';
      return;
    }

    tbody.innerHTML = alerts
      .map((a) => {
        const fcHex = `0x${Number(a.function_code).toString(16).padStart(2, "0").toUpperCase()}`;
        return `
          <tr data-alert-id="${a.id}" data-telemetry-id="${a.telemetry_id}" class="${a.acknowledged ? "acked" : ""}">
            <td class="mono-dim">${escapeHtml(formatUtcShort(a.timestamp))}</td>
            <td><span class="badge badge-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
            <td><code>${escapeHtml(a.category)}</code></td>
            <td class="mono-dim">${escapeHtml(a.src_ip)} / U${a.unit_id}</td>
            <td><code>${fcHex}</code></td>
            <td><strong>${escapeHtml(a.title)}</strong><div class="mono-dim">${escapeHtml(a.detail)}</div></td>
            <td>
              ${
                a.acknowledged
                  ? '<span class="mono-dim">Acked</span>'
                  : `<button class="btn btn-secondary btn-ack-one" data-id="${a.id}" type="button">Ack</button>`
              }
            </td>
          </tr>
        `;
      })
      .join("");

    tbody.querySelectorAll("tr[data-telemetry-id]").forEach((row) => {
      row.addEventListener("click", (ev) => {
        if (ev.target.closest(".btn-ack-one")) return;
        const tid = Number(row.getAttribute("data-telemetry-id"));
        const match = state.telemetry.find((t) => Number(t.id) === tid);
        if (match) {
          state.selectedPoint = match;
          renderDecoder(match);
        }
      });
    });

    tbody.querySelectorAll(".btn-ack-one").forEach((btn) => {
      btn.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        const alertId = Number(btn.getAttribute("data-id"));
        await apiJson("/api/alerts/ack", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ alert_id: alertId }),
        });
        await refreshAll();
      });
    });
  }

  async function refreshAll() {
    try {
      const [health, tele, alerts, analytics] = await Promise.all([
        apiJson("/api/health"),
        apiJson("/api/telemetry?limit=120"),
        apiJson("/api/alerts?limit=100"),
        apiJson("/api/analytics/invariants"),
      ]);
      state.health = health;
      state.telemetry = tele.series || [];
      state.registerCatalog = tele.register_catalog || {};
      state.alerts = alerts.alerts || [];
      state.analytics = analytics;

      renderKpis();
      renderTelemetryChart();
      renderInvariantChart();
      renderFunctionCodeBars();
      renderDecoder();
      renderAlerts();
    } catch (err) {
      $("conn-led").className = "led led-crit";
      $("conn-text").textContent = `DISCONNECTED (${err.message})`;
    }
  }

  async function runSimulation(scenario) {
    const fb = $("sim-feedback");
    fb.textContent = `Injecting scenario "${scenario}"...`;
    try {
      const res = await apiJson("/api/telemetry/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario }),
      });
      const latest = res.latest_event;
      const alertCount = res.events.reduce((acc, e) => acc + (e.alerts_generated?.length || 0), 0);
      fb.textContent =
        `Injected ${res.events_recorded} frame(s) for "${scenario}" -> ` +
        `Status: ${latest?.status || "OK"}, Score: ${latest?.anomaly_score ?? 0}, Alerts raised: ${alertCount}`;
      state.selectedPoint = null;
      await refreshAll();
    } catch (err) {
      fb.textContent = `Simulation error: ${err.message}`;
    }
  }

  function setupEvents() {
    $("btn-refresh").addEventListener("click", refreshAll);

    $("auto-poll").addEventListener("change", (ev) => {
      if (ev.target.checked) {
        state.pollTimer = setInterval(refreshAll, 4000);
      } else if (state.pollTimer) {
        clearInterval(state.pollTimer);
        state.pollTimer = null;
      }
    });

    document.querySelectorAll("[data-scenario]").forEach((btn) => {
      btn.addEventListener("click", () => runSimulation(btn.getAttribute("data-scenario")));
    });

    $("severity-filters").querySelectorAll(".chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        $("severity-filters").querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
        chip.classList.add("active");
        state.severityFilter = chip.getAttribute("data-sev") || "";
        renderAlerts();
      });
    });

    $("btn-ack-all").addEventListener("click", async () => {
      await apiJson("/api/alerts/ack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      await refreshAll();
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    setupEvents();
    refreshAll();
    state.pollTimer = setInterval(refreshAll, 4000);
  });
})();
