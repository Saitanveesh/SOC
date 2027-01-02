"use strict";
/* SOC Platform console. Vanilla JS, no build step, no external assets.
   All data comes from the backend JSON API (session-cookie auth).
   XSS rule: every value from the API passes through escapeHtml() before
   it reaches innerHTML. Never interpolate raw API data. */

const PAGES = {
  overview: "Overview", assets: "Assets", vms: "Virtual Machines",
  network: "Network", events: "Events", alerts: "Alerts",
  incidents: "Incidents", exercises: "Exercises", sandbox: "Sandbox",
  automation: "Automation", detection: "Detection", forensics: "Forensics",
  intel: "Threat Intel", topology: "Topology", soar: "SOAR",
  twin: "Digital Twin", reconstruction: "Reconstruction",
  coverage: "Coverage", posture: "Posture",
  adaptive: "Adaptive Defense", replay: "Replay",
  validation: "Validation",
  faculty: "Faculty", ai: "AI Analysis", reports: "Reports",
  redteam: "Red Team", blueteam: "Blue Team",
  training: "Training", research: "Research",
  exerciserun: "Exercise Run",
  health: "System Health", settings: "Settings",
};
let currentUser = null;
let currentPage = "overview";
let lastReport = { id: "", text: "" };

function escapeHtml(value) {
  return String(value === null || value === undefined ? "" : value)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
const esc = escapeHtml;

/* Presentation layer: operators see plain English; raw values stay in
   expandable detail, tooltips and evidence. Evidence itself is never
   rewritten. */
const DISPLAY_NAMES = {
  "fictional-windows-victim": "Windows Workstation",
  "fictional-monitor-host": "Monitoring Server",
  "fictional-attacker-host": "Attacker Workstation",
  "fictional-blue-team-host": "Blue Team Workstation",
  "windows-victim": "Windows Workstation",
  "monitor-host": "Monitoring Server",
};
const STATUS_LABELS = {
  stale: "Last update overdue", inferred: "Unconfirmed",
  configured: "Registered", observed: "Seen in telemetry",
  unknown: "Unknown", not_connected: "Not connected",
  disconnected: "Disconnected", unavailable: "Unavailable",
  never_seen: "Not yet connected", synthetic: "Training record",
  mock: "Not connected", demo: "Training data",
  open: "Open", closed: "Closed", acknowledged: "Acknowledged",
  high: "High", medium: "Medium", low: "Low", critical: "Critical",
  info: "Information", pass: "Pass", fail: "Fail", ok: "OK",
  degraded: "Degraded", healthy: "Healthy", down: "Down",
  running: "Running", stopped: "Stopped", prediction: "Prediction",
  endpoint_event: "Endpoint event", security_alert: "Security alert",
  network_event: "Network event", blue_team: "Blue Team",
  configured_and_observed: "Configured and observed",
  not_passed: "Not passed",
  verified_training_record: "Verified (training record)",
  not_isolated: "Not isolated", verified: "Verified", soc: "SOC", exercise: "Exercise",
  management: "Management", boundary: "Boundary", attacker: "Attacker",
  victim: "Victim", monitor: "Monitor",
  pending: "Waiting for approval", approved: "Approved",
  rejected: "Rejected", completed: "Completed",
  in_progress: "In progress", draft: "Draft", queued: "In queue",
  triaged: "Triaged", escalated: "Escalated",
  remediated: "Remediated", assigned: "Assigned",
  not_started: "Not started", overdue: "Overdue",
  awaiting_approval: "Waiting for approval",
  scheduled: "Scheduled", cancelled: "Cancelled",
  paused: "Paused", planned: "Planned",
  investigating: "Investigating", false_positive: "False positive",
  acknowledged_status: "Acknowledged",
  fair: "Fair", not_fair: "Not fair", unfair: "Not fair",
  development_fixture: "Development fixture",
  fixture: "Development fixture", measured: "Measured",
  live: "Live", measuring: "Measuring", baseline: "Baseline",
};
const TEXT_REPLACEMENTS = [
  [/synthetic file integrity check:\s*fictional document changed/gi, "Training document modified"],
  [/file integrity check:\s*fictional document changed/gi, "Training document modified"],
  [/suricata flow event/gi, "Network connection recorded"],
  [/synthetic low-severity network observation/gi, "Low-priority network activity"],
  [/endpoint authentication failure/gi, "Failed login attempt"],
  [/synthetic repeated authentication failures/gi, "Repeated failed login attempts"],
  [/repeated authentication failures/gi, "Repeated failed login attempts"],
  [/synthetic exercise traffic to training service/gi, "Training network traffic"],
  [/network alert correlated with endpoint activity[^.]*/gi, "Network and endpoint activity match"],
  [/configured\s*[—-]\s*never seen/gi, "Registered — not yet connected"],
  [/fictional-windows-victim/gi, "Windows Workstation"],
  [/fictional-monitor-host/gi, "Monitoring Server"],
  [/fictional-attacker-host/gi, "Attacker Workstation"],
  [/fictional-blue-team-host/gi, "Blue Team Workstation"],
  [/training-training/gi, "training"],
  [/\bsynthetic\b/gi, "training"],
  [/\bfictional\b/gi, "training"],
];
function displayName(value) {
  const raw = String(value === null || value === undefined ? "" : value);
  return DISPLAY_NAMES[raw] || displayText(raw);
}
function displayText(value) {
  let out = String(value === null || value === undefined ? "" : value);
  TEXT_REPLACEMENTS.forEach(([re, text]) => { out = out.replace(re, text); });
  // Raw ISO timestamps anywhere in operator text become local time.
  out = out.replace(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?/g,
    (m) => fmtTime(m));
  // Absolute server paths are not operator information; show the file name.
  out = out.replace(/\/(?:home|Users|root|var|opt|srv)(?:\/[A-Za-z0-9._-]+)+\//g, "");
  // Known snake_case tokens read as plain English.
  out = out.replace(/\b[a-z]+(?:_[a-z]+)+\b/g,
    (m) => STATUS_LABELS[m] || m);
  // Long durations read as human durations.
  out = out.replace(/Gap of ([\d.]+) minutes/g, (m, mins) => {
    const n = Number(mins);
    if (n >= 525600) return "Gap of about " + (n / 525600).toFixed(1) + " years";
    if (n >= 1440) return "Gap of about " + (n / 1440).toFixed(1) + " days";
    if (n >= 60) return "Gap of about " + (n / 60).toFixed(1) + " hours";
    return m;
  });
  out = out.replace(/(\d+) second\(s\) ago/g, (m, secs) => {
    const n = Number(secs);
    if (n >= 86400) return "about " + Math.round(n / 86400) + " days ago";
    if (n >= 3600) return "about " + Math.round(n / 3600) + " hours ago";
    return m;
  });
  return out;
}
function displayStatus(value) {
  const raw = String(value === null || value === undefined ? "" : value);
  return STATUS_LABELS[raw.toLowerCase()] || displayText(raw.replace(/_/g, " "));
}
function fmtTime(value) {
  if (!value) return "Not recorded";
  const d = new Date(value);
  if (isNaN(d.getTime())) return String(value);
  return d.toLocaleString(undefined, { day: "2-digit", month: "short",
    year: "numeric", hour: "2-digit", minute: "2-digit" });
}
function truncateText(value, max) {
  const text = String(value || "");
  return text.length > max ? text.slice(0, max - 1) + "…" : text;
}

async function api(path, options) {
  const opts = Object.assign({ credentials: "same-origin", headers: {} }, options || {});
  if (opts.body !== undefined && typeof opts.body !== "string") {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }
  const res = await fetch(path, opts);
  let data = null;
  const text = await res.text();
  if (text) { try { data = JSON.parse(text); } catch (e) { data = { error: text }; } }
  if (res.status === 401) { showLogin(); throw new Error("Session expired — please sign in again."); }
  if (!res.ok) {
    const err = new Error((data && data.error) ||
      ("Request failed (" + res.status + ")"));
    err.status = res.status;
    throw err;
  }
  return data;
}
const get = (p) => api(p);
const post = (p, body) => api(p, { method: "POST", body: body || {} });
const put = (p, body) => api(p, { method: "PUT", body: body || {} });
const del = (p) => api(p, { method: "DELETE" });

/* Lists may arrive as {items:[...]} or as a bare list. */
function items(data) {
  if (Array.isArray(data)) return data;
  if (data && Array.isArray(data.items)) return data.items;
  if (data && Array.isArray(data.results)) return data.results;
  return [];
}
function isObj(v) { return v !== null && typeof v === "object"; }
function fmtVal(v) {
  if (v === null || v === undefined || v === "") return "—";
  if (typeof v === "boolean") return v ? "yes" : "no";
  if (typeof v === "number") {
    if (!isFinite(v)) return "—";
    if (Number.isInteger(v)) return String(v);
    return String(Math.round(v * 10000) / 10000);
  }
  if (Array.isArray(v)) {
    if (!v.length) return "—";
    if (v.length === 2 && v.every((x) => typeof x === "number"))
      return fmtVal(v[0]) + " – " + fmtVal(v[1]);
    return v.map(fmtVal).join(", ");
  }
  if (isObj(v)) return Object.keys(v).map(
    (k) => label(k) + ": " + fmtVal(v[k])).join("; ") || "—";
  return displayText(String(v));
}
function fmtBytes(v) {
  const n = Number(v);
  if (!isFinite(n)) return fmtVal(v);
  if (n >= 1048576) return (n / 1048576).toFixed(1) + " MB";
  if (n >= 1024) return (n / 1024).toFixed(1) + " KB";
  return n + " bytes";
}
function chip(value) {
  const s = String(value === null || value === undefined ? "" : value).toLowerCase();
  return '<span class="chip ' + esc(s.replace(/[^a-z0-9_-]/g, "")) + '" title="' + esc(fmtVal(value)) + '">' + esc(displayStatus(value)) + "</span>";
}
function badges(row) {
  let out = "";
  if (row && (row.mock === true || row.connected === false || row.not_connected === true))
    out += ' <span class="chip mock">Not connected</span>';
  return out;
}
function label(key) {
  const special = { vms: "VMs", vm: "VM", id: "ID", ids: "IDs",
    synthetic: "Training record", demo_data: "Training data",
    mock_services: "Not-connected services", last_seen: "Last update",
    provenance: "Evidence basis", os_provenance: "OS evidence basis",
    soc: "SOC", db_bytes: "Database size", tls: "TLS",
    configured: "Registered", tls_enabled: "TLS enabled",
    tls_required: "TLS required",
    configuration_a: "Configuration A",
    configuration_b: "Configuration B",
    value_a: "Value A", value_b: "Value B",
    fairness_status: "Fairness status",
    std_dev: "Standard deviation",
    confidence_interval: "Confidence interval",
    sample_size: "Sample size", data_origin: "Data origin",
    evidence_id: "Evidence ID", experiment_id: "Experiment ID",
    sha256: "SHA-256", baseline_value: "Baseline value",
    compared_configuration: "Compared configuration",
    undefined_reason: "Why unavailable" };
  if (special[key]) return special[key];
  return String(key).replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

/* In-memory context shared across pages (twin / reconstruction /
   coverage keep the selected asset and filters). Deliberately not
   persisted: no web storage is used anywhere in this console. */
const appState = {
  selectedAssetId: null,
  selectedRecord: null,
  filters: {},
  twin: { search: "", view: "physical", groupBy: "segment",
          provenance: {}, type: "", selectedNodeId: null },
  tables: {},
};

function stateBox(kind, message) {
  return '<div class="state state-' + esc(kind) + '" role="status">' +
    esc(message) + "</div>";
}
function sourceLine(source, generatedAt) {
  return '<p class="source-line">Source: ' + esc(displayText(source)) +
    " · Freshness: " +
    esc(generatedAt ? fmtTime(generatedAt)
        : "not provided by the API") + "</p>";
}
function openInspector(title, html) {
  document.getElementById("inspector-title").textContent = title;
  document.getElementById("inspector-body").innerHTML = String(html || "");
  document.getElementById("inspector").hidden = false;
}
function closeInspector() {
  document.getElementById("inspector").hidden = true;
}
function gotoButtons(row) {
  if (!isObj(row)) return "";
  let out = "";
  const add = (page, text) => {
    out += '<button type="button" class="btn small" data-goto="' +
      esc(page) + '">' + esc(text) + "</button> ";
  };
  if (row.asset_id || row.id) add("twin", "Open in Digital Twin");
  if (row.exercise_id) { add("reconstruction", "Reconstruction"); add("replay", "Replay"); }
  if (row.incident_id) add("incidents", "Incidents");
  if (row.alert_id) add("alerts", "Alerts");
  if (row.evidence_id) add("reports", "Evidence");
  return out ? '<p class="row-actions">' + out + "</p>" : "";
}
function inspectRecord(title, row, source) {
  appState.selectedRecord = row;
  const assetId = isObj(row) ? (row.asset_id || row.id || null) : null;
  if (assetId) appState.selectedAssetId = String(assetId);
  const fresh = isObj(row)
    ? (row.updated_at || row.timestamp || row.last_seen || row.created_at)
    : null;
  openInspector(title,
    sourceLine(source || "API record", fresh) +
    (isObj(row) ? kvTable(row) : stateBox("empty",
      "No record detail available.")) +
    gotoButtons(row));
}
function contextBar() {
  if (!appState.selectedAssetId) return "";
  return '<div class="context-bar"><span>Selected asset context: ' +
    '<strong class="mono">' + esc(appState.selectedAssetId) +
    '</strong> (kept across Digital Twin, Reconstruction and Coverage)</span>' +
    '<button type="button" class="btn small" data-clear-context="1">' +
    "Clear context</button></div>";
}

/* ---------- generic dense table ----------
   Search filter, sortable columns, pagination, expandable detail
   rows, optional time-range filter, row selection into the
   inspection panel. table() renders complete HTML immediately;
   mountTable() attaches the controls (a MutationObserver mounts
   tables inserted by any page, including sub-panel updates). */
let denseTableSeq = 0;
const denseTables = {};

function filterRows(rows, st) {
  const q = String(st.search || "").toLowerCase();
  return rows.filter((row) => {
    if (q && JSON.stringify(row).toLowerCase().indexOf(q) === -1)
      return false;
    if (st.opts.timeField && (st.from || st.to)) {
      const raw = row[st.opts.timeField] || row.timestamp ||
        row.created_at || row.last_seen;
      const t = raw ? Date.parse(raw) : NaN;
      if (isNaN(t)) return false;
      if (st.from && t < Date.parse(st.from)) return false;
      if (st.to && t > Date.parse(st.to)) return false;
    }
    return true;
  });
}
function sortRows(rows, st) {
  if (!st.sortKey) return rows.slice();
  const key = st.sortKey, dir = st.sortDir;
  return rows.slice().sort((a, b) => {
    const av = a[key], bv = b[key];
    if (av === null || av === undefined) return 1;
    if (bv === null || bv === undefined) return -1;
    const an = Number(av), bn = Number(bv);
    if (!isNaN(an) && !isNaN(bn) && String(av).trim() !== "" &&
        String(bv).trim() !== "")
      return (an - bn) * dir;
    return String(av).localeCompare(String(bv)) * dir;
  });
}
function paginateRows(rows, st) {
  const pages = Math.max(1, Math.ceil(rows.length / st.pageSize));
  if (st.page >= pages) st.page = pages - 1;
  if (st.page < 0) st.page = 0;
  const start = st.page * st.pageSize;
  return { pages: pages, start: start,
           pageRows: rows.slice(start, start + st.pageSize) };
}
function denseCell(row, col, first) {
  const v = row ? row[col] : null;
  let cell;
  if (/_id$|^id$|sha256/.test(col) && !isObj(v))
    cell = esc(v === null || v === undefined ? "—" : String(v));
  else if (isObj(v)) cell = esc(fmtVal(v));
  else if (col === "severity" || col === "status" || col === "state" ||
      col === "provenance" || col === "fairness_status" ||
      col === "measurement_status" || col === "data_origin")
    cell = chip(v);
  else if (["kind", "category", "type", "role", "segment",
            "agent_status", "sensor_status", "mode"].includes(col))
    cell = esc(displayStatus(v));
  else if (/timestamp|_at$|last_seen|first_seen/.test(col))
    cell = '<span title="' + esc(fmtVal(v)) + '">' + esc(fmtTime(v)) + "</span>";
  else if (["name", "label", "title", "summary", "description", "host",
            "asset", "system", "peer", "source", "target"].includes(col))
    cell = '<span title="' + esc(fmtVal(v)) + '">' +
      esc(displayName(v)) + "</span>";
  else cell = esc(displayText(fmtVal(v)));
  if (first) cell += badges(row);
  const mono = /(_id$|^id$|timestamp|_at$|last_seen|sha256|address)/.test(col);
  return '<td' + (mono ? ' class="mono-cell"' : "") + ">" + cell + "</td>";
}
function denseDetailRow(row, colSpan) {
  const items = Object.keys(row).map((k) =>
    '<span class="detail-item"><span class="detail-key">' +
    esc(label(k)) + ":</span> " + esc(fmtVal(row[k])) + "</span>").join("");
  return '<tr class="detail-row"><td colspan="' + esc(colSpan) +
    '"><div class="detail-grid">' + items + "</div>" +
    gotoButtons(row) + "</td></tr>";
}
function denseTableInner(id) {
  const st = denseTables[id];
  const filtered = sortRows(filterRows(st.rows, st), st);
  const pg = paginateRows(filtered, st);
  let html = '<div class="dense-toolbar">' +
    '<label>Search <input type="search" data-dt-search="1" value="' +
    esc(st.search) + '" placeholder="Filter records" ' +
    'aria-label="Filter table records"></label>';
  if (st.opts.timeField) {
    html += '<label>From <input type="datetime-local" data-dt-from="1" value="' +
      esc(st.from) + '"></label>' +
      '<label>To <input type="datetime-local" data-dt-to="1" value="' +
      esc(st.to) + '"></label>';
  }
  html += '<span class="dense-count">' +
    (filtered.length
      ? "Showing " + (pg.start + 1) + "-" +
        (pg.start + pg.pageRows.length) + " of " + filtered.length +
        (filtered.length !== st.rows.length
          ? " (filtered from " + st.rows.length + ")" : "")
      : "No records match the current filter") +
    "</span></div>";
  if (!filtered.length) {
    return html + stateBox("empty",
      st.rows.length
        ? "No records match the search / time-range filter. Clear the filter to see all records."
        : (st.emptyText ||
           "No records. Nothing has been created or imported yet."));
  }
  html += '<div class="table-wrap"><table><thead><tr><th aria-label="Expand"></th>';
  st.cols.forEach((c) => {
    const sorted = st.sortKey === c;
    html += "<th" + (sorted
      ? ' aria-sort="' + (st.sortDir === 1 ? "ascending" : "descending") + '"'
      : "") + '><button type="button" class="sort-btn" data-dt-sort="' +
      esc(c) + '" title="Sort by ' + esc(label(c)) + '">' +
      esc(label(c)) + (sorted ? (st.sortDir === 1 ? " ^" : " v") : "") +
      "</button></th>";
  });
  if (st.actions) html += "<th>Actions</th>";
  html += "</tr></thead><tbody>";
  pg.pageRows.forEach((row) => {
    const idx = st.rows.indexOf(row);
    const expanded = !!st.expanded[idx];
    const selected = appState.selectedRecord === row ||
      (st.opts.selectedValue &&
       String(row.asset_id || row.id || "") === String(st.opts.selectedValue));
    html += '<tr data-dt-row="' + esc(idx) + '"' +
      (selected ? ' class="selected-row"' : "") + ">" +
      '<td><button type="button" class="expand-btn" data-dt-expand="' +
      esc(idx) + '" aria-expanded="' + (expanded ? "true" : "false") +
      '" aria-label="Expand record detail">' +
      (expanded ? "-" : "+") + "</button></td>";
    st.cols.forEach((c, i) => { html += denseCell(row, c, i === 0); });
    if (st.actions)
      html += '<td><div class="row-actions">' + st.actions(row) + "</div></td>";
    html += "</tr>";
    if (expanded)
      html += denseDetailRow(row, st.cols.length + (st.actions ? 2 : 1));
  });
  html += "</tbody></table></div>";
  html += '<div class="dense-pagination">' +
    '<button type="button" class="btn small" data-dt-prev="1"' +
    (st.page <= 0 ? ' disabled title="Already on the first page"' : "") +
    ">Previous</button>" +
    "<span>Page " + (st.page + 1) + " of " + pg.pages + "</span>" +
    '<button type="button" class="btn small" data-dt-next="1"' +
    (st.page >= pg.pages - 1
      ? ' disabled title="Already on the last page"' : "") +
    ">Next</button>" +
    '<label>Rows per page <select data-dt-pagesize="1">' +
    [10, 25, 50, 100].map((n) =>
      '<option value="' + n + '"' +
      (st.pageSize === n ? " selected" : "") + ">" + n + "</option>").join("") +
    "</select></label></div>";
  return html;
}
function mountTable(el) {
  if (!el || el.dataset.mounted) return;
  el.dataset.mounted = "1";
  const id = el.dataset.denseTable;
  function rerender(focusSel) {
    const active = document.activeElement;
    const keepFocus = focusSel && active && el.contains(active);
    el.innerHTML = denseTableInner(id);
    if (keepFocus) {
      const next = el.querySelector(focusSel);
      if (next) {
        next.focus();
        if (next.setSelectionRange && next.value)
          next.setSelectionRange(next.value.length, next.value.length);
      }
    }
  }
  el.addEventListener("input", (e) => {
    const st = denseTables[id];
    if (!st) return;
    if (e.target.matches("[data-dt-search]")) {
      st.search = e.target.value; st.page = 0;
      appState.tables[id] = { search: st.search };
      rerender("[data-dt-search]");
    } else if (e.target.matches("[data-dt-from]")) {
      st.from = e.target.value; st.page = 0; rerender("[data-dt-from]");
    } else if (e.target.matches("[data-dt-to]")) {
      st.to = e.target.value; st.page = 0; rerender("[data-dt-to]");
    } else if (e.target.matches("[data-dt-pagesize]")) {
      st.pageSize = Number(e.target.value) || 25; st.page = 0;
      rerender("[data-dt-pagesize]");
    }
  });
  el.addEventListener("click", (e) => {
    const st = denseTables[id];
    if (!st) return;
    const sortBtn = e.target.closest("[data-dt-sort]");
    if (sortBtn) {
      const key = sortBtn.dataset.dtSort;
      if (st.sortKey === key) st.sortDir = -st.sortDir;
      else { st.sortKey = key; st.sortDir = 1; }
      rerender('[data-dt-sort="' + key + '"]'); return;
    }
    if (e.target.closest("[data-dt-prev]")) {
      st.page -= 1; rerender("[data-dt-prev]"); return; }
    if (e.target.closest("[data-dt-next]")) {
      st.page += 1; rerender("[data-dt-next]"); return; }
    const exp = e.target.closest("[data-dt-expand]");
    if (exp) {
      const idx = exp.dataset.dtExpand;
      st.expanded[idx] = !st.expanded[idx];
      rerender('[data-dt-expand="' + idx + '"]'); return;
    }
    if (e.target.closest("button, a, input, select, textarea")) return;
    const tr = e.target.closest("[data-dt-row]");
    if (tr) {
      const row = st.rows[Number(tr.dataset.dtRow)];
      if (row) { inspectRecord(st.opts.title || "Record detail", row,
        st.opts.source || "API record"); rerender(null); }
    }
  });
}
function mountTables(root) {
  (root || document).querySelectorAll("[data-dense-table]")
    .forEach(mountTable);
}

/* Generic dense table. preferred: column order; actions(row)->html
   (already escaped ids); opts: {id, timeField, title, source,
   selectedValue, pageSize}. Search, sort, pagination, expandable
   detail and row inspection come from the dense-table helper. */
function table(rows, preferred, actions, emptyText, opts) {
  // Some API lists are plain strings (e.g. mock_services); wrap them
  // so column lookup below cannot throw on a non-object row.
  rows = (rows || []).map((r) => (isObj(r) ? r : { value: r }));
  opts = opts || {};
  if (!rows.length)
    return stateBox("empty", emptyText ||
      "No records. Nothing has been created or imported yet.");
  let cols = (preferred || []).filter((c) => rows.some((r) => r && c in r));
  cols = cols.filter((c, i) => cols.indexOf(c) === i);
  if (cols.includes("id") && cols.some((c) => /_id$/.test(c)) &&
      rows.every((r) => !r.id ||
        cols.filter((c) => /_id$/.test(c)).some((c) => r[c] === r.id)))
    cols = cols.filter((c) => c !== "id");
  if (cols.length < 4) {
    const priority = ["title", "summary", "name", "label", "id",
      "alert_id", "incident_id", "event_id", "severity", "status",
      "timestamp", "created_at", "source", "role", "detail",
      "description", "mock", "connected"];
    priority.forEach((c) => {
      if (cols.length < 9 && !cols.includes(c) &&
          rows.some((r) => r && c in r)) cols.push(c);
    });
    rows.forEach((r) => Object.keys(r || {}).forEach((k) => {
      if (cols.length < 9 && !cols.includes(k) &&
          !isObj(r[k])) cols.push(k);
    }));
  }
  if (!cols.length) {
    const seen = [];
    rows.forEach((r) => Object.keys(r || {}).forEach((k) => { if (!seen.includes(k)) seen.push(k); }));
    cols = seen.slice(0, 9);
  }
  const id = opts.id || ("dt" + (++denseTableSeq));
  const prior = appState.tables[id] || {};
  denseTables[id] = {
    rows: rows, cols: cols, actions: actions, emptyText: emptyText,
    opts: opts, search: opts.search || prior.search || "",
    sortKey: null, sortDir: 1, page: 0,
    pageSize: opts.pageSize || 25, from: "", to: "", expanded: {},
  };
  return '<div class="dense-table" data-dense-table="' + esc(id) +
    '" id="' + esc(id) + '">' + denseTableInner(id) + "</div>";
}
function kvTable(obj, emptyText) {
  if (!isObj(obj) || !Object.keys(obj).length)
    return '<div class="empty">' + esc(emptyText || "No data returned by the API.") + "</div>";
  let html = '<div class="table-wrap"><table class="kv"><tbody>';
  Object.keys(obj).forEach((k) => {
    const v = obj[k];
    let cell;
    if (k === "db_bytes" || /_bytes$/.test(k)) cell = esc(fmtBytes(v));
    else if (isObj(v) && !Array.isArray(v)) cell = kvTable(v);
    else if (Array.isArray(v) && v.length && v.every(isObj))
      cell = v.map((item) => kvTable(item)).join("");
    else cell = esc(displayText(fmtVal(v)));
    html += "<tr><td>" + esc(label(k)) + "</td><td>" + cell + "</td></tr>";
  });
  return html + "</tbody></table></div>";
}
function section(title, inner) { return "<h2>" + esc(title) + "</h2>" + inner; }
function note(text) { return '<p class="muted">' + esc(text) + "</p>"; }
function actionBtn(action, id, text, cls, disabledReason) {
  return '<button type="button" class="btn small ' + esc(cls || "") + '" data-action="' +
    esc(action) + '" data-id="' + esc(id) + '"' +
    (disabledReason ? ' disabled title="' + esc(disabledReason) + '"' : "") +
    ">" + esc(text) + "</button>";
}
function options(list, valueKey, textKey, selected) {
  return list.map((o) => {
    const v = isObj(o) ? o[valueKey] : o;
    const t = isObj(o) ? (o[textKey] || o[valueKey]) : o;
    return '<option value="' + esc(v) + '"' + (String(v) === String(selected) ? " selected" : "") +
      ">" + esc(displayText(t)) + "</option>";
  }).join("");
}
function flash(message, isError) {
  const el = document.getElementById("flash");
  el.textContent = message;
  el.className = "flash" + (isError ? " err" : "");
  el.hidden = false;
  clearTimeout(flash._t);
  flash._t = setTimeout(() => { el.hidden = true; }, 6000);
}
let navGeneration = 0;
function content(html) { const el = document.getElementById("content"); if (el) el.innerHTML = html; }
function formData(form) {
  const out = {};
  new FormData(form).forEach((v, k) => { out[k] = typeof v === "string" ? v.trim() : v; });
  form.querySelectorAll('input[type="checkbox"]').forEach((c) => { out[c.name] = c.checked; });
  Object.keys(out).forEach((k) => { if (out[k] === "") delete out[k]; });
  return out;
}

/* ---------- auth / shell ---------- */
function showLogin() {
  currentUser = null;
  document.getElementById("app-view").hidden = true;
  document.getElementById("login-view").hidden = false;
}
const STUDENT_PAGES = ["faculty", "settings", "replay", "training"];
function showApp() {
  document.getElementById("login-view").hidden = true;
  document.getElementById("app-view").hidden = false;
  // Students may only use their faculty page and account settings;
  // every other API page is viewer-rank and would only show 403s.
  const student = currentUser && currentUser.role === "student";
  document.querySelectorAll("#main-nav a").forEach((a) => {
    a.hidden = student && !STUDENT_PAGES.includes(a.dataset.page);
  });
  document.querySelectorAll("[data-nav-group]").forEach((g) => {
    const items = document.querySelector(
      '[data-nav-items="' + g.dataset.navGroup + '"]');
    const anyVisible = items && Array.from(
      items.querySelectorAll("a")).some((a) => !a.hidden);
    g.hidden = !anyVisible;
    if (items) items.hidden = !anyVisible ||
      g.getAttribute("aria-expanded") === "false";
  });
  document.getElementById("user-box").innerHTML =
    esc(currentUser.username) + ' <span class="role">(' +
    esc(currentUser.role || "") + ")</span>";
}
function setStatusBar(modeText, healthText, connectionText) {
  if (modeText)
    document.getElementById("status-mode").textContent = "Mode: " + modeText;
  if (healthText)
    document.getElementById("status-health").textContent =
      "Health: " + healthText;
  if (connectionText)
    document.getElementById("status-connection").textContent =
      "Connection: " + connectionText;
  document.getElementById("status-freshness").textContent =
    "Freshness: refreshed " + new Date().toLocaleTimeString();
}
async function refreshChrome() {
  try {
    const h = await get("/api/health");
    const badge = document.getElementById("health-badge");
    // /api/health reports integrity/services, not a top-level status.
    const ok = h && (h.status === "ok" || h.ok === true || h.healthy === true ||
      (h.integrity && h.integrity.ok === true));
    badge.textContent = "API: " + (h && h.status ? h.status : ok ? "ok" : "check health");
    badge.className = "badge " + (ok ? "ok" : "warn");
    setStatusBar(null, badge.textContent.replace("API: ", ""),
      navigator.onLine ? "online (API reachable)" : "offline");
  } catch (e) {
    const badge = document.getElementById("health-badge");
    badge.textContent = "API: unreachable"; badge.className = "badge bad";
    setStatusBar(null, "unreachable",
      "disconnected — API unreachable, data may be stale");
  }
  try {
    const mode = await get("/api/mode");
    const lab = mode && mode.laboratory;
    const badge = document.getElementById("mode-badge");
    badge.textContent = lab ? (mode.verified_laboratory ? "Laboratory — verified" : "Laboratory — not verified") : "Training mode";
    badge.className = "badge " + (lab ? "lab" : "warn");
    document.getElementById("lab-banner").hidden = !(lab && !mode.verified_laboratory);
    if (lab) document.getElementById("demo-banner").hidden = true;
    setStatusBar(lab ? "laboratory" : "training", null, null);
  } catch (e) { /* mode badge stays as checking */ }
  try {
    const ov = await get("/api/overview");
    if (!(ov && ov.mode === "laboratory"))
      document.getElementById("demo-banner").hidden = !(ov && ov.demo_data);
    const mocks = ov && ov.mock_services;
    const hasMock = Array.isArray(mocks) ? mocks.length > 0 : !!mocks;
    document.getElementById("mock-badge").hidden = !hasMock;
  } catch (e) { /* banner stays as-is; page render reports the error */ }
}
async function navigate(page) {
  if (!PAGES[page]) page = "overview";
  if (currentUser && currentUser.role === "student" &&
      !STUDENT_PAGES.includes(page)) page = "faculty";
  currentPage = page;
  const generation = ++navGeneration;
  document.getElementById("page-title").textContent = PAGES[page];
  document.querySelectorAll("#main-nav a").forEach((a) => {
    const active = a.dataset.page === page;
    a.classList.toggle("active", active);
    if (active) {
      const items = a.closest("[data-nav-items]");
      if (items) {
        items.hidden = false;
        const group = document.querySelector(
          '[data-nav-group="' + items.dataset.navItems + '"]');
        if (group) group.setAttribute("aria-expanded", "true");
      }
    }
  });
  closeInspector();
  content(stateBox("loading", "Loading " + PAGES[page] + "…"));
  try { await RENDER[page](); }
  catch (e) {
    if (generation !== navGeneration) return; // superseded page
    if (currentUser) {
      const kind = e.status === 403 ? "permission"
        : (e.status ? "empty" : "disconnected");
      const prefix = e.status === 403
        ? "Permission denied for your role: "
        : e.status ? "Could not load this page: "
        : "Disconnected — the API could not be reached: ";
      content(stateBox(kind, prefix + e.message));
    }
  }
  if (generation !== navGeneration) return;
  mountTables(document.getElementById("content"));
  refreshChrome();
}

/* ---------- pages ---------- */
async function pageOverview() {
  const ov = await get("/api/overview");
  const counts = (ov && ov.counts) || {};
  let html = "";
  if (ov && ov.demo_data)
    html += '<div class="panel"><strong>Training mode.</strong> Counts include training records, not real lab evidence.</div>';
  const keys = Object.keys(counts);
  html += section("Counts", keys.length
    ? table(keys.map((k) => ({ metric: label(k), count: counts[k] })),
        ["metric", "count"], null, "No counts returned yet.",
        { id: "overview-counts", title: "Count" })
    : stateBox("empty", "No counts returned yet. Create assets, VMs or an exercise, or import logs."));
  const mocks = items(ov && ov.mock_services) .length ? items(ov.mock_services)
    : (Array.isArray(ov && ov.mock_services) ? ov.mock_services : []);
  html += section("Services", mocks.length
    ? table(mocks.map((m) => isObj(m) ? m : { service: m, status: "Not connected" }),
        ["service", "name", "status", "connected", "detail"],
        null, "No mock services reported.")
    : note("No mock / not-connected services reported by the API."));
  if (ov && ov.adapters && Object.keys(ov.adapters).length) {
    const rows = Object.keys(ov.adapters).map((k) => {
      const a = ov.adapters[k] || {};
      return { adapter: k, status: a.status || "unknown",
               mock: a.mock === true, detail: a.detail || "" };
    });
    html += section("Infrastructure adapters", table(rows,
      ["adapter", "status", "mock", "detail"]));
  }
  const health = ov && ov.health;
  html += section("Health summary", Array.isArray(health)
    ? table(health, ["name", "service", "status", "detail", "checked_at"])
    : kvTable(isObj(health) ? health : {}, "No health summary returned. See System Health."));
  content(html);
}

async function pageAssets() {
  const rows = items(await get("/api/assets"));
  const form = '<div class="panel"><h3>Add asset</h3><form class="inline" id="asset-form">' +
    '<label>Name <input name="name" required placeholder="monitor-01"></label>' +
    '<label>Role <select name="role">' + options(["attacker", "victim", "monitor", "blue_team"]) + "</select></label>" +
    '<label>Host <input name="host" placeholder="role name only"></label>' +
    '<label>Address <input name="address" placeholder="lab address from the config"></label>' +
    '<label>OS <input name="operating_system" placeholder="Windows / Linux"></label>' +
    '<label>Status <select name="status">' + options(["active", "planned", "offline", "retired"]) + "</select></label>" +
    '<button class="btn primary" type="submit">Create asset</button></form>' +
    note("Use role names. Do not enter real lab addresses or credentials.") + "</div>";
  content(form + section("Assets", table(rows,
    ["id", "name", "role", "host", "address", "operating_system", "status", "instance_id", "updated_at"],
    (r) => actionBtn("asset-edit", r.id, "Edit") + actionBtn("asset-delete", r.id, "Delete", "danger"),
    "No assets yet. Add the attacker, victim, monitor and blue-team assets above.",
    { id: "assets-table", title: "Asset",
      selectedValue: appState.selectedAssetId })));
  document.getElementById("asset-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await post("/api/assets", formData(e.target)); flash("Asset created."); navigate("assets"); }
    catch (err) { flash(err.message, true); }
  });
}

async function pageVms() {
  const [vms, templates] = await Promise.all([
    get("/api/vms").then(items), get("/api/vm-templates").then(items).catch(() => []),
  ]);
  const form = '<div class="panel"><h3>Create virtual machine</h3><form class="inline" id="vm-form">' +
    '<label>Name <input name="name" required placeholder="victim-windows-01"></label>' +
    '<label>Template <select name="template_id">' +
      (templates.length ? options(templates, "id", "name") : '<option value="">(no templates returned)</option>') +
    "</select></label>" +
    '<label>Role <select name="role">' + options(["victim", "attacker", "monitor", "blue_team"]) + "</select></label>" +
    '<label>Instance ID <input name="instance_id" placeholder="PTI-01"></label>' +
    '<button class="btn primary" type="submit">Create VM</button></form>' +
    note("VM actions run against the configured hypervisor adapter. If it is a mock / not connected, " +
      "the API labels the result as such — no real machine is started.") + "</div>";
  content(form + section("Virtual machines", table(vms,
    ["id", "name", "role", "template", "template_id", "os", "status", "state", "instance_id", "snapshot", "updated_at"],
    (r) => actionBtn("vm-start", r.id, "Start", "",
        /running/i.test(r.status || r.state || "") ? "Already running" : "") +
      actionBtn("vm-stop", r.id, "Stop", "",
        /running/i.test(r.status || r.state || "") ? "" : "Not running") +
      actionBtn("vm-snapshot", r.id, "Snapshot") + actionBtn("vm-restore", r.id, "Restore") +
      actionBtn("vm-isolation", r.id, "Isolation") + actionBtn("vm-delete", r.id, "Delete", "danger"),
    "No virtual machines yet. Create one from a template above.")) +
    '<div id="vm-detail"></div>' +
    section("Templates", table(templates, ["id", "name", "os", "role", "description", "mock"],
      null, "No VM templates returned by the API.")));
  document.getElementById("vm-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await post("/api/vms", formData(e.target)); flash("VM created."); navigate("vms"); }
    catch (err) { flash(err.message, true); }
  });
}

async function pageNetwork() {
  const net = await get("/api/network");
  let html = note("Exercise, management and capture networks. Values come from the API; " +
    "placeholder / mock values are labelled and must be replaced during physical setup (see deployment guide).");
  if (Array.isArray(net) || (net && Array.isArray(net.items))) {
    html += table(items(net), ["id", "name", "role", "cidr", "subnet", "gateway", "status", "mock"],
      null, "No networks returned by the API.");
  } else if (isObj(net)) {
    html += section("Isolation", kvTable({
      isolation_status: net.isolation_status,
      all_isolated: net.all_isolated,
    }) + table(net.isolation || [],
      ["vm_id", "name", "isolated", "passed", "mock", "connected", "detail"],
      null, "No isolation checks returned. Unknown is not isolated."));
    const byRole = net.assets_by_role || {};
    Object.keys(byRole).forEach((role) => {
      html += section("Assets — " + displayStatus(role),
        table(byRole[role] || [],
          ["id", "name", "host", "address", "operating_system", "status",
           "instance_id", "updated_at"],
          null, "No assets in this role."));
    });
    if (Array.isArray(net.services) && net.services.length)
      html += section("Services", table(net.services,
        ["name", "service", "status", "connected", "mock", "detail",
         "checked_at"], null, "No services returned."));
    if (!Object.keys(net).length)
      html += '<div class="empty">No network data returned by the API.</div>';
  } else {
    html += '<div class="empty">No network data returned by the API.</div>';
  }
  content(html);
}

async function pageEvents() {
  const form = '<div class="panel"><h3>Import logs</h3><form id="import-form">' +
    '<div class="filters">' +
    '<label>Format <select name="format">' + options(["wazuh", "suricata", "sysmon", "zeek", "linux"]) + "</select></label>" +
    '<label>Instance ID <input name="instance_id" placeholder="PTI-01"></label>' +
    '<label>Exercise ID <input name="exercise_id" required placeholder="required"></label>' +
    '<label class="check"><input type="checkbox" name="synthetic" checked> Synthetic / demo data</label>' +
    '<button class="btn primary" type="submit">Import</button></div>' +
    '<label class="stacked-label">Log text (one record per line, exported from the tool)' +
    '<textarea name="text" required placeholder="Paste exported log lines here"></textarea></label>' +
    note("Imported text is treated as untrusted data, never as instructions. " +
      "Tick synthetic for demo data so it stays labelled.") + "</form></div>";
  const filters = '<form class="toolbar" id="event-filters">' +
    '<label>Kind <input name="kind" placeholder="endpoint / network / alert"></label>' +
    '<label>Severity <select name="severity"><option value="">any</option>' +
      options(["critical", "high", "medium", "low", "info"]) + "</select></label>" +
    '<label>Source <input name="source" placeholder="wazuh / suricata / sysmon"></label>' +
    '<label>Exercise ID <input name="exercise_id"></label>' +
    '<label>Instance ID <input name="instance_id" placeholder="PTI-01"></label>' +
    '<label>Search <input name="q" placeholder="text search"></label>' +
    '<button class="btn" type="submit">Apply filters</button></form>';
  content(form + section("Events", filters + '<div id="event-results"><div class="empty">Loading…</div></div>'));
  async function load(params) {
    appState.filters.events = params || {};
    const qs = new URLSearchParams(Object.assign({ limit: "100", offset: "0" }, params || {}));
    const rows = items(await get("/api/events?" + qs.toString()));
    document.getElementById("event-results").innerHTML = table(rows,
      ["event_id", "id", "timestamp", "kind", "severity", "source", "summary", "title", "role", "exercise_id", "instance_id"],
      null, "No events match. Import logs above, or clear the filters.",
      { id: "events-table", timeField: "timestamp", title: "Event" });
    mountTables(document.getElementById("event-results"));
  }
  document.getElementById("event-filters").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await load(formData(e.target)); } catch (err) { flash(err.message, true); }
  });
  document.getElementById("import-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const r = await post("/api/import", formData(e.target));
      flash("Import finished: " + fmtVal(isObj(r) ? (r.imported ?? r.count ?? r.message ?? "ok") : r));
      navigate("events");
    } catch (err) { flash(err.message, true); }
  });
  const priorFilters = appState.filters.events || {};
  const filterForm = document.getElementById("event-filters");
  Object.keys(priorFilters).forEach((k) => {
    if (filterForm.elements[k]) filterForm.elements[k].value = priorFilters[k];
  });
  await load(priorFilters);
}

async function pageAlerts() {
  const rows = items(await get("/api/alerts"));
  content(note("Alerts raised from imported events. Acknowledge when an analyst picks one up; close when resolved.") +
    section("Alerts", table(rows,
      ["alert_id", "event_id", "timestamp", "severity", "status", "summary", "title", "source", "exercise_id", "instance_id"],
      (r) => actionBtn("alert-ack", r.alert_id || r.id, "Acknowledge") +
        actionBtn("alert-close", r.alert_id || r.id, "Close"),
      "No alerts. Alerts appear after events are imported or an exercise runs.",
      { id: "alerts-table", timeField: "timestamp", title: "Alert" })));
}

async function pageIncidents() {
  const rows = items(await get("/api/incidents"));
  const form = '<div class="panel"><h3>Open incident</h3><form class="inline" id="incident-form">' +
    '<label>Summary <input name="summary" required placeholder="Suspicious process on victim"></label>' +
    '<label>Alert ID <input name="alert_id" required placeholder="from the Alerts page"></label>' +
    '<label>Exercise ID <input name="exercise_id" required></label>' +
    '<label>Instance ID <input name="instance_id" required placeholder="PTI-01"></label>' +
    '<label>Assigned to <input name="assigned_to" placeholder="username"></label>' +
    '<button class="btn primary" type="submit">Create incident</button></form></div>';
  content(form + section("Incidents", table(rows,
    ["incident_id", "id", "summary", "status", "alert_id", "assigned_to", "exercise_id", "instance_id", "created_at", "updated_at"],
    (r) => actionBtn("incident-status", r.incident_id || r.id, "Change status"),
    "No incidents yet. Open one above when an alert needs investigation.",
    { id: "incidents-table", timeField: "created_at",
      title: "Incident" })));
  document.getElementById("incident-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await post("/api/incidents", formData(e.target)); flash("Incident created."); navigate("incidents"); }
    catch (err) { flash(err.message, true); }
  });
}

async function pageExercises() {
  const [rows, scenarios] = await Promise.all([
    get("/api/exercises").then(items), get("/api/scenarios").then(items).catch(() => []),
  ]);
  const form = '<div class="panel"><h3>Create exercise</h3><form class="inline" id="exercise-form">' +
    '<label>Name <input name="name" required placeholder="First pilot exercise"></label>' +
    '<label>Scenario <select name="scenario_id">' +
      (scenarios.length ? options(scenarios, "id", "name") : '<option value="">(no scenarios returned)</option>') +
    "</select></label>" +
    '<label>Instance ID <input name="instance_id" placeholder="PTI-01"></label>' +
    '<button class="btn primary" type="submit">Create exercise</button></form>' +
    note("Live exercises need faculty approval. Start / stop / retest record the exercise state; " +
      "they do not launch attacks by themselves.") + "</div>";
  content(form + section("Exercises", table(rows,
    ["id", "name", "scenario", "scenario_id", "status", "state", "instance_id", "started_at", "ended_at", "created_at"],
    (r) => { const running = /running/i.test(r.status || r.state || "");
      const done = /complete|stopped|ended/i.test(r.status || r.state || "");
      return actionBtn("exercise-start", r.id, "Start", "",
          running ? "Already running" : done ? "Use Retest for a finished exercise" : "") +
        actionBtn("exercise-stop", r.id, "Stop", "",
          running ? "" : "Not running") +
        actionBtn("exercise-complete", r.id, "Complete", "",
          done ? "Already finished" : "") +
        actionBtn("exercise-retest", r.id, "Retest", "",
          running ? "Stop it before retesting" : "") +
        actionBtn("exercise-response", r.id, "Record response"); },
    "No exercises yet. Create one above.")) +
    section("Scenarios", table(scenarios, ["id", "name", "title", "description", "severity", "synthetic"],
      null, "No scenarios returned by the API.")));
  document.getElementById("exercise-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await post("/api/exercises", formData(e.target)); flash("Exercise created."); navigate("exercises"); }
    catch (err) { flash(err.message, true); }
  });
}

async function pageSandbox() {
  const data = await get("/api/sandbox");
  let html = note("Sandbox / isolation state for the victim environment. " +
    "A mock / not-connected adapter means no real hypervisor is attached yet — isolation is not proven until the lab acceptance tests pass.");
  if (Array.isArray(data) || (data && Array.isArray(data.items))) {
    html += table(items(data), ["id", "name", "vm", "status", "isolation", "snapshot", "mock", "detail"],
      null, "No sandbox records returned by the API.");
  } else if (isObj(data)) {
    Object.keys(data).forEach((k) => {
      const v = data[k];
      html += section(label(k), Array.isArray(v)
        ? table(v, ["id", "name", "status", "isolation", "mock", "detail"])
        : isObj(v) ? kvTable(v) : "<p>" + esc(fmtVal(v)) + badges(data) + "</p>");
    });
    if (!Object.keys(data).length) html += '<div class="empty">No sandbox data returned by the API.</div>';
  } else {
    html += '<div class="empty">No sandbox data returned by the API.</div>';
  }
  content(html);
}

async function pageAutomation() {
  const [auto, responses] = await Promise.all([
    get("/api/automation"), get("/api/automation/responses").then(items).catch(() => []),
  ]);
  let html = note("Automation proposes responses; a human approves or rejects each one. " +
    "Nothing here executes on its own, and the requester cannot approve their own request.");
  if (isObj(auto) && !Array.isArray(auto)) {
    Object.keys(auto).forEach((k) => {
      const v = auto[k];
      if (k === "responses") return;
      html += section(label(k), Array.isArray(v)
        ? table(v, ["id", "name", "status", "mock", "connected", "detail", "description"])
        : isObj(v) ? kvTable(v) : "<p>" + esc(fmtVal(v)) + badges(auto) + "</p>");
    });
  } else if (Array.isArray(auto)) {
    html += section("Automation services", table(auto, ["id", "name", "status", "mock", "detail"]));
  }
  const form = '<div class="panel"><h3>Request a response</h3><form class="inline" id="response-form">' +
    '<label>Title <input name="title" required placeholder="Isolate victim VM"></label>' +
    '<label>Exercise ID <input name="exercise_id"></label>' +
    '<label>Incident ID <input name="incident_id"></label>' +
    '<label>Description <input name="description" placeholder="What should happen, and why"></label>' +
    '<button class="btn primary" type="submit">Request approval</button></form></div>';
  html += form + section("Response requests", table(responses,
    ["id", "title", "status", "requested_by", "approved_by", "exercise_id", "incident_id", "created_at", "result"],
    (r) => actionBtn("response-approve", r.id, "Approve") + actionBtn("response-reject", r.id, "Reject", "danger") +
      actionBtn("response-result", r.id, "Record result"),
    "No response requests yet. Request one above; another person must approve it."));
  content(html);
  document.getElementById("response-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await post("/api/automation/responses", formData(e.target)); flash("Response requested."); navigate("automation"); }
    catch (err) { flash(err.message, true); }
  });
}

async function pageAi() {
  const [evaluation, fullEval, simulations] = await Promise.all([
    get("/api/ai/evaluate").catch((e) => ({ error: e.message })),
    get("/api/ai/evaluate-full").catch((e) => ({ error: e.message })),
    get("/api/ai/simulations").then(items).catch(() => []),
  ]);
  const form = '<div class="panel"><h3>Analyse events</h3><form class="inline" id="ai-form">' +
    '<label>Instance ID <input name="instance_id" placeholder="PTI-01"></label>' +
    '<label>Exercise ID <input name="exercise_id" required placeholder="required"></label>' +
    '<button class="btn primary" type="submit">Run analysis</button></form>' +
    note("Analysis is read-only and synthetic-only in this phase: it reads stored events and " +
      "suggests next steps. It does not run commands, and a human approves any response (Automation page).") +
    '<div id="ai-result"></div></div>';
  let html = form;
  html += section("Evaluation (labelled synthetic cases)",
    isObj(evaluation) && !evaluation.error
      ? (Array.isArray(evaluation.cases) || Array.isArray(evaluation.items)
          ? table(items(evaluation.cases ? { items: evaluation.cases } : evaluation),
              ["id", "name", "expected", "actual", "passed", "score"])
          : kvTable(evaluation))
      : '<div class="empty">No evaluation result returned' +
        (evaluation && evaluation.error ? ": " + esc(evaluation.error) : ".") + "</div>");
  html += section("Full evaluation — accuracy, hallucinations, evidence, latency",
    isObj(fullEval) && !fullEval.error
      ? kvTable({ accuracy: fullEval.accuracy,
          macro_precision: fullEval.macro_precision,
          macro_recall: fullEval.macro_recall,
          hallucination_rate: fullEval.hallucination_rate,
          evidence_quality: fullEval.evidence_quality,
          latency_ms: fullEval.latency_ms,
          resources: fullEval.resources, data: fullEval.data })
      : '<div class="empty">Full evaluation unavailable.</div>');
  html += section("Approved simulations catalogue", table(simulations,
    ["id", "name", "title", "description", "severity", "synthetic", "approved"],
    null, "No simulations returned by the API. Only pre-approved benign simulations may run."));
  content(html);
  document.getElementById("ai-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const box = document.getElementById("ai-result");
    box.innerHTML = '<div class="empty">Analysing…</div>';
    try {
      const r = await post("/api/ai/analyse", formData(e.target));
      let out = "";
      if (isObj(r)) {
        if (r.summary) out += "<h3>Summary</h3><p>" + esc(r.summary) + badges(r) + "</p>";
        const evidence = items(r.evidence ? { items: r.evidence } : r.evidence_ids ? { items: r.evidence_ids.map((id) => ({ id })) } : null);
        if (evidence.length) out += "<h3>Evidence</h3>" + table(evidence, ["id", "kind", "severity", "title", "message", "source"]);
        const recs = Array.isArray(r.recommendations) ? r.recommendations : [];
        if (recs.length) out += "<h3>Recommendations</h3><ul>" + recs.map((x) =>
          "<li>" + esc(isObj(x) ? (x.title || x.action || fmtVal(x)) : x) + "</li>").join("") + "</ul>";
        const rest = Object.assign({}, r);
        ["summary", "evidence", "evidence_ids", "recommendations"].forEach((k) => delete rest[k]);
        if (Object.keys(rest).length) out += "<h3>Details</h3>" + kvTable(rest);
      }
      box.innerHTML = out || '<div class="empty">Analysis returned no summary. Import events first, then retry.</div>';
    } catch (err) { box.innerHTML = '<div class="empty error">' + esc(err.message) + "</div>"; }
  });
}

async function pageReports() {
  const exercises = await get("/api/exercises").then(items).catch(() => []);
  const evidence = await get("/api/evidence").then(items).catch(() => []);
  const form = '<div class="panel"><h3>Exercise report</h3><form class="inline" id="report-form">' +
    '<label>Exercise <select name="exercise_id">' +
      (exercises.length ? options(exercises, "id", "name") : '<option value="">(no exercises yet)</option>') +
    "</select></label>" +
    '<label>or Exercise ID <input name="exercise_id_text" placeholder="paste an ID"></label>' +
    '<button class="btn primary" type="submit">Load report</button>' +
    '<button class="btn" type="button" id="report-download" disabled ' +
    'title="Load a report first">Download .md</button></form>' +
    '<span class="disabled-reason">Download enables after a report loads.</span>' +
    note("Reports are generated from stored records. Demo / synthetic records stay labelled in the report.") +
    '<div id="report-out"></div></div>';
  const evForm = '<div class="panel"><h3>Add evidence note</h3><form class="inline" id="evidence-form">' +
    '<label>Name <input name="name" required placeholder="Screenshot of alert"></label>' +
    '<label>SHA-256 <input name="sha256" required pattern="[0-9a-fA-F]{64}" placeholder="64 hex characters"></label>' +
    '<label>Exercise ID <input name="exercise_id"></label>' +
    '<label>Incident ID <input name="incident_id"></label>' +
    '<label>Note <input name="description" placeholder="where kept, outside Git"></label>' +
    '<label class="check"><input type="checkbox" name="synthetic"> Synthetic</label>' +
    '<button class="btn primary" type="submit">Add evidence</button></form>' +
    note("Keep real evidence files outside Git; record only a reference here.") + "</div>";
  content(form + evForm + section("Evidence", table(evidence,
    ["evidence_id", "id", "name", "sha256", "exercise_id", "incident_id", "registered_at", "description"],
    null, "No evidence records yet.")));
  document.getElementById("report-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const d = formData(e.target);
    const id = d.exercise_id_text || d.exercise_id;
    const out = document.getElementById("report-out");
    if (!id) { flash("Choose or enter an exercise ID first.", true); return; }
    try {
      const r = await get("/api/reports/" + encodeURIComponent(id));
      const text = typeof r === "string" ? r : (r && (r.markdown || r.report || r.text)) || JSON.stringify(r, null, 2);
      lastReport = { id: String(id), text: text };
      const dl = document.getElementById("report-download");
      dl.disabled = false; dl.title = "";
      out.innerHTML = '<pre class="report">' + esc(displayText(text)) + "</pre>";
    } catch (err) { out.innerHTML = '<div class="empty error">' + esc(err.message) + "</div>"; }
  });
  document.getElementById("report-download").addEventListener("click", () => {
    const blob = new Blob([lastReport.text], { type: "text/markdown" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "soc-report-" + lastReport.id.replace(/[^A-Za-z0-9_-]/g, "_") + ".md";
    a.click();
    URL.revokeObjectURL(a.href);
  });
  document.getElementById("evidence-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await post("/api/evidence", formData(e.target)); flash("Evidence added."); navigate("reports"); }
    catch (err) { flash(err.message, true); }
  });
}

async function pageHealth() {
  const h = await get("/api/health");
  let html = note("Backend and service health as reported by the API. " +
    "Mock / not-connected means that service is not attached to real lab equipment yet.");
  if (Array.isArray(h) || (h && Array.isArray(h.items))) {
    html += table(items(h), ["name", "service", "status", "connected", "mock", "detail", "checked_at"],
      null, "No health records returned.");
  } else if (isObj(h)) {
    const services = h.services || h.checks || h.components;
    const rest = Object.assign({}, h);
    ["services", "checks", "components"].forEach((k) => delete rest[k]);
    if (isObj(h.storage)) html += section("Storage", kvTable(h.storage));
    if (Object.keys(rest).length) html += section("Backend", kvTable(rest));
    if (Array.isArray(services))
      html += section("Services", table(services,
        ["name", "service", "status", "connected", "mock", "detail", "checked_at"],
        null, "No service health records returned."));
    else if (isObj(services)) html += section("Services", kvTable(services));
    if (!Object.keys(h).length) html += '<div class="empty">No health data returned by the API.</div>';
  } else {
    html += '<div class="empty">No health data returned by the API.</div>';
  }
  content(html);
}

async function pageSettings() {
  const [settings, users, audit, security, mfa, sessions] = await Promise.all([
    get("/api/settings").catch((e) => ({ error: e.message })),
    get("/api/users").then(items).catch(() => []),
    get("/api/audit").then(items).catch(() => []),
    get("/api/security").catch(() => ({})),
    get("/api/mfa/status").catch(() => ({})),
    get("/api/sessions").then(items).catch(() => []),
  ]);
  const settingsObj = isObj(settings) && !settings.error ? settings : {};
  const form = '<div class="panel"><h3>Platform settings (JSON)</h3>' +
    (settings && settings.error ? '<p class="error">' + esc(settings.error) + "</p>" : "") +
    '<form id="settings-form"><textarea class="wide" name="settings" spellcheck="false">' +
    esc(JSON.stringify(settingsObj, null, 2)) + "</textarea>" +
    '<p><button class="btn primary" type="submit">Save settings</button></p>' +
    note("Safety settings (offline operation, human approval, synthetic-only AI) cannot be " +
      "switched off here; the backend rejects unsafe values.") + "</form></div>";
  const userForm = '<div class="panel"><h3>Add user</h3><form class="inline" id="user-form">' +
    '<label>Username <input name="username" required autocomplete="off"></label>' +
    '<label>Password <input name="password" type="password" required autocomplete="new-password"></label>' +
    '<label>Role <select name="role">' + options(["admin", "analyst", "viewer", "faculty", "student"]) + "</select></label>" +
    '<button class="btn primary" type="submit">Create user</button></form>' +
    note("Passwords are sent only to this local backend and stored hashed. Never reuse a real password here.") + "</div>";
  const mfaForm = '<div class="panel"><h3>Multi-factor authentication (my account)</h3>' +
    kvTable({ enrolled: mfa.enrolled, confirmed: mfa.confirmed,
      recovery_codes_remaining: mfa.recovery_codes_remaining,
      tls: security.tls, mfa_required_roles: security.mfa_required_roles,
      session_idle_minutes: security.session_idle_minutes,
      session_absolute_hours: security.session_absolute_hours }) +
    '<form class="inline" id="mfa-enrol-form">' +
    '<button class="btn" type="submit">Enrol / re-enrol MFA</button></form>' +
    '<form class="inline" id="mfa-confirm-form">' +
    '<label>Code <input name="code" inputmode="numeric" required></label>' +
    '<button class="btn primary" type="submit"' +
    (mfa.enrolled && !mfa.confirmed ? "" : ' disabled title="Enrol MFA first"') +
    '>Confirm MFA</button></form>' +
    '<form class="inline" id="mfa-disable-form">' +
    '<label>Password <input name="password" type="password" required></label>' +
    '<button class="btn" type="submit"' +
    (mfa.enrolled ? "" : ' disabled title="MFA is not enrolled"') +
    '>Disable MFA</button></form>' +
    '<form class="inline" id="sessions-revoke-form">' +
    '<button class="btn" type="submit">Revoke my other sessions</button></form>' +
    '<div id="mfa-result"></div>' +
    note("Enrolment secret and recovery codes are shown once. Store them safely offline.") +
    "</div>";
  const isAdmin = currentUser && currentUser.role === "admin";
  content((isAdmin ? form + userForm
      : note("Platform settings, users and the audit log are admin-only. " +
          "Your account settings (MFA and sessions) are below.")) + mfaForm +
    section("My sessions", table(sessions,
      ["created_at", "last_seen_at", "expires_at", "current"], null,
      "No sessions returned.")) +
    (isAdmin
      ? section("Users", table(users, ["id", "username", "role", "created_at", "last_login"],
          null, "No users returned.")) +
        section("Audit log", table(audit,
          ["id", "timestamp", "time", "actor", "username", "action", "detail", "entity", "entity_id"],
          null, "No audit records yet."))
      : ""));
  if (isAdmin) document.getElementById("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    let parsed;
    try { parsed = JSON.parse(e.target.elements.settings.value); }
    catch (err) { flash("Settings are not valid JSON: " + err.message, true); return; }
    try { await put("/api/settings", parsed); flash("Settings saved."); navigate("settings"); }
    catch (err) { flash(err.message, true); }
  });
  if (isAdmin) document.getElementById("user-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await post("/api/users", formData(e.target)); flash("User created."); navigate("settings"); }
    catch (err) { flash(err.message, true); }
  });
  document.getElementById("mfa-enrol-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const r = await post("/api/mfa/enrol", {});
      document.getElementById("mfa-result").innerHTML = kvTable(r);
      flash("MFA enrolment started; confirm with a code from your authenticator.");
    } catch (err) { flash(err.message, true); }
  });
  document.getElementById("mfa-confirm-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await post("/api/mfa/confirm", formData(e.target)); flash("MFA confirmed."); navigate("settings"); }
    catch (err) { flash(err.message, true); }
  });
  document.getElementById("mfa-disable-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await post("/api/mfa/disable", formData(e.target)); flash("MFA disabled."); navigate("settings"); }
    catch (err) { flash(err.message, true); }
  });
  document.getElementById("sessions-revoke-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const r = await post("/api/sessions/revoke-all", {});
      flash("Revoked " + fmtVal(r.revoked) + " other session(s)."); navigate("settings");
    } catch (err) { flash(err.message, true); }
  });
}


async function pageDetection() {
  const [rules, mitre, lifecycle] = await Promise.all([
    get("/api/detection/rules").then(items), get("/api/detection/mitre").then(items),
    get("/api/detection/lifecycle").then(items).catch(() => [])]);
  const form = '<div class="panel"><h3>Evaluate rules over stored events</h3>' +
    '<form class="inline" id="detect-eval-form">' +
    '<label>Exercise <input name="exercise_id" placeholder="optional"></label>' +
    '<button class="btn primary" type="submit">Evaluate</button></form>' +
    note("Built-in defensive rules are seeded. Alerts are deduplicated; " +
      "re-running evaluation does not create copies.") +
    '<div id="detect-result"></div></div>';
  const createForm = '<div class="panel"><h3>Create custom rule (JSON)</h3>' +
    '<form id="rule-form"><textarea class="wide" name="rule" spellcheck="false">' +
    esc(JSON.stringify({ rule_id: "CUSTOM-001", title: "Example marker rule",
      severity: "medium", mitre_technique: "T1059",
      conditions: [{ field: "summary", operator: "contains", value: "marker" }],
      threshold: { count: 1, window_minutes: 10 } }, null, 1)) + "</textarea>" +
    '<p><button class="btn primary" type="submit">Create rule</button></p></form></div>';
  content(form + createForm + section("Detection rules", table(rules,
    ["rule_id", "title", "severity", "mitre_technique", "enabled", "version"],
    (r) => actionBtn("rule-delete", r.rule_id, "Delete"),
    "No detection rules yet.")) +
    section("Rule lifecycle", table(lifecycle,
      ["rule_id", "state", "author", "approved_by", "version",
       "deployed_version", "enabled"],
      (r) => actionBtn("lifecycle-validate", r.rule_id, "Validate") +
             actionBtn("lifecycle-approve", r.rule_id, "Approve") +
             actionBtn("lifecycle-prepare", r.rule_id, "Deploy") +
             actionBtn("lifecycle-rollback", r.rule_id, "Rollback") +
             actionBtn("lifecycle-retire", r.rule_id, "Retire"),
      "No lifecycle records yet.")) +
    note("Draft rules are disabled. Validation needs a clean " +
      "labelled run; approval needs a different person than the " +
      "author; deployment preparation enables the rule and " +
      "produces an offline bundle.") +
    section("MITRE ATT&CK mapping (bundled subset)", table(mitre,
      ["technique_id", "tactic", "name"], null, "No mapping returned.")));
  document.getElementById("detect-eval-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const r = await post("/api/detection/evaluate", formData(e.target));
      document.getElementById("detect-result").innerHTML =
        kvTable({ rules_evaluated: r.rules_evaluated,
          events_examined: r.events_examined,
          alerts_created: r.alerts_created, duplicates: r.duplicates });
      flash("Detection evaluation complete.");
    } catch (err) { flash(err.message, true); }
  });
  document.getElementById("rule-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    let parsed;
    try { parsed = JSON.parse(e.target.elements.rule.value); }
    catch (err) { flash("Rule is not valid JSON: " + err.message, true); return; }
    try { await post("/api/detection/rules", parsed); flash("Rule created."); navigate("detection"); }
    catch (err) { flash(err.message, true); }
  });
}

async function pageForensics() {
  const [timeline, report] = await Promise.all([
    get("/api/forensics/timeline"), get("/api/forensics/report")]);
  const verifyForm = '<div class="panel"><h3>Verify evidence integrity</h3>' +
    '<form class="inline" id="verify-form">' +
    '<label>Evidence ID <input name="evidence_id" required></label>' +
    '<label>Content <input name="content" placeholder="exact file content"></label>' +
    '<button class="btn primary" type="submit">Verify SHA-256 + custody</button></form>' +
    '<div id="verify-result"></div></div>';
  content(verifyForm + note("Chronological merge of events, alerts, incidents, evidence, " +
      "custody and audit records. Gaps over 30 minutes are marked.") +
    section("Timeline", table(items(timeline.entries ? {items: timeline.entries} : timeline),
      ["timestamp", "type", "kind", "summary", "title", "actor"], null,
      "No timeline entries yet. Import logs or run an exercise first.")) +
    section("Investigation report", '<div class="panel"><pre class="report">' +
      esc(displayText(report.markdown || fmtVal(report))) + "</pre></div>"));
  document.getElementById("verify-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const r = await post("/api/forensics/verify", formData(e.target));
      document.getElementById("verify-result").innerHTML = kvTable(
        { status: r.status, detail: r.detail, name: r.name });
    } catch (err) { flash(err.message, true); }
  });
}

async function pageIntel() {
  const iocs = await get("/api/threat-intel/iocs").then(items);
  const form = '<div class="panel"><h3>Add indicator (offline list)</h3>' +
    '<form class="inline" id="ioc-form">' +
    '<label>Type <select name="type">' +
    options(["ip", "domain", "url", "sha256", "md5", "email"]) + "</select></label>" +
    '<label>Value <input name="value" required></label>' +
    '<label>Source <input name="source" required placeholder="provenance"></label>' +
    '<label>Confidence <input name="confidence" type="number" min="0" max="100" value="50"></label>' +
    '<button class="btn primary" type="submit">Add IOC</button></form>' +
    '<form class="inline" id="ioc-match-form">' +
    '<button class="btn" type="submit">Match against stored events</button></form>' +
    '<div id="ioc-result"></div></div>';
  content(form + section("Indicators of compromise", table(iocs,
    ["ioc_id", "type", "value", "source", "confidence", "expires_at", "expired", "active"],
    (r) => actionBtn("ioc-delete", r.ioc_id, "Delete"),
    "No IOCs imported yet. Import an offline IOC file from the CLI or add one above.")));
  document.getElementById("ioc-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = formData(e.target);
    if (body.confidence) body.confidence = Number(body.confidence);
    try { await post("/api/threat-intel/iocs", body); flash("IOC added."); navigate("intel"); }
    catch (err) { flash(err.message, true); }
  });
  document.getElementById("ioc-match-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const r = await post("/api/threat-intel/match", {});
      document.getElementById("ioc-result").innerHTML = kvTable(
        { matches: (r.matches || []).length,
          alerts_created: r.alerts_created, duplicates: r.duplicates });
      flash("IOC matching complete.");
    } catch (err) { flash(err.message, true); }
  });
}

async function pageTopology() {
  const graph = await get("/api/topology");
  const nodes = graph.nodes || [], edges = graph.edges || [];
  const pos = graph.positions || {};
  const colours = { attacker: "#7d1a1a", victim: "#6b5510",
    monitor: "#2b3742", blue_team: "#205c20", firewall: "#45566a" };
  let svg = '<svg viewBox="0 0 1000 560" class="topology" role="img" ' +
    'aria-label="Network topology diagram">';
  edges.forEach((e) => {
    const a = pos[e.source] || pos[e.source_id] || {}, b = pos[e.target] || pos[e.target_id] || {};
    if (a.x === undefined || b.x === undefined) return;
    const observed = e.observed || e.kind === "observed" ||
      e.kind === "configured_and_observed";
    svg += '<line x1="' + esc(a.x) + '" y1="' + esc(a.y) + '" x2="' + esc(b.x) +
      '" y2="' + esc(b.y) + '" stroke="' + (observed ? "#205c20" : "#5c6b7a") +
      '" stroke-width="' + (observed ? 2.5 : 1.5) + '"' +
      (observed ? "" : ' stroke-dasharray="6 4"') + "><title>" +
      esc(displayStatus(e.kind || "") + " · count " + (e.count || 0)) + "</title></line>";
  });
  nodes.forEach((n) => {
    const p = pos[n.id] || pos[n.node_id] || { x: 500, y: 280 };
    const colour = colours[n.role] || "#45566a";
    svg += '<g><rect x="' + esc(p.x - 78) + '" y="' + esc(p.y - 24) +
      '" width="156" height="48" rx="2" fill="#ffffff" stroke="' + colour +
      '" stroke-width="2.5"><title>' + esc(fmtVal(n)) + "</title></rect>" +
      '<text x="' + esc(p.x) + '" y="' + esc(p.y - 2) +
      '" text-anchor="middle" font-size="13" font-weight="bold">' +
      esc(truncateText(displayName(n.label || n.name || n.id), 26)) + "</text>" +
      '<text x="' + esc(p.x) + '" y="' + esc(p.y + 15) +
      '" text-anchor="middle" font-size="11" fill="#45566a">' +
      esc([n.role, n.segment, n.kind].filter(Boolean)
        .map(displayStatus).join(" · ")) +
      "</text></g>";
  });
  svg += "</svg>";
  content(note("Configured paths are dashed grey; observed telemetry is solid green. " +
      "Hover a node or line for details. Empty means no assets or network events yet.") +
    '<div class="panel">' + svg + "</div>" +
    section("Edges", table(edges,
      ["source", "target", "kind", "count", "ports", "last_seen"], null,
      "No topology edges yet.")) +
    section("Source notes", kvTable({ notes: (graph.source_notes || []).join("; "),
      mode: graph.mode || "" })));
}

async function pageSoar() {
  const [playbooks, runs] = await Promise.all([
    get("/api/soar/playbooks").then(items), get("/api/soar/runs").then(items)]);
  const form = '<div class="panel"><h3>Start a defensive playbook run</h3>' +
    '<form class="inline" id="soar-form"><label>Playbook <select name="playbook_id">' +
    options(playbooks, "playbook_id", "title") + "</select></label>" +
    '<label>Incident <input name="incident_id" placeholder="optional"></label>' +
    '<label>Exercise <input name="exercise_id" placeholder="optional"></label>' +
    '<button class="btn primary" type="submit">Start run</button></form>' +
    note("Playbooks are guided manual/recorded steps with approvals. " +
      "Nothing is executed against infrastructure automatically.") + "</div>";
  content(form + section("Reviewed playbooks", table(playbooks,
    ["playbook_id", "title", "trigger"], null, "No playbooks returned.")) +
    section("Playbook runs", table(runs,
      ["run_id", "playbook_id", "status", "requester", "current_step"],
      (r) => actionBtn("soar-approve", r.run_id, "Approve step") +
             actionBtn("soar-advance", r.run_id, "Advance") +
             actionBtn("soar-cancel", r.run_id, "Cancel"),
      "No playbook runs yet.")));
  document.getElementById("soar-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await post("/api/soar/runs", formData(e.target)); flash("Playbook run started."); navigate("soar"); }
    catch (err) { flash(err.message, true); }
  });
}

async function pageFaculty() {
  const role = currentUser && currentUser.role;
  if (role !== "student" && role !== "faculty" && role !== "admin") {
    content('<div class="empty">The faculty console is for faculty, ' +
      "admin and student accounts. Your role (" + esc(role || "unknown") +
      ") has no faculty records.</div>");
    return;
  }
  if (role === "student") {
    const [assignments, report] = await Promise.all([
      get("/api/faculty/assignments").then(items), get("/api/faculty/report")]);
    content(section("My assignments", table(assignments,
      ["assignment_id", "title", "exercise_pack_id", "due_at"], null,
      "No assignments for you yet.",
      { id: "faculty-my-assignments", title: "Assignment" })) +
      section("My results", kvTable(report.summary || report)));
    return;
  }
  const [students, assignments, report] = await Promise.all([
    get("/api/faculty/students").then(items).catch(() => []),
    get("/api/faculty/assignments").then(items).catch(() => []),
    get("/api/faculty/report").catch(() => ({}))]);
  const studentForm = '<div class="panel"><h3>Add student</h3>' +
    '<form class="inline" id="student-form">' +
    '<label>Username <input name="username" required></label>' +
    '<label>Display name <input name="display_name" required></label>' +
    '<label>Class group <input name="class_group"></label>' +
    '<button class="btn primary" type="submit">Add student</button></form></div>';
  const assignForm = '<div class="panel"><h3>Create assignment</h3>' +
    '<form class="inline" id="assignment-form">' +
    '<label>Title <input name="title" required></label>' +
    '<label>Exercise pack <input name="exercise_pack_id" required placeholder="win-failed-logon"></label>' +
    '<label>Class group <input name="class_group"></label>' +
    '<label>Due <input name="due_at" type="datetime-local"></label>' +
    '<button class="btn primary" type="submit">Create assignment</button></form>' +
    note("Default rubric: detection 25, investigation 25, remediation 20, report 20, time 10.") + "</div>";
  const resultForm = '<div class="panel"><h3>Record result (rubric scores)</h3>' +
    '<form class="inline" id="result-form">' +
    '<label>Assignment <select name="assignment_id">' +
    options(assignments, "assignment_id", "title") + "</select></label>" +
    '<label>Student <select name="student_username">' +
    options(students, "username", "display_name") + "</select></label>" +
    '<label>Detection /25 <input name="detection" type="number" min="0" max="25" required></label>' +
    '<label>Investigation /25 <input name="investigation" type="number" min="0" max="25" required></label>' +
    '<label>Remediation /20 <input name="remediation" type="number" min="0" max="20" required></label>' +
    '<label>Report /20 <input name="report" type="number" min="0" max="20" required></label>' +
    '<label>Time /10 <input name="time" type="number" min="0" max="10" required></label>' +
    '<button class="btn primary" type="submit"' +
    (assignments.length && students.length ? "" :
      ' disabled title="Add a student and an assignment first"') +
    '>Record result</button>' +
    (assignments.length && students.length ? "" :
      '<span class="disabled-reason">Add a student and an assignment first.</span>') +
    '</form></div>';
  content(studentForm + assignForm + resultForm +
    section("Students", table(students,
      ["username", "display_name", "class_group"], null, "No students yet.",
      { id: "faculty-students", title: "Student" })) +
    section("Assignments", table(assignments,
      ["assignment_id", "title", "exercise_pack_id", "class_group", "due_at"], null,
      "No assignments yet.",
      { id: "faculty-assignments", title: "Assignment" })) +
    section("Class report", '<div class="panel"><pre class="report">' +
      esc(displayText(report.markdown || "No results recorded yet.")) + "</pre></div>"));
  document.getElementById("student-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await post("/api/faculty/students", formData(e.target)); flash("Student added."); navigate("faculty"); }
    catch (err) { flash(err.message, true); }
  });
  document.getElementById("assignment-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await post("/api/faculty/assignments", formData(e.target)); flash("Assignment created."); navigate("faculty"); }
    catch (err) { flash(err.message, true); }
  });
  document.getElementById("result-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = formData(e.target);
    const scores = {};
    ["detection", "investigation", "remediation", "report", "time"].forEach((k) => {
      scores[k] = Number(body[k]); delete body[k];
    });
    body.scores = scores;
    try { await post("/api/faculty/results", body); flash("Result recorded."); navigate("faculty"); }
    catch (err) { flash(err.message, true); }
  });
}

/* ---------- digital twin pages ---------- */
/* Provenance colours: observed green, configured grey dashed,
   inferred amber dashed, stale orange, unknown pale. Inferred is
   never shown as confirmed. */

function provenanceChip(value) {
  return chip(value || "unknown");
}

const TWIN_NODE_CAP = 500;
const TWIN_SEGMENT_ORDER = ["attacker", "exercise", "boundary",
  "management", "other"];

function twinNodeType(node) {
  const raw = String(node.type || node.kind || "").toLowerCase();
  const role = String(node.role || "").toLowerCase();
  const text = (raw + " " + role + " " +
    String(node.label || node.name || "")).toLowerCase();
  if (raw === "segment" || text.indexOf("segment") !== -1) return "segment";
  if (text.indexOf("firewall") !== -1) return "firewall";
  if (text.indexOf("switch") !== -1) return "switch";
  if (raw === "vm" || text.indexOf("virtual") !== -1) return "vm";
  if (text.indexOf("agent") !== -1) return "agent";
  if (text.indexOf("service") !== -1) return "service";
  if (role === "monitor" || text.indexOf("server") !== -1) return "server";
  return "endpoint";
}
/* Inline infrastructure symbols, one shape per node type. */
function nodeSymbol(type, x, y) {
  const s = 'fill="#ffffff" stroke="#2b3742" stroke-width="1.6"';
  const shapes = {
    server: '<rect x="' + (x - 13) + '" y="' + (y - 15) +
      '" width="26" height="30" rx="2" ' + s + "/>" +
      '<line x1="' + (x - 13) + '" y1="' + (y - 5) + '" x2="' + (x + 13) +
      '" y2="' + (y - 5) + '" stroke="#2b3742"/>' +
      '<line x1="' + (x - 13) + '" y1="' + (y + 5) + '" x2="' + (x + 13) +
      '" y2="' + (y + 5) + '" stroke="#2b3742"/>',
    endpoint: '<rect x="' + (x - 15) + '" y="' + (y - 13) +
      '" width="30" height="20" rx="2" ' + s + "/>" +
      '<line x1="' + x + '" y1="' + (y + 7) + '" x2="' + x + '" y2="' +
      (y + 14) + '" stroke="#2b3742"/>' +
      '<line x1="' + (x - 9) + '" y1="' + (y + 14) + '" x2="' + (x + 9) +
      '" y2="' + (y + 14) + '" stroke="#2b3742"/>',
    vm: '<rect x="' + (x - 14) + '" y="' + (y - 12) +
      '" width="28" height="24" rx="2" fill="#f2f4f6" ' +
      'stroke="#2b3742" stroke-width="1.6" stroke-dasharray="4 3"/>' +
      '<rect x="' + (x - 8) + '" y="' + (y - 6) +
      '" width="16" height="12" rx="2" ' + s + "/>",
    switch: '<rect x="' + (x - 17) + '" y="' + (y - 8) +
      '" width="34" height="16" rx="2" ' + s + "/>" +
      [-11, -4, 3, 10].map((dx) =>
        '<circle cx="' + (x + dx) + '" cy="' + y + '" r="2" fill="#2b3742"/>'
      ).join(""),
    firewall: '<rect x="' + (x - 16) + '" y="' + (y - 13) +
      '" width="32" height="26" rx="2" ' + s + "/>" +
      '<line x1="' + (x - 16) + '" y1="' + (y - 4) + '" x2="' + (x + 16) +
      '" y2="' + (y - 4) + '" stroke="#2b3742"/>' +
      '<line x1="' + (x - 16) + '" y1="' + (y + 5) + '" x2="' + (x + 16) +
      '" y2="' + (y + 5) + '" stroke="#2b3742"/>' +
      '<line x1="' + x + '" y1="' + (y - 13) + '" x2="' + x + '" y2="' +
      (y - 4) + '" stroke="#2b3742"/>' +
      '<line x1="' + (x - 8) + '" y1="' + (y - 4) + '" x2="' + (x - 8) +
      '" y2="' + (y + 5) + '" stroke="#2b3742"/>' +
      '<line x1="' + (x + 8) + '" y1="' + (y - 4) + '" x2="' + (x + 8) +
      '" y2="' + (y + 5) + '" stroke="#2b3742"/>',
    segment: '<rect x="' + (x - 17) + '" y="' + (y - 12) +
      '" width="34" height="24" rx="2" ' + s + "/>" +
      '<rect x="' + (x - 12) + '" y="' + (y - 7) +
      '" width="24" height="14" rx="2" fill="none" stroke="#5c6b7a"/>',
    agent: '<rect x="' + (x - 13) + '" y="' + (y - 13) +
      '" width="26" height="26" rx="2" ' + s + "/>" +
      '<circle cx="' + x + '" cy="' + y + '" r="6" fill="none" ' +
      'stroke="#2b3742" stroke-width="1.6"/>' +
      '<circle cx="' + x + '" cy="' + y + '" r="2" fill="#2b3742"/>',
    service: '<circle cx="' + x + '" cy="' + y + '" r="13" ' + s + "/>" +
      '<circle cx="' + x + '" cy="' + y + '" r="5" fill="none" ' +
      'stroke="#2b3742" stroke-width="1.6"/>',
  };
  return shapes[type] || shapes.endpoint;
}
function twinEdgeClass(edge) {
  const prov = String(edge.provenance ||
    (edge.observed ? "observed" : "configured")).toLowerCase();
  if (prov === "incident" || edge.incident === true ||
      Number(edge.alert_count || 0) > 0) return "edge-incident";
  if (prov === "observed") return "edge-observed";
  if (prov === "inferred") return "edge-inferred";
  if (prov === "stale") return "edge-stale";
  if (prov === "configured") return "edge-configured";
  return "edge-unknown";
}
function twinGroupKey(node, groupBy, view) {
  if (view === "logical" || groupBy === "type") return twinNodeType(node);
  if (groupBy === "provenance") return node.provenance || "unknown";
  if (groupBy === "role") return node.role || "unknown";
  return TWIN_SEGMENT_ORDER.includes(node.segment)
    ? node.segment : (node.segment || "other");
}
/* Deterministic layout: groups in a fixed order, nodes sorted by
   label then id inside each column. No randomness, stable between
   refreshes for the same data. */
function twinNodeWidth(node) {
  const name = displayName(node.label || node.name || node.id || "");
  return Math.max(168, Math.min(248, 92 + name.length * 7));
}
function twinLayout(nodes, groupBy, view) {
  const groups = {};
  nodes.forEach((n) => {
    const key = twinGroupKey(n, groupBy, view);
    (groups[key] = groups[key] || []).push(n);
  });
  const order = Object.keys(groups).sort((a, b) => {
    const ai = TWIN_SEGMENT_ORDER.indexOf(a);
    const bi = TWIN_SEGMENT_ORDER.indexOf(b);
    if (ai !== -1 || bi !== -1)
      return (ai === -1 ? 99 : ai) - (bi === -1 ? 99 : bi);
    return a.localeCompare(b);
  });
  const pos = {};
  let colX = 24;
  const groupBounds = {};
  order.forEach((key) => {
    const sorted = groups[key].slice().sort((a, b) =>
      String(a.id).localeCompare(String(b.id)));
    const widths = sorted.map((n) => twinNodeWidth(n));
    const colWidth = Math.max.apply(null, widths.concat([170])) + 28;
    let y = 76;
    sorted.forEach((n) => {
      const w = twinNodeWidth(n), h = 62;
      pos[n.id] = { x: colX + colWidth / 2, y: y + h / 2,
                    width: w, height: h, group: key };
      y += h + 30;
    });
    groupBounds[key] = { x: colX, width: colWidth, height: y };
    colX += colWidth + 18;
  });
  const maxHeight = Math.max.apply(null,
    order.map((k) => groupBounds[k].height).concat([300]));
  return { pos: pos, groups: order, groupBounds: groupBounds,
           width: Math.max(640, colX + 8),
           height: Math.max(300, maxHeight + 18) };
}
function twinFilteredNodes(nodes) {
  const st = appState.twin;
  return nodes.filter((n) => {
    const prov = String(n.provenance || "unknown").toLowerCase();
    if (st.provenance[prov] === false) return false;
    if (st.type && twinNodeType(n) !== st.type) return false;
    return true;
  });
}
function renderTwinGraph(twin, viewState) {
  const st = appState.twin;
  const all = twin.nodes || [];
  const filtered = twinFilteredNodes(all);
  const capped = filtered.length > TWIN_NODE_CAP;
  const nodes = filtered.slice(0, TWIN_NODE_CAP);
  const rendered = {};
  nodes.forEach((n) => { rendered[n.id] = true; });
  const edges = (twin.edges || []).filter(
    (e) => rendered[e.source] && rendered[e.target]);
  const layout = twinLayout(nodes, st.groupBy, st.view);
  const query = String(st.search || "").toLowerCase();
  let svg = '<svg id="twin-canvas" class="twin-canvas" viewBox="0 0 ' +
    esc(layout.width) + " " + esc(layout.height) + '" role="img" ' +
    'aria-label="Digital twin topology. Drag to pan, mouse wheel to zoom.">' +
    '<g id="twin-viewport" transform="translate(' + esc(viewState.panX) +
    " " + esc(viewState.panY) + ") scale(" + esc(viewState.zoom) + ')">';
  layout.groups.forEach((key) => {
    const b = layout.groupBounds[key];
    svg += '<rect x="' + esc(b.x) + '" y="36" width="' + esc(b.width) +
      '" height="' + esc(layout.height - 52) + '" rx="2" fill="#fbfcfc" ' +
      'stroke="#c3ccd4" stroke-dasharray="5 4"/>' +
      '<text x="' + esc(b.x + b.width / 2) + '" y="26" text-anchor="middle" ' +
      'font-size="12" font-weight="bold" fill="#45566a">' +
      esc(displayName(label(key))) + "</text>";
  });
  const pairSeen = {};
  edges.forEach((e) => {
    const a = layout.pos[e.source], b = layout.pos[e.target];
    if (!a || !b) return;
    const prov = e.provenance || (e.observed ? "observed" : "configured");
    const pair = [e.source, e.target].sort().join("|");
    const lane = pairSeen[pair] = (pairSeen[pair] || 0) + 1;
    const bend = (lane - 1) * 14;
    const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2 - bend;
    const path = e.source === e.target
      ? "M " + a.x + " " + (a.y - a.height / 2) + " C " +
        (a.x + 52) + " " + (a.y - 58) + ", " + (a.x - 52) + " " +
        (a.y - 58) + ", " + a.x + " " + (a.y - a.height / 2)
      : "M " + a.x + " " + a.y + " Q " + mx + " " + my + " " +
        b.x + " " + b.y;
    svg += '<path class="' + twinEdgeClass(e) + '" d="' + esc(path) +
      '" fill="none"><title>' +
      esc(displayStatus(prov) + " " + displayText(e.label || e.id || "") +
        (e.basis ? " — basis: " + e.basis : "")) + "</title></path>";
  });
  nodes.forEach((n) => {
    const p = layout.pos[n.id];
    const prov = String(n.provenance || "unknown").toLowerCase();
    const type = twinNodeType(n);
    const hay = JSON.stringify(n).toLowerCase();
    const hit = query && hay.indexOf(query) !== -1;
    const dimmed = query && !hit;
    const frameStroke = prov === "observed" ? "#205c20"
      : prov === "inferred" ? "#6b5510" : "#5c6b7a";
    const w = p.width, h = p.height;
    const name = displayName(n.label || n.name || n.id);
    const statusText = displayStatus(n.status || prov);
    svg += '<g class="twin-node' + (dimmed ? " dimmed" : "") +
      (hit ? " search-hit" : "") +
      (st.selectedNodeId === n.id ? " selected" : "") +
      '" data-twin-node="' + esc(n.id) + '" tabindex="0" role="button" ' +
      'aria-label="Inspect ' + esc(name) + '">' +
      '<rect class="node-frame" x="' + esc(p.x - w / 2) + '" y="' +
      esc(p.y - h / 2) + '" width="' + esc(w) + '" height="' + esc(h) +
      '" rx="2" fill="#ffffff" stroke="' + frameStroke +
      '" stroke-width="2"><title>' +
      esc(name + " · " + label(type) + " · " + displayStatus(prov) +
        (n.last_seen ? " · last update " + fmtTime(n.last_seen)
                     : " · not yet connected")) +
      "</title></rect>" +
      nodeSymbol(type, p.x - w / 2 + 24, p.y) +
      '<text x="' + esc(p.x + 18) + '" y="' + esc(p.y - 6) +
      '" text-anchor="middle" font-size="12" font-weight="bold" ' +
      'fill="#1c2733">' + esc(truncateText(name, 28)) + "</text>" +
      '<text x="' + esc(p.x + 18) + '" y="' + esc(p.y + 13) +
      '" text-anchor="middle" font-size="11" fill="' + frameStroke +
      '">' + esc(label(type) + " · " + statusText) + "</text></g>";
  });
  if (!nodes.length)
    svg += '<text x="320" y="120" text-anchor="middle" font-size="13" ' +
      'fill="#5c6b7a">No twin nodes match. Register assets, import logs, ' +
      "or clear the filters.</text>";
  svg += "</g></svg>";
  return { svg: svg, capped: capped, shown: nodes.length,
           total: filtered.length, all: all.length,
           width: layout.width, height: layout.height };
}
function twinHierarchyHtml(twin) {
  const nodes = twinFilteredNodes(twin.nodes || []);
  const bySegment = {};
  nodes.forEach((n) => {
    const seg = n.segment || "other";
    (bySegment[seg] = bySegment[seg] || []).push(n);
  });
  const order = Object.keys(bySegment).sort((a, b) => {
    const ai = TWIN_SEGMENT_ORDER.indexOf(a);
    const bi = TWIN_SEGMENT_ORDER.indexOf(b);
    if (ai !== -1 || bi !== -1)
      return (ai === -1 ? 99 : ai) - (bi === -1 ? 99 : bi);
    return a.localeCompare(b);
  });
  if (!order.length)
    return stateBox("empty",
      "No nodes in the hierarchy. Register assets or clear filters.");
  let shown = 0, html = "";
  order.forEach((seg) => {
    html += '<div class="hierarchy-segment">' + esc(displayStatus(seg)) +
      " (" + bySegment[seg].length + ")</div>";
    bySegment[seg].slice().sort((a, b) =>
      String(a.label || a.id).localeCompare(String(b.label || b.id)))
      .forEach((n) => {
        if (shown >= TWIN_NODE_CAP) return;
        shown += 1;
        html += '<button type="button" class="hierarchy-node' +
          (appState.twin.selectedNodeId === n.id ? " selected" : "") +
          '" data-twin-node="' + esc(n.id) + '">' +
          esc(displayName(n.label || n.id)) + " " + provenanceChip(n.provenance) +
          "</button>";
      });
  });
  if (nodes.length > shown)
    html += '<p class="disabled-reason">Hierarchy capped at ' +
      TWIN_NODE_CAP + " nodes; filter to narrow the list.</p>";
  return html;
}
function selectTwinNode(twin, nodeId) {
  const node = (twin.nodes || []).find((n) => n.id === nodeId);
  if (!node) return;
  appState.twin.selectedNodeId = node.id;
  appState.selectedAssetId = String(node.asset_id || node.id);
  appState.selectedRecord = node;
  document.querySelectorAll("[data-twin-node]").forEach((el) => {
    el.classList.toggle("selected", el.dataset.twinNode === node.id);
  });
  const edges = twin.edges || [];
  const deps = edges.filter(
    (e) => e.source === node.id || e.target === node.id);
  const depRows = deps.map((e) => ({
    direction: e.source === node.id ? "outgoing" : "incoming",
    peer: e.source === node.id ? e.target : e.source,
    provenance: e.provenance, label: e.label, count: e.count,
    last_seen: e.last_seen, basis: e.basis,
  }));
  const health = isObj(node.health) ? node.health : {};
  openInspector("Twin node — " + displayName(node.label || node.name || node.id),
    sourceLine("/api/twin", twin.generated_at) +
    "<p>Status " + chip(node.status || "unknown") + " Provenance " +
    provenanceChip(node.provenance) + " Type " +
    chip(twinNodeType(node)) + "</p>" +
    section("Properties", kvTable({
      id: node.id, asset_id: node.asset_id, label: node.label,
      kind: node.kind, role: node.role, segment: node.segment,
      address: node.address, host: node.host,
      operating_system: node.operating_system,
      os_provenance: node.os_provenance, source: node.source,
      first_seen: node.first_seen, last_seen: node.last_seen,
      confidence: node.confidence,
      health: health.status || node.health,
      event_counts: node.event_counts || {},
      event_sources: (node.event_sources || []).join(", "),
    })) +
    section("Dependencies", table(depRows,
      ["direction", "peer", "provenance", "label", "count", "last_seen"],
      null, "No dependencies recorded for this node.")) +
    section("Services, agents and controls", table(
      (node.services || []).concat(node.agents || [],
        node.controls || []),
      ["name", "type", "status", "provenance", "last_seen"],
      null, "No services, agents or controls matched to this node.")) +
    section("Unknown fields", table(node.unknown_fields || [],
      ["field", "reason", "provenance"], null,
      "No unknown fields recorded.")) +
    "<h3>Evidence</h3>" +
    '<p class="row-actions">' +
    '<button type="button" class="btn small" data-goto="events">Events</button>' +
    '<button type="button" class="btn small" data-goto="alerts">Alerts</button>' +
    '<button type="button" class="btn small" data-goto="reconstruction">Reconstruction</button>' +
    '<button type="button" class="btn small" data-goto="coverage">Coverage</button>' +
    '<button type="button" class="btn small" data-goto="reports">Evidence records</button></p>' +
    note("Evidence links keep this asset selected as context on the " +
      "Reconstruction and Coverage pages."));
}
function twinTimelineHtml(itemsList) {
  if (!itemsList.length)
    return stateBox("empty",
      "No events or alerts yet. Import logs or run an exercise; " +
      "the timeline fills from stored records.");
  const rows = itemsList.map((item) => ({
    timestamp: item.timestamp || item.created_at,
    title: displayText(item.summary || item.title || item.kind || "Record"),
    severity: item.severity || "info",
    system: displayName(item.system_label || item.system ||
      item.role || item.source_role || "Not recorded"),
    category: item.category_label || item.category || item.kind || "Event",
    source: item.source_label || item.source || "Not recorded",
    status: item.status_label || item.status || "Recorded",
    raw: item,
  }));
  return table(rows, ["timestamp", "title", "severity", "system",
    "category", "source", "status"], null, "No timeline records.",
    { id: "twin-timeline-table", title: "Timeline record",
      timeField: "timestamp", pageSize: 10 });
}
async function pageTwin() {
  const [twin, snapshots, events, alerts] = await Promise.all([
    get("/api/twin"),
    get("/api/twin/snapshots").then(items).catch(() => []),
    get("/api/events?limit=50&offset=0").then(items).catch(() => []),
    get("/api/alerts").then(items).catch(() => [])]);
  const nodes = twin.nodes || [], edges = twin.edges || [];
  const summary = twin.summary || {};
  const st = appState.twin;
  const timelineItems = events.concat(alerts).sort((a, b) =>
    String(b.timestamp || b.created_at || "")
      .localeCompare(String(a.timestamp || a.created_at || "")))
    .slice(0, 50);
  const types = [];
  nodes.forEach((n) => {
    const t = twinNodeType(n);
    if (!types.includes(t)) types.push(t);
  });
  types.sort();
  const provenances = ["observed", "configured", "inferred", "stale",
    "unknown"];
  const staleAge = twin.generated_at
    ? (Date.now() - Date.parse(twin.generated_at)) / 1000 : null;
  const isStale = staleAge !== null && twin.stale_after_seconds &&
    staleAge > twin.stale_after_seconds;
  const workspace =
    '<div class="twin-workspace" id="twin-workspace">' +
    '<div class="twin-toolbar" id="twin-toolbar">' +
    '<label>Search nodes <input type="search" id="twin-search" value="' +
    esc(st.search) + '" placeholder="label, role, address"></label>' +
    '<span class="toolbar-group" role="group" aria-label="Twin view">' +
    '<button type="button" class="btn small" data-twin-view="physical" ' +
    'aria-pressed="' + (st.view === "physical") + '">Physical</button>' +
    '<button type="button" class="btn small" data-twin-view="logical" ' +
    'aria-pressed="' + (st.view === "logical") + '">Logical</button></span>' +
    '<label>Group by <select id="twin-group">' +
    options(["segment", "type", "role", "provenance"], null, null,
      st.groupBy) + "</select></label>" +
    '<label>Snapshot <select id="twin-snapshot-select">' +
    '<option value="">current state</option>' +
    options(snapshots, "snapshot_id", "created_at") + "</select></label>" +
    '<span class="toolbar-group" role="group" aria-label="Zoom">' +
    '<button type="button" class="btn small" data-twin-zoom="in">Zoom in</button>' +
    '<button type="button" class="btn small" data-twin-zoom="out">Zoom out</button>' +
    '<button type="button" class="btn small" data-twin-zoom="reset">Reset view</button>' +
    '<button type="button" class="btn small" data-twin-zoom="fit">Fit to screen</button>' +
    '<button type="button" class="btn small" id="twin-fullscreen">Full screen</button></span>' +
    '<button type="button" class="btn small" id="twin-left-toggle" ' +
    'aria-expanded="true">Hierarchy panel</button>' +
    '<button type="button" class="btn small" id="twin-timeline-toggle" ' +
    'aria-expanded="true">Timeline</button>' +
    '<span class="twin-sync" id="twin-sync-status">Sync: generated ' +
    esc(twin.generated_at ? fmtTime(twin.generated_at) : "unknown") + " · mode " +
    esc(twin.mode || "unknown") + " · source /api/twin " +
    (twin.demo_data ? chip("training") + " " : "") +
    (isStale ? chip("stale") : chip("observed")) + "</span></div>" +
    '<div class="graph-guard" id="twin-graph-guard" hidden></div>' +
    '<div class="twin-body">' +
    '<div class="twin-left" id="twin-left-panel">' +
    "<h3>Filters</h3>" +
    '<div class="filter-checks" id="twin-provenance-filters">' +
    provenances.map((p) =>
      '<label><input type="checkbox" data-twin-provenance="' + esc(p) +
      '"' + (st.provenance[p] === false ? "" : " checked") + "> " +
      esc(displayStatus(p)) + "</label>").join("") + "</div>" +
    '<label class="stacked-label">Node type <select id="twin-type-filter">' +
    '<option value="">all types</option>' +
    options(types, null, null, st.type) + "</select></label>" +
    "<h3>Hierarchy by segment</h3>" +
    '<div id="twin-hierarchy"></div></div>' +
    '<div class="twin-centre">' +
    '<div class="twin-canvas-wrap" id="twin-canvas-wrap"></div>' +
    '<details class="twin-legend" id="twin-legend" open>' +
    "<summary>Legend</summary>" +
    '<span><span class="legend-line"></span>Seen in telemetry</span>' +
    '<span><span class="legend-line configured"></span>Registered</span>' +
    '<span><span class="legend-line inferred"></span>Unconfirmed</span>' +
    '<span><span class="legend-line stale"></span>Last update overdue</span>' +
    '<span><span class="legend-line incident"></span>Incident</span>' +
    "<span>Symbols: server, endpoint, VM (dashed), switch, firewall, " +
    "segment, agent, service. Unconfirmed links are never shown as confirmed.</span>" +
    "</details></div></div>" +
    '<div class="twin-timeline" id="twin-timeline">' +
    "<h3>Timeline — recent events and alerts</h3>" +
    '<div id="twin-timeline-body">' + twinTimelineHtml(timelineItems) +
    "</div></div></div>";
  const whatif =
    '<div class="panel" id="twin-whatif"><h3>What-if comparison ' +
    chip("prediction") + "</h3>" +
    note("Build a list of hypothetical changes and request a predicted " +
      "delta. A prediction is not observed state and changes nothing " +
      "in the twin or the lab.") +
    '<form class="inline" id="twin-whatif-form">' +
    '<label>Change <select id="twin-whatif-action">' +
    options(["isolate_vm", "disable_service", "remove_connection",
      "firewall_policy", "add_monitoring", "add_rule"]) +
    "</select></label>" +
    '<label>Target <select id="twin-whatif-target">' +
    (nodes.length
      ? options(nodes, "id", "label")
      : '<option value="">(no nodes)</option>') + "</select></label>" +
    '<label>Second target / value <input id="twin-whatif-value" ' +
    'placeholder="peer node, segment, service or technique"></label>' +
    '<button class="btn" type="button" id="twin-whatif-add">Add change</button>' +
    '<button class="btn primary" type="submit" id="twin-whatif-run" ' +
    'disabled title="Add at least one change first">Run prediction</button>' +
    '<span class="disabled-reason" id="twin-whatif-reason">' +
    "Add at least one change to enable prediction.</span></form>" +
    '<div class="whatif-changes" id="twin-whatif-changes">' +
    stateBox("empty", "No changes added yet.") + "</div>" +
    '<div id="twin-whatif-result"></div></div>';
  const form = '<div class="panel"><h3>Twin snapshots (historical states)</h3>' +
    '<form class="inline" id="twin-snapshot-form">' +
    '<button class="btn primary" type="submit">Save snapshot now</button></form>' +
    '<form class="inline" id="twin-diff-form">' +
    '<label>From <select name="a" id="twin-diff-a">' +
    options(snapshots, "snapshot_id", "created_at") + "</select></label>" +
    '<label>To <select name="b" id="twin-diff-b">' +
    options(snapshots, "snapshot_id", "created_at") + "</select></label>" +
    '<button class="btn" type="submit" id="twin-diff-btn"' +
    (snapshots.length < 2
      ? ' disabled title="Save at least two snapshots to compare"'
      : "") + ">Compare (before / after)</button>" +
    (snapshots.length < 2
      ? '<span class="disabled-reason">Save at least two snapshots ' +
        "to compare.</span>" : "") +
    '</form><div id="twin-diff-result"></div></div>';
  const nodeRows = nodes.map((n) => ({
    id: n.id, label: n.label || n.id, role: n.role, segment: n.segment,
    type: twinNodeType(n), provenance: n.provenance,
    operating_system: n.operating_system,
    os_provenance: n.os_provenance, last_seen: n.last_seen,
    health: n.health ? n.health.status : null,
    agents: (n.agents || []).map((a) => a.name || a).join(", "),
    unknown: (n.unknown_fields || []).map((u) => u.field || u).join(", "),
  }));
  content(contextBar() + note("Seen in telemetry, registered, unconfirmed and overdue states are kept separate; nothing is invented.") +
    sourceLine("/api/twin", twin.generated_at) +
    (isStale ? stateBox("stale",
      "Twin state may be out of date: generated " +
      fmtTime(twin.generated_at) +
      ", older than the " + twin.stale_after_seconds +
      "s threshold. Refresh before relying on it.") : "") +
    workspace + whatif +
    section("Summary", kvTable({
      generated_at: twin.generated_at, mode: twin.mode,
      demo_data: twin.demo_data, nodes: nodes.length, edges: edges.length,
      overdue_nodes: (summary.stale_nodes || []).map(displayName).join(", ") || "none",
      evidence_basis: summary.nodes_by_provenance || {},
    })) + form +
    section("Assets and roles", table(nodeRows,
      ["label", "role", "segment", "type", "provenance", "operating_system",
       "os_provenance", "last_seen", "health", "agents", "unknown"],
      null, "No assets or telemetry yet. Register assets or import logs.",
      { id: "twin-nodes-table", title: "Twin node",
        selectedValue: appState.selectedAssetId })) +
    section("Connections", table(edges,
      ["source", "target", "provenance", "label", "count", "last_seen",
       "confidence", "basis"], null, "No connections known yet.",
      { id: "twin-edges-table", title: "Twin connection" })) +
    section("Services and controls", table(
      (twin.services || []).concat(twin.controls || []),
      ["name", "status", "provenance", "last_seen", "detail"], null,
      "No services or controls reported.")) +
    section("Snapshots", table(snapshots,
      ["snapshot_id", "created_at", "instance_id", "exercise_id",
       "state_hash"], null, "No snapshots saved yet.")) +
    section("Source notes", kvTable({
      notes: (twin.source_notes || []).join("; ") })));
  wireTwinWorkspace(twin, snapshots, timelineItems);
  document.getElementById("twin-snapshot-form")
    .addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await post("/api/twin/snapshots", {});
        flash("Twin snapshot saved."); navigate("twin");
      } catch (err) { flash(err.message, true); }
    });
  document.getElementById("twin-diff-form")
    .addEventListener("submit", async (e) => {
      e.preventDefault();
      const body = formData(e.target);
      try {
        const diff = await get("/api/twin/snapshots/diff?a=" +
          encodeURIComponent(body.a) + "&b=" + encodeURIComponent(body.b));
        document.getElementById("twin-diff-result").innerHTML =
          '<pre class="report">' +
          esc(displayText(fmtVal(diff))) + "</pre>";
      } catch (err) { flash(err.message, true); }
    });
}
function wireTwinWorkspace(twin, snapshots, timelineItems) {
  const viewState = { zoom: 1, panX: 0, panY: 0 };
  const wrap = document.getElementById("twin-canvas-wrap");
  function renderGraph() {
    const result = renderTwinGraph(twin, viewState);
    wrap.innerHTML = String(result.svg);
    const guard = document.getElementById("twin-graph-guard");
    guard.hidden = !result.capped;
    if (result.capped)
      guard.textContent = "Large graph guard: showing " + result.shown +
        " of " + result.total + " filtered nodes (cap " +
        TWIN_NODE_CAP + "). Use search or the provenance / type " +
        "filters to narrow the graph.";
    document.getElementById("twin-hierarchy").innerHTML =
      twinHierarchyHtml(twin);
    const svg = document.getElementById("twin-canvas");
    if (svg) {
      svg.addEventListener("wheel", (e) => {
        e.preventDefault();
        viewState.zoom = Math.min(3, Math.max(0.3,
          viewState.zoom * (e.deltaY < 0 ? 1.12 : 0.89)));
        applyTransform();
      }, { passive: false });
      let drag = null;
      svg.addEventListener("pointerdown", (e) => {
        if (e.target.closest("[data-twin-node]")) return;
        drag = { x: e.clientX, y: e.clientY,
                 panX: viewState.panX, panY: viewState.panY };
        svg.setPointerCapture(e.pointerId);
      });
      svg.addEventListener("pointermove", (e) => {
        if (!drag) return;
        const scale = svg.viewBox.baseVal.width /
          Math.max(1, svg.clientWidth);
        viewState.panX = drag.panX + (e.clientX - drag.x) * scale;
        viewState.panY = drag.panY + (e.clientY - drag.y) * scale;
        applyTransform();
      });
      svg.addEventListener("pointerup", () => { drag = null; });
    }
  }
  function applyTransform() {
    const g = document.getElementById("twin-viewport");
    if (g) g.setAttribute("transform", "translate(" + viewState.panX +
      " " + viewState.panY + ") scale(" + viewState.zoom + ")");
  }
  renderGraph();
  if (appState.twin.selectedNodeId)
    selectTwinNode(twin, appState.twin.selectedNodeId);
  document.getElementById("twin-search").addEventListener("input", (e) => {
    appState.twin.search = e.target.value;
    renderGraph();
    const input = document.getElementById("twin-search");
    if (document.activeElement !== input) input.focus();
  });
  document.querySelectorAll("[data-twin-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      appState.twin.view = btn.dataset.twinView;
      document.querySelectorAll("[data-twin-view]").forEach((b) =>
        b.setAttribute("aria-pressed",
          String(b.dataset.twinView === appState.twin.view)));
      renderGraph();
    });
  });
  document.getElementById("twin-group").addEventListener("change", (e) => {
    appState.twin.groupBy = e.target.value; renderGraph();
  });
  document.getElementById("twin-type-filter")
    .addEventListener("change", (e) => {
      appState.twin.type = e.target.value; renderGraph();
    });
  document.querySelectorAll("[data-twin-provenance]").forEach((box) => {
    box.addEventListener("change", () => {
      appState.twin.provenance[box.dataset.twinProvenance] = box.checked;
      renderGraph();
    });
  });
  document.querySelectorAll("[data-twin-zoom]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const action = btn.dataset.twinZoom;
      if (action === "in")
        viewState.zoom = Math.min(3, viewState.zoom * 1.2);
      else if (action === "out")
        viewState.zoom = Math.max(0.3, viewState.zoom / 1.2);
      else if (action === "fit") {
        const svg = document.getElementById("twin-canvas");
        const vb = svg ? svg.viewBox.baseVal : null;
        viewState.zoom = vb ? Math.min(1.5, Math.max(0.2,
          Math.min(wrap.clientWidth / vb.width,
                   Math.max(320, wrap.clientHeight) / vb.height))) : 1;
        viewState.panX = 0; viewState.panY = 0;
      } else { viewState.zoom = 1; viewState.panX = 0; viewState.panY = 0; }
      applyTransform();
    });
  });
  const fsBtn = document.getElementById("twin-fullscreen");
  if (fsBtn) fsBtn.addEventListener("click", () => {
    const ws = document.getElementById("twin-workspace");
    if (document.fullscreenElement) document.exitFullscreen();
    else if (ws.requestFullscreen) ws.requestFullscreen();
    else flash("Full screen is not available in this browser.", true);
  });
  document.getElementById("twin-left-toggle")
    .addEventListener("click", (e) => {
      const panel = document.getElementById("twin-left-panel");
      panel.classList.toggle("collapsed");
      e.target.setAttribute("aria-expanded",
        String(!panel.classList.contains("collapsed")));
    });
  document.getElementById("twin-timeline-toggle")
    .addEventListener("click", (e) => {
      const panel = document.getElementById("twin-timeline");
      panel.classList.toggle("collapsed");
      e.target.setAttribute("aria-expanded",
        String(!panel.classList.contains("collapsed")));
    });
  document.getElementById("twin-snapshot-select")
    .addEventListener("change", (e) => {
      const snap = snapshots.find(
        (s) => String(s.snapshot_id) === String(e.target.value));
      if (!snap) { closeInspector(); return; }
      const to = document.getElementById("twin-diff-b");
      if (to) to.value = String(snap.snapshot_id);
      inspectRecord("Twin snapshot", snap, "/api/twin/snapshots");
    });
  document.getElementById("twin-workspace")
    .addEventListener("click", (e) => {
      const nodeEl = e.target.closest("[data-twin-node]");
      if (nodeEl) { selectTwinNode(twin, nodeEl.dataset.twinNode); return; }
      const item = e.target.closest("[data-timeline-index]");
      if (item) {
        const record = timelineItems[Number(item.dataset.timelineIndex)];
        if (record) inspectRecord("Timeline record", record,
          "events and alerts API");
      }
    });
  document.getElementById("twin-workspace")
    .addEventListener("keydown", (e) => {
      const nodeEl = e.target.closest
        ? e.target.closest("[data-twin-node]") : null;
      if (nodeEl && (e.key === "Enter" || e.key === " ")) {
        e.preventDefault();
        selectTwinNode(twin, nodeEl.dataset.twinNode);
      }
    });
  wireWhatIf(twin);
}
function wireWhatIf(twin) {
  const changes = [];
  const listBox = document.getElementById("twin-whatif-changes");
  const runBtn = document.getElementById("twin-whatif-run");
  const reason = document.getElementById("twin-whatif-reason");
  function renderChanges() {
    runBtn.disabled = !changes.length;
    runBtn.title = changes.length
      ? "" : "Add at least one change first";
    reason.textContent = changes.length
      ? changes.length + " change(s) ready. Prediction only; " +
        "nothing is applied."
      : "Add at least one change to enable prediction.";
    listBox.innerHTML = changes.length
      ? table(changes.map((c, i) => ({ change: i + 1, action: c.action,
          target: c.target, value: c.value || "" })),
          ["change", "action", "target", "value"], null,
          "No changes added yet.", { id: "twin-whatif-table" })
      : stateBox("empty", "No changes added yet.");
  }
  document.getElementById("twin-whatif-add")
    .addEventListener("click", () => {
      const target = document.getElementById("twin-whatif-target").value;
      if (!target) { flash("No target node available.", true); return; }
      const op = document.getElementById("twin-whatif-action").value;
      const value = document.getElementById("twin-whatif-value")
        .value.trim();
      const node = (twin.nodes || []).find((n) => n.id === target);
      const change = { op: op, action: op, target: target, value: value };
      if (op === "remove_connection") {
        change.source_id = target; change.target_id = value;
      } else if (op === "firewall_policy") {
        change.source_segment = node ? node.segment : "";
        change.target_segment = value; change.action = "block";
      } else if (op === "disable_service") {
        change.entity_id = target;
        if (value) change.service = value;
      } else if (op === "add_rule") {
        change.technique = value;
      } else {
        change.entity_id = target;
      }
      changes.push(change);
      renderChanges();
    });
  document.getElementById("twin-whatif-form")
    .addEventListener("submit", async (e) => {
      e.preventDefault();
      const box = document.getElementById("twin-whatif-result");
      box.innerHTML = stateBox("loading",
        "Requesting predicted delta…");
      try {
        const r = await post("/api/twin/whatif", { changes: changes });
        const delta = isObj(r)
          ? (r.predicted_delta || r.delta || r.prediction || r) : r;
        box.innerHTML =
          '<div class="prediction-note">Prediction — predicted delta ' +
          "only, not observed state. Nothing was changed.</div>" +
          (Array.isArray(delta)
            ? table(delta, null, null,
                "No predicted changes returned.",
                { id: "twin-whatif-result-table" })
            : kvTable(isObj(delta) ? delta : { result: delta },
                "No predicted delta returned."));
      } catch (err) {
        box.innerHTML = stateBox("disconnected",
          "What-if prediction unavailable: " + err.message +
          ". The prediction endpoint may not be deployed yet; " +
          "no state was changed and the twin above is unaffected.");
      }
    });
  renderChanges();
}


async function pageReconstruction() {
  const prior = appState.filters.reconstruction || {};
  const form = contextBar() +
    '<div class="panel"><h3>Reconstruct an incident</h3>' +
    '<form class="inline" id="recon-form">' +
    '<label>Exercise <input name="exercise_id" placeholder="optional" value="' +
    esc(prior.exercise_id || "") + '"></label>' +
    '<label>Incident <input name="incident_id" placeholder="optional" value="' +
    esc(prior.incident_id || "") + '"></label>' +
    '<button class="btn primary" type="submit">Reconstruct</button></form>' +
    note("Confirmed edges come from direct records. Inferred edges " +
      "are labelled with their basis and are not confirmed activity.") +
    "</div>";
  content(form + '<div id="recon-result"><div class="empty">' +
    "Choose an exercise or incident, or reconstruct everything stored." +
    "</div></div>");
  async function load(params) {
    appState.filters.reconstruction = params || {};
    const qs = new URLSearchParams(params || {});
    const report = await get("/api/reconstruction?" + qs.toString());
    const edges = (report.edges || []).map((e) => ({
      source: e.source_role || e.source, target: e.target_role || e.target,
      provenance: e.provenance, confirmed: e.confirmed,
      confidence: e.confidence, basis: e.basis,
      evidence: (e.evidence_event_ids || e.event_ids || []).join(", "),
    }));
    document.getElementById("recon-result").innerHTML =
      section("Affected assets", table(report.affected_assets || [],
        ["role", "asset_id", "label", "provenance"], null,
        "No affected assets identified.",
        { id: "recon-assets", title: "Affected asset",
          selectedValue: appState.selectedAssetId })) +
      section("Activity graph (edges)", table(edges,
        ["source", "target", "provenance", "confirmed", "confidence",
         "basis", "evidence"], null, "No relationships found.")) +
      section("MITRE ATT&CK mapping", table(report.mitre || [],
        ["technique", "tactic", "name", "provenance", "basis"], null,
        "No technique mapping from evidence.")) +
      section("Timeline", table(report.timeline || [],
        ["timestamp", "kind", "title", "summary", "severity", "role"],
        null, "No timeline entries.")) +
      section("Missing telemetry", table(report.missing_telemetry || [],
        ["role", "expected", "detail", "provenance"], null,
        "No missing telemetry identified.")) +
      section("Uncertain relationships", table(
        report.uncertain_relationships || [],
        ["source_role", "target_role", "provenance", "confidence",
         "basis"], null, "No uncertain relationships.")) +
      section("Evidence", table(report.evidence || [],
        ["evidence_id", "name", "integrity_status", "sha256"], null,
        "No evidence registered for this scope.")) +
      section("Report", '<div class="panel"><pre class="report">' +
        esc(displayText(report.markdown || "")) + "</pre></div>");
  }
  document.getElementById("recon-form").addEventListener("submit",
    async (e) => {
      e.preventDefault();
      try { await load(formData(e.target)); }
      catch (err) { flash(err.message, true); }
    });
  try { await load(prior); } catch (err) { flash(err.message, true); }
}

async function pageCoverage() {
  const [coverage, runs] = await Promise.all([
    get("/api/coverage"),
    get("/api/detection/validation-runs").then(items).catch(() => [])]);
  const summary = coverage.summary || {};
  const matrix = (coverage.matrix || []).map((row) => ({
    technique: row.technique, tactic: row.tactic, name: row.name,
    status: row.status,
    rules: (row.configured_rules || []).join(", "),
    validated_by: row.validated_by,
    missing: (row.missing_telemetry || []).join(", "),
    gap_reason: row.gap_reason,
  }));
  const form = '<div class="panel"><h3>Detection rule validation</h3>' +
    '<form class="inline" id="validate-form">' +
    '<button class="btn primary" type="submit">' +
    "Run labelled synthetic validation</button></form>" +
    note("Registered coverage means an enabled rule exists. Validated " +
      "coverage means labelled tests or observed alerts proved it. " +
      "Synthetic validation runs in an isolated store.") +
    '<div id="validate-result"></div></div>';
  content(contextBar() + form + section("Coverage summary", kvTable({
      total_techniques: summary.total,
      validated: summary.validated,
      configured: summary.configured,
      telemetry_missing: summary.telemetry_missing,
      blind: summary.blind,
      configured_percent: summary.configured_percent,
      validated_percent: summary.validated_percent,
      detection_latency: coverage.detection_latency || {},
      false_positive: coverage.false_positive || {},
      false_negative: coverage.false_negative || {},
    })) +
    section("MITRE ATT&CK coverage matrix", table(matrix,
      ["technique", "tactic", "name", "status", "rules",
       "validated_by", "missing", "gap_reason"], null,
      "No coverage data.")) +
    section("Endpoint monitoring coverage",
      table(coverage.endpoint_coverage || [],
        ["asset_id", "role", "agent_status", "provenance", "last_seen"],
        null, "No endpoint coverage data.",
        { id: "coverage-endpoints", title: "Endpoint coverage",
          selectedValue: appState.selectedAssetId })) +
    section("Network monitoring coverage",
      table(coverage.network_coverage || [],
        ["segment", "sensor_status", "provenance", "last_seen"], null,
        "No network coverage data.")) +
    section("Validation runs", table(runs,
      ["id", "label", "created_at", "dataset_size", "totals"], null,
      "No validation runs yet.")) +
    section("Source notes", kvTable({
      notes: (coverage.source_notes || []).join("; ") })));
  document.getElementById("validate-form").addEventListener("submit",
    async (e) => {
      e.preventDefault();
      try {
        const run = await post("/api/detection/validate", {});
        document.getElementById("validate-result").innerHTML =
          kvTable({ run_id: run.id, dataset_size: run.dataset_size,
            totals: run.totals || {}, data: run.data });
        flash("Rule validation complete. Refresh for updated coverage.");
      } catch (err) { flash(err.message, true); }
    });
}

async function pagePosture() {
  const posture = await get("/api/posture");
  const range = posture.range || {};
  const components = Object.keys(range.components || {}).map((name) => {
    const c = range.components[name] || {};
    return { component: name, weight: c.weight, score: c.score,
      confidence: c.confidence, provenance: c.provenance,
      evidence: (c.evidence || []).join("; "),
      unknown_reason: c.unknown_reason };
  });
  const assets = (posture.assets || []).map((a) => ({
    label: a.label || a.asset_id, role: a.role, segment: a.segment,
    provenance: a.provenance, score: a.score,
    confidence_percent: a.confidence_percent,
    score_range: a.score_range || [],
  }));
  content(note("Every score shows its calculation and evidence. " +
      "Missing information lowers confidence and widens the score " +
      "range; it never silently means secure or insecure.") +
    section("Range posture", kvTable({
      score: range.score, confidence_percent: range.confidence_percent,
      score_range: range.score_range || [],
      generated_at: posture.generated_at, mode: posture.mode,
      method: posture.method_text || posture.method || {},
    })) +
    section("Score components", table(components,
      ["component", "weight", "score", "confidence", "provenance",
       "evidence", "unknown_reason"], null, "No components scored.")) +
    section("Asset posture", table(assets,
      ["label", "role", "segment", "provenance", "score",
       "confidence_percent", "score_range"], null,
      "No assets to score yet.")) +
    section("Network posture", table(posture.networks || posture.segments || [],
      ["segment", "score", "confidence_percent", "score_range"], null,
      "No network segments scored.")));
}

async function pageAdaptive() {
  const data = await get("/api/adaptive/recommendations");
  const generated = (data.recommendations || []).map((r) => ({
    recommendation_id: r.recommendation_id, title: r.title,
    category: r.category, priority: r.priority,
    expected_impact: r.expected_impact, confidence: r.confidence,
    target: r.target || {},
    evidence: (r.evidence || []).join("; "),
    rollback_plan: r.rollback_plan,
  }));
  const stored = (data.stored || []).map((r) => {
    const rec = r.recommendation || r;
    return { id: r.id, title: rec.title, status: r.status,
      requested_by: r.requested_by, approved_by: r.approved_by,
      remediation_note: r.remediation_note };
  });
  const form = '<div class="panel"><h3>Record recommendations</h3>' +
    '<form class="inline" id="adaptive-form">' +
    '<button class="btn primary" type="submit">' +
    "Record all generated recommendations</button></form>" +
    note("Recommendations need approval by a different person. " +
      "Execution is manual/recorded only; nothing runs automatically.") +
    "</div>";
  content(form + section("Prioritized incidents",
      table(data.prioritized_incidents || [],
        ["incident_id", "priority", "priority_score", "status",
         "summary"], null, "No open incidents to prioritize.")) +
    section("Generated recommendations", table(generated,
      ["recommendation_id", "title", "category", "priority",
       "expected_impact", "confidence", "target", "evidence",
       "rollback_plan"], null,
      "No recommendations: no evidence-backed gaps found.")) +
    section("Stored recommendations (approval workflow)", table(stored,
      ["id", "title", "status", "requested_by", "approved_by",
       "remediation_note"],
      (r) => actionBtn("adaptive-approve", r.id, "Approve") +
             actionBtn("adaptive-reject", r.id, "Reject") +
             actionBtn("adaptive-remediate", r.id, "Remediated") +
             actionBtn("adaptive-evaluate", r.id, "Evaluate"),
      "No stored recommendations yet.")));
  document.getElementById("adaptive-form").addEventListener("submit",
    async (e) => {
      e.preventDefault();
      try {
        const r = await post("/api/adaptive/recommendations", {});
        flash("Recorded " + fmtVal(r.created) + " recommendation(s).");
        navigate("adaptive");
      } catch (err) { flash(err.message, true); }
    });
}

let replayTimer = null;
async function pageReplay() {
  const form = '<div class="panel"><h3>Historical replay (read-only)</h3>' +
    '<form class="inline" id="replay-form">' +
    '<label>Exercise <input name="exercise_id" placeholder="optional"></label>' +
    '<label>Incident <input name="incident_id" placeholder="optional"></label>' +
    '<button class="btn primary" type="submit">Load replay</button></form>' +
    note("Replay executes nothing and changes no infrastructure. " +
      "Students see only their own assigned exercises.") + "</div>";
  content(form + '<div id="replay-result"><div class="empty">' +
    "Load a replay to step through recorded frames.</div></div>");
  async function load(params) {
    const qs = new URLSearchParams(params || {});
    const replay = await get("/api/replay?" + qs.toString());
    const frames = replay.frames || [];
    let index = 0;
    const box = document.getElementById("replay-result");
    function renderFrame() {
      const frame = frames[index] || {};
      const state = frame.state_summary || {};
      box.innerHTML =
        section("Replay " + (replay.replay_id || ""), kvTable({
          frames_total: replay.frames_total,
          frame: frames.length ? (index + 1) + " / " + frames.length : 0,
          consistency_hash: replay.consistency_hash,
          executes: replay.executes,
          before: replay.before || {},
          after: replay.after || {},
        })) +
        '<div class="panel"><form class="inline" id="replay-controls">' +
        '<button class="btn" type="button" id="replay-prev">Previous</button>' +
        '<button class="btn" type="button" id="replay-play">Play</button>' +
        '<button class="btn" type="button" id="replay-pause" disabled title="Press Play first">Pause</button>' +
        '<button class="btn" type="button" id="replay-next">Next</button>' +
        '<label>Speed <input id="replay-speed" type="range" min="1" ' +
        'max="10" value="2"></label>' +
        '<label>Frame <input id="replay-seek" type="range" min="0" max="' +
        esc(Math.max(0, frames.length - 1)) + '" value="' + esc(index) +
        '"></label></form></div>' +
        section("Current frame", kvTable({
          index: frame.index, timestamp: frame.timestamp,
          kind: frame.kind, title: frame.title,
          summary: frame.summary, severity: frame.severity,
          role: frame.role, provenance: frame.provenance,
          active_edges: frame.active_edges || [],
          events_so_far: state.events_so_far,
          alerts_so_far: state.alerts_so_far,
          open_incidents: state.open_incidents,
          affected_roles: state.affected_roles || [],
        })) +
        section("Annotations", table(replay.annotations || [],
          ["frame_index", "author", "author_role", "note", "created_at"],
          null, "No faculty annotations yet.")) +
        '<div class="panel"><h3>Add annotation (faculty / analyst)</h3>' +
        '<form class="inline" id="replay-annotate-form">' +
        '<label>Note <input name="note" required></label>' +
        '<button class="btn" type="submit">Annotate this frame</button>' +
        "</form></div>" +
        section("All frames", table(frames,
          ["index", "timestamp", "kind", "title", "severity", "role",
           "provenance"], null, "No frames recorded for this scope."));
      const step = (delta) => {
        index = Math.min(Math.max(0, index + delta),
          Math.max(0, frames.length - 1));
        renderFrame();
      };
      document.getElementById("replay-prev")
        .addEventListener("click", () => step(-1));
      document.getElementById("replay-next")
        .addEventListener("click", () => step(1));
      document.getElementById("replay-seek")
        .addEventListener("input", (e) => {
          index = Number(e.target.value); renderFrame();
        });
      document.getElementById("replay-play")
        .addEventListener("click", () => {
          if (replayTimer) clearInterval(replayTimer);
          const speed = Number(
            document.getElementById("replay-speed").value) || 2;
          document.getElementById("replay-pause").disabled = false;
          replayTimer = setInterval(() => {
            if (index >= frames.length - 1) {
              clearInterval(replayTimer); replayTimer = null; return;
            }
            step(1);
          }, Math.max(100, 2000 / speed));
        });
      document.getElementById("replay-pause")
        .addEventListener("click", () => {
          if (replayTimer) clearInterval(replayTimer);
          replayTimer = null;
          document.getElementById("replay-pause").disabled = true;
        });
      document.getElementById("replay-annotate-form")
        .addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            await post("/api/replay/annotations", {
              replay_id: replay.replay_id,
              frame_index: (frames[index] || {}).index || 0,
              note: formData(e.target).note,
              exercise_id: replay.exercise_id,
            });
            flash("Annotation recorded."); load(params);
          } catch (err) { flash(err.message, true); }
        });
    }
    renderFrame();
  }
  document.getElementById("replay-form").addEventListener("submit",
    async (e) => {
      e.preventDefault();
      try { await load(formData(e.target)); }
      catch (err) { flash(err.message, true); }
    });
  try { await load({}); } catch (err) { flash(err.message, true); }
}


let validationBeforeState = null;
async function pageValidation() {
  const [campaignData, controls, gaps, simulations] = await Promise.all([
    get("/api/validation/campaigns"),
    get("/api/validation/controls"),
    get("/api/validation/gaps"),
    get("/api/validation/simulations").then(items)]);
  const campaigns = items(campaignData);
  const checkIds = Object.keys(campaignData.checks || {});
  const csum = controls.summary || {}, gsum = gaps.summary || {};
  let html = note("Continuous security validation. Campaigns and " +
    "simulations use labelled synthetic records in isolated stores; " +
    "a pass is not real-world proof. Controls and gaps judge stored " +
    "state only; unknown is never counted as a pass. Source: " +
    fmtVal(controls.generated_at) + " · mode " + fmtVal(controls.mode));
  const sev = gsum.by_severity || {};
  html += section("Control effectiveness", kvTable({
    pass: csum.pass, fail: csum.fail, unknown: csum.unknown,
    total: csum.total,
    effectiveness: (csum.effectiveness_percent === null ||
      csum.effectiveness_percent === undefined)
      ? "unknown" : csum.effectiveness_percent +
        "% of decided controls (unknown excluded)",
    gaps_total: gsum.total,
    gaps_by_severity: ["critical", "high", "medium", "low", "info"]
      .filter((x) => sev[x]).map((x) => x + " " + sev[x]).join(" · ") || "none",
  }));
  const campaignForm = '<div class="panel"><h3>Create campaign</h3>' +
    '<form class="inline" id="campaign-form">' +
    '<label>Name <input name="name" required></label>' +
    '<label>Checks (comma-separated) <input name="checks" size="42" value="' +
    esc(checkIds.join(",")) + '"></label>' +
    '<label>Simulations (comma-separated) <input name="simulations" size="30" ' +
    'placeholder="BAS-T1110,BAS-T1136"></label>' +
    '<label>Interval minutes <input name="schedule_interval_minutes" ' +
    'type="number" min="1" placeholder="manual"></label>' +
    '<button class="btn primary" type="submit">Create campaign</button>' +
    '<button class="btn" type="button" id="run-due-btn"' +
    (campaigns.length ? "" : ' disabled title="No campaigns yet"') +
    '>Run due campaigns</button>' +
    '</form><div id="campaign-result"></div></div>';
  html += campaignForm + section("Validation campaigns", table(campaigns,
    ["id", "name", "instance_id", "exercise_id",
     "schedule_interval_minutes", "next_run_at", "last_run_at",
     "created_by"],
    (r) => actionBtn("campaign-run", r.id, "Run") +
           actionBtn("campaign-history", r.id, "History"),
    "No campaigns yet. Create one above.",
    { id: "validation-campaigns", title: "Campaign" }));
  const controlRows = (controls.checks || []).map((c) => ({
    check_id: c.check_id, category: c.category, status: c.status,
    expected: c.expected, observed: c.observed,
    evidence: (c.evidence || []).join("; "),
    provenance: c.provenance,
  }));
  html += '<div class="panel"><h3>Filter controls</h3>' +
    '<form class="inline" id="controls-filter">' +
    '<label>Search <input name="q" placeholder="check, category, evidence"></label>' +
    '<label>Status <select name="status">' +
    options(["", "pass", "fail", "unknown"]) + "</select></label>" +
    '<button class="btn" type="submit">Filter</button></form></div>' +
    section("Security controls", '<div id="controls-table">' +
      table(controlRows,
        ["check_id", "category", "status", "expected", "observed",
         "evidence", "provenance"], null,
        "No control checks returned.",
        { id: "validation-controls", title: "Control" }) + "</div>");
  html += section("Detection gaps", table(gaps.gaps || [],
    ["gap_id", "category", "severity", "title", "detail",
     "recommendation"], null,
    "No gaps from supplied inputs. Absent input is unknown, not healthy.",
    { id: "validation-gaps", title: "Gap" }));
  html += section("Benign simulations (isolated, synthetic)",
    table(simulations,
      ["simulation_id", "title", "technique", "exercise_pack_id",
       "expected_rule_ids", "record_count"],
      (r) => actionBtn("simulation-run", r.simulation_id, "Run"),
      "No simulations in the catalogue.",
      { id: "validation-simulations", title: "Simulation" }) +
    '<div id="simulation-result"></div>');
  html += '<div class="panel"><h3>Before / after comparison</h3>' +
    '<form class="inline" id="compare-form">' +
    '<button class="btn" type="button" id="capture-before-btn">' +
    "Capture current state as before</button>" +
    '<button class="btn primary" type="submit">Compare with current state</button>' +
    '</form><div id="compare-result"></div></div>';
  html += '<div class="panel"><h3>Assessment report</h3>' +
    '<form class="inline" id="assessment-form">' +
    '<label>Scope <select name="scope">' +
    options(["range", "exercise", "asset"]) + "</select></label>" +
    '<label>Asset ID <input name="asset_id"></label>' +
    '<label>Exercise ID <input name="exercise_id"></label>' +
    '<button class="btn primary" type="submit">Generate assessment</button>' +
    '</form><div id="assessment-result"></div></div>';
  html += '<div id="autonomous-section"></div>';
  content(html);
  renderAutonomousSection();
  document.getElementById("campaign-form").addEventListener("submit",
    async (e) => {
      e.preventDefault();
      const body = formData(e.target);
      body.checks = String(body.checks || "").split(",")
        .map((s) => s.trim()).filter(Boolean);
      body.simulations = String(body.simulations || "").split(",")
        .map((s) => s.trim()).filter(Boolean);
      if (body.schedule_interval_minutes)
        body.schedule_interval_minutes =
          Number(body.schedule_interval_minutes);
      try {
        await post("/api/validation/campaigns", body);
        flash("Campaign created."); navigate("validation");
      } catch (err) { flash(err.message, true); }
    });
  document.getElementById("run-due-btn").addEventListener("click",
    async () => {
      try {
        const r = await post("/api/validation/campaigns/run-due", {});
        document.getElementById("campaign-result").innerHTML =
          kvTable({ due: r.due, runs: (r.runs || []).length });
        flash("Due campaigns run.");
      } catch (err) { flash(err.message, true); }
    });
  document.getElementById("controls-filter").addEventListener("submit",
    (e) => {
      e.preventDefault();
      const body = formData(e.target);
      const q = String(body.q || "").toLowerCase();
      const rows = controlRows.filter((r) =>
        (!body.status || r.status === body.status) &&
        (!q || JSON.stringify(r).toLowerCase().includes(q)));
      document.getElementById("controls-table").innerHTML = table(rows,
        ["check_id", "category", "status", "expected", "observed",
         "evidence", "provenance"], null,
        "No controls match the filter.",
        { id: "validation-controls", title: "Control" });
      mountTables(document.getElementById("controls-table"));
    });
  document.getElementById("capture-before-btn").addEventListener("click",
    async () => {
      try {
        validationBeforeState = await get("/api/validation/state");
        flash("Before state captured.");
      } catch (err) { flash(err.message, true); }
    });
  document.getElementById("compare-form").addEventListener("submit",
    async (e) => {
      e.preventDefault();
      if (!validationBeforeState) {
        flash("Capture the before state first.", true); return;
      }
      try {
        const after = await get("/api/validation/state");
        const r = await post("/api/validation/compare",
          { before: validationBeforeState, after: after });
        document.getElementById("compare-result").innerHTML =
          '<div class="panel"><pre class="report">' +
          esc(displayText(fmtVal(r))) + "</pre></div>";
      } catch (err) { flash(err.message, true); }
    });
  document.getElementById("assessment-form").addEventListener("submit",
    async (e) => {
      e.preventDefault();
      const body = formData(e.target);
      const params = new URLSearchParams(body).toString();
      try {
        const r = await get("/api/validation/assessment?" + params);
        const blob = new Blob([r.markdown || ""],
          { type: "text/markdown" });
        const url = URL.createObjectURL(blob);
        document.getElementById("assessment-result").innerHTML =
          '<p><a class="btn" href="' + esc(url) +
          '" download="assessment.md">Download Markdown</a></p>' +
          '<div class="panel"><pre class="report">' +
          esc(displayText(r.markdown || fmtVal(r))) +
          "</pre></div>";
      } catch (err) { flash(err.message, true); }
    });
}

async function renderAutonomousSection() {
  const box = document.getElementById("autonomous-section");
  if (!box) return;
  let catalogue, requests;
  try {
    [catalogue, requests] = await Promise.all([
      get("/api/autonomous/catalogue").then(items),
      get("/api/autonomous/requests").then(items)]);
  } catch (e) {
    box.innerHTML = section("Approval-gated autonomous validation",
      '<div class="empty">Unavailable: ' + esc(e.message) + "</div>");
    return;
  }
  const form = '<div class="panel"><h3>Request validation run</h3>' +
    '<form class="inline" id="autonomous-form">' +
    '<label>Test IDs (comma-separated) <input name="test_ids" size="34" ' +
    'required placeholder="BAS-T1110"></label>' +
    '<label>Victim asset ID <input name="victim_asset_id" required></label>' +
    '<label>Exercise ID <input name="exercise_id" required></label>' +
    '<label>Window start <input name="window_start" required ' +
    'placeholder="2027-01-02T09:00:00+00:00"></label>' +
    '<label>Window end <input name="window_end" required ' +
    'placeholder="2027-01-02T11:00:00+00:00"></label>' +
    '<button class="btn primary" type="submit">Submit request</button>' +
    "</form>" +
    note("Approval-gated autonomous validation of predefined " +
      "non-destructive tests. An administrator who is not the " +
      "requester must approve the exact tests, victim, exercise " +
      "and window. The orchestrator executes nothing on the " +
      "victim; in the lab the instructor runs pack steps and the " +
      "orchestrator collects and analyses genuine records.") +
    '<div id="autonomous-result"></div></div>';
  box.innerHTML = section("Approval-gated autonomous validation", form) +
    section("Approved test catalogue", table(catalogue,
      ["test_id", "title", "technique", "exercise_pack_id",
       "expected_rule_ids", "timeout_seconds", "max_events"],
      null, "No approved tests in the catalogue.")) +
    section("Validation requests", table(requests,
      ["id", "status", "requested_by", "victim_asset_id",
       "exercise_id", "window_start", "window_end"],
      (r) => actionBtn("autonomous-approve", r.id, "Approve") +
             actionBtn("autonomous-reject", r.id, "Reject") +
             actionBtn("autonomous-run", r.id, "Run") +
             actionBtn("autonomous-stop", r.id, "Emergency stop") +
             actionBtn("autonomous-report", r.id, "Report"),
      "No validation requests yet."));
  document.getElementById("autonomous-form").addEventListener("submit",
    async (e) => {
      e.preventDefault();
      const body = formData(e.target);
      body.test_ids = String(body.test_ids || "").split(",")
        .map((s) => s.trim()).filter(Boolean);
      try {
        await post("/api/autonomous/requests", body);
        flash("Validation request submitted for approval.");
        navigate("validation");
      } catch (err) { flash(err.message, true); }
    });
}

/* ---------- shared helpers for team / training pages ----------
   These endpoints return one object with named lists (for example
   {targets: [...], assessments: [...]}). The helpers below also
   accept a bare list or {items: [...]} so a shape change on the
   server degrades to an empty table, never a broken page. */
function sectionList(data, key) {
  if (Array.isArray(data)) return key ? [] : data;
  if (!isObj(data)) return [];
  if (Array.isArray(data[key])) return data[key];
  if (isObj(data[key]) && Array.isArray(data[key].items))
    return data[key].items;
  if (!key && Array.isArray(data.items)) return data.items;
  return [];
}
function rowId(row, keys) {
  if (!isObj(row)) return "";
  const candidates = (keys || []).concat(["id"]);
  for (const k of candidates)
    if (row[k] !== null && row[k] !== undefined && row[k] !== "")
      return String(row[k]);
  return "";
}
function rowName(row) {
  if (!isObj(row)) return fmtVal(row);
  return displayName(row.name || row.title || row.label ||
    row.summary || row.username || rowId(row) || "Unnamed record");
}
function recordOptions(rows, idKeys, emptyText) {
  if (!rows.length)
    return '<option value="">' + esc(emptyText || "(none yet)") +
      "</option>";
  return rows.map((r) => {
    const id = rowId(r, idKeys);
    return '<option value="' + esc(id) + '">' + esc(rowName(r)) +
      "</option>";
  }).join("");
}
async function loadPageData(path) {
  try { return { data: await get(path), error: null }; }
  catch (e) { return { data: null, error: e }; }
}
function loadErrorBox(error, what) {
  if (!error) return "";
  const kind = error.status === 403 ? "permission"
    : (error.status ? "empty" : "disconnected");
  const prefix = error.status === 403
    ? "Permission denied for your role. " + what +
      " cannot be shown: "
    : error.status
      ? what + " could not be loaded: "
      : "Disconnected — the API could not be reached, so " +
        what.toLowerCase() + " may be missing or out of date: ";
  return stateBox(kind, prefix + error.message) ;
}
function pageSourceLine(data, fallback) {
  if (!isObj(data)) return "";
  const source = data.source || fallback;
  if (!source && !data.generated_at && !data.mode) return "";
  return sourceLine(source || "API record", data.generated_at) +
    (data.mode ? note("Mode: " + displayStatus(data.mode) +
      ". Training records stay labelled and are not real lab evidence.")
      : "");
}
function wireForm(id, page, successText, buildBody, path) {
  const form = document.getElementById(id);
  if (!form) return;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = form.querySelector('[type="submit"]');
    if (btn) btn.disabled = true;
    try {
      await post(path, buildBody(formData(e.target)));
      flash(successText);
      navigate(page);
    } catch (err) {
      flash(err.message, true);
      if (btn) btn.disabled = false;
    }
  });
}
function statusOf(row) {
  return String((isObj(row) &&
    (row.status || row.state || row.stage || row.decision)) || "").toLowerCase();
}
const TERMINAL_STATUSES = ["completed", "complete", "finished",
  "report_ready", "failed",
  "stopped", "cancelled", "canceled", "closed", "rejected",
  "remediated", "resolved", "done"];

async function pageRedTeam() {
  const loaded = await loadPageData("/api/redteam");
  const data = loaded.data || {};
  const targets = sectionList(data, "targets");
  const assessments = sectionList(data, "assessments");
  const vulnerabilities = sectionList(data, "vulnerabilities");
  const scenarios = sectionList(data, "scenarios");
  const campaigns = sectionList(data, "campaigns");
  const targetForm = '<div class="panel"><h3>Add target</h3>' +
    '<form class="inline" id="redteam-target-form">' +
    '<label>Name <input name="name" required ' +
    'placeholder="Windows Workstation"></label>' +
    '<label>Asset <input name="asset_id" ' +
    'placeholder="asset name or ID, if registered"></label>' +
    '<label>Scope <input name="scope" size="30" ' +
    'placeholder="What is in scope for testing"></label>' +
    '<label>Description <input name="description" size="30" ' +
    'placeholder="Why this target, and any limits"></label>' +
    '<button class="btn primary" type="submit">Add target</button>' +
    "</form>" + note("Use role names only. Targets are lab systems " +
      "approved for training; faculty approval is required before " +
      "any live exercise.") + "</div>";
  const assessmentForm = '<div class="panel">' +
    "<h3>Request assessment</h3>" +
    '<form class="inline" id="redteam-assessment-form">' +
    '<label>Title <input name="title" required ' +
    'placeholder="Failed-login detection check"></label>' +
    '<label>Target <select name="target_id" required>' +
    recordOptions(targets, ["target_id"],
      "(add a target first)") + "</select></label>" +
    '<label>Scenario <select name="scenario_id">' +
    '<option value="">(no scenario)</option>' +
    recordOptions(scenarios, ["scenario_id"]) + "</select></label>" +
    '<label>Objective <input name="objective" size="32" ' +
    'placeholder="What this assessment must prove"></label>' +
    '<label>Window start <input name="window_start" ' +
    'type="datetime-local"></label>' +
    '<label>Window end <input name="window_end" ' +
    'type="datetime-local"></label>' +
    '<button class="btn primary" type="submit"' +
    (targets.length ? ""
      : ' disabled title="Add a target first"') +
    ">Request assessment</button></form>" +
    note("An assessment runs only after approval by a person " +
      "other than the requester. Use Stop to end an approved or " +
      "running assessment at once.") + "</div>";
  content(loadErrorBox(loaded.error, "Red Team records") +
    pageSourceLine(data, "Red Team records") +
    note("Planned, approved testing against lab targets, and the " +
      "weaknesses it finds. Nothing here runs on a target by " +
      "itself; approved work is carried out by people in the lab.") +
    targetForm +
    section("Targets", table(targets,
      ["name", "title", "asset_id", "role", "scope", "status",
       "owner", "created_by", "updated_at", "created_at"],
      null,
      "No targets yet. Add the lab system to be tested above.",
      { id: "redteam-targets", title: "Target",
        source: "Red Team targets" })) +
    assessmentForm +
    section("Assessments", table(assessments,
      ["title", "name", "target_name", "target_id", "scenario_name",
       "scenario_id", "status", "requested_by", "approved_by",
       "window_start", "window_end", "created_at"],
      (r) => {
        const id = rowId(r, ["assessment_id"]);
        const st = statusOf(r);
        const approveOff = !id ? "No assessment ID returned"
          : (TERMINAL_STATUSES.includes(st) ||
             ["approved", "running", "active", "in_progress"]
               .includes(st))
            ? "Already decided or finished (" +
              displayStatus(st) + ")" : "";
        const stopOff = !id ? "No assessment ID returned"
          : TERMINAL_STATUSES.includes(st)
            ? "Already finished (" + displayStatus(st) + ")" : "";
        return actionBtn("redteam-approve", id, "Approve", "",
                 approveOff) +
               actionBtn("redteam-stop", id, "Stop", "danger",
                 stopOff);
      },
      "No assessments yet. Request one above; it needs approval " +
        "before any testing.",
      { id: "redteam-assessments", title: "Assessment",
        source: "Red Team assessments" })) +
    section("Vulnerabilities found", table(vulnerabilities,
      ["title", "name", "severity", "status", "target_name",
       "target_id", "assessment_id", "description",
       "recommendation", "found_at", "created_at"],
      null,
      "No vulnerabilities recorded. Findings from approved " +
        "assessments will appear here.",
      { id: "redteam-vulnerabilities", title: "Vulnerability",
        source: "Red Team findings" })) +
    section("Scenarios", table(scenarios,
      ["name", "title", "technique", "category", "status",
       "description", "exercise_pack_id"],
      null, "No scenarios in the catalogue yet.",
      { id: "redteam-scenarios", title: "Scenario",
        source: "Red Team scenarios" })) +
    section("Campaigns", table(campaigns,
      ["name", "title", "status", "target_name", "target_id",
       "assessment_count", "started_at", "finished_at",
       "created_by", "created_at"],
      null, "No campaigns yet.",
      { id: "redteam-campaigns", title: "Campaign",
        source: "Red Team campaigns" })));
  wireForm("redteam-target-form", "redteam", "Target added.",
    (body) => body, "/api/redteam/targets");
  wireForm("redteam-assessment-form", "redteam",
    "Assessment requested. It needs approval before testing.",
    (body) => { body.name = body.title; return body; },
    "/api/redteam/assessments");
}

async function pageBlueTeam() {
  const loaded = await loadPageData("/api/blueteam");
  const data = loaded.data || {};
  const queue = sectionList(data, "queue");
  const hunts = sectionList(data, "hunts");
  const remediations = sectionList(data, "remediations");
  const triageForm = '<div class="panel"><h3>Triage queue item</h3>' +
    '<form class="inline" id="blueteam-triage-form">' +
    '<label>Queue item <select name="queue_id" id="blueteam-queue-select" required>' +
    recordOptions(queue, ["queue_id", "alert_id", "incident_id"],
      "(queue is empty)") + "</select></label>" +
    '<label>Decision <select name="decision">' +
    options(["acknowledged", "investigating", "escalated",
      "false_positive", "closed"]) + "</select></label>" +
    '<label>Assigned to <input name="assigned_to" ' +
    'placeholder="username"></label>' +
    '<label>Note <input name="note" size="34" ' +
    'placeholder="What you saw, and what happens next"></label>' +
    '<button class="btn primary" type="submit"' +
    (queue.length ? "" : ' disabled title="Queue is empty"') +
    ">Record triage</button></form>" +
    note("Triage records a human decision. It changes no system " +
      "by itself; fixes are tracked as remediations below.") +
    "</div>";
  const huntForm = '<div class="panel"><h3>Start a hunt</h3>' +
    '<form class="inline" id="blueteam-hunt-form">' +
    '<label>Title <input name="title" required ' +
    'placeholder="Repeated failed logins overnight"></label>' +
    '<label>Hypothesis <input name="hypothesis" size="36" ' +
    'placeholder="What you expect to find, and where"></label>' +
    '<label>Data source <input name="data_source" ' +
    'placeholder="endpoint / network / alerts"></label>' +
    '<label>Scope <input name="scope" ' +
    'placeholder="assets or time range"></label>' +
    '<button class="btn primary" type="submit">Start hunt</button>' +
    "</form></div>";
  const remediationForm = '<div class="panel">' +
    "<h3>Record remediation</h3>" +
    '<form class="inline" id="blueteam-remediation-form">' +
    '<label>Title <input name="title" required ' +
    'placeholder="Block repeated failed logins"></label>' +
    '<label>Related item <input name="related_id" ' +
    'placeholder="queue, alert or incident reference"></label>' +
    '<label>Action taken <input name="action" size="36" ' +
    'placeholder="What was changed, by hand"></label>' +
    '<label>Owner <input name="assigned_to" ' +
    'placeholder="username"></label>' +
    '<label>Due <input name="due_at" type="datetime-local"></label>' +
    '<label>Status <select name="status">' +
    options(["planned", "in_progress", "completed"]) +
    "</select></label>" +
    '<button class="btn primary" type="submit">' +
    "Record remediation</button></form>" +
    note("Remediation is done by hand and recorded here; " +
      "nothing is applied automatically.") + "</div>";
  content(loadErrorBox(loaded.error, "Blue Team records") +
    pageSourceLine(data, "Blue Team records") +
    note("Defence work queue: triage what came in, hunt for what " +
      "was missed, and record fixes. An empty queue means nothing " +
      "is waiting — it does not prove the lab is safe.") +
    section("Work queue", table(queue,
      ["title", "summary", "name", "severity", "status",
       "source", "asset_name", "asset_id", "assigned_to",
       "created_at", "timestamp"],
      (r) => actionBtn("blueteam-triage-focus",
        rowId(r, ["queue_id", "alert_id", "incident_id"]),
        "Triage",
        "", rowId(r, ["queue_id", "alert_id", "incident_id"])
          ? "" : "No queue item ID returned"),
      "Queue is empty. New alerts and findings that need a " +
        "decision will appear here.",
      { id: "blueteam-queue", title: "Queue item",
        source: "Blue Team queue" })) +
    triageForm +
    huntForm +
    section("Threat hunts", table(hunts,
      ["title", "name", "status", "hypothesis", "data_source",
       "scope", "owner", "created_by", "findings_count",
       "created_at", "updated_at"],
      null,
      "No hunts yet. Start one above when you have a question " +
        "the alerts have not answered.",
      { id: "blueteam-hunts", title: "Hunt",
        source: "Blue Team hunts" })) +
    remediationForm +
    section("Remediations", table(remediations,
      ["title", "name", "status", "action", "assigned_to",
       "owner", "due_at", "related_id", "created_at",
       "completed_at"],
      null,
      "No remediations recorded yet. Record each fix above so " +
        "it can be checked later.",
      { id: "blueteam-remediations", title: "Remediation",
        source: "Blue Team remediations" })));
  wireForm("blueteam-triage-form", "blueteam", "Triage recorded.",
    (body) => {
      body.item_id = body.queue_id;
      body.status = body.decision;
      return body;
    }, "/api/blueteam/triage");
  wireForm("blueteam-hunt-form", "blueteam", "Hunt started.",
    (body) => { body.name = body.title; return body; },
    "/api/blueteam/hunts");
  wireForm("blueteam-remediation-form", "blueteam",
    "Remediation recorded.",
    (body) => { body.name = body.title;
      body.description = body.action; return body; },
    "/api/blueteam/remediations");
}

async function pageTraining() {
  const loaded = await loadPageData("/api/training");
  const data = loaded.data || {};
  const tracks = sectionList(data, "tracks");
  const assignments = sectionList(data, "assignments");
  const trackOptions = tracks.map((t) =>
    '<option value="' + esc(t.track_id || t.id || "") + '">' +
    esc(t.name || t.title || t.track_id || "") + "</option>").join("");
  const moduleOptions = tracks.flatMap((t) =>
    (t.modules || []).map((m) =>
      '<option value="' + esc(m.module_id || m.id || "") + '">' +
      esc((t.name || "") + " — " + (m.title || m.name || "")) +
      "</option>")).join("");
  const assignForm = '<div class="panel"><h3>Create training ' +
    'assignment</h3><form class="inline" ' +
    'id="training-assignment-form">' +
    '<label>Title <input name="title" required></label>' +
    '<label>Track <select name="track_id" required>' +
    trackOptions + "</select></label>" +
    '<label>Module <select name="module_id" required>' +
    moduleOptions + "</select></label>" +
    '<label>Exercise pack <input name="exercise_pack_id" ' +
    'required placeholder="pack reference"></label>' +
    '<label>Students <input name="student_usernames" ' +
    'placeholder="usernames, comma separated"></label>' +
    '<label>Class group <input name="class_group"></label>' +
    '<label>Due <input name="due_at" type="datetime-local">' +
    "</label>" +
    '<button class="btn primary" type="submit">' +
    "Create assignment</button></form>" +
    note("Faculty only. Students see only their own assignments " +
      "and evidence.") + "</div>";
  content(loadErrorBox(loaded.error, "Training records") +
    assignForm +
    pageSourceLine(data, "Training records") +
    note("Learning tracks and the work assigned from them. " +
      "Progress here comes from recorded results; a track with " +
      "no assignments has not been started by anyone yet.") +
    section("Tracks", table(tracks,
      ["name", "title", "status", "level", "category",
       "module_count", "assignment_count", "description",
       "updated_at"],
      null,
      "No training tracks yet. Tracks will appear here once " +
        "faculty publish them.",
      { id: "training-tracks", title: "Track",
        source: "Training tracks" })) +
    section("Assignments", table(assignments,
      ["title", "name", "track_name", "track_id", "status",
       "assigned_to", "student_username", "class_group",
       "progress_percent", "score", "due_at", "updated_at",
       "created_at"],
      null,
      "No assignments yet. Work given to students from a track " +
        "will appear here with its progress.",
      { id: "training-assignments", title: "Assignment",
        source: "Training assignments" })));
  wireForm("training-assignment-form", "training",
    "Training assignment created.", (body) => body,
    "/api/training/assignments");
}

/* ---------- research workspace ---------- */

/* A missing research value is "Unavailable", never zero and never a
   blank that could be read as a measured result. */
function researchUnavailable(value) {
  return value === null || value === undefined || value === "" ||
    (typeof value === "number" && !isFinite(value));
}
function researchVal(value) {
  if (researchUnavailable(value)) return "Unavailable";
  if (Array.isArray(value))
    return value.length ? value.map(researchVal).join(", ")
      : "Unavailable";
  if (isObj(value)) {
    const keys = Object.keys(value);
    return keys.length
      ? keys.map((k) => label(k) + ": " + researchVal(value[k]))
          .join("; ")
      : "Unavailable";
  }
  return fmtVal(value);
}
function researchPick(row, keys) {
  if (!isObj(row)) return null;
  for (const key of keys)
    if (!researchUnavailable(row[key])) return row[key];
  return null;
}
function researchCell(value) {
  if (researchUnavailable(value)) return "Unavailable";
  if (Array.isArray(value) || isObj(value)) return researchVal(value);
  return value;
}
/* Normalise one API row to the columns a section shows: aliases are
   folded together, missing columns become "Unavailable", and the
   original fields stay available in the expandable detail row. */
function researchRow(row, spec) {
  const base = isObj(row) ? row : { value: row };
  const out = {};
  Object.keys(base).forEach((k) => {
    out[k] = researchUnavailable(base[k]) ? "Unavailable" : base[k];
  });
  spec.forEach(([column, aliases]) => {
    out[column] = researchCell(researchPick(base, aliases));
  });
  return out;
}
function researchRows(list, spec) {
  return (Array.isArray(list) ? list : [])
    .map((row) => researchRow(row, spec));
}
/* null when the API did not return the field at all, so the page can
   say "Unavailable" instead of implying an empty, healthy result. */
function researchList(data, key) {
  if (!isObj(data)) return null;
  if (Array.isArray(data[key])) return data[key];
  if (isObj(data[key]) && Array.isArray(data[key].items))
    return data[key].items;
  return null;
}
function researchFairness(row) {
  const raw = researchPick(row,
    ["fairness_status", "fairness", "fair_status"]);
  if (typeof raw === "boolean") return raw ? "fair" : "not_fair";
  if (!researchUnavailable(raw)) {
    const s = String(raw).toLowerCase().replace(/[\s-]+/g, "_");
    if (["fair", "pass", "passed", "ok", "verified"].includes(s))
      return "fair";
    if (["not_fair", "unfair", "fail", "failed"].includes(s))
      return "not_fair";
    return s;
  }
  const flag = researchPick(row, ["fair", "is_fair", "fairness_ok"]);
  if (typeof flag === "boolean") return flag ? "fair" : "not_fair";
  const checks = isObj(row) ? row.fairness_checks : null;
  const list = Array.isArray(checks) ? checks
    : isObj(checks) ? Object.values(checks) : [];
  if (list.length) {
    const verdicts = list.map((check) => {
      if (typeof check === "boolean") return check;
      if (isObj(check)) {
        if (typeof check.passed === "boolean") return check.passed;
        if (typeof check.pass === "boolean") return check.pass;
        const s = String(check.status || "").toLowerCase();
        if (["pass", "passed", "ok", "fair"].includes(s)) return true;
        if (["fail", "failed", "not_fair", "unfair"].includes(s))
          return false;
      }
      return null;
    });
    if (verdicts.includes(false)) return "not_fair";
    if (verdicts.every((v) => v === true)) return "fair";
  }
  return "unavailable";
}
function researchComparisonRows(list) {
  const spec = [
    ["comparison", ["comparison", "label", "name", "title",
      "comparison_id", "id"]],
    ["configuration_a", ["configuration_a", "left_configuration",
      "config_a", "a", "left", "baseline"]],
    ["configuration_b", ["configuration_b", "right_configuration",
      "config_b", "b", "right", "treatment"]],
    ["metric", ["metric", "metric_name"]],
    ["value_a", ["value_a", "a_value", "configuration_a_value", "mean_a"]],
    ["value_b", ["value_b", "b_value", "configuration_b_value", "mean_b"]],
    ["difference", ["difference", "delta", "effect"]],
    ["sample_size", ["sample_size", "samples", "n"]],
  ];
  return (Array.isArray(list) ? list : []).map((row) => {
    const out = researchRow(row, spec);
    if (isObj(row) && Array.isArray(row.configurations) &&
        row.configurations.length >= 2) {
      if (out.configuration_a === "Unavailable")
        out.configuration_a = researchCell(row.configurations[0]);
      if (out.configuration_b === "Unavailable")
        out.configuration_b = researchCell(row.configurations[1]);
    }
    out.fairness_status = researchFairness(row);
    return out;
  });
}
function researchBaselineList(data, comparisons, statistics) {
  const explicit = researchList(data, "baselines") ||
    researchList(data, "baseline_comparisons") ||
    researchList(data, "baseline");
  if (explicit && explicit.length) return explicit;
  const fromComparisons = (comparisons || []).filter((row) => {
    if (!isObj(row)) return false;
    const kind = String(row.kind || row.type ||
      row.comparison_type || "").toLowerCase();
    return kind.includes("baseline") || row.is_baseline === true ||
      !researchUnavailable(row.baseline) ||
      !researchUnavailable(row.baseline_value) ||
      String(row.configuration_a || "").toLowerCase()
        .includes("baseline");
  });
  if (fromComparisons.length) return fromComparisons;
  if (isObj(statistics)) {
    const nested = statistics.baseline_comparison ||
      statistics.baseline || statistics.baselines;
    if (Array.isArray(nested)) return nested;
    if (isObj(nested) && Object.keys(nested).length) return [nested];
  }
  return explicit || [];
}
function researchEntryRows(value, nameKey, metaKeys) {
  if (Array.isArray(value)) return value;
  if (!isObj(value)) return [];
  const nested = value.items || value.measurements || value.readings ||
    value.metrics || value.records || value.evidence || value.trace ||
    value.steps;
  if (Array.isArray(nested)) return nested;
  const rows = [];
  Object.keys(value).forEach((key) => {
    if ((metaKeys || []).includes(key)) return;
    const entry = value[key];
    if (Array.isArray(entry)) {
      entry.forEach((item) => rows.push(isObj(item)
        ? Object.assign({}, item, { [nameKey]: item[nameKey] || key })
        : { [nameKey]: key, detail: item }));
    } else if (isObj(entry)) {
      rows.push(Object.assign({}, entry,
        { [nameKey]: entry[nameKey] || label(key) }));
    } else if (!researchUnavailable(entry)) {
      rows.push({ [nameKey]: label(key), value: entry,
        status: value.status || null,
        measured_at: value.measured_at || value.updated_at ||
          value.generated_at || null });
    }
  });
  return rows;
}
function researchStatisticRows(statistics) {
  const summaryKeys = ["value", "mean", "median", "std_dev",
    "standard_deviation", "min", "minimum", "max", "maximum",
    "confidence_interval", "sample_size", "undefined_reason"];
  const rows = [];
  function collect(prefix, value, depth) {
    if (Array.isArray(value)) {
      value.forEach((item) => collect(prefix, item, depth + 1));
      return;
    }
    if (!isObj(value)) {
      if (!researchUnavailable(value))
        rows.push({ metric: prefix || "Statistic", value: value });
      return;
    }
    const isSummary = summaryKeys.some((k) => k in value) ||
      !researchUnavailable(value.name) ||
      !researchUnavailable(value.metric);
    if (isSummary || depth >= 2) {
      rows.push(Object.assign({}, value, {
        metric: value.metric || value.name || prefix || "Statistic",
      }));
      return;
    }
    Object.keys(value).forEach((key) => {
      if (["status", "generated_at", "updated_at", "data_origin",
           "source", "note"].includes(key)) return;
      collect(prefix ? prefix + " — " + label(key) : label(key),
        value[key], depth + 1);
    });
  }
  collect("", statistics, 0);
  return rows;
}
function researchPlotUrl(plot) {
  const url = isObj(plot) && typeof plot.url === "string"
    ? plot.url.trim() : "";
  if (/^\/api\/research\/plots\/[A-Za-z0-9._-]+\.svg(\?[A-Za-z0-9._~%&=+-]*)?$/
      .test(url))
    return url;
  const name = researchPick(plot, ["name", "id", "plot", "title"]);
  if (!researchUnavailable(name))
    return "/api/research/plots/" +
      encodeURIComponent(String(name).replace(/\.svg$/i, "")) + ".svg";
  return null;
}

async function pageResearch() {
  const loaded = await loadPageData("/api/research/workspace");
  const data = isObj(loaded.data) ? loaded.data : {};
  const experiments = researchList(data, "experiments");
  const comparisons = researchList(data, "comparisons");
  const definitions = researchList(data, "definitions");
  const plots = researchList(data, "plots");
  const statistics = isObj(data.statistics) || Array.isArray(data.statistics)
    ? data.statistics : null;
  const measurements = isObj(data.measurements) ||
      Array.isArray(data.measurements) ? data.measurements : null;
  const evidenceTrace = isObj(data.evidence_trace) ||
      Array.isArray(data.evidence_trace) ? data.evidence_trace : null;
  const unavailable = (what) => loaded.error
    ? what + " unavailable: the research workspace could not be " +
      "loaded, so nothing here can be read as a result."
    : what + " unavailable: the API did not return this section. " +
      "Missing values are unknown, not zero.";

  /* Data origin stays visible on every render. Development fixture
     data is labelled as such and never presented as measurement. */
  const origin = researchPick(data,
    ["data_origin", "data_kind", "origin", "source_kind"]);
  const fixture = data.development_fixture === true ||
    data.fixture === true ||
    /fixture|development|synthetic|demo|simulat|training|mock/i
      .test(String(origin || ""));
  const originHtml = fixture
    ? '<div class="panel research-origin"><strong>Development ' +
      "fixture data.</strong> Records on this page are development " +
      "fixture / training data (data origin: " +
      esc(displayStatus(origin || "development_fixture")) +
      "), not measured laboratory evidence. Do not use them as " +
      "research results.</div>"
    : '<div class="context-bar"><span>Data origin: <strong>' +
      esc(researchUnavailable(origin)
        ? "Unavailable — the API did not label where this data came " +
          "from, so treat its provenance as unknown, not as " +
          "measured evidence"
        : displayStatus(origin)) + "</strong></span></div>";
  const countText = (list) => list === null ? "Unavailable"
    : String(list.length);
  const countsHtml = '<div class="context-bar">' +
    "<span>Experiments: <strong>" + esc(countText(experiments)) +
    "</strong></span><span>Comparisons: <strong>" +
    esc(countText(comparisons)) +
    "</strong></span><span>Graphs: <strong>" +
    esc(countText(plots)) + "</strong></span></div>";

  const experimentSpec = [
    ["experiment_id", ["experiment_id", "id"]],
    ["objective", ["objective", "title", "name"]],
    ["hypothesis", ["hypothesis"]],
    ["configuration", ["configuration", "config",
      "configuration_name", "hardware_config", "framework_config"]],
    ["scenario", ["scenario", "approved_scenario", "scenario_name",
      "scenario_id"]],
    ["status", ["status", "state"]],
    ["sample_size", ["sample_size", "sample_count", "repetitions",
      "runs", "n"]],
    ["created_at", ["created_at"]],
    ["updated_at", ["updated_at", "started_at"]],
  ];
  const createForm = '<div class="panel"><h3>Create experiment</h3>' +
    '<form class="inline" id="research-experiment-form">' +
    '<label>Objective <input name="objective" required size="34" ' +
    'placeholder="What this experiment must establish"></label>' +
    '<label>Hypothesis <input name="hypothesis" required size="34" ' +
    'placeholder="Expected result, stated before measuring"></label>' +
    '<label>Configuration <input name="configuration" required ' +
    'placeholder="complete_framework, unified_evidence, or B"></label>' +
    '<label>Scenario <input name="scenario" required ' +
    'placeholder="Scenario name or reference"></label>' +
    '<label>Baseline configuration ' +
    '<input name="baseline_configuration" ' +
    'placeholder="conventional_siem, or A (optional)"></label>' +
    '<label>Repetitions <input name="repetitions" type="number" ' +
    'min="1" step="1" placeholder="Optional"></label>' +
    '<label>Notes <input name="notes" size="28" ' +
    'placeholder="Optional"></label>' +
    '<button class="btn primary" type="submit"' +
    (loaded.error
      ? ' disabled title="Research workspace could not be loaded"'
      : "") + ">Create experiment</button>" +
    (loaded.error
      ? '<span class="disabled-reason">Unavailable until the ' +
        "research workspace loads.</span>" : "") +
    "</form>" +
    note("Creating an experiment records the plan only. It does not " +
      "run a live exercise; faculty approval is still required " +
      "before any live work, and results appear only after " +
      "measurements are recorded.") + "</div>";
  const experimentsHtml = section("Experiment management",
    createForm + table(researchRows(experiments, experimentSpec),
      ["experiment_id", "objective", "hypothesis", "configuration",
       "scenario", "status", "sample_size", "created_at", "updated_at"],
      null,
      experiments === null ? unavailable("Experiments")
        : "No experiments yet. Create one above; planned, running " +
          "and finished experiments will appear here.",
      { id: "research-experiments", title: "Experiment",
        source: "Research experiments", timeField: "created_at" }));

  const comparisonsHtml = section("Configuration A/B comparison",
    note("Configuration A and B are compared on the same metric. " +
      "The fairness status says whether the two sides were measured " +
      "under comparable conditions; a comparison without a fairness " +
      "status is Unavailable, not fair by default.") +
    table(researchComparisonRows(comparisons),
      ["comparison", "configuration_a", "configuration_b", "metric",
       "value_a", "value_b", "difference", "sample_size",
       "fairness_status"],
      null,
      comparisons === null ? unavailable("Comparisons")
        : "No A/B comparisons yet. Comparisons appear after two " +
          "configurations have been measured on the same metric.",
      { id: "research-comparisons", title: "Comparison",
        source: "Research comparisons" }));

  const measurementRows = researchEntryRows(measurements, "measurement",
    ["status", "state", "generated_at", "updated_at", "measured_at",
     "data_origin", "source", "note"]);
  const measurementStatus = researchPick(
    isObj(measurements) ? measurements : {}, ["status", "state"]) ||
    researchPick(measurementRows.find((r) => isObj(r) &&
      !researchUnavailable(r.status || r.state)) || {},
      ["status", "state"]);
  const liveNote = measurementRows.length &&
      /live|running|active|measuring/i.test(String(measurementStatus || ""))
    ? "Live measurement reported by the API (status: " +
      displayStatus(measurementStatus) + ")."
    : measurementRows.length
      ? "Measurement status: " +
        (researchUnavailable(measurementStatus)
          ? "Unavailable — the API returned measurements but did " +
            "not report whether measurement is live."
          : displayStatus(measurementStatus) +
            " — not reported as live.")
      : "Live measurement status: Unavailable — no measurements " +
        "have been reported.";
  const measurementsHtml = section("Live measurement status",
    note(liveNote + " Missing readings are Unavailable, not zero.") +
    table(researchRows(measurementRows, [
      ["measurement", ["measurement", "name", "metric", "title"]],
      ["value", ["value", "reading", "mean"]],
      ["unit", ["unit"]],
      ["status", ["status", "state", "measurement_status"]],
      ["source", ["source"]],
      ["sample_size", ["sample_size", "sample_count", "samples", "n"]],
      ["measured_at", ["measured_at", "updated_at", "timestamp",
        "generated_at"]],
    ]),
      ["measurement", "value", "unit", "status", "source",
       "sample_size", "measured_at"],
      null,
      measurements === null ? unavailable("Measurements")
        : "No measurements yet. Readings appear here once an " +
          "experiment records them.",
      { id: "research-measurements", title: "Measurement",
        source: "Research measurements" }));

  const baselineRows = researchBaselineList(data, comparisons, statistics);
  const baselineHtml = section("Baseline comparison",
    note("Each configuration is shown against its recorded " +
      "baseline. Without a baseline measurement there is nothing " +
      "to compare against, so the section stays empty rather " +
      "than inventing a reference value.") +
    table(researchRows(baselineRows, [
      ["baseline", ["baseline", "baseline_name",
        "baseline_configuration", "configuration_a", "name"]],
      ["compared_configuration", ["compared_configuration",
        "configuration", "configuration_b", "candidate"]],
      ["metric", ["metric", "metric_name"]],
      ["baseline_value", ["baseline_value", "value_a", "baseline_mean"]],
      ["value", ["value", "value_b", "candidate_value", "mean"]],
      ["difference", ["difference", "delta", "effect"]],
      ["status", ["status", "fairness_status", "state"]],
      ["updated_at", ["updated_at", "measured_at", "generated_at"]],
    ]),
      ["baseline", "compared_configuration", "metric",
       "baseline_value", "value", "difference", "status", "updated_at"],
      null,
      comparisons === null && !baselineRows.length
        ? unavailable("Baseline comparison")
        : "No baseline comparison yet. Record a baseline " +
          "measurement, then measure a configuration against it.",
      { id: "research-baseline", title: "Baseline comparison",
        source: "Research baseline comparison" }));

  const historical = (experiments || []).filter((row) => isObj(row) &&
    (TERMINAL_STATUSES.includes(statusOf(row)) ||
     !researchUnavailable(row.finished_at) ||
     !researchUnavailable(row.completed_at) ||
     !researchUnavailable(row.ended_at)));
  const historicalHtml = section("Historical experiments",
    table(researchRows(historical, [
      ["experiment_id", ["experiment_id", "id"]],
      ["objective", ["objective", "title", "name"]],
      ["configuration", ["configuration", "config",
        "configuration_name"]],
      ["scenario", ["scenario", "scenario_name", "scenario_id"]],
      ["status", ["status", "state"]],
      ["result", ["result", "conclusion", "outcome"]],
      ["sample_size", ["sample_size", "repetitions", "runs", "n"]],
      ["finished_at", ["finished_at", "completed_at", "ended_at",
        "updated_at"]],
    ]),
      ["experiment_id", "objective", "configuration", "scenario",
       "status", "result", "sample_size", "finished_at"],
      null,
      experiments === null ? unavailable("Historical experiments")
        : "No finished experiments yet. Completed, failed and " +
          "stopped experiments will be kept here with their " +
          "results.",
      { id: "research-historical", title: "Historical experiment",
        source: "Research experiments", timeField: "finished_at" }));

  const statisticRows = researchStatisticRows(statistics);
  const statisticsHtml = section("Statistical analysis summary",
    note("Summary statistics exactly as returned by the API. A " +
      "statistic that cannot be computed yet is Unavailable with " +
      "its reason, never zero and never a perfect score.") +
    table(researchRows(statisticRows, [
      ["metric", ["metric", "name", "title"]],
      ["value", ["value", "mean"]],
      ["median", ["median"]],
      ["std_dev", ["std_dev", "standard_deviation", "sd"]],
      ["confidence_interval", ["confidence_interval", "ci", "ci_95"]],
      ["sample_size", ["sample_size", "sample_count", "samples",
        "n", "count", "n_pairs"]],
      ["unit", ["unit"]],
      ["status", ["status", "state"]],
      ["undefined_reason", ["undefined_reason", "reason", "note"]],
    ]),
      ["metric", "value", "median", "std_dev", "confidence_interval",
       "sample_size", "unit", "status", "undefined_reason"],
      null,
      statistics === null ? unavailable("Statistical analysis")
        : "No statistics yet. Statistics appear after experiments " +
          "record measurements with labelled outcomes.",
      { id: "research-statistics", title: "Statistic",
        source: "Research statistics" }) +
    "<h3>Metric definitions</h3>" +
    table(researchRows(definitions, [
      ["name", ["name", "metric", "title"]],
      ["definition", ["definition", "description", "meaning"]],
      ["unit", ["unit"]],
      ["method", ["method", "calculation", "formula"]],
      ["source", ["source"]],
    ]),
      ["name", "definition", "unit", "method", "source"],
      null,
      definitions === null ? unavailable("Metric definitions")
        : "No metric definitions returned. Definitions state what " +
          "each metric means and how it is calculated.",
      { id: "research-definitions", title: "Metric definition",
        source: "Research definitions" }));

  const evidenceRows = researchEntryRows(evidenceTrace, "record",
    ["status", "generated_at", "updated_at", "data_origin", "source",
     "note"]);
  const evidenceHtml = section("Evidence inspection",
    note("The evidence behind each result. Select a row to inspect " +
      "the full record, or expand it in place; hashes and " +
      "timestamps are shown as returned by the API.") +
    table(researchRows(evidenceRows, [
      ["record", ["record", "step", "name", "title", "experiment_id"]],
      ["evidence_id", ["evidence_id", "id", "reference", "ref"]],
      ["source", ["source"]],
      ["status", ["status", "state"]],
      ["sha256", ["sha256", "hash", "dataset_hash"]],
      ["timestamp", ["timestamp", "created_at", "recorded_at",
        "updated_at"]],
      ["detail", ["detail", "human_description", "description",
        "note"]],
    ]),
      ["record", "evidence_id", "source", "status", "sha256",
       "timestamp", "detail"],
      null,
      evidenceTrace === null ? unavailable("Evidence trace")
        : "No evidence trace yet. Evidence records appear here " +
          "once experiments produce results that cite them.",
      { id: "research-evidence", title: "Evidence record",
        source: "Research evidence trace" }));

  const plotFigures = (plots || []).map((plot) => {
    const url = researchPlotUrl(plot);
    if (!url) return "";
    const name = researchVal(researchPick(plot,
      ["name", "title", "id", "plot"]));
    const description = researchPick(plot,
      ["description", "caption", "detail"]);
    return '<figure class="research-plot"><figcaption><strong>' +
      esc(displayText(name)) + "</strong>" +
      (researchUnavailable(description) ? ""
        : " — " + esc(displayText(description))) +
      '<br><span class="muted small mono">' + esc(url) +
      '</span></figcaption><img src="' + esc(url) +
      '" alt="Research graph: ' + esc(displayText(name)) +
      '" loading="lazy"></figure>';
  }).filter(Boolean);
  const plotsHtml = section("Research graphs",
    plotFigures.length
      ? '<div class="research-plots">' + plotFigures.join("") + "</div>"
      : stateBox("empty", plots === null
          ? unavailable("Research graphs")
          : plots.length
            ? "Research graphs unavailable: the API returned plots " +
              "without a usable graph endpoint."
            : "No research graphs yet. Graphs are drawn by the API " +
              "from recorded measurements and appear here once " +
              "there is data to plot."));

  const methodology = isObj(data.methodology) ? data.methodology : null;
  const methRows = methodology ? [
    { item: "Objective", detail: methodology.objective || "Unavailable" },
    { item: "Independent evidence collector",
      detail: isObj(methodology.evidence_collector)
        ? label(methodology.evidence_collector.status || "unknown") +
          "; records: " +
          researchVal(methodology.evidence_collector.records) +
          "; chain: " + (isObj(methodology.evidence_collector.chain) &&
            methodology.evidence_collector.chain.valid
            ? "verified" : "not verified") +
          ". " + (methodology.evidence_collector.note || "")
        : "Unavailable" },
    { item: "Component configurations",
      detail: methodology.component_configurations
        ? (methodology.component_configurations.configuration_ids || [])
            .join(", ") + " (ablation rows: " +
            researchVal(methodology.ablation_rows) + ")"
        : "Unavailable" },
    { item: "Protocol freeze",
      detail: isObj(methodology.protocol)
        ? label(methodology.protocol.freeze_status || "unknown") +
          "; protocols recorded: " +
          researchVal(methodology.protocol.protocols) + ". " +
          (methodology.protocol.note || "")
        : "Unavailable" },
    { item: "Blinded evaluation",
      detail: researchVal(methodology.blinded_evaluation) },
    { item: "Approval, consent, analyst experience",
      detail: isObj(methodology.human_subjects) &&
          methodology.human_subjects.institutional_approvals !== undefined
        ? "Approvals: " +
          methodology.human_subjects.institutional_approvals +
          "; consents: " +
          methodology.human_subjects.participant_consents +
          "; analysts recorded: " +
          methodology.human_subjects.analysts_recorded + ". " +
          (methodology.human_subjects.note || "")
        : researchVal(methodology.human_subjects) },
    { item: "Negative and failed results",
      detail: isObj(methodology.negative_results)
        ? "Records retained: " +
          researchVal(methodology.negative_results.count) + ". " +
          (methodology.negative_results.note || "")
        : "Unavailable" },
    { item: "Legitimate activity and false alerts",
      detail: researchVal(methodology.legitimate_activity) },
    { item: "Service availability impact",
      detail: researchVal(methodology.availability_impact) },
    { item: "Sample size from pilot",
      detail: researchVal(methodology.sample_size) },
    { item: "Reproducible export",
      detail: methodology.reproducible_export || "Unavailable" },
  ] : [];
  const methodologyHtml = section("Research methodology",
    note("The objective is to determine where the framework " +
      "performs better, where it does not, and why — not to " +
      "prove superiority. Development, pilot and final data " +
      "stay separate; missing values are Unavailable.") +
    table(methRows, ["item", "detail"], null,
      methodology === null ? unavailable("Research methodology")
        : "No methodology records yet.",
      { id: "research-methodology", title: "Methodology item",
        source: "Research methodology" }));

  const exportHtml = section("Dataset export",
    '<div class="panel"><div class="research-export-links">' +
    (loaded.error
      ? '<span class="btn" aria-disabled="true">Download JSON ' +
        'dataset</span><span class="btn" aria-disabled="true">' +
        "Download CSV dataset</span>" +
        '<span class="disabled-reason">Unavailable until the ' +
        "research workspace loads.</span>"
      : '<a class="btn" href="/api/research/export?format=json" ' +
        'download>Download JSON dataset</a>' +
        '<a class="btn" href="/api/research/export?format=csv" ' +
        "download>Download CSV dataset</a>") +
    "</div>" +
    note("The export contains the dataset behind this page. Check " +
      "the data-origin label in the file before using it" +
      (fixture
        ? ": this workspace currently holds development fixture " +
          "data, not measured laboratory evidence."
        : ".") +
      " An empty workspace exports an empty dataset; missing " +
      "values must stay Unavailable, not become zero.") + "</div>");

  content(loadErrorBox(loaded.error, "Research workspace") +
    pageSourceLine(data, "Research workspace records") +
    originHtml + countsHtml +
    note("Plan experiments, compare configurations fairly, and " +
      "inspect the measurements, statistics and evidence behind " +
      "each result. Every number keeps its source and data " +
      "origin; anything not measured yet is Unavailable.") +
    experimentsHtml + comparisonsHtml + measurementsHtml +
    baselineHtml + historicalHtml + statisticsHtml + evidenceHtml +
    methodologyHtml + plotsHtml + exportHtml);
  wireForm("research-experiment-form", "research",
    "Experiment created.", (body) => {
      if (body.repetitions !== undefined) {
        const repetitions = Number(body.repetitions);
        if (isFinite(repetitions) && repetitions > 0)
          body.repetitions = repetitions;
        else delete body.repetitions;
      }
      return body;
    }, "/api/research/experiments");
}

async function pageExerciseRun() {
  const loaded = await loadPageData("/api/exercise-runs");
  const data = loaded.data || {};
  const runs = sectionList(data, "runs").length
    ? sectionList(data, "runs")
    : sectionList(data, "exercise_runs").length
      ? sectionList(data, "exercise_runs")
      : sectionList(data, null);
  const form = '<div class="panel"><h3>Start exercise run</h3>' +
    '<form class="inline" id="exercise-run-form">' +
    '<label>Name <input name="name" required ' +
    'placeholder="Pilot run — failed logins"></label>' +
    '<label>Exercise <input name="exercise_id" ' +
    'placeholder="exercise reference, if created"></label>' +
    '<label>Instance <input name="instance_id" ' +
    'placeholder="PTI-01"></label>' +
    '<label>Scenario <input name="scenario_id" ' +
    'placeholder="scenario reference, if any"></label>' +
    '<button class="btn primary" type="submit">' +
    "Start run</button></form>" +
    '<p><button class="btn danger" type="button" ' +
    'id="emergency-stop-btn">Emergency stop: stop all runs ' +
    'and assessments</button></p>' +
    note("A run steps through one exercise in order. Faculty " +
      "approval and a clean victim snapshot are required before " +
      "a live exercise; Advance records that the current step " +
      "is done and moves to the next.") + "</div>";
  content(loadErrorBox(loaded.error, "Exercise runs") +
    pageSourceLine(data, "Exercise runs") +
    form +
    section("Exercise runs", table(runs,
      ["title", "name", "stage_label", "stage", "status",
       "current_step", "step",
       "step_name", "progress_percent", "exercise_name",
       "exercise_id", "instance_id", "started_by", "started_at",
       "updated_at", "finished_at"],
      (r) => {
        const id = rowId(r, ["run_id", "exercise_run_id"]);
        const st = statusOf(r);
        const off = !id ? "No run ID returned"
          : TERMINAL_STATUSES.includes(st)
            ? "Run already finished (" + displayStatus(st) + ")"
            : "";
        const draft = st === "draft";
        return actionBtn("exercise-run-authorize", id,
                 "Authorize", "", draft ? "" :
                   "Only a draft run can be authorized") +
               actionBtn("exercise-run-advance", id,
                 "Advance step", "",
                 draft ? "Authorize the run first" : off) +
               actionBtn("exercise-run-stop", id, "Stop", "danger",
                 off) +
               actionBtn("exercise-run-report", id, "Report", "",
                 id ? "" : "No run ID returned");
      },
      "No exercise runs yet. Start one above when an exercise " +
        "is approved and ready.",
      { id: "exercise-runs", title: "Exercise run",
        source: "Exercise runs" })));
  const stopBtn = document.getElementById("emergency-stop-btn");
  if (stopBtn) stopBtn.addEventListener("click", async () => {
    if (!confirm("Stop every running exercise run and " +
        "assessment now?")) return;
    try {
      await post("/api/emergency-stop", {});
      flash("Emergency stop recorded.");
      navigate("exerciserun");
    } catch (e) { flash(e.message, true); }
  });
  wireForm("exercise-run-form", "exerciserun",
    "Exercise run started.",
    (body) => { body.title = body.name; return body; },
    "/api/exercise-runs");
}


const RENDER = {
  overview: pageOverview, assets: pageAssets, vms: pageVms, network: pageNetwork,
  events: pageEvents, alerts: pageAlerts, incidents: pageIncidents,
  exercises: pageExercises, sandbox: pageSandbox, automation: pageAutomation,
  ai: pageAi, reports: pageReports, health: pageHealth, settings: pageSettings,
  detection: pageDetection, forensics: pageForensics, intel: pageIntel,
  topology: pageTopology, soar: pageSoar, faculty: pageFaculty,
  twin: pageTwin, reconstruction: pageReconstruction,
  coverage: pageCoverage, posture: pagePosture,
  adaptive: pageAdaptive, replay: pageReplay,
  validation: pageValidation,
  redteam: pageRedTeam, blueteam: pageBlueTeam,
  training: pageTraining, research: pageResearch,
  exerciserun: pageExerciseRun,
};

/* ---------- row actions (event delegation) ---------- */
async function runAction(action, id) {
  const enc = encodeURIComponent(id);
  switch (action) {
    case "asset-delete":
      if (!confirm("Delete asset " + id + "?")) return;
      await del("/api/assets/" + enc); flash("Asset deleted."); return navigate("assets");
    case "asset-edit": {
      const name = prompt("New name for asset " + id + " (blank keeps current):");
      if (name === null) return;
      const status = prompt("Status (active / planned / offline / retired):", "active");
      if (status === null) return;
      const body = { status: status };
      if (name.trim()) body.name = name.trim();
      await put("/api/assets/" + enc, body); flash("Asset updated."); return navigate("assets");
    }
    case "vm-start": case "vm-stop": case "vm-snapshot": case "vm-restore": {
      const verb = action.slice(3);
      const r = await post("/api/vms/" + enc + "/" + verb);
      flash("VM " + verb + ": " + fmtVal(isObj(r) ? (r.status || r.message || "ok") : r) +
        (isObj(r) && r.mock ? " (mock / not connected)" : ""));
      return navigate("vms");
    }
    case "vm-delete":
      if (!confirm("Delete VM record " + id + "?")) return;
      await post("/api/vms/" + enc + "/delete"); flash("VM deleted."); return navigate("vms");
    case "vm-isolation": {
      const r = await get("/api/vms/" + enc + "/isolation");
      const box = document.getElementById("vm-detail");
      if (box) box.innerHTML = section("Isolation — VM " + id,
        isObj(r) ? kvTable(r) : "<p>" + esc(fmtVal(r)) + "</p>");
      return;
    }
    case "alert-ack":
      await post("/api/alerts/" + enc + "/ack"); flash("Alert acknowledged."); return navigate("alerts");
    case "alert-close":
      await post("/api/alerts/" + enc + "/close"); flash("Alert closed."); return navigate("alerts");
    case "incident-status": {
      const status = prompt("New incident status (open / investigating / contained / resolved / closed):", "investigating");
      if (!status) return;
      await put("/api/incidents/" + enc, { status: status.trim() });
      flash("Incident updated."); return navigate("incidents");
    }
    case "exercise-start": case "exercise-stop": case "exercise-complete": case "exercise-retest": {
      const verb = action.slice("exercise-".length);
      let body = {};
      if (verb === "start") {
        if (!confirm("Confirm a clean victim snapshot exists before starting.")) return;
        body = { snapshot_confirmed: true };
      }
      await post("/api/exercises/" + enc + "/" + verb, body);
      flash("Exercise " + verb + " recorded."); return navigate("exercises");
    }
    case "exercise-response": {
      const text = prompt("Response taken by the blue team:");
      if (!text) return;
      await post("/api/exercises/" + enc + "/responses", { description: text });
      flash("Response recorded."); return navigate("exercises");
    }
    case "response-approve":
      await post("/api/automation/responses/" + enc + "/approve");
      flash("Response approved."); return navigate("automation");
    case "response-reject":
      await post("/api/automation/responses/" + enc + "/reject");
      flash("Response rejected."); return navigate("automation");
    case "response-result": {
      const text = prompt("Result of this response:");
      if (!text) return;
      await post("/api/automation/responses/" + enc + "/result", { result: text });
      flash("Result recorded."); return navigate("automation");
    }
    case "rule-delete":
      if (!confirm("Delete detection rule " + id + "?")) return;
      await del("/api/detection/rules/" + enc); flash("Rule deleted."); return navigate("detection");
    case "ioc-delete":
      if (!confirm("Delete IOC " + id + "?")) return;
      await del("/api/threat-intel/iocs/" + enc); flash("IOC deleted."); return navigate("intel");
    case "soar-approve": {
      // Phase one: a second signed-in person records approval.
      // The requester and the person performing the step cannot
      // be the approver; the server enforces this.
      await post("/api/soar/runs/" + enc + "/approve", {});
      flash("Step approval recorded."); return navigate("soar");
    }
    case "soar-advance": {
      const noteText = prompt("Manual confirmation note for this step:");
      if (!noteText) return;
      await post("/api/soar/runs/" + enc + "/advance",
        { note: noteText });
      flash("Playbook step recorded."); return navigate("soar");
    }
    case "soar-cancel": {
      const noteText = prompt("Cancellation note:");
      if (!noteText) return;
      await post("/api/soar/runs/" + enc + "/cancel", { note: noteText });
      flash("Playbook run cancelled."); return navigate("soar");
    }
    case "adaptive-approve": case "adaptive-reject": {
      const verb = action.slice("adaptive-".length);
      const noteText = prompt("Decision note (approver is you, " +
        "signed in; self-approval is refused):", "");
      if (noteText === null) return;
      await post("/api/adaptive/recommendations/" + enc + "/" + verb,
        { note: noteText });
      flash("Recommendation " + verb + " recorded.");
      return navigate("adaptive");
    }
    case "adaptive-remediate": {
      const noteText = prompt("What was done by hand?");
      if (!noteText) return;
      await post("/api/adaptive/recommendations/" + enc + "/remediate",
        { note: noteText });
      flash("Manual remediation recorded."); return navigate("adaptive");
    }
    case "adaptive-evaluate":
      await post("/api/adaptive/recommendations/" + enc + "/evaluate",
        {});
      flash("Post-remediation evaluation recorded.");
      return navigate("adaptive");
    case "campaign-run": {
      const r = await post("/api/validation/campaigns/" + enc + "/run",
        {});
      const box = document.getElementById("campaign-result");
      if (box) box.innerHTML = kvTable({
        run_id: r.id, status: r.status, cached: r.cached,
        outcome: r.outcome || (r.result && r.result.outcome),
        failures: (r.result && r.result.failures) || [] });
      flash("Campaign run recorded."); return;
    }
    case "campaign-history": {
      const runs = items(await get(
        "/api/validation/campaigns/" + enc + "/runs"));
      const box = document.getElementById("campaign-result");
      if (box) box.innerHTML = section("Run history", table(runs,
        ["id", "status", "outcome", "started_at", "finished_at",
         "cached"], null, "No runs yet for this campaign."));
      return;
    }
    case "simulation-run": {
      const r = await post("/api/validation/simulations/run",
        { simulation_id: id });
      const box = document.getElementById("simulation-result");
      if (box) box.innerHTML = kvTable({
        simulation_id: r.simulation_id, status: r.status,
        expected: r.expected_rule_ids || r.expected || [],
        generated: r.generated_rule_ids || r.generated_alerts || [],
        missed: r.missed || [],
        latency_ms: r.latency_ms, synthetic: r.synthetic });
      flash("Simulation complete (isolated, synthetic)."); return;
    }
    case "autonomous-approve": case "autonomous-reject": {
      const verb = action.slice("autonomous-".length);
      await post("/api/autonomous/requests/" + enc + "/" + verb, {});
      flash("Request " + verb + " recorded.");
      return navigate("validation");
    }
    case "autonomous-run": {
      const r = await post("/api/autonomous/requests/" + enc + "/run",
        {});
      const box = document.getElementById("autonomous-result");
      if (box) box.innerHTML = kvTable({
        status: r.status, outcome: r.outcome,
        detail: r.detail || r.outcome || "recorded" });
      flash("Autonomous validation run recorded."); return;
    }
    case "autonomous-stop": {
      if (!confirm("Emergency stop validation request " + id + "?"))
        return;
      await post("/api/autonomous/requests/" + enc + "/stop", {});
      flash("Emergency stop recorded.");
      return navigate("validation");
    }
    case "autonomous-report": {
      const r = await get("/api/autonomous/requests/" + enc +
        "/report");
      const box = document.getElementById("autonomous-result");
      if (box) box.innerHTML = '<div class="panel"><pre class="report">' +
        esc(displayText(r.markdown || fmtVal(r))) + "</pre></div>";
      return;
    }
    case "lifecycle-validate": case "lifecycle-approve":
    case "lifecycle-prepare": case "lifecycle-rollback":
    case "lifecycle-retire": {
      const verb = action === "lifecycle-prepare"
        ? "prepare-deployment" : action.slice("lifecycle-".length);
      await post("/api/detection/lifecycle/" + enc + "/" + verb, {});
      flash("Rule lifecycle " + verb + " recorded.");
      return navigate("detection");
    }
    case "redteam-approve":
      if (!confirm("Approve this assessment? Testing may begin " +
          "only inside the approved scope and window.")) return;
      await post("/api/redteam/assessments/" + enc + "/approve", {});
      flash("Assessment approved.");
      return navigate("redteam");
    case "redteam-stop":
      if (!confirm("Stop this assessment now?")) return;
      await post("/api/redteam/assessments/" + enc + "/stop", {});
      flash("Assessment stopped.");
      return navigate("redteam");
    case "blueteam-triage-focus": {
      const sel = document.getElementById("blueteam-queue-select");
      if (sel) {
        sel.value = id;
        sel.scrollIntoView({ block: "center" });
        sel.focus();
        flash("Queue item selected. Choose a decision and " +
          "record the triage.");
      }
      return;
    }
    case "exercise-run-advance": {
      const noteText = prompt(
        "Note for the finished step (optional):", "");
      if (noteText === null) return;
      const body = noteText.trim() ? { note: noteText.trim() } : {};
      await post("/api/exercise-runs/" + enc + "/advance", body);
      flash("Exercise run advanced to the next step.");
      return navigate("exerciserun");
    }
    case "exercise-run-authorize":
      if (!confirm("Authorize this run? The authorizer must be " +
          "a different person from the requester.")) return;
      await post("/api/exercise-runs/" + enc + "/authorize", {});
      flash("Exercise run authorized.");
      return navigate("exerciserun");
    case "exercise-run-stop":
      if (!confirm("Stop this exercise run now?")) return;
      await post("/api/exercise-runs/" + enc + "/stop", {});
      flash("Exercise run stopped.");
      return navigate("exerciserun");
    case "exercise-run-report": {
      const r = await get("/api/exercise-runs/" + enc + "/report");
      openInspector("Exercise run report", kvTable(r));
      return;
    }
    default: flash("Unknown action: " + action, true);
  }
}

/* ---------- boot ---------- */
document.getElementById("content").addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-action]");
  if (!btn) return;
  btn.disabled = true;
  try { await runAction(btn.dataset.action, btn.dataset.id); }
  catch (err) { flash(err.message, true); btn.disabled = false; }
});
document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errBox = document.getElementById("login-error");
  errBox.textContent = "";
  try {
    const r = await post("/api/login", {
      username: document.getElementById("login-username").value.trim(),
      password: document.getElementById("login-password").value,
      mfa_code: document.getElementById("login-mfa").value.trim(),
    });
    currentUser = isObj(r) && r.username ? r : await get("/api/me");
    document.getElementById("login-password").value = "";
    showApp();
    navigate(location.hash.replace("#", "") || "overview");
  } catch (err) { errBox.textContent = err.message; }
});
document.getElementById("logout-btn").addEventListener("click", async () => {
  try { await post("/api/logout"); } catch (e) { /* session already gone */ }
  showLogin();
});
document.getElementById("refresh-btn").addEventListener("click", () => navigate(currentPage));
document.getElementById("inspector-close")
  .addEventListener("click", closeInspector);
document.addEventListener("click", (e) => {
  const gotoBtn = e.target.closest("[data-goto]");
  if (gotoBtn) { navigate(gotoBtn.dataset.goto); return; }
  if (e.target.closest("[data-clear-context]")) {
    appState.selectedAssetId = null;
    appState.selectedRecord = null;
    appState.twin.selectedNodeId = null;
    closeInspector();
    navigate(currentPage);
  }
});
document.querySelectorAll("[data-nav-group]").forEach((group) => {
  group.addEventListener("click", () => {
    const expanded = group.getAttribute("aria-expanded") === "true";
    group.setAttribute("aria-expanded", String(!expanded));
    const items = document.querySelector(
      '[data-nav-items="' + group.dataset.navGroup + '"]');
    if (items) items.hidden = expanded;
  });
});
const globalSearch = document.getElementById("global-search");
globalSearch.addEventListener("input", () => {
  const q = globalSearch.value.toLowerCase();
  const student = currentUser && currentUser.role === "student";
  document.querySelectorAll("#main-nav a").forEach((a) => {
    const allowed = !student || STUDENT_PAGES.includes(a.dataset.page);
    a.hidden = !allowed ||
      (q && a.textContent.toLowerCase().indexOf(q) === -1);
  });
  document.querySelectorAll("[data-nav-group]").forEach((g) => {
    const items = document.querySelector(
      '[data-nav-items="' + g.dataset.navGroup + '"]');
    const anyVisible = items && Array.from(
      items.querySelectorAll("a")).some((a) => !a.hidden);
    g.hidden = !anyVisible;
    if (items) items.hidden = !anyVisible;
  });
});
globalSearch.addEventListener("keydown", (e) => {
  if (e.key !== "Enter") return;
  const first = Array.from(document.querySelectorAll("#main-nav a"))
    .find((a) => !a.hidden);
  if (first) { e.preventDefault(); navigate(first.dataset.page); }
});
document.addEventListener("keydown", (e) => {
  const tag = (e.target.tagName || "").toLowerCase();
  const typing = tag === "input" || tag === "textarea" ||
    tag === "select" || e.target.isContentEditable;
  if (e.key === "Escape") {
    if (!document.getElementById("inspector").hidden) closeInspector();
    else if (globalSearch.value) {
      globalSearch.value = "";
      globalSearch.dispatchEvent(new Event("input"));
    }
    return;
  }
  if (e.key === "/" && !typing && currentUser) {
    e.preventDefault();
    const pageSearch = document.querySelector(
      "#content [data-dt-search], #twin-search");
    (pageSearch || globalSearch).focus();
  }
});
new MutationObserver(() => mountTables(document))
  .observe(document.body, { childList: true, subtree: true });
window.addEventListener("hashchange", () => {
  if (currentUser) navigate(location.hash.replace("#", "") || "overview");
});
(async function boot() {
  try {
    currentUser = await get("/api/me");
    showApp();
    navigate(location.hash.replace("#", "") || "overview");
  } catch (e) { showLogin(); }
})();
