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
  if (!res.ok) throw new Error((data && data.error) || ("Request failed (" + res.status + ")"));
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
  if (Array.isArray(v)) return v.map(fmtVal).join(", ") || "—";
  if (isObj(v)) return JSON.stringify(v);
  return String(v);
}
function chip(value) {
  const s = String(value === null || value === undefined ? "" : value).toLowerCase();
  return '<span class="chip ' + esc(s.replace(/[^a-z0-9_-]/g, "")) + '">' + esc(fmtVal(value)) + "</span>";
}
function badges(row) {
  let out = "";
  if (row && (row.synthetic === true || row.demo === true || row.demo_data === true))
    out += ' <span class="chip synthetic">synthetic</span>';
  if (row && (row.mock === true || row.connected === false || row.not_connected === true))
    out += ' <span class="chip mock">mock / not connected</span>';
  return out;
}
function label(key) { return key.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase()); }

/* Generic dense table. preferred: column order; actions(row)->html (already escaped ids). */
function table(rows, preferred, actions, emptyText) {
  // Some API lists are plain strings (e.g. mock_services); wrap them
  // so column lookup below cannot throw on a non-object row.
  rows = (rows || []).map((r) => (isObj(r) ? r : { value: r }));
  if (!rows.length)
    return '<div class="empty">' + esc(emptyText || "No records. Nothing has been created or imported yet.") + "</div>";
  let cols = (preferred || []).filter((c) => rows.some((r) => r && c in r));
  if (!cols.length) {
    const seen = [];
    rows.forEach((r) => Object.keys(r || {}).forEach((k) => { if (!seen.includes(k)) seen.push(k); }));
    cols = seen.slice(0, 9);
  }
  let html = '<div class="table-wrap"><table><thead><tr>';
  cols.forEach((c) => { html += "<th>" + esc(label(c)) + "</th>"; });
  if (actions) html += "<th>Actions</th>";
  html += "</tr></thead><tbody>";
  rows.forEach((row) => {
    html += "<tr>";
    cols.forEach((c, i) => {
      const v = row ? row[c] : null;
      let cell = (c === "severity" || c === "status" || c === "state") ? chip(v) : esc(fmtVal(v));
      if (i === 0) cell += badges(row);
      html += "<td>" + cell + "</td>";
    });
    if (actions) html += '<td><div class="row-actions">' + actions(row) + "</div></td>";
    html += "</tr>";
  });
  return html + "</tbody></table></div>";
}
function kvTable(obj, emptyText) {
  if (!isObj(obj) || !Object.keys(obj).length)
    return '<div class="empty">' + esc(emptyText || "No data returned by the API.") + "</div>";
  let html = '<div class="table-wrap"><table class="kv"><tbody>';
  Object.keys(obj).forEach((k) => {
    const v = obj[k];
    html += "<tr><td>" + esc(label(k)) + "</td><td>" +
      (isObj(v) ? esc(JSON.stringify(v, null, 1)) : esc(fmtVal(v))) + "</td></tr>";
  });
  return html + "</tbody></table></div>";
}
function section(title, inner) { return "<h2>" + esc(title) + "</h2>" + inner; }
function note(text) { return '<p class="muted">' + esc(text) + "</p>"; }
function actionBtn(action, id, text, cls) {
  return '<button type="button" class="btn small ' + esc(cls || "") + '" data-action="' +
    esc(action) + '" data-id="' + esc(id) + '">' + esc(text) + "</button>";
}
function options(list, valueKey, textKey, selected) {
  return list.map((o) => {
    const v = isObj(o) ? o[valueKey] : o;
    const t = isObj(o) ? (o[textKey] || o[valueKey]) : o;
    return '<option value="' + esc(v) + '"' + (String(v) === String(selected) ? " selected" : "") +
      ">" + esc(t) + "</option>";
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
function content(html) { document.getElementById("content").innerHTML = html; }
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
const STUDENT_PAGES = ["faculty", "settings", "replay"];
function showApp() {
  document.getElementById("login-view").hidden = true;
  document.getElementById("app-view").hidden = false;
  // Students may only use their faculty page and account settings;
  // every other API page is viewer-rank and would only show 403s.
  const student = currentUser && currentUser.role === "student";
  document.querySelectorAll("#main-nav a").forEach((a) => {
    a.hidden = student && !STUDENT_PAGES.includes(a.dataset.page);
  });
  document.querySelectorAll("#main-nav .nav-group").forEach((g) => {
    let el = g.nextElementSibling, anyVisible = false;
    while (el && !el.classList.contains("nav-group")) {
      if (el.tagName === "A" && !el.hidden) anyVisible = true;
      el = el.nextElementSibling;
    }
    g.hidden = !anyVisible;
  });
  document.getElementById("user-box").innerHTML =
    "<div>" + esc(currentUser.username) + '</div><div class="role">' + esc(currentUser.role || "") + "</div>";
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
  } catch (e) {
    const badge = document.getElementById("health-badge");
    badge.textContent = "API: unreachable"; badge.className = "badge bad";
  }
  try {
    const mode = await get("/api/mode");
    const lab = mode && mode.laboratory;
    const badge = document.getElementById("mode-badge");
    badge.textContent = lab ? "LABORATORY MODE" : "DEVELOPMENT MODE — DEMO DATA";
    badge.className = "badge " + (lab ? "lab" : "warn");
    document.getElementById("lab-banner").hidden = !lab;
    if (lab) document.getElementById("demo-banner").hidden = true;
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
  document.getElementById("page-title").textContent = PAGES[page];
  document.querySelectorAll("#main-nav a").forEach((a) =>
    a.classList.toggle("active", a.dataset.page === page));
  content('<div class="empty">Loading ' + esc(PAGES[page]) + "…</div>");
  try { await RENDER[page](); }
  catch (e) {
    if (currentUser) content('<div class="empty error">Could not load this page: ' + esc(e.message) + "</div>");
  }
  refreshChrome();
}

/* ---------- pages ---------- */
async function pageOverview() {
  const ov = await get("/api/overview");
  const counts = (ov && ov.counts) || {};
  let html = "";
  if (ov && ov.demo_data)
    html += '<div class="panel"><strong>Demo data is loaded.</strong> Counts below include ' +
      "synthetic / demo records, labelled as such. They are not real lab evidence.</div>";
  const keys = Object.keys(counts);
  html += section("Counts", keys.length
    ? '<div class="stat-grid">' + keys.map((k) =>
        '<div class="stat"><div class="v">' + esc(fmtVal(counts[k])) + '</div><div class="k">' +
        esc(label(k)) + "</div></div>").join("") + "</div>"
    : '<div class="empty">No counts returned yet. Create assets, VMs or an exercise, or import logs.</div>');
  const mocks = items(ov && ov.mock_services) .length ? items(ov.mock_services)
    : (Array.isArray(ov && ov.mock_services) ? ov.mock_services : []);
  html += section("Services", mocks.length
    ? table(mocks.map((m) => isObj(m) ? m : { service: m, status: "mock / not connected" }),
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
    '<label>Host <input name="host" placeholder="role name, not a real address"></label>' +
    '<label>Address <input name="address" placeholder="lab address from the config"></label>' +
    '<label>OS <input name="operating_system" placeholder="Windows / Linux"></label>' +
    '<label>Status <select name="status">' + options(["active", "planned", "offline", "retired"]) + "</select></label>" +
    '<button class="btn primary" type="submit">Create asset</button></form>' +
    note("Use role names. Do not enter real lab addresses or credentials.") + "</div>";
  content(form + section("Assets", table(rows,
    ["id", "name", "role", "host", "address", "operating_system", "status", "instance_id", "updated_at"],
    (r) => actionBtn("asset-edit", r.id, "Edit") + actionBtn("asset-delete", r.id, "Delete", "danger"),
    "No assets yet. Add the attacker, victim, monitor and blue-team assets above.")));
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
    (r) => actionBtn("vm-start", r.id, "Start") + actionBtn("vm-stop", r.id, "Stop") +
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
    Object.keys(net).forEach((k) => {
      const v = net[k];
      html += section(label(k), Array.isArray(v)
        ? table(v, ["id", "name", "role", "cidr", "subnet", "address", "status", "mock", "detail"])
        : isObj(v) ? kvTable(v) : "<p>" + esc(fmtVal(v)) + badges(net) + "</p>");
    });
    if (!Object.keys(net).length) html += '<div class="empty">No network data returned by the API.</div>';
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
    '<label style="margin-top:8px">Log text (one record per line, exported from the tool)' +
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
    const qs = new URLSearchParams(Object.assign({ limit: "100", offset: "0" }, params || {}));
    const rows = items(await get("/api/events?" + qs.toString()));
    document.getElementById("event-results").innerHTML = table(rows,
      ["event_id", "id", "timestamp", "kind", "severity", "source", "summary", "title", "role", "exercise_id", "instance_id"],
      null, "No events match. Import logs above, or clear the filters.");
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
  await load({});
}

async function pageAlerts() {
  const rows = items(await get("/api/alerts"));
  content(note("Alerts raised from imported events. Acknowledge when an analyst picks one up; close when resolved.") +
    section("Alerts", table(rows,
      ["alert_id", "event_id", "timestamp", "severity", "status", "summary", "title", "source", "exercise_id", "instance_id"],
      (r) => actionBtn("alert-ack", r.alert_id || r.id, "Acknowledge") +
        actionBtn("alert-close", r.alert_id || r.id, "Close"),
      "No alerts. Alerts appear after events are imported or an exercise runs.")));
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
    "No incidents yet. Open one above when an alert needs investigation.")));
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
    (r) => actionBtn("exercise-start", r.id, "Start") + actionBtn("exercise-stop", r.id, "Stop") +
      actionBtn("exercise-complete", r.id, "Complete") + actionBtn("exercise-retest", r.id, "Retest") +
      actionBtn("exercise-response", r.id, "Record response"),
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
          "<li>" + esc(isObj(x) ? (x.title || x.action || JSON.stringify(x)) : x) + "</li>").join("") + "</ul>";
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
    '<button class="btn" type="button" id="report-download" disabled>Download .md</button></form>' +
    note("Reports are generated from stored records. Demo / synthetic records stay labelled in the report.") +
    '<div id="report-out"></div></div>';
  const evForm = '<div class="panel"><h3>Add evidence note</h3><form class="inline" id="evidence-form">' +
    '<label>Name <input name="name" required placeholder="Screenshot of alert"></label>' +
    '<label>SHA-256 <input name="sha256" required pattern="[0-9a-fA-F]{64}" placeholder="64 hex characters"></label>' +
    '<label>Exercise ID <input name="exercise_id"></label>' +
    '<label>Incident ID <input name="incident_id"></label>' +
    '<label>Note <input name="description" placeholder="Where the file is kept (outside Git)"></label>' +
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
      document.getElementById("report-download").disabled = false;
      out.innerHTML = '<pre class="report">' + esc(text) + "</pre>";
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
    '<button class="btn primary" type="submit">Confirm MFA</button></form>' +
    '<form class="inline" id="mfa-disable-form">' +
    '<label>Password <input name="password" type="password" required></label>' +
    '<button class="btn" type="submit">Disable MFA</button></form>' +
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
      esc(report.markdown || JSON.stringify(report, null, 1)) + "</pre></div>"));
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
  const colours = { attacker: "#c0392b", victim: "#d98a06", monitor: "#2e6da4",
    blue_team: "#1e8449", firewall: "#7d3c98" };
  let svg = '<svg viewBox="0 0 1000 560" class="topology" role="img" ' +
    'aria-label="Network topology diagram">';
  edges.forEach((e) => {
    const a = pos[e.source] || pos[e.source_id] || {}, b = pos[e.target] || pos[e.target_id] || {};
    if (a.x === undefined || b.x === undefined) return;
    const observed = e.observed || e.kind === "observed" ||
      e.kind === "configured_and_observed";
    svg += '<line x1="' + esc(a.x) + '" y1="' + esc(a.y) + '" x2="' + esc(b.x) +
      '" y2="' + esc(b.y) + '" stroke="' + (observed ? "#1e8449" : "#8a97a3") +
      '" stroke-width="' + (observed ? 3 : 1.5) + '"' +
      (observed ? "" : ' stroke-dasharray="6 4"') + "><title>" +
      esc((e.kind || "") + " count=" + (e.count || 0)) + "</title></line>";
  });
  nodes.forEach((n) => {
    const p = pos[n.id] || pos[n.node_id] || { x: 500, y: 280 };
    const colour = colours[n.role] || "#51606e";
    svg += '<g><rect x="' + esc(p.x - 78) + '" y="' + esc(p.y - 24) +
      '" width="156" height="48" rx="8" fill="#fff" stroke="' + colour +
      '" stroke-width="2.5"><title>' + esc(JSON.stringify(n)) + "</title></rect>" +
      '<text x="' + esc(p.x) + '" y="' + esc(p.y - 2) +
      '" text-anchor="middle" font-size="13" font-weight="bold">' +
      esc(n.label || n.name || n.id) + "</text>" +
      '<text x="' + esc(p.x) + '" y="' + esc(p.y + 15) +
      '" text-anchor="middle" font-size="11" fill="#51606e">' +
      esc([n.role, n.segment, n.kind].filter(Boolean).join(" · ")) +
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
      (r) => actionBtn("soar-advance", r.run_id, "Advance") +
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
      "No assignments for you yet.")) +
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
    '<label>Due <input name="due_at" placeholder="2027-01-10T10:00:00+00:00"></label>' +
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
    '<button class="btn primary" type="submit">Record result</button></form></div>';
  content(studentForm + assignForm + resultForm +
    section("Students", table(students,
      ["username", "display_name", "class_group"], null, "No students yet.")) +
    section("Assignments", table(assignments,
      ["assignment_id", "title", "exercise_pack_id", "class_group", "due_at"], null,
      "No assignments yet.")) +
    section("Class report", '<div class="panel"><pre class="report">' +
      esc(report.markdown || "No results recorded yet.") + "</pre></div>"));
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
  const colours = { observed: "#1e8449", configured: "#51606e",
    inferred: "#b9770e", stale: "#ca6f1e", unknown: "#8a97a3",
    recorded: "#2e6da4", validated: "#1e8449", blind: "#c0392b",
    telemetry_missing: "#ca6f1e" };
  const colour = colours[String(value || "unknown").toLowerCase()] || "#51606e";
  return '<span class="chip" style="border-color:' + colour +
    ";color:" + colour + '">' + esc(value || "unknown") + "</span>";
}

function twinSvg(nodes, edges) {
  const segments = ["attacker", "exercise", "boundary", "management", "other"];
  const bySegment = {};
  nodes.forEach((n) => {
    const seg = segments.includes(n.segment) ? n.segment : "other";
    (bySegment[seg] = bySegment[seg] || []).push(n);
  });
  const pos = {};
  segments.forEach((seg, col) => {
    (bySegment[seg] || []).forEach((n, row) => {
      pos[n.id] = { x: 110 + col * 195, y: 70 + row * 92 };
    });
  });
  const height = Math.max(240,
    70 + Math.max.apply(null, segments.map(
      (s) => (bySegment[s] || []).length).concat([1])) * 92);
  const stroke = { observed: "#1e8449", configured: "#8a97a3",
    inferred: "#b9770e", stale: "#ca6f1e", unknown: "#c9d2da" };
  let svg = '<svg viewBox="0 0 1000 ' + esc(height) +
    '" class="topology" role="img" aria-label="Cyber digital twin diagram">';
  segments.forEach((seg, col) => {
    svg += '<text x="' + esc(110 + col * 195) + '" y="28" ' +
      'text-anchor="middle" font-size="12" fill="#51606e">' +
      esc(seg) + "</text>";
  });
  edges.forEach((e) => {
    const a = pos[e.source], b = pos[e.target];
    if (!a || !b) return;
    const prov = e.provenance || (e.observed ? "observed" : "configured");
    svg += '<line x1="' + esc(a.x) + '" y1="' + esc(a.y) + '" x2="' +
      esc(b.x) + '" y2="' + esc(b.y) + '" stroke="' +
      (stroke[prov] || "#8a97a3") + '" stroke-width="' +
      (prov === "observed" ? 3 : 1.8) + '"' +
      (prov === "observed" ? "" : ' stroke-dasharray="6 4"') +
      "><title>" + esc(prov + " " + (e.label || e.id || "") +
        (e.basis ? " — basis: " + e.basis : "")) + "</title></line>";
  });
  nodes.forEach((n) => {
    const p = pos[n.id] || { x: 500, y: 120 };
    const prov = n.provenance || "unknown";
    svg += '<g><rect x="' + esc(p.x - 82) + '" y="' + esc(p.y - 30) +
      '" width="164" height="60" rx="8" fill="#fff" stroke="' +
      (stroke[prov] || "#51606e") + '" stroke-width="2.5"><title>' +
      esc(JSON.stringify(n)) + "</title></rect>" +
      '<text x="' + esc(p.x) + '" y="' + esc(p.y - 10) +
      '" text-anchor="middle" font-size="13" font-weight="bold">' +
      esc(n.label || n.name || n.id) + "</text>" +
      '<text x="' + esc(p.x) + '" y="' + esc(p.y + 7) +
      '" text-anchor="middle" font-size="11" fill="#51606e">' +
      esc([n.role, n.operating_system || "OS unknown"].join(" · ")) +
      "</text>" +
      '<text x="' + esc(p.x) + '" y="' + esc(p.y + 23) +
      '" text-anchor="middle" font-size="11" fill="' +
      (stroke[prov] || "#51606e") + '">' +
      esc(prov + (n.last_seen ? " · " + n.last_seen : " · never seen")) +
      "</text></g>";
  });
  return svg + "</svg>";
}

async function pageTwin() {
  const [twin, snapshots] = await Promise.all([
    get("/api/twin"), get("/api/twin/snapshots").then(items).catch(() => [])]);
  const nodes = twin.nodes || [], edges = twin.edges || [];
  const summary = twin.summary || {};
  const form = '<div class="panel"><h3>Twin snapshots (historical states)</h3>' +
    '<form class="inline" id="twin-snapshot-form">' +
    '<button class="btn primary" type="submit">Save snapshot now</button></form>' +
    '<form class="inline" id="twin-diff-form">' +
    '<label>From <select name="a">' +
    options(snapshots, "snapshot_id", "created_at") + "</select></label>" +
    '<label>To <select name="b">' +
    options(snapshots, "snapshot_id", "created_at") + "</select></label>" +
    '<button class="btn" type="submit">Compare (before / after)</button></form>' +
    '<div id="twin-diff-result"></div></div>';
  const nodeRows = nodes.map((n) => ({
    label: n.label || n.id, role: n.role, segment: n.segment,
    provenance: n.provenance, operating_system: n.operating_system,
    os_provenance: n.os_provenance, last_seen: n.last_seen,
    health: n.health ? n.health.status : null,
    agents: (n.agents || []).map((a) => a.name || a).join(", "),
    unknown: (n.unknown_fields || []).map((u) => u.field || u).join(", "),
  }));
  content(note("Observed = seen in telemetry. Configured = planned or " +
      "registered only. Inferred = suggested by a stated basis, never " +
      "confirmed. Stale = not seen within the threshold. Unknown = " +
      "no information; nothing is invented.") +
    section("Summary", kvTable({
      generated_at: twin.generated_at, mode: twin.mode,
      demo_data: twin.demo_data, nodes: nodes.length, edges: edges.length,
      stale_nodes: JSON.stringify(summary.stale_nodes || []),
      provenance: JSON.stringify(summary.nodes_by_provenance || {}),
    })) +
    '<div class="panel">' + twinSvg(nodes, edges) + "</div>" + form +
    section("Assets and roles", table(nodeRows,
      ["label", "role", "segment", "provenance", "operating_system",
       "os_provenance", "last_seen", "health", "agents", "unknown"],
      null, "No assets or telemetry yet. Register assets or import logs.")) +
    section("Connections", table(edges,
      ["source", "target", "provenance", "label", "count", "last_seen",
       "confidence", "basis"], null, "No connections known yet.")) +
    section("Services and controls", table(
      (twin.services || []).concat(twin.controls || []),
      ["name", "status", "provenance", "last_seen", "detail"], null,
      "No services or controls reported.")) +
    section("Snapshots", table(snapshots,
      ["snapshot_id", "created_at", "instance_id", "exercise_id",
       "state_hash"], null, "No snapshots saved yet.")) +
    section("Source notes", kvTable({
      notes: (twin.source_notes || []).join("; ") })));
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
          esc(JSON.stringify(diff, null, 1)) + "</pre>";
      } catch (err) { flash(err.message, true); }
    });
}

async function pageReconstruction() {
  const form = '<div class="panel"><h3>Reconstruct an incident</h3>' +
    '<form class="inline" id="recon-form">' +
    '<label>Exercise <input name="exercise_id" placeholder="optional"></label>' +
    '<label>Incident <input name="incident_id" placeholder="optional"></label>' +
    '<button class="btn primary" type="submit">Reconstruct</button></form>' +
    note("Confirmed edges come from direct records. Inferred edges " +
      "are labelled with their basis and are not confirmed activity.") +
    "</div>";
  content(form + '<div id="recon-result"><div class="empty">' +
    "Choose an exercise or incident, or reconstruct everything stored." +
    "</div></div>");
  async function load(params) {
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
        "No affected assets identified.")) +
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
        esc(report.markdown || "") + "</pre></div>");
  }
  document.getElementById("recon-form").addEventListener("submit",
    async (e) => {
      e.preventDefault();
      try { await load(formData(e.target)); }
      catch (err) { flash(err.message, true); }
    });
  try { await load({}); } catch (err) { flash(err.message, true); }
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
    note("Configured coverage means an enabled rule exists. Validated " +
      "coverage means labelled tests or observed alerts proved it. " +
      "Synthetic validation runs in an isolated store.") +
    '<div id="validate-result"></div></div>';
  content(form + section("Coverage summary", kvTable({
      total_techniques: summary.total,
      validated: summary.validated,
      configured: summary.configured,
      telemetry_missing: summary.telemetry_missing,
      blind: summary.blind,
      configured_percent: summary.configured_percent,
      validated_percent: summary.validated_percent,
      detection_latency: JSON.stringify(coverage.detection_latency || {}),
      false_positive: JSON.stringify(coverage.false_positive || {}),
      false_negative: JSON.stringify(coverage.false_negative || {}),
    })) +
    section("MITRE ATT&CK coverage matrix", table(matrix,
      ["technique", "tactic", "name", "status", "rules",
       "validated_by", "missing", "gap_reason"], null,
      "No coverage data.")) +
    section("Endpoint monitoring coverage",
      table(coverage.endpoint_coverage || [],
        ["asset_id", "role", "agent_status", "provenance", "last_seen"],
        null, "No endpoint coverage data.")) +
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
            totals: JSON.stringify(run.totals || {}), data: run.data });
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
    score_range: JSON.stringify(a.score_range || []),
  }));
  content(note("Every score shows its calculation and evidence. " +
      "Missing information lowers confidence and widens the score " +
      "range; it never silently means secure or insecure.") +
    section("Range posture", kvTable({
      score: range.score, confidence_percent: range.confidence_percent,
      score_range: JSON.stringify(range.score_range || []),
      generated_at: posture.generated_at, mode: posture.mode,
      method: posture.method_text ||
        JSON.stringify(posture.method || {}),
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
    target: JSON.stringify(r.target || {}),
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
          before: JSON.stringify(replay.before || {}),
          after: JSON.stringify(replay.after || {}),
        })) +
        '<div class="panel"><form class="inline" id="replay-controls">' +
        '<button class="btn" type="button" id="replay-prev">Previous</button>' +
        '<button class="btn" type="button" id="replay-play">Play</button>' +
        '<button class="btn" type="button" id="replay-pause">Pause</button>' +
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
          active_edges: JSON.stringify(frame.active_edges || []),
          events_so_far: state.events_so_far,
          alerts_so_far: state.alerts_so_far,
          open_incidents: state.open_incidents,
          affected_roles: JSON.stringify(state.affected_roles || []),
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
  html += section("Control effectiveness", kvTable({
    pass: csum.pass, fail: csum.fail, unknown: csum.unknown,
    total: csum.total, effectiveness_percent: csum.effectiveness_percent,
    gaps_total: gsum.total,
    gaps_by_severity: JSON.stringify(gsum.by_severity || {}),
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
    '<button class="btn" type="button" id="run-due-btn">Run due campaigns</button>' +
    '</form><div id="campaign-result"></div></div>';
  html += campaignForm + section("Validation campaigns", table(campaigns,
    ["id", "name", "instance_id", "exercise_id",
     "schedule_interval_minutes", "next_run_at", "last_run_at",
     "created_by"],
    (r) => actionBtn("campaign-run", r.id, "Run") +
           actionBtn("campaign-history", r.id, "History"),
    "No campaigns yet. Create one above."));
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
        "No control checks returned.") + "</div>");
  html += section("Detection gaps", table(gaps.gaps || [],
    ["gap_id", "category", "severity", "title", "detail",
     "recommendation"], null,
    "No gaps from supplied inputs. Absent input is unknown, not healthy."));
  html += section("Benign simulations (isolated, synthetic)",
    table(simulations,
      ["simulation_id", "title", "technique", "exercise_pack_id",
       "expected_rule_ids", "record_count"],
      (r) => actionBtn("simulation-run", r.simulation_id, "Run"),
      "No simulations in the catalogue.") +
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
        "No controls match the filter.");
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
          esc(JSON.stringify(r, null, 1)) + "</pre></div>";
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
          esc(r.markdown || JSON.stringify(r, null, 1)) +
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
    case "soar-advance": {
      const noteText = prompt("Manual confirmation note for this step:");
      if (!noteText) return;
      // The approver is the signed-in person, never a typed-in name:
      // approval steps must be advanced by the second person
      // themselves, signed in with their own account.
      const needsApproval = confirm(
        "Does this step need approval? OK = I am the approver " +
        "(not the requester). Cancel = no approval needed.");
      await post("/api/soar/runs/" + enc + "/advance",
        { note: noteText,
          approved_by: needsApproval ? currentUser.username : undefined,
          approved_by_role: needsApproval ? currentUser.role : undefined });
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
        failures: JSON.stringify(
          (r.result && r.result.failures) || []) });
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
        expected: JSON.stringify(r.expected_rule_ids || r.expected || []),
        generated: JSON.stringify(
          r.generated_rule_ids || r.generated_alerts || []),
        missed: JSON.stringify(r.missed || []),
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
        detail: JSON.stringify(r).slice(0, 800) });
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
        esc(r.markdown || JSON.stringify(r, null, 1)) + "</pre></div>";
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
