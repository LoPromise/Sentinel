/* SENTINEL web UI — vanilla JS, hash-routed, no build step, no deps.
 * Served embedded by the server (rust-embed). All mutation actions are
 * admin-only server-side; viewers see the UI with actions disabled.
 *
 * Pages: #/ dashboard, #/alerts, #/agents, #/agent/<id>, #/vulns,
 *        #/rules, #/sca, #/ar, #/settings
 * Live stream: /api/v1/ws broadcasts {"type":"alert"|"agent", ...}.
 */
"use strict";

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => Array.from(el.querySelectorAll(sel));
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtTime = (ms) => ms ? new Date(ms).toLocaleString() : "—";
const ago = (ms) => {
  if (!ms) return "never";
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return s + "s ago";
  if (s < 3600) return Math.floor(s / 60) + "m ago";
  if (s < 86400) return Math.floor(s / 3600) + "h ago";
  return Math.floor(s / 86400) + "d ago";
};

const state = {
  me: null,          // {authenticated, auth_enabled, username, role}
  ws: null,
  alertsCache: [],   // last fetched alerts (for drawer)
  uiDesc: true,      // page descriptions on (Settings toggle; server-side pref)
};

const isAdmin = () => !state.me || !state.me.auth_enabled || state.me.role === "admin";

/* -------------------------------------------------- page descriptions */

// One-line help per nav page, shown under the h1 unless switched off in
// Settings (server-side preference, GET/PUT /api/v1/ui/settings).
const PAGE_DESC = {
  dashboard: "Fleet at a glance — online agents, alert and event counts, the vuln trend and the most recent alerts. The page to open first.",
  alerts: "Everything the rule engine fired: severity, dedup state, and ack/suppress actions per alert. Filter by agent, rule, level or free text.",
  agents: "All enrolled agents with OS, last-seen and CVE hits. Click an agent for its events, inventory, CVE list and patch history.",
  vulns: "CVE exposure per host (debsecan + NVD), the auto-patch schedule with per-host intervals, and the run history of scheduled patches.",
  rules: "The loaded decoders and rules — what Sentinel matches against events, with MITRE mappings and dedup windows. Read-only; edit the rules file on the server.",
  sca: "Security Configuration Assessment: CIS-style hardening checks scored per agent. Policies live in policies/ on the server and are pushed to agents on connect.",
  ar: "Active Response: push block/unblock and script commands to live agents; the log shows which command ran on which host.",
  users: "Login accounts and roles — admins mutate, viewers read only. Your own password change lives here too.",
  settings: "Server health, auth status, enrollment keys with one-shot enroll commands, and feed refresh info.",
};
function descHtml(page) {
  if (!state.uiDesc || !PAGE_DESC[page]) return "";
  return "<p class='pagedesc'>" + esc(PAGE_DESC[page]) + "</p>";
}

/* ------------------------------------------------------------------ API */

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: opts.body ? { "Content-Type": "application/json" } : {},
    ...opts,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  if (res.status === 401 && state.me && state.me.auth_enabled) {
    state.me.authenticated = false;
    showLogin();
    throw new Error("not authenticated");
  }
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!res.ok) {
    const msg = (data && data.error) || text || ("HTTP " + res.status);
    throw new Error(msg);
  }
  return data;
}

/* ------------------------------------------------------- sortable tables */

// Header click toggles asc/desc per table. `sortableTable(key, cols, rows,
// rowHtml)` returns a placeholder div; call `mountTable(key)` once the
// surrounding innerHTML is in the DOM. Sort state survives navigation.
const sortState = {};
const tableRenders = {};

// severity/urgency strings -> comparable number (badges use the same map)
const sevNum = (s) => {
  s = (s || "").toLowerCase();
  return s === "critical" ? 15 : s === "high" ? 10 : s === "medium" ? 6 : s === "low" ? 4 : 2;
};

function sortableTable(key, cols, rows, rowHtml) {
  tableRenders[key] = () => {
    const el = document.getElementById("tbl-" + key);
    if (!el) return;
    const st = sortState[key] || (sortState[key] = { col: 0, dir: 1 });
    const col = cols[st.col] || cols[0];
    const sorted = rows.slice().sort((a, b) => {
      const va = col.val(a), vb = col.val(b);
      const ea = va == null || va === "", eb = vb == null || vb === "";
      if (ea && eb) return 0;
      if (ea) return 1;            // empty/None always sorts last
      if (eb) return -1;
      if (col.num) return (va - vb) * st.dir;
      return String(va).toLowerCase().localeCompare(String(vb).toLowerCase()) * st.dir;
    });
    el.innerHTML = "<table><tr>" +
      cols.map((c, i) =>
        "<th class='sortable' data-k='" + key + "' data-c='" + i + "'>" + c.label +
        (st.col === i ? (st.dir === 1 ? " <span class='dim'>▲</span>" : " <span class='dim'>▼</span>") : "") +
        "</th>").join("") +
      "</tr>" + sorted.map(rowHtml).join("") + "</table>";
  };
  return "<div id='tbl-" + key + "'></div>";
}

function mountTable(key) { if (tableRenders[key]) tableRenders[key](); }

document.addEventListener("click", (ev) => {
  const th = ev.target.closest("th.sortable");
  if (!th) return;
  const key = th.dataset.k, c = +th.dataset.c;
  const st = sortState[key] || (sortState[key] = { col: 0, dir: 1 });
  if (st.col === c) st.dir = -st.dir; else { st.col = c; st.dir = 1; }
  mountTable(key);
});

/* ------------------------------------------------------------ login UI */

function showLogin() { $("#login").classList.remove("hidden"); $("#drawer").classList.add("hidden"); }
function hideLogin() { $("#login").classList.add("hidden"); }

$("#loginform").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const err = $("#login-err");
  err.classList.add("hidden");
  try {
    await api("/api/v1/auth/login", {
      method: "POST",
      body: { username: $("#login-user").value, password: $("#login-pass").value },
    });
    $("#login-pass").value = "";
    hideLogin();
    await boot();
  } catch (e) {
    err.textContent = e.message;
    err.classList.remove("hidden");
  }
});

async function logout() {
  try { await api("/api/v1/auth/logout", { method: "POST" }); } catch {}
  location.reload();
}

/* --------------------------------------------------------------- shell */

function renderUserChip() {
  const chip = $("#userchip");
  if (!state.me || !state.me.auth_enabled) { chip.classList.add("hidden"); return; }
  chip.classList.remove("hidden");
  chip.innerHTML = esc(state.me.username) + " (" + esc(state.me.role) + ")" +
    (isAdmin() ? "" : " <span title='read-only'>👁</span>") +
    " <button id='logoutbtn'>logout</button>";
  $("#logoutbtn").onclick = logout;
}

function renderAuthBanner() {
  const b = $("#authbanner");
  if (state.me && !state.me.auth_enabled) {
    b.textContent = "⚠ Authentication is DISABLED — anyone with network access can read and mutate everything. " +
      "Set argon2id password hashes in the [auth] section (sentinel-server hash-password).";
    b.className = "banner warnbanner";
  } else {
    b.classList.add("hidden");
  }
}

function setActiveNav(page) {
  $$("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.page === page));
}

/* ------------------------------------------------------------ WS stream */

function connectWS() {
  if (state.ws) { try { state.ws.close(); } catch {} }
  const proto = location.protocol === "https:" ? "wss" : "ws";
  let ws;
  try { ws = new WebSocket(proto + "://" + location.host + "/api/v1/ws"); }
  catch { scheduleWS(); return; }
  state.ws = ws;
  ws.onopen = () => $("#wsdot").className = "wsdot on";
  ws.onclose = () => { $("#wsdot").className = "wsdot off"; scheduleWS(); };
  ws.onerror = () => { try { ws.close(); } catch {} };
  ws.onmessage = (ev) => {
    let m; try { m = JSON.parse(ev.data); } catch { return; }
    if (m.type === "alert") {
      prependTicker(m);
      bumpAlertCount();
    } else if (m.type === "agent") {
      updateAgentDot(m.agent_id, m.status);
    }
  };
}
let wsTimer = null;
function scheduleWS() { clearTimeout(wsTimer); wsTimer = setTimeout(connectWS, 3000); }

function prependTicker(m) {
  const box = $("#ticker");
  if (!box) return;
  const row = document.createElement("div");
  row.className = "row";
  row.innerHTML = "<span class='dim mono'>" + esc(new Date(m.ts_ms || Date.now()).toLocaleTimeString()) + "</span> " +
    "<span class='badge lvl-" + lvlClass(m.level) + "'>L" + esc(m.level) + "</span> " +
    "<b>" + esc(m.agent_id) + "</b> rule " + esc(m.rule_id) + " — " + esc(m.description);
  box.prepend(row);
  while (box.children.length > 60) box.lastChild.remove();
}
function bumpAlertCount() {
  const el = $("#stat-alerts");
  if (el) el.textContent = String(parseInt(el.textContent || "0", 10) + 1);
}
function updateAgentDot(agentId, status) {
  const dot = document.querySelector("[data-agent-dot='" + CSS.escape(agentId) + "']");
  if (dot) dot.className = "dot " + (status === "online" ? "on" : "off");
}

/* ------------------------------------------------------------- helpers */

function lvlClass(level) {
  if (level >= 12) return "crit";
  if (level >= 8) return "high";
  if (level >= 4) return "med";
  return "low";
}
function lvlBadge(level) {
  return "<span class='badge lvl-" + lvlClass(level) + "'>" + level + "</span>";
}
function openDrawer(html) {
  $("#drawer-body").innerHTML = html;
  $("#drawer").classList.remove("hidden");
  const close = $("#drawer-close");
  if (close) close.onclick = closeDrawer;
}
function closeDrawer() { $("#drawer").classList.add("hidden"); }
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

async function loadView() {
  const hash = location.hash || "#/";
  const view = $("#view");
  try {
    if (hash === "#/" || hash === "") await pageDashboard(view);
    else if (hash.startsWith("#/alerts")) await pageAlerts(view);
    else if (hash.startsWith("#/agent/")) await pageAgentDetail(view, decodeURIComponent(hash.slice(8)));
    else if (hash === "#/agents") await pageAgents(view);
    else if (hash === "#/vulns") await pageVulns(view);
    else if (hash === "#/rules") await pageRules(view);
    else if (hash.startsWith("#/sca/")) await pageScaDetail(view, decodeURIComponent(hash.slice(6)));
    else if (hash === "#/sca") await pageSca(view);
    else if (hash === "#/ar") await pageAR(view);
    else if (hash === "#/users") await pageUsers(view);
    else if (hash === "#/settings") await pageSettings(view);
    else view.innerHTML = "<h1>404</h1><p>unknown route <code>" + esc(hash) + "</code></p>";
  } catch (e) {
    view.innerHTML = "<h1>error</h1><p class='err'>" + esc(e.message) + "</p>";
  }
}
window.addEventListener("hashchange", loadView);

/* ------------------------------------------------------------- pages */

async function pageDashboard(view) {
  setActiveNav("dashboard");
  const [stats, agents, alerts, health] = await Promise.all([
    api("/api/v1/stats"),
    api("/api/v1/agents"),
    api("/api/v1/alerts?limit=10"),
    api("/api/v1/health").catch(() => ({})),
  ]);
  const online = agents.filter((a) => a.last_seen_ms && Date.now() - a.last_seen_ms < 120000).length;
  const unacked = alerts.filter((a) => !a.acked_ms).length;

  view.innerHTML =
    "<h1>Dashboard</h1>" + descHtml("dashboard") +
    "<div class='cards'>" +
      card(online + " / " + agents.length, "agents online", "stat-agents") +
      card(stats.alerts, "alerts total", "stat-alerts") +
      card(unacked, "unacknowledged (recent)") +
      card(stats.events, "events") +
      card(stats.enrollment_keys, "active enroll keys") +
    "</div>" +
    "<div class='grid2'>" +
      "<div><h2>Agents</h2>" + agentTable(agents, health.version) + "</div>" +
      "<div><h2>Live event stream</h2><div id='ticker' class='ticker'>" +
        "<div class='empty'>waiting for events…</div></div></div>" +
    "</div>" +
    "<h2>Recent alerts</h2>" + alertsTable(alerts, true);
  // Prime the ticker with the newest stored events so it isn't empty.
  try {
    const evs = await api("/api/v1/events?limit=20");
    const box = $("#ticker");
    if (box && evs.length) {
      box.innerHTML = "";
      for (const e of evs.reverse()) {
        const row = document.createElement("div");
        row.className = "row";
        row.innerHTML = "<span class='dim mono'>" + esc(fmtTime(e.ts_ms)) + "</span> " +
          "<b>" + esc(e.agent_id) + "</b> " + esc(e.kind);
        box.append(row);
      }
    }
  } catch {}
}

function card(num, lbl, id) {
  return "<div class='card'><div class='num'" + (id ? " id='" + id + "'" : "") + ">" + esc(num) +
    "</div><div class='lbl'>" + esc(lbl) + "</div></div>";
}

function agentTable(agents, serverVersion) {
  if (!agents.length) return "<div class='empty'>No agents enrolled yet. Mint a key with " +
    "<code>sentinel-server new-key</code> and run <code>sentinel-agent enroll</code>.</div>";
  return "<table><tr><th></th><th>agent</th><th>hostname</th><th>last seen</th><th>rss</th><th>version</th></tr>" +
    agents.map((a) => {
      const on = a.last_seen_ms && Date.now() - a.last_seen_ms < 120000;
      const dot = a.last_seen_ms ? (on ? "on" : "off") : "unknown";
      return "<tr class='clickable' onclick=\"location.hash='#/agent/" + encodeURIComponent(a.agent_id) + "'\">" +
        "<td><span class='dot " + dot + "' data-agent-dot='" + esc(a.agent_id) + "'></span></td>" +
        "<td class='mono'>" + esc(a.agent_id.slice(0, 13)) + "…</td>" +
        "<td>" + esc(a.hostname || "—") + "</td>" +
        "<td>" + ago(a.last_seen_ms) + "</td>" +
        "<td>" + (a.last_rss_kb ? Math.round(a.last_rss_kb / 1024) + " MB" : "—") + "</td>" +
        "<td>" + verCell(a, serverVersion) + "</td></tr>";
    }).join("") + "</table>";
}

/// M15: version cell shared by both agent tables — drift badge when the
/// agent's reported build differs from the server's, "—" when it never
/// reported one (pre-M15 agent).
function verCell(a, serverVersion) {
  const ver = a.agent_version;
  if (!ver) return "<span class='dim' title='never reported a version (pre-M15 agent?)'>—</span>";
  if (serverVersion && ver !== serverVersion)
    return "<span class='badge lvl-med' title='server is " + esc(serverVersion) + "'>⚠ " + esc(ver) + "</span>";
  return "<span class='mono dim'>" + esc(ver) + "</span>";
}

function alertsTable(alerts, compact) {
  if (!alerts.length) return "<div class='empty'>No alerts.</div>";
  return "<table><tr><th>time</th><th>host</th><th>rule</th><th>lvl</th><th>description</th>" +
    (compact ? "" : "<th>state</th><th>×</th>") + "</tr>" +
    alerts.map((a) =>
      "<tr class='clickable' onclick=\"openAlert(" + a.id + ")\">" +
      "<td class='mono'>" + esc(fmtTime(a.last_seen_ms)) + "</td>" +
      "<td class='mono' title='" + esc(a.agent_id) + "'>" + esc(a.hostname || a.agent_id.slice(0, 13) + "…") + "</td>" +
      "<td>" + a.rule_id + "</td>" +
      "<td>" + lvlBadge(a.level) + "</td>" +
      "<td>" + esc(a.description) + (a.count > 1 ? " <span class='dim'>×" + a.count + "</span>" : "") + "</td>" +
      (compact ? "" :
        "<td>" + (a.acked_ms ? "<span class='badge acked'>acked</span> " : "") +
          (a.suppressed_ms ? "<span class='badge supp'>suppressed</span>" : "") + "</td>" +
        "<td>" + (a.suppressed_ms ? "🔕" : "") + "</td>") +
      "</tr>").join("") + "</table>";
}

async function openAlert(id) {
  try {
    const alerts = await api("/api/v1/alerts?limit=500");
    const a = alerts.find((x) => x.id === id);
    if (!a) return;
    state.alertsCache = alerts;
    const can = isAdmin();
    openDrawer(
      "<button class='close' id='drawer-close'>✕ close</button>" +
      "<h2>Alert #" + a.id + "</h2>" +
      "<div class='kv'>" +
        "<div class='k'>host</div><div class='mono'>" + esc(a.hostname || a.agent_id) +
          (a.hostname && a.hostname !== a.agent_id ? " <span class='dim'>" + esc(a.agent_id.slice(0, 13)) + "…</span>" : "") + "</div>" +
        "<div class='k'>rule</div><div>" + a.rule_id + " (" + esc(a.group) + ")</div>" +
        "<div class='k'>level</div><div>" + lvlBadge(a.level) + "</div>" +
        "<div class='k'>description</div><div>" + esc(a.description) + "</div>" +
        "<div class='k'>first seen</div><div>" + esc(fmtTime(a.first_seen_ms)) + "</div>" +
        "<div class='k'>last seen</div><div>" + esc(fmtTime(a.last_seen_ms)) + " (×" + a.count + ")</div>" +
        "<div class='k'>acked</div><div>" + (a.acked_ms ? esc(fmtTime(a.acked_ms)) + " by " + esc(a.acked_by) : "no") + "</div>" +
        "<div class='k'>suppressed</div><div>" + (a.suppressed_ms ? esc(fmtTime(a.suppressed_ms)) + " — " + esc(a.suppress_reason) : "no") + "</div>" +
        (a.mitre && a.mitre.length ? "<div class='k'>MITRE</div><div>" +
          a.mitre.map((t) => "<span class='mitre-tag'>" + esc(t) + "</span>").join("") + "</div>" : "") +
      "</div>" +
      (can ? "<div style='display:flex;gap:8px;margin:12px 0'>" +
        "<button class='primary' id='ackbtn'" + (a.acked_ms ? " disabled" : "") + ">Acknowledge</button>" +
        "<button id='supbtn'>Suppress…</button>" +
        "<button id='clrbtn'" + (!a.acked_ms && !a.suppressed_ms ? " disabled" : "") + ">Clear state</button>" +
        "</div>" : "<p class='dim'>read-only role — actions disabled</p>") +
      "<h2>payload</h2><pre class='json'>" + esc(JSON.stringify(a.payload, null, 2)) + "</pre>"
    );
    if (can) {
      $("#ackbtn").onclick = async () => {
        await api("/api/v1/alerts/" + a.id + "/ack", { method: "POST" });
        closeDrawer(); loadView();
      };
      $("#supbtn").onclick = async () => {
        const reason = prompt("Suppress reason:", "");
        if (reason === null) return;
        await api("/api/v1/alerts/" + a.id + "/suppress", { method: "POST", body: { reason } });
        closeDrawer(); loadView();
      };
      $("#clrbtn").onclick = async () => {
        await api("/api/v1/alerts/" + a.id + "/clear-state", { method: "POST" });
        closeDrawer(); loadView();
      };
    }
  } catch (e) { alert(e.message); }
}

async function pageAlerts(view) {
  setActiveNav("alerts");
  const params = new URLSearchParams(location.hash.split("?")[1] || "");
  const qs = [];
  const get = (k) => params.get(k);
  if (get("q")) qs.push("q=" + encodeURIComponent(get("q")));
  if (get("agent")) qs.push("agent=" + encodeURIComponent(get("agent")));
  if (get("rule_id")) qs.push("rule_id=" + encodeURIComponent(get("rule_id")));
  if (get("level_min")) qs.push("level_min=" + encodeURIComponent(get("level_min")));
  if (get("level_max")) qs.push("level_max=" + encodeURIComponent(get("level_max")));
  if (get("acked")) qs.push("acked=" + encodeURIComponent(get("acked")));
  if (get("suppressed")) qs.push("suppressed=" + encodeURIComponent(get("suppressed")));
  if (get("limit")) qs.push("limit=" + encodeURIComponent(get("limit")));
  const alerts = await api("/api/v1/alerts" + (qs.length ? "?" + qs.join("&") : ""));

  view.innerHTML =
    "<h1>Alerts</h1>" + descHtml("alerts") +
    "<div class='filters'>" +
      "<label>search <input id='f-q' placeholder='description, agent or host' value='" + esc(get("q") || "") + "'></label>" +
      "<label>agent <input id='f-agent' value='" + esc(get("agent") || "") + "'></label>" +
      "<label>rule id <input id='f-rule' value='" + esc(get("rule_id") || "") + "' size='6'></label>" +
      "<label>min lvl <input id='f-lmin' value='" + esc(get("level_min") || "") + "' size='4'></label>" +
      "<label>max lvl <input id='f-lmax' value='" + esc(get("level_max") || "") + "' size='4'></label>" +
      "<label>acked <select id='f-ack'><option value=''>any</option><option value='1'" +
        (get("acked") === "1" ? " selected" : "") + ">yes</option><option value='0'" +
        (get("acked") === "0" ? " selected" : "") + ">no</option></select></label>" +
      "<label>suppressed <select id='f-supp'><option value=''>any</option><option value='1'" +
        (get("suppressed") === "1" ? " selected" : "") + ">yes</option><option value='0'" +
        (get("suppressed") === "0" ? " selected" : "") + ">no</option></select></label>" +
      "<label>limit <input id='f-limit' value='" + esc(get("limit") || "200") + "' size='5'></label>" +
      "<button id='f-go' class='primary'>Filter</button>" +
      "<button id='f-clear'>Reset</button>" +
    "</div>" + alertsTable(alerts, false);

  $("#f-go").onclick = () => {
    const p = new URLSearchParams();
    const val = (id, k) => { const v = $("#" + id).value.trim(); if (v) p.set(k, v); };
    val("f-q", "q"); val("f-agent", "agent"); val("f-rule", "rule_id");
    val("f-lmin", "level_min"); val("f-lmax", "level_max");
    val("f-ack", "acked"); val("f-supp", "suppressed"); val("f-limit", "limit");
    location.hash = "#/alerts" + (p.toString() ? "?" + p.toString() : "");
  };
  $("#f-clear").onclick = () => { location.hash = "#/alerts"; };
}

async function pageAgents(view) {
  setActiveNav("agents");
  const [agents, fleet, health] = await Promise.all([
    api("/api/v1/agents"),
    api("/api/v1/cves/fleet").catch(() => []),
    api("/api/v1/health").catch(() => ({})),
  ]);
  const serverVersion = health.version;
  const hits = {};
  // /cves/fleet returns {feeds_loaded, suites, agents} since G5; the old
  // bare-array shape is still accepted. cve_hits is a plain count now; older
  // servers returned the hits array — accept both.
  const fleetRows = Array.isArray(fleet) ? fleet : (fleet.agents ?? []);
  for (const f of fleetRows) hits[f.agent_id] = Array.isArray(f.cve_hits) ? f.cve_hits.length : f.cve_hits;
  if (!agents.length) {
    view.innerHTML = "<h1>Agents</h1>" + descHtml("agents") + "<div class='empty'>No agents enrolled yet.</div>";
    return;
  }
  view.innerHTML = "<h1>Agents</h1>" + descHtml("agents") +
    sortableTable("agents", [
      { label: "", num: true, val: (a) => (a.last_seen_ms && Date.now() - a.last_seen_ms < 120000 ? 1 : 0) },
      { label: "agent", val: (a) => a.agent_id },
      { label: "hostname", val: (a) => a.hostname || "" },
      { label: "os", val: (a) => a.os_name || a.os_id || "" },
      { label: "enrolled", num: true, val: (a) => a.enrolled_ms },
      { label: "last seen", num: true, val: (a) => a.last_seen_ms || 0 },
      { label: "CVE hits", num: true, val: (a) => hits[a.agent_id] },
      { label: "rss", num: true, val: (a) => a.last_rss_kb },
      { label: "version", val: (a) => a.agent_version || "" },
      { label: "", val: () => "" },
    ], agents, (a) => {
      const on = a.last_seen_ms && Date.now() - a.last_seen_ms < 120000;
      const dot = a.last_seen_ms ? (on ? "on" : "off") : "unknown";
      const h = hits[a.agent_id];
      return "<tr class='clickable' onclick=\"location.hash='#/agent/" + encodeURIComponent(a.agent_id) + "'\">" +
        "<td><span class='dot " + dot + "'></span></td>" +
        "<td class='mono'>" + esc(a.agent_id) + "</td>" +
        "<td>" + esc(a.hostname || "—") + "</td>" +
        "<td>" + esc(a.os_name || a.os_id || "—") + "</td>" +
        "<td class='mono'>" + esc(fmtTime(a.enrolled_ms)) + "</td>" +
        "<td>" + ago(a.last_seen_ms) + "</td>" +
        "<td>" + (h === undefined ? "<span class='dim'>no feed/inventory</span>" :
          (h > 0 ? "<b class='err'>" + h + "</b>" : "<span class='ok'>0</span>")) + "</td>" +
        "<td>" + (a.last_rss_kb ? Math.round(a.last_rss_kb / 1024) + " MB" : "—") + "</td>" +
        "<td>" + verCell(a, serverVersion) + "</td>" +
        (isAdmin() ? "<td><button class='danger' data-del-agent='" + esc(a.agent_id) + "'>delete</button></td>" : "") +
        "</tr>";
    });
  mountTable("agents");
  wireAgentDelete();
}

/// Shared wiring for the per-row "delete agent" buttons (Agents + SCA pages):
/// confirm, DELETE /api/v1/agents/{id}, re-render. stopPropagation keeps the
/// row's detail-navigation from firing.
function wireAgentDelete() {
  if (!isAdmin()) return;
  $$("[data-del-agent]").forEach((b) => {
    b.onclick = async (ev) => {
      ev.stopPropagation();
      const id = b.dataset.delAgent;
      if (!confirm("Delete agent " + id.slice(0, 13) + "…?\nRemoves the agent row and every stored event, alert, scan and result.")) return;
      b.disabled = true;
      try {
        await api("/api/v1/agents/" + encodeURIComponent(id), { method: "DELETE" });
      } catch (e) { alert("delete failed: " + e.message); }
      loadView();
    };
  });
}

async function pageAgentDetail(view, id) {
  setActiveNav("agents");
  view.innerHTML = "<h1>Agent " + esc(id) + "</h1><p class='dim'>loading…</p>";
  const [cves, events, sca] = await Promise.all([
    api("/api/v1/agents/" + encodeURIComponent(id) + "/cves").catch((e) => ({ error: e.message })),
    api("/api/v1/agents/" + encodeURIComponent(id) + "/events?limit=30").catch(() => []),
    api("/api/v1/sca/" + encodeURIComponent(id)).catch(() => []),
  ]);

  let cveHtml;
  if (cves.error) {
    cveHtml = "<p class='err'>" + esc(cves.error) + "</p>";
  } else {
    cveHtml =
      "<div class='cards'>" +
        card(cves.hit_count, "CVE hits") +
        card(cves.packages_checked, "packages checked") +
        card(cves.feed_refreshed_ms ? fmtTime(cves.feed_refreshed_ms) : "—", "feed refreshed") +
      "</div>" +
      (cves.hits.length
        ? sortableTable("agent-cves", [
            { label: "CVE", val: (h) => h.cve },
            { label: "pkg", val: (h) => h.binary_pkg },
            { label: "installed", val: (h) => h.installed },
            { label: "fixed", val: (h) => h.fixed_version || "" },
            { label: "status", val: (h) => h.status },
            { label: "urgency", num: true, val: (h) => sevNum(h.urgency) },
            { label: "CVSS", num: true, val: (h) => h.nvd_score },
            { label: "KEV", num: true, val: (h) => (h.kev ? 1 : 0) },
          ], cves.hits, (h) =>
            "<tr><td class='mono'>" + esc(h.cve) + "</td>" +
            "<td class='mono'>" + esc(h.binary_pkg) + "</td>" +
            "<td class='mono'>" + esc(h.installed) + "</td>" +
            "<td>" + (h.fixed_version ? "<span class='badge fix'>" + esc(h.fixed_version) + "</span>" : "<span class='dim'>none</span>") + "</td>" +
            "<td>" + esc(h.status) + "</td>" +
            "<td>" + lvlBadge(sevNum(h.urgency)) + "</td>" +
            "<td>" + (h.nvd_score != null ? h.nvd_score.toFixed(1) + " " + esc(h.nvd_severity || "") : "—") + "</td>" +
            "<td>" + (h.kev ? "<span class='badge kev' title='CISA KEV: exploited in the wild'>KEV</span>" : "—") + "</td></tr>")
        : "<div class='empty'>No CVE hits — packages match the feed.</div>");
  }

  const fim = events.filter((e) => e.kind.includes("fim"));
  view.innerHTML =
    "<h1>Agent " + esc(id) + " <a class='dim' style='font-size:12px' href='#/agents'>← all agents</a></h1>" +
    "<h2>CVE findings (headline)</h2>" + cveHtml +
    "<div class='grid2'><div><h2>Recent events</h2>" +
      (events.length ? "<table><tr><th>time</th><th>kind</th></tr>" +
        events.map((e) => "<tr><td class='mono'>" + esc(fmtTime(e.ts_ms)) + "</td><td>" + esc(e.kind) + "</td></tr>").join("") +
        "</table>" : "<div class='empty'>no events</div>") + "</div>" +
    "<div><h2>SCA results</h2>" +
      (sca.length ? "<table><tr><th>policy</th><th>check</th><th>result</th><th>exit</th></tr>" +
        sca.map((s) => "<tr><td>" + esc(s.policy_id) + "</td><td class='mono'>" + esc(s.check_id) + "</td>" +
          "<td>" + (s.passed ? "<span class='ok'>pass</span>" : "<span class='err'>fail</span>") + "</td>" +
          "<td>" + s.exit_code + "</td></tr>").join("") + "</table>"
        : "<div class='empty'>no SCA results</div>") +
      (fim.length ? "<h2>FIM changes (" + fim.length + ")</h2><div class='dim'>see events above</div>" : "") +
    "</div></div>";
  mountTable("agent-cves");
}

async function pageVulns(view) {
  setActiveNav("vulns");
  // Header with a refresh button (admin only): triggers the same debsecan+NVD
  // refresh as the `refresh-feeds` CLI; the response arrives when it finished.
  const hdr = (extra) =>
    "<h1>Vulnerabilities" +
    (isAdmin() ? " <button id='v-refresh' style='float:right'>refresh feeds</button>" : "") +
    (extra ? " <span class='dim' style='font-size:13px'>" + extra + "</span>" : "") +
    "</h1>" + descHtml("vulns");
  const wire = () => {
    const b = $("#v-refresh");
    if (!b) return;
    b.onclick = async () => {
      b.disabled = true;
      b.textContent = "refreshing…";
      try { await api("/api/v1/cves/refresh", { method: "POST" }); } catch (e) { /* re-render shows the outcome */ }
      pageVulns(view);
    };
  };

  /* --- state at a glance: vuln chart + auto-patch panel (never fatal) --- */
  let glance = "<p class='dim'>loading state…</p>";
  try {
    const [vs, pcfg, runs, hosts] = await Promise.all([
      api("/api/v1/stats/vulns?days=30").catch(() => null),
      api("/api/v1/patch/config").catch(() => null),
      api("/api/v1/patch/runs?limit=20").catch(() => []),
      api("/api/v1/patch/hosts").catch(() => []),
    ]);
    glance = vulnGlance(vs, pcfg, runs, hosts);
  } catch (e) {
    glance = "<p class='err'>" + esc(e.message) + "</p>";
  }
  view.innerHTML = hdr(null) + glance;
  wire();
  wirePatch();

  /* --- fleet CVE table (appended below the glance section; re-renders in
         place when the active-only toggle flips) --- */
  view.innerHTML += "<div id='vuln-fleet'><p class='dim'>loading CVE hits…</p></div>";
  wire();
  const renderFleet = async (onlyActive) => {
    const box = $("#vuln-fleet");
    if (!box) return;
    box.innerHTML = "<p class='dim'>loading CVE hits…</p>";
    let data;
    try {
      data = await api("/api/v1/cves/fleet_hits" + (onlyActive ? "?active=1" : ""));
    } catch (e) {
      box.innerHTML = "<div class='empty'>" + esc(e.message) + "</div>";
      return;
    }
    const noInv = data.agents_no_inventory ?? [];
    const cves = Array.isArray(data.cves) ? data.cves : [];
    const head =
      "<h2>Fleet CVE hits <span class='dim' style='font-size:13px'>(" + cves.length +
      (onlyActive ? " active CVEs — no fix version in the feed yet" : " CVEs") +
      ", suites: " + esc((data.suites || []).join(", ")) + ")</span></h2>" +
      "<label style='display:inline-flex;gap:6px;align-items:center;margin:4px 0 8px'>" +
      "<input type='checkbox' id='v-active'" + (onlyActive ? " checked" : "") + ">" +
      " active only — hits the debsecan feed carries no fix version for yet</label>";
    if (!cves.length) {
      box.innerHTML = head + "<div class='empty'>" +
        (onlyActive
          ? "No active CVE hits — every match has a fix version in the feed."
          : "No CVE hits across the fleet.") +
        (noInv.length ? " (no inventory: " + esc(noInv.join(", ")) + ")" : "") + "</div>";
      $("#v-active").onchange = (ev) => renderFleet(ev.target.checked);
      return;
    }
    const rows = cves.map((c, i) => ({ c, i }));
    box.innerHTML = head +
      (noInv.length
        ? "<p class='warn'>agents without inventory: " + esc(noInv.join(", ")) + "</p>" : "") +
      sortableTable("vulns", [
        { label: "", num: true, val: (r) => r.i },
        { label: "CVE", val: (r) => r.c.cve },
        { label: "CVSS", num: true, val: (r) => r.c.nvd_score },
        { label: "severity", val: (r) => r.c.nvd_severity || "" },
        { label: "urgency", num: true, val: (r) => sevNum(r.c.urgency) },
        { label: "KEV", num: true, val: (r) => (r.c.kev ? 1 : 0) },
        { label: "fix available?", num: true, val: (r) => (r.c.fixed_version ? 1 : 0) },
        { label: "agents", num: true, val: (r) => r.c.agents.length },
        { label: "packages", val: (r) => r.c.packages.map((p) => p.package).join(",") },
      ], rows, (r) => {
        const c = r.c, i = r.i;
        return "<tr class='clickable' onclick='toggleVuln(" + i + ")'>" +
        "<td id='vuln-arrow-" + i + "'>▸</td>" +
        "<td class='mono'>" + esc(c.cve) + "</td>" +
        "<td>" + (c.nvd_score != null ? c.nvd_score.toFixed(1) : "—") + "</td>" +
        "<td>" + esc(c.nvd_severity || "—") + "</td>" +
        "<td>" + lvlBadge(sevNum(c.urgency)) + "</td>" +
        "<td>" + (c.kev ? "<span class='badge kev' title='CISA KEV: exploited in the wild'>KEV</span>" : "—") + "</td>" +
        "<td>" + (c.fixed_version ? "<span class='badge fix'>" + esc(c.fixed_version) + "</span>" : "<span class='dim'>no</span>") + "</td>" +
        "<td>" + c.agents.length + "</td>" +
        "<td>" + c.packages.map((p) => esc(p.package) + "@" + esc(p.installed)).join(", ") + "</td></tr>" +
        "<tr id='vuln-detail-" + i + "' class='hidden'><td></td><td colspan='8'>" +
          "<table><tr><th>host</th><th>package</th><th>installed</th><th>status</th></tr>" +
          (c.hits || []).map((h) =>
            "<tr><td title='" + esc(h.agent_id) + "'>" + esc(h.hostname || h.agent_id) + "</td>" +
            "<td class='mono'>" + esc(h.package) + "</td>" +
            "<td class='mono'>" + esc(h.installed) + "</td><td>" + esc(h.status) + "</td></tr>").join("") +
          "</table></td></tr>";
      });
    $("#v-active").onchange = (ev) => renderFleet(ev.target.checked);
    mountTable("vulns");
  };
  await renderFleet(false);
}

/* ------------------------------------------------- vuln glance + patch UI */

function patchStatusBadge(s) {
  if (s === "ok") return "<span class='badge p-ok'>ok</span>";
  if (s === "update_failed" || s === "upgrade_failed") return "<span class='badge p-bad'>" + esc(s) + "</span>";
  if (s === "no_agent") return "<span class='badge p-off'>no_agent</span>";
  if (s === "requested") return "<span class='badge p-wait'>requested</span>";
  return "<span class='dim'>never</span>";
}

function vulnChart(byDay, days, hasActive) {
  const W = 900, H = 220, PL = 46, PR = 12, PT = 12, PB = 26;
  const max = Math.max(1, ...days.map((k) => byDay[k].hits));
  const top = Math.max(10, Math.ceil((max * 1.05) / 10) * 10);
  const x = (i) => PL + (days.length === 1 ? (W - PL - PR) / 2 : i * (W - PL - PR) / (days.length - 1));
  const y = (v) => PT + (H - PT - PB) * (1 - v / top);
  const line = (key) => days.map((k, i) => (i ? "L" : "M") + x(i).toFixed(1) + " " + y(byDay[k][key]).toFixed(1)).join(" ");
  const area = line("hits") +
    " L " + x(days.length - 1).toFixed(1) + " " + y(0).toFixed(1) +
    " L " + x(0).toFixed(1) + " " + y(0).toFixed(1) + " Z";
  const grid = [0, 0.25, 0.5, 0.75, 1].map((f) => {
    const v = Math.round(top * f);
    return "<line x1='" + PL + "' y1='" + y(v).toFixed(1) + "' x2='" + (W - PR) + "' y2='" + y(v).toFixed(1) + "' class='grid'/>" +
      "<text x='" + (PL - 6) + "' y='" + (y(v) + 4).toFixed(1) + "' class='ylab' text-anchor='end'>" + v + "</text>";
  }).join("");
  const fmtD = (ms) => new Date(ms).toLocaleDateString(undefined, { month: "short", day: "numeric" });
  const xlab = "<text x='" + PL + "' y='" + (H - 8) + "' class='ylab'>" + fmtD(days[0]) + "</text>" +
    "<text x='" + (W - PR) + "' y='" + (H - 8) + "' class='ylab' text-anchor='end'>" + fmtD(days[days.length - 1]) + "</text>";
  const series = [
    ["hits", "#c9d1d9", "total"],
    ["critical", "#ff7b72", "critical"],
    ["high", "#d29922", "high"],
    ["medium", "#58a6ff", "medium"],
    ["low", "#3fb950", "low"],
  ];
  // Active-only series (hits with no fix version in the feed) once every
  // plotted day carries the active_* snapshot values.
  if (hasActive) series.push(["active_hits", "#f778ba", "active"]);
  const lines = series.map(([k, c]) =>
    "<path d='" + line(k) + "' fill='none' stroke='" + c + "' stroke-width='1.6'/>").join("");
  // A lone snapshot is a bare moveTo — nothing renders — so draw dots.
  const dots = days.length === 1
    ? series.map(([k, c]) =>
        "<circle cx='" + x(0).toFixed(1) + "' cy='" + y(byDay[days[0]][k]).toFixed(1) +
        "' r='3.2' fill='" + c + "'/>").join("")
    : "";
  const legend = series.map(([k, c, lbl]) =>
    "<span class='leg'><span class='legdot' style='background:" + c + "'></span>" + lbl + "</span>").join(" ");
  return "<div class='chartwrap'><svg viewBox='0 0 " + W + " " + H + "' class='chart' role='img'>" +
    grid +
    "<path d='" + area + "' fill='rgba(201,209,217,0.08)'/>" +
    lines + dots + xlab + "</svg><div class='legend'>" + legend + "</div></div>";
}

function vulnGlance(vs, pcfg, runs, hosts) {
  let html = "<h2>State at a glance</h2>";
  // 1) daily fleet vulnerability snapshot chart
  if (vs && vs.rows && vs.rows.length) {
    const byDay = {};
    for (const r of vs.rows) {
      const d = byDay[r.day_ms] || (byDay[r.day_ms] = {
        hits: 0, critical: 0, high: 0, medium: 0, low: 0, kev: 0,
        active_hits: 0, active_critical: 0, active_high: 0, active_medium: 0, active_low: 0,
        active_known: false,
      });
      d.hits += r.hits; d.critical += r.critical; d.high += r.high;
      d.medium += r.medium; d.low += r.low; d.kev += r.kev;
      // active_* is NULL on rows written before the columns existed
      if (r.active_hits != null) {
        d.active_known = true;
        d.active_hits += r.active_hits;
        d.active_critical += r.active_critical ?? 0;
        d.active_high += r.active_high ?? 0;
        d.active_medium += r.active_medium ?? 0;
        d.active_low += r.active_low ?? 0;
      }
    }
    const days = Object.keys(byDay).map(Number).sort((a, b) => a - b);
    const last = byDay[days[days.length - 1]];
    const allActive = days.every((k) => byDay[k].active_known);
    html += "<div class='cards'>" +
      card(last.hits, "vulnerable packages (fleet)") +
      card(last.critical, "critical") +
      card(last.high, "high") +
      card(last.medium, "medium") +
      card(last.low, "low") +
      card(last.kev, "KEV hits") +
      (last.active_known ? card(last.active_hits, "active hits (no fix yet)") : "") +
      "</div>" + vulnChart(byDay, days, allActive) +
      "<p class='dim'>daily fleet snapshots (debsecan match counts" +
      (allActive ? ", total + active-only series" : "") + "), last " + vs.days + " days" +
      (days.length < 2 ? " — one snapshot so far" : "") +
      (allActive ? "" : " — the active-only series fills in once snapshots carry it (<code>sentinel-server backfill-vuln-stats</code>)") + "</p>";
  } else {
    html += "<div class='empty'>No vulnerability snapshots yet — the daily snapshot timer " +
      "writes the first one within 5 minutes of server start.</div>";
  }
  // 2) auto-patch: status line + per-host schedules + run history
  html += "<h2>Auto-patch</h2>";
  if (!pcfg) {
    html += "<p class='err'>could not load the auto-patch config</p>";
  } else {
    html += "<p class='dim'>last dispatched: " + esc(fmtTime(pcfg.last_run_ms)) + " — last report: " +
      patchStatusBadge(pcfg.last_status) + (pcfg.last_done_ms ? " " + ago(pcfg.last_done_ms) : "") + ".</p>";
  }
  html += "<p class='dim'>Each due host is pushed its package manager's update + upgrade — apt-get, dnf, " +
    "apk or pacman, picked from the host's <code>/etc/os-release</code> (fixed argv, no shell) — over the " +
    "mTLS channel. Per-host schedule below: <b>save</b> pins a host to its own interval or switches it " +
    "off; <b>inherit</b> falls back to the global default" +
    (pcfg ? " (every " + pcfg.interval_hours + " h, " + (pcfg.enabled ? "enabled" : "disabled") + ")" : "") +
    ". Agents carry a local kill switch (<code>auto_patch</code> in agent.toml). Upgraded package " +
    "counts, exit codes and the reboot-required flag are recorded in Run history.</p>";
  // Per-host schedule list (OS + manager + override-or-inherit schedule)
  html += "<h3>Hosts</h3>" +
    (hosts && hosts.length
      ? "<table><tr><th>host</th><th>os</th><th>manager</th><th>schedule</th><th>last run</th><th></th></tr>" +
        hosts.map((h) => {
          const id = esc(h.agent_id);
          const override = h.sched_enabled != null || h.sched_interval_hours != null;
          const sched = isAdmin()
            ? "<label><input type='checkbox' class='aph-on' data-id='" + id + "'" + (h.eff_enabled ? " checked" : "") + "> on</label> " +
              "<input class='aph-hrs' data-id='" + id + "' type='number' min='1' max='720' size='4' value='" + h.eff_interval_hours + "'> h" +
              (override ? " <button class='aph-inherit' data-id='" + id + "'>inherit</button>" : "") +
              " <button class='aph-save' data-id='" + id + "'>save</button>"
            : "<span class='dim'>" + (h.eff_enabled ? "on" : "off") + ", every " + h.eff_interval_hours + " h" +
              (override ? " (override)" : " (global)") + "</span>";
          return "<tr><td>" + esc(h.hostname || h.agent_id.slice(0, 13)) + "</td>" +
            "<td>" + esc(h.os_name || h.os_id || "—") +
              (h.os_version && !(h.os_name || "").includes(h.os_version) ? " " + esc(h.os_version) : "") + "</td>" +
            "<td>" + (h.manager ? "<span class='badge p-ok'>" + esc(h.manager) + "</span>" : "<span class='dim'>unknown</span>") + "</td>" +
            "<td>" + sched + "</td>" +
            "<td>" + patchStatusBadge(h.last_status || "") +
              (h.last_finished_ms ? " " + ago(h.last_finished_ms) : " <span class='dim'>never</span>") + "</td>" +
            "<td>" + (isAdmin() ? "<button class='aph-run' data-id='" + id + "'>run now</button>" : "") + "</td></tr>";
        }).join("") + "</table>"
      : "<div class='empty'>no agents yet</div>");
  html += "<h3>Run history</h3>" +
    (runs && runs.length
      ? "<table><tr><th>requested</th><th>agent</th><th>status</th><th>exit</th><th>upgraded</th>" +
        "<th>newly installed</th><th>removed</th><th>not upgraded</th><th>reboot</th><th>took</th></tr>" +
        runs.map((r) => {
          const took = r.finished_ms && r.requested_ms ? Math.round((r.finished_ms - r.requested_ms) / 1000) + " s" : "—";
          return "<tr><td class='mono'>" + esc(fmtTime(r.requested_ms)) + "</td>" +
            "<td>" + esc(r.hostname) + "</td>" +
            "<td>" + patchStatusBadge(r.status) + "</td>" +
            "<td>" + (r.exit_code == null ? "—" : r.exit_code) + "</td>" +
            "<td>" + (r.upgraded == null ? "—" : r.upgraded) + "</td>" +
            "<td>" + (r.newly_installed == null ? "—" : r.newly_installed) + "</td>" +
            "<td>" + (r.removed == null ? "—" : r.removed) + "</td>" +
            "<td>" + (r.not_upgraded == null ? "—" : r.not_upgraded) + "</td>" +
            "<td>" + (r.reboot_required ? "<span class='badge p-bad'>⚠ reboot</span>" : "—") + "</td>" +
            "<td class='dim'>" + took + "</td></tr>";
        }).join("") + "</table>"
      : "<div class='empty'>no patch runs yet</div>");
  return html;
}

function wirePatch() {
  // Per-host schedule overrides + on-demand runs (vulnGlance host table)
  const putHost = async (id, body, btn) => {
    btn.disabled = true;
    try {
      await api("/api/v1/patch/hosts/" + id, { method: "PUT", body });
      loadView();
    } catch (e) { alert(e.message); loadView(); }
  };
  document.querySelectorAll(".aph-save").forEach((b) => (b.onclick = () => {
    const id = b.dataset.id;
    const hrs = parseInt(document.querySelector(".aph-hrs[data-id='" + id + "']").value, 10);
    const on = document.querySelector(".aph-on[data-id='" + id + "']").checked;
    if (!hrs || hrs < 1 || hrs > 720) return alert("interval must be 1..=720 hours");
    putHost(id, { enabled: on, interval_hours: hrs }, b);
  }));
  document.querySelectorAll(".aph-inherit").forEach((b) => (b.onclick = () => {
    putHost(b.dataset.id, { enabled: null, interval_hours: null }, b);
  }));
  document.querySelectorAll(".aph-run").forEach((b) => (b.onclick = async () => {
    b.disabled = true;
    try {
      const res = await api("/api/v1/patch/run", { method: "POST", body: { agent_id: b.dataset.id } });
      alert("request " + res.request_id.slice(0, 8) + "… → " + res.status);
      loadView();
    } catch (e) {
      let m = e.message;
      try { m = "status: " + JSON.parse(m).status; } catch {}
      alert(m);
      loadView();
    }
  }));
}

window.toggleVuln = (i) => {
  const row = $("#vuln-detail-" + i);
  const arrow = $("#vuln-arrow-" + i);
  const hidden = row.classList.toggle("hidden");
  arrow.textContent = hidden ? "▸" : "▾";
};

async function pageRules(view) {
  setActiveNav("rules");
  const data = await api("/api/v1/rules");
  const rules = data.rules || [];
  const decoders = data.decoders || [];
  view.innerHTML =
    "<h1>Rules &amp; Decoders <span class='dim' style='font-size:13px'>(read-only in v1 — edit the rules file on the server)</span></h1>" + descHtml("rules") +
    "<h2>Rules (" + rules.length + ")</h2>" +
    "<table><tr><th>id</th><th>level</th><th>group</th><th>description</th><th>MITRE</th><th>dedup</th></tr>" +
    (rules.length ? rules.map((r) =>
      "<tr><td class='mono'>" + r.id + "</td>" +
      "<td>" + lvlBadge(r.level) + "</td>" +
      "<td>" + esc(r.group) + "</td>" +
      "<td>" + esc(r.description) + "</td>" +
      "<td>" + (r.mitre || []).map((t) => "<span class='mitre-tag'>" + esc(t) + "</span>").join("") + "</td>" +
      "<td>" + (r.dedup_secs ? r.dedup_secs + "s" : "—") + "</td></tr>").join("")
      : "<tr><td colspan='6' class='empty'>no rules loaded</td></tr>") +
    "</table>" +
    "<h2>Decoders (" + decoders.length + ")</h2>" +
    "<table><tr><th>name</th><th>regex</th></tr>" +
    (decoders.length ? decoders.map((d) =>
      "<tr><td class='mono'>" + esc(d.name) + "</td><td class='mono'>" + esc(d.regex) + "</td></tr>").join("")
      : "<tr><td colspan='2' class='empty'>no decoders</td></tr>") +
    "</table>";
}

async function pageSca(view) {
  setActiveNav("sca");
  const rows = await api("/api/v1/sca");
  view.innerHTML = "<h1>Policies / SCA</h1>" + descHtml("sca") +
    (rows.length
      ? "<table><tr><th>host</th><th>policy</th><th>score</th><th>checks</th><th>last run</th>" +
        (isAdmin() ? "<th></th>" : "") + "</tr>" +
        rows.map((r) => {
          const pct = r.checks ? Math.round((r.passed / r.checks) * 100) : 0;
          return "<tr class='clickable' onclick=\"location.hash='#/sca/" + encodeURIComponent(r.agent_id) + "'\">" +
            "<td class='mono' title='" + esc(r.agent_id) + "'>" + esc(r.hostname || r.agent_id.slice(0, 13) + "…") + "</td>" +
            "<td>" + esc(r.policy_id) + "</td>" +
            "<td>" + (pct >= 90 ? "<span class='ok'>" : pct >= 60 ? "<span class='warn'>" : "<span class='err'>") +
              pct + "%</span></td>" +
            "<td>" + r.passed + " / " + r.checks + "</td>" +
            "<td>" + ago(r.last_ts_ms) + "</td>" +
            (isAdmin() ? "<td><button class='danger' data-del-agent='" + esc(r.agent_id) + "'>delete</button></td>" : "") +
            "</tr>";
        }).join("") + "</table>"
      : "<div class='empty'>No SCA results yet.</div>");
  wireAgentDelete();
}

async function pageScaDetail(view, id) {
  setActiveNav("sca");
  const [rows, agents] = await Promise.all([
    api("/api/v1/sca/" + encodeURIComponent(id)),
    api("/api/v1/agents").catch(() => []),
  ]);
  const host = (agents.find((a) => a.agent_id === id) || {}).hostname || id;
  view.innerHTML = "<h1>SCA — " + esc(host) +
    (host !== id ? " <span class='dim mono' style='font-size:12px'>" + esc(id.slice(0, 13)) + "…</span>" : "") +
    " <a class='dim' style='font-size:12px' href='#/sca'>← policies</a></h1>" +
    (rows.length
      ? "<table><tr><th>policy</th><th>check</th><th>result</th><th>exit</th><th>output</th></tr>" +
        rows.map((s) =>
          "<tr><td>" + esc(s.policy_id) + "</td><td class='mono'>" + esc(s.check_id) + "</td>" +
          "<td>" + (s.passed ? "<span class='ok'>pass</span>" : "<span class='err'>fail</span>") + "</td>" +
          "<td>" + s.exit_code + "</td>" +
          "<td class='mono' style='max-width:520px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap' title='" +
            esc(s.output || s.error || "") + "'>" + esc((s.output || s.error || "").slice(0, 200)) + "</td></tr>"
        ).join("") + "</table>"
      : "<div class='empty'>no SCA results for this agent</div>");
}

async function pageAR(view) {
  setActiveNav("ar");
  const [agents, log] = await Promise.all([
    api("/api/v1/agents"),
    api("/api/v1/active_response/log?limit=50"),
  ]);
  const can = isAdmin();
  view.innerHTML =
    "<h1>Active Response</h1>" + descHtml("ar") +
    (can
      ? "<div class='filters'>" +
          "<label>agent <select id='ar-agent'>" +
            agents.map((a) => "<option value='" + esc(a.agent_id) + "'>" + esc(a.agent_id.slice(0, 13)) + "… " + esc(a.hostname || "") + "</option>").join("") +
          "</select></label>" +
          "<label>script <input id='ar-script' placeholder='block-ip' value='block-ip'></label>" +
          "<label>arg <input id='ar-arg' placeholder='1.2.3.4'></label>" +
          "<button id='ar-go' class='danger'>Send request</button>" +
          "<span class='dim' style='font-size:12px;align-self:center'>server audits every request; the agent's allowlist decides what runs</span>" +
        "</div>"
      : "<p class='dim'>read-only role — active response disabled</p>") +
    "<h2>Request log</h2>" +
    (log.length
      ? "<table><tr><th>time</th><th>agent</th><th>script</th><th>args</th><th>status</th><th>exit</th><th>reason</th></tr>" +
        log.map((r) =>
          "<tr><td class='mono'>" + esc(fmtTime(r.ts_ms)) + "</td>" +
          "<td class='mono'>" + esc(r.agent_id.slice(0, 13)) + "…</td>" +
          "<td class='mono'>" + esc(r.script) + "</td>" +
          "<td class='mono'>" + esc(r.args) + "</td>" +
          "<td>" + esc(r.status) + "</td>" +
          "<td>" + (r.exit_code == null ? "—" : r.exit_code) + "</td>" +
          "<td class='dim'>" + esc(r.reason || "") + "</td></tr>"
        ).join("") + "</table>"
      : "<div class='empty'>no active response requests yet</div>");
  if (can && $("#ar-go")) {
    $("#ar-go").onclick = async () => {
      const agent = $("#ar-agent").value;
      const script = $("#ar-script").value.trim();
      const arg = $("#ar-arg").value.trim();
      if (!agent || !script) return alert("agent and script required");
      try {
        const res = await api("/api/v1/active_response", {
          method: "POST",
          body: { agent_id: agent, script, args: arg ? [arg] : [] },
        });
        alert("request " + res.request_id + " → " + res.status);
        loadView();
      } catch (e) { alert(e.message); }
    };
  }
}

async function pageUsers(view) {
  setActiveNav("users");
  const admin = isAdmin();
  let top = "";
  if (admin) {
    const data = await api("/api/v1/users").catch(() => null);
    const users = data ? data.users : null;
    top = "<h2>Users</h2>" +
      (users
        ? "<table><tr><th>username</th><th>role</th><th>created</th><th></th></tr>" +
          users.map((u) =>
            "<tr><td class='mono'>" + esc(u.username) +
              (u.username === state.me.username ? " <span class='dim'>(you)</span>" : "") + "</td>" +
            "<td>" + esc(u.role) + "</td>" +
            "<td class='mono'>" + esc(fmtTime(u.created_ms)) + "</td>" +
            "<td><button data-pw='" + esc(u.username) + "'>password</button> " +
            (u.username === state.me.username ? "" : "<button class='danger' data-del='" + esc(u.username) + "'>delete</button>") +
            "</td></tr>"
          ).join("") + "</table>"
        : "<p class='err'>could not load users</p>") +
      "<div class='filters'>" +
        "<label>username <input id='u-name' size='16' placeholder='username'></label>" +
        "<label>password <input id='u-pass' type='password' placeholder='min 8 chars'></label>" +
        "<label>role <select id='u-role'><option value='viewer'>viewer</option><option value='admin'>admin</option></select></label>" +
        "<button id='u-new' class='primary'>Create user</button>" +
        "<span class='dim' style='font-size:12px;align-self:center'>username: 2..=32 chars of [A-Za-z0-9._-]</span>" +
      "</div>";
  } else {
    top = "<h2>Users</h2><p class='dim'>read-only role — user management requires admin</p>";
  }

  view.innerHTML =
    "<h1>Users</h1>" + descHtml("users") + top +
    "<h2>Change my password</h2>" +
    "<div class='filters'>" +
      "<label>current <input id='p-cur' type='password'></label>" +
      "<label>new <input id='p-new' type='password'></label>" +
      "<label>repeat <input id='p-rep' type='password'></label>" +
      "<button id='p-go' class='primary'>Change password</button>" +
      "<span id='p-msg' class='dim' style='align-self:center'></span>" +
    "</div>";

  if (admin) {
    const nb = $("#u-new");
    if (nb) nb.onclick = async () => {
      try {
        await api("/api/v1/users", {
          method: "POST",
          body: { username: $("#u-name").value.trim(), password: $("#u-pass").value, role: $("#u-role").value },
        });
        loadView();
      } catch (e) { alert(e.message); }
    };
    $$("[data-pw]").forEach((b) => {
      b.onclick = async () => {
        const pw = prompt("New password for " + b.dataset.pw + " (min 8 chars):");
        if (pw === null) return;
        try {
          await api("/api/v1/users/" + encodeURIComponent(b.dataset.pw) + "/password", {
            method: "POST", body: { password: pw },
          });
          alert("password set");
        } catch (e) { alert(e.message); }
      };
    });
    $$("[data-del]").forEach((b) => {
      b.onclick = async () => {
        if (!confirm("Delete user " + b.dataset.del + "?")) return;
        try {
          await api("/api/v1/users/" + encodeURIComponent(b.dataset.del), { method: "DELETE" });
          loadView();
        } catch (e) { alert(e.message); }
      };
    });
  }
  const pb = $("#p-go");
  if (pb) pb.onclick = async () => {
    const msg = $("#p-msg");
    const cur = $("#p-cur").value, nw = $("#p-new").value, rep = $("#p-rep").value;
    if (nw !== rep) { msg.textContent = "new passwords do not match"; return; }
    try {
      await api("/api/v1/auth/password", {
        method: "POST",
        body: { current_password: cur, new_password: nw },
      });
      msg.textContent = "password changed";
      $("#p-cur").value = ""; $("#p-new").value = ""; $("#p-rep").value = "";
    } catch (e) { msg.textContent = e.message; }
  };
}

/* M13: channel editor rows for the notification settings (Settings page) */
function chanRowHtml(ch) {
  ch = ch || {};
  const t = ch.type || "webhook";
  const e1 = t === "mqtt" ? ch.username || "" : ch.token || "";
  const e2 = t === "mqtt" ? ch.password || "" : ch.priority != null ? String(ch.priority) : "";
  const p1 = t === "mqtt" ? "username" : "token";
  const p2 = t === "mqtt" ? "password" : "priority (0-255)";
  return "<div class='filters nchan' style='margin-bottom:8px'>" +
    "<select class='n-type'>" +
      ["webhook", "ntfy", "mqtt"].map((x) => "<option value='" + x + "'" + (x === t ? " selected" : "") + ">" + x + "</option>").join("") +
    "</select>" +
    "<input class='n-url' style='min-width:240px' placeholder='url' value='" + esc(ch.url || "") + "'>" +
    "<input class='n-topic' style='min-width:140px' placeholder='topic' value='" + esc(ch.topic || "") + "'>" +
    "<input class='n-e1' style='min-width:120px' placeholder='" + p1 + "' value='" + esc(e1) + "'>" +
    "<input class='n-e2' style='min-width:120px' placeholder='" + p2 + "' value='" + esc(e2) + "'>" +
    "<button class='n-rm danger'>remove</button>" +
  "</div>";
}

function chanFromRow(row) {
  const t = row.querySelector(".n-type").value;
  const url = row.querySelector(".n-url").value.trim();
  const topic = row.querySelector(".n-topic").value.trim();
  const e1 = row.querySelector(".n-e1").value.trim();
  const e2 = row.querySelector(".n-e2").value.trim();
  if (t === "webhook") return { type: "webhook", url };
  if (t === "ntfy") {
    const c = { type: "ntfy", url, topic };
    if (e1) c.token = e1;
    const p = parseInt(e2, 10);
    if (e2 && !isNaN(p)) c.priority = p;
    return c;
  }
  const c = { type: "mqtt", url, topic };
  if (e1) c.username = e1;
  if (e2) c.password = e2;
  return c;
}

async function pageSettings(view) {
  setActiveNav("settings");
  const [health, stats] = await Promise.all([
    api("/api/v1/health"),
    api("/api/v1/stats"),
  ]);
  // M13: admin-only config editors (settings table, hot-reloaded).
  let notifyCfg = null, watchCfg = null;
  if (isAdmin()) {
    [notifyCfg, watchCfg] = await Promise.all([
      api("/api/v1/settings/notify").catch(() => null),
      api("/api/v1/settings/watch").catch(() => null),
    ]);
  }
  let keysHtml = "";
  if (isAdmin()) {
    const keys = await api("/api/v1/enrollment_keys").catch(() => []);
    keysHtml =
      "<h2>Enrollment keys</h2>" +
      "<div class='filters'>" +
        "<label>uses <input id='k-uses' type='number' min='1' max='1000' value='1' size='5'></label>" +
        "<button id='k-new' class='primary'>Mint key</button>" +
        "<span class='dim' style='font-size:12px;align-self:center'>equivalent: sentinel-server new-key --uses N</span>" +
      "</div>" +
      (keys.length
        ? "<table><tr><th>key</th><th>uses left</th><th>created</th><th></th></tr>" +
          keys.map((k) =>
            "<tr><td class='mono' style='max-width:340px;overflow:hidden;text-overflow:ellipsis'>" + esc(k.key) + "</td>" +
            "<td>" + k.uses_remaining + "</td>" +
            "<td class='mono'>" + esc(fmtTime(k.created_ms)) + "</td>" +
            "<td><button data-enroll='" + esc(k.key) + "'>enroll cmd</button> " +
            "<button class='danger' data-revoke='" + esc(k.key) + "'>revoke</button></td></tr>"
          ).join("") + "</table>" +
          "<pre id='k-cmd' class='mono' style='display:none;white-space:pre-wrap;word-break:break-all;margin-top:10px'></pre>"
        : "<div class='empty'>no enrollment keys</div>");
  } else {
    keysHtml = "<h2>Enrollment keys</h2><p class='dim'>read-only role — key management requires admin</p>";
  }

  // M13: agent watch + notification channels (admin; settings table).
  let cfgHtml = "";
  if (isAdmin() && notifyCfg && watchCfg) {
    cfgHtml =
      "<h2>Agent watch</h2>" +
      "<p class='dim'>An agent that stops heartbeating fires an <code>agent_offline</code> alert (level 10) " +
      "through the notification channels; <code>agent_online</code> (level 3) fires when it returns. " +
      "An agent enrolled but never connected alerts as a ghost. Threshold = factor × heartbeat; the watch " +
      "state lives in the database and survives restarts.</p>" +
      "<div class='filters'>" +
        "<label style='display:inline-flex;gap:6px;align-items:center'><input type='checkbox' id='w-en'" + (watchCfg.enabled ? " checked" : "") + "> enabled</label>" +
        "<label>heartbeat_secs <input id='w-hb' type='number' min='5' max='3600' value='" + watchCfg.heartbeat_secs + "' size='5'></label>" +
        "<label>offline_after_factor <input id='w-f' type='number' min='1' max='1000' value='" + watchCfg.offline_after_factor + "' size='5'></label>" +
        "<label>sweep_interval_secs <input id='w-si' type='number' min='5' max='3600' value='" + watchCfg.sweep_interval_secs + "' size='5'></label>" +
        "<button id='w-save' class='primary'>Save watch</button>" +
      "</div>" +
      "<p class='dim' style='font-size:12px'>heartbeat_secs must match the agents' [agent] heartbeat_secs. " +
      "sweep_interval_secs takes effect on restart; everything else is hot.</p>" +
      "<h2>Alert notifications</h2>" +
      "<p class='dim'>Fanout for fresh alerts: webhook (JSON POST), ntfy, or MQTT (plain TCP, " +
      "<code class='mono'>mqtt://host[:port]</code>). A saved config goes live within ~5 s — no restart. " +
      "Secrets are stored server-side in the settings table.</p>" +
      "<div class='filters'><label>min_level <select id='n-ml'>" +
        Array.from({ length: 16 }, (_, l) => "<option value='" + l + "'" + (l === notifyCfg.min_level ? " selected" : "") + ">" + l + "</option>").join("") +
      "</select></label><span class='dim' style='font-size:12px;align-self:center'>only alerts with level ≥ min_level are notified</span></div>" +
      "<div id='n-chans'>" +
        (notifyCfg.channels.length ? notifyCfg.channels.map((c) => chanRowHtml(c)).join("") : "<div class='empty'>no channels</div>") +
      "</div>" +
      "<div class='filters'><button id='n-add'>Add channel</button><button id='n-save' class='primary'>Save notifications</button></div>";
  }

  view.innerHTML =
    "<h1>Settings</h1>" +
    descHtml("settings") +
    "<div class='cards'>" +
      card(health.ok ? "ok" : "degraded", "health") +
      card(stats.agents, "agents") +
      card(stats.alerts, "alerts") +
      card(stats.events, "events") +
    "</div>" +
    "<h2>Authentication</h2>" +
    (state.me && state.me.auth_enabled
      ? "<p>Signed in as <b>" + esc(state.me.username) + "</b> (" + esc(state.me.role) + "). " +
        "<button id='s-logout'>Log out</button></p>"
      : "<p class='warn'>Authentication is DISABLED. To enable: run <code class='mono'>sentinel-server hash-password</code>, " +
        "put the argon2id hashes into <code>[auth]</code> in the config, restart, then log in.</p>") +
    "<h2>Display</h2>" +
    "<label style='display:inline-flex;gap:8px;align-items:center'>" +
      "<input type='checkbox' id='s-desc'" + (state.uiDesc ? " checked" : "") + (isAdmin() ? "" : " disabled") + ">" +
      " Page descriptions — switch off for the quick view (no per-page help text)</label>" +
    cfgHtml +
    "<h2>Feeds</h2>" +
    "<p class='dim'>CVE matching uses debsecan feeds stored server-side. Refresh with " +
    "<code class='mono'>sentinel-server refresh-feeds</code> (or the CLI equivalent); NVD scores enrich matches when a key is configured.</p>" +
    keysHtml;

  if (isAdmin()) {
    const nb = $("#k-new");
    if (nb) nb.onclick = async () => {
      try {
        const res = await api("/api/v1/enrollment_keys", {
          method: "POST",
          body: { uses: parseInt($("#k-uses").value, 10) || 1 },
        });
        prompt("New enrollment key (shown once):", res.key);
        loadView();
      } catch (e) { alert(e.message); }
    };
    $$("[data-revoke]").forEach((b) => {
      b.onclick = async () => {
        if (!confirm("Revoke key " + b.dataset.revoke.slice(0, 12) + "…?")) return;
        try {
          await api("/api/v1/enrollment_keys/" + encodeURIComponent(b.dataset.revoke), { method: "DELETE" });
          loadView();
        } catch (e) { alert(e.message); }
      };
    });
    // Per-key one-shot enroll command: pull agent + CA from this server, then
    // enroll with the key. Shown in #k-cmd and copied to the clipboard.
    const base = location.origin;
    const hp = base.replace(/^https?:\/\//, "");
    $$("[data-enroll]").forEach((b) => {
      b.onclick = async () => {
        const cmd =
          "curl -sk " + base + "/api/v1/agent/bin -o sentinel-agent && " +
          "curl -sk " + base + "/api/v1/agent/ca -o sentinel-ca.pem && " +
          "chmod +x sentinel-agent && { " +
          "[ -f sentinel-agent.toml ] || ./sentinel-agent enroll --server " + hp +
          " --ca-cert sentinel-ca.pem --enroll-key " + b.dataset.enroll + "; } && " +
          "D=$(pwd) && " +
          "printf '[Unit]\\nDescription=Sentinel HIDS agent\\nAfter=network-online.target\\nWants=network-online.target\\n\\n[Service]\\nExecStart=\"%s/sentinel-agent\" run --config \"%s/sentinel-agent.toml\"\\nWorkingDirectory=%s\\nRestart=on-failure\\nRestartSec=10\\n\\n[Install]\\nWantedBy=multi-user.target\\n' \"$D\" \"$D\" \"$D\" > /etc/systemd/system/sentinel-agent.service && " +
          "systemctl daemon-reload && systemctl enable --now sentinel-agent";
        const box = document.getElementById("k-cmd");
        if (box) {
          box.style.display = "block";
          box.textContent = cmd;
        }
        try {
          await navigator.clipboard.writeText(cmd);
        } catch {
          /* clipboard blocked — the visible box is the fallback */
        }
      };
    });
  }
  // M13: agent watch + notification channel bindings.
  if (watchCfg) {
    const wb = $("#w-save");
    if (wb) wb.onclick = async () => {
      try {
        await api("/api/v1/settings/watch", { method: "PUT", body: {
          enabled: $("#w-en").checked,
          heartbeat_secs: parseInt($("#w-hb").value, 10),
          offline_after_factor: parseInt($("#w-f").value, 10),
          sweep_interval_secs: parseInt($("#w-si").value, 10),
        }});
        loadView();
      } catch (e) { alert(e.message); }
    };
  }
  if (notifyCfg) {
    const bindRow = (row) => {
      row.querySelector(".n-type").onchange = (e) => {
        const url = row.querySelector(".n-url").value;
        const topic = row.querySelector(".n-topic").value;
        const tmp = document.createElement("div");
        tmp.innerHTML = chanRowHtml({ type: e.target.value, url, topic });
        const fresh = tmp.firstElementChild;
        row.replaceWith(fresh);
        bindRow(fresh);
      };
      row.querySelector(".n-rm").onclick = () => row.remove();
    };
    $$("#n-chans .nchan").forEach(bindRow);
    const ab = $("#n-add");
    if (ab) ab.onclick = () => {
      const empty = $("#n-chans .empty");
      if (empty) empty.remove();
      const tmp = document.createElement("div");
      tmp.innerHTML = chanRowHtml({});
      const row = tmp.firstElementChild;
      $("#n-chans").appendChild(row);
      bindRow(row);
    };
    const nb = $("#n-save");
    if (nb) nb.onclick = async () => {
      const chans = $$("#n-chans .nchan").map(chanFromRow).filter((c) => c.url);
      try {
        await api("/api/v1/settings/notify", { method: "PUT", body: {
          min_level: parseInt($("#n-ml").value, 10),
          channels: chans,
        }});
        loadView();
      } catch (e) { alert(e.message); }
    };
  }
  const sd = $("#s-desc");
  if (sd && isAdmin()) sd.onchange = async (e) => {
    try {
      await api("/api/v1/ui/settings", { method: "PUT", body: { descriptions: e.target.checked } });
      state.uiDesc = e.target.checked;
      loadView();
    } catch (err) { alert(err.message); loadView(); }
  };
  const so = $("#s-logout");
  if (so) so.onclick = logout;
}

/* ---------------------------------------------------------------- boot */

async function boot() {
  try {
    state.me = await api("/api/v1/auth/me");
  } catch {
    state.me = { authenticated: false, auth_enabled: false };
  }
  if (state.me.auth_enabled && !state.me.authenticated) {
    showLogin();
    renderUserChip();
    renderAuthBanner();
    return;
  }
  hideLogin();
  renderUserChip();
  renderAuthBanner();
  connectWS();
  try {
    const s = await api("/api/v1/ui/settings");
    state.uiDesc = !s || s.descriptions !== false;
  } catch { /* default on */ }
  loadView();
}

boot();