/* Application security portfolio dashboard.
 * No dependencies. All finding text is treated as untrusted: the DOM is built
 * with textContent / createElement only, never innerHTML with data. Styles are
 * set through the CSSOM (element.style.x = ...), never via a style attribute,
 * so the page works under a CSP without 'unsafe-inline'.
 *
 * Dates: every calendar date is represented as a Date at 00:00 UTC
 * (see parseDate / todayUTC) so date-only values, "today" and fmtDate()
 * agree regardless of the viewer's time zone. */
(function () {
  "use strict";

  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
  // Fixed order = categorical slot order (validated for adjacent CVD separation).
  const STATUSES = ["open", "deferred", "no_fix_available", "accepted_risk", "mitigated", "fixed", "false_positive", "fix_pending"];
  const STATUS_LABEL = {
    open: "Open", deferred: "Deferred", no_fix_available: "Can't fix yet",
    accepted_risk: "Risk accepted", mitigated: "Mitigated", fixed: "Fixed", false_positive: "False positive",
    fix_pending: "Fix written, not verified",
  };
  const UNRESOLVED = new Set(["open", "fix_pending", "deferred", "no_fix_available", "accepted_risk", "mitigated"]);
  const DARK_TEXT_ON = new Set(["accepted_risk"]); // yellow fill takes dark label ink
  const SVGNS = "http://www.w3.org/2000/svg";
  const DAY = 86400000;
  const MAX_ROWS = 500;

  const state = {
    apps: [], history: [], generatedAt: "", staleDays: 2,
    sort: { key: "severity", dir: 1 }, open: new Set(), view: [], today: null,
  };
  const $ = (id) => document.getElementById(id);

  // ---------- pure helpers (exported for tests) ----------
  const arr = (x) => (Array.isArray(x) ? x : x == null ? [] : [x]);
  const str = (x) => (x == null ? "" : String(x));
  const safeUrl = (u) => (typeof u === "string" && /^https?:\/\//i.test(u) ? u : null);
  /** "YYYY-MM-DD..." -> Date at 00:00 UTC on that calendar day; null if invalid. */
  function parseDate(x) {
    if (x == null || x === "") return null;
    const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(x));
    if (!m) return null;
    const y = +m[1], mo = +m[2] - 1, d = +m[3];
    const t = new Date(Date.UTC(y, mo, d));
    return t.getUTCFullYear() === y && t.getUTCMonth() === mo && t.getUTCDate() === d ? t : null;
  }
  /** Full timestamp (RFC 3339) -> ms since epoch. A missing offset is read as UTC. */
  function parseInstant(x) {
    if (typeof x !== "string" || !x) return null;
    let s = x.trim();
    if (/^\d{4}-\d{2}-\d{2}$/.test(s)) s += "T00:00:00Z";
    else if (/^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(s)) s += "Z";
    const t = Date.parse(s.replace(" ", "T"));
    return isNaN(t) ? null : t;
  }
  /** UTC calendar day of an instant, as a Date at 00:00 UTC. */
  const utcDay = (ms) => (ms == null ? null : new Date(Math.floor(ms / DAY) * DAY));
  /** The viewer's local calendar date, as a Date at 00:00 UTC. */
  function todayUTC(now) {
    const n = now || new Date();
    return new Date(Date.UTC(n.getFullYear(), n.getMonth(), n.getDate()));
  }
  const fmtDate = (d) => (d ? d.toISOString().slice(0, 10) : "—");
  const daysBetween = (a, b) => Math.round((b - a) / DAY);

  /** git@host:org/x.git | https://host/org/x/ | ssh://git@host:22/org/x -> host/org/x (same as aggregate_findings.py). */
  function normalizeRepo(repo) {
    if (typeof repo !== "string" || !repo.trim()) return null;
    let r = repo.trim();
    r = r.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "");
    r = r.replace(/^[^@/]+@/, "");
    const m = /^([^/:]+):(?!\d+\/)(.*)$/.exec(r);
    if (m) r = m[1] + "/" + m[2];
    r = r.replace(/^([^/:]+):\d+\//, "$1/");
    r = r.replace(/\/+$/, "").replace(/\.git$/, "");
    return r.toLowerCase() || null;
  }
  function appKeyOf(doc, app) {
    if (doc && typeof doc.app_key === "string" && doc.app_key) return doc.app_key;
    const repo = normalizeRepo(app.repo);
    if (repo) return "repo:" + repo;
    // Never key by name alone when the source is known: one team must not be able
    // to replace another app's entry by reusing its name.
    if (doc && typeof doc.__sourceFile === "string") return "file:" + doc.__sourceFile;
    return "name:" + app.name;
  }

  /** Neutralise spreadsheet formula injection and quote one CSV cell. */
  function csvCell(v) {
    let s = str(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  }
  const CSV_COLUMNS = [
    ["application", (f) => f._app.name], ["repo", (f) => str(f._app.repo)], ["team", (f) => f._app.team],
    ["id", (f) => f.id], ["severity", (f) => f.severity], ["status", (f) => f.status],
    ["title", (f) => f.title], ["category", (f) => f.category], ["cwe", (f) => arr(f.cwe).map(str).join(" ")],
    ["locations", (f) => arr(f.locations).map((l) => str(l && l.file) + (l && l.line ? ":" + l.line : "")).join(" ")],
    ["first_seen", (f) => f.first_seen], ["last_seen", (f) => f.last_seen],
    ["deadline", (f) => (f._deadline ? fmtDate(f._deadline) : "")], ["overdue", (f) => (f._overdue ? "yes" : "")],
    ["regressed", (f) => (f.regressed === true ? "yes" : "")], ["action_owner", (f) => f.action_owner],
    ["ticket", (f) => f.ticket], ["status_reason", (f) => f.status_reason],
  ];
  function toCSV(findings) {
    const lines = [CSV_COLUMNS.map(([k]) => csvCell(k)).join(",")];
    for (const f of findings) lines.push(CSV_COLUMNS.map(([, get]) => csvCell(get(f))).join(","));
    return lines.join("\r\n") + "\r\n";
  }

  function normalizeApp(doc, today) {
    const app = Object.assign({}, doc && typeof doc.app === "object" && doc.app ? doc.app : {});
    app.name = str(app.name).trim() || "unnamed-app";
    app.team = str(app.team).trim() || "Unassigned";
    app._key = appKeyOf(doc, app);
    app._label = app.name;
    app._scannedAt = parseInstant(app.scanned_at);
    app._scanned = utcDay(app._scannedAt);
    const findings = arr(doc && doc.findings)
      .filter((f) => f && typeof f === "object" && SEVERITIES.includes(f.severity) && STATUSES.includes(f.status))
      .map((f, i) => {
        const g = Object.assign({}, f);
        g._app = app;
        let deadline = null;
        if (g.status === "accepted_risk") deadline = parseDate((g.risk_acceptance || {}).expires);
        else if (g.status === "deferred") deadline = parseDate(g.due);
        else if (g.status === "no_fix_available") deadline = parseDate(g.next_review);
        g._deadline = deadline;
        g._overdue = !!(deadline && today && deadline < today);
        g._firstSeen = parseDate(g.first_seen);
        g._key = app._key + "::" + str(g.id) + "::" + i; // ids can repeat in bad files
        g._hay = [g.id, g.title, g.category, ...arr(g.cwe), ...arr(g.asvs), ...arr(g.compliance),
          ...arr(g.locations).map((l) => l && l.file), g.status_reason, app.name, app.repo].map(str).join(" ").toLowerCase();
        return g;
      });
    return { app, findings };
  }
  /** Give apps that share a display name a distinguishing label. */
  function labelApps(apps) {
    const count = new Map();
    for (const a of apps) count.set(a.app.name, (count.get(a.app.name) || 0) + 1);
    for (const a of apps) {
      const dup = count.get(a.app.name) > 1;
      const repo = normalizeRepo(a.app.repo);
      a.app._label = dup ? `${a.app.name} (${repo ? repo.split("/").slice(-2).join("/") : a.app._key})` : a.app.name;
    }
    return apps;
  }
  function addApp(map, a) {
    const prev = map.get(a.app._key);
    if (!prev || (a.app._scannedAt || 0) >= (prev.app._scannedAt || 0)) map.set(a.app._key, a);
  }
  const histKey = (r) => str(r.app_key) || "name:" + str(r.app);
  function mergeHistory(oldH, newH) {
    const m = new Map();
    for (const r of [...oldH, ...newH]) if (r && parseDate(r.date) && r.app) m.set(r.date.slice(0, 10) + "|" + histKey(r), r);
    return [...m.values()].sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : 0));
  }
  /** Portfolio trend for the apps in view. Each app's last snapshot is carried
   * forward over days it was not aggregated, so a skipped run does not look
   * like a drop. History rows for apps not in view are ignored. */
  function trendPoints(history, apps) {
    const keys = new Set(apps.map((a) => a.app._key));
    const byName = new Map();
    for (const a of apps) byName.set(a.app.name, byName.has(a.app.name) ? null : a.app._key); // null = ambiguous
    const perApp = new Map();
    const dates = new Set();
    for (const r of history) {
      if (!r || !parseDate(r.date)) continue;
      let k = r.app_key ? str(r.app_key) : byName.get(str(r.app));
      if (!k || !keys.has(k)) continue;
      const date = r.date.slice(0, 10);
      dates.add(date);
      if (!perApp.has(k)) perApp.set(k, new Map());
      perApp.get(k).set(date, { unresolved: Number(r.unresolved) || 0, ch: Number(r.unresolved_critical_high) || 0 });
    }
    const sorted = [...dates].sort();
    const series = [...perApp.values()].map((m) => ({ m, last: null }));
    return sorted.map((date) => {
      const p = { date, unresolved: 0, ch: 0 };
      for (const s of series) {
        if (s.m.has(date)) s.last = s.m.get(date);
        if (s.last) { p.unresolved += s.last.unresolved; p.ch += s.last.ch; }
      }
      return p;
    });
  }

  function matches(f, fl) {
    if (fl.sev && f.severity !== fl.sev) return false;
    if (fl.status === "unresolved" ? !UNRESOLVED.has(f.status) : fl.status && f.status !== fl.status) return false;
    if (fl.q && !f._hay.includes(fl.q)) return false;
    return true;
  }

  const SORTS = {
    severity: (f) => SEVERITIES.indexOf(f.severity),
    status: (f) => STATUSES.indexOf(f.status),
    app: (f) => f._app._label.toLowerCase(),
    title: (f) => str(f.title).toLowerCase(),
    id: (f) => str(f.id),
    age: (f) => (f._firstSeen ? -f._firstSeen.getTime() : null), // ascending = youngest first
  };
  /** Stable, deterministic sort; missing values always sort last. */
  function sortFindings(fs, key, dir) {
    const get = SORTS[key] || SORTS.severity;
    const cmp = (x, y) => (x < y ? -1 : x > y ? 1 : 0);
    return fs.map((f, i) => [f, get(f), i]).sort((a, b) => {
      const an = a[1] == null, bn = b[1] == null;
      if (an !== bn) return an ? 1 : -1;
      return (an ? 0 : cmp(a[1], b[1]) * dir)
        || SORTS.severity(a[0]) - SORTS.severity(b[0])
        || cmp(a[0]._app._label, b[0]._app._label)
        || cmp(str(a[0].id), str(b[0].id))
        || a[2] - b[2];
    }).map((x) => x[0]);
  }

  const helpers = {
    parseDate, parseInstant, utcDay, todayUTC, fmtDate, daysBetween, normalizeRepo, appKeyOf,
    csvCell, toCSV, normalizeApp, labelApps, mergeHistory, trendPoints, matches, sortFindings, safeUrl,
  };
  if (typeof document === "undefined") {
    if (typeof module === "object" && module && module.exports) module.exports = helpers;
    return;
  }

  // ---------- DOM helpers (safe) ----------
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === "style") throw new Error("inline style attributes are blocked by CSP; use el.style");
      if (k === "class") el.className = v;
      else if (k === "text") el.textContent = v;
      else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : String(v));
    }
    for (const kid of kids.flat()) {
      if (kid == null || kid === false) continue;
      el.appendChild(typeof kid === "string" || typeof kid === "number" ? document.createTextNode(String(kid)) : kid);
    }
    return el;
  }
  function s(tag, attrs, ...kids) {
    const el = document.createElementNS(SVGNS, tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) {
      if (v == null) continue;
      if (k === "style") throw new Error("inline style attributes are blocked by CSP");
      if (k === "text") el.textContent = v;
      else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, String(v));
    }
    for (const kid of kids.flat()) if (kid) el.appendChild(kid);
    return el;
  }
  let cssCache = null;
  const cssVar = (name) => {
    if (!cssCache) cssCache = getComputedStyle(document.querySelector(".viz-root"));
    return cssCache.getPropertyValue(name).trim();
  };
  const isDark = () => {
    const t = document.documentElement.getAttribute("data-theme");
    if (t === "dark") return true;
    if (t === "light") return false;
    return window.matchMedia("(prefers-color-scheme: dark)").matches;
  };
  const truncate = (t, n) => (t.length > n ? t.slice(0, Math.max(1, n - 1)) + "…" : t);
  const isStale = (a) => !a.app._scanned || daysBetween(a.app._scanned, state.today) > state.staleDays;
  const storage = {
    get(k) { try { return window.localStorage.getItem(k); } catch (e) { return null; } },
    set(k, v) { try { window.localStorage.setItem(k, v); } catch (e) { /* private mode / file:// */ } },
  };

  // ---------- data ingest ----------
  function ingest(docs) {
    state.today = todayUTC();
    const byKey = new Map(state.apps.map((a) => [a.app._key, a]));
    for (const doc of docs) {
      if (!doc || typeof doc !== "object") continue;
      if (Array.isArray(doc.apps)) {
        for (const a of doc.apps) if (a && typeof a === "object") addApp(byKey, normalizeApp(a, state.today));
        if (Array.isArray(doc.history)) state.history = mergeHistory(state.history, doc.history);
        if (doc.generated_at) state.generatedAt = str(doc.generated_at);
        const maxAge = Number(doc.policy && doc.policy.max_audit_age_days);
        if (Number.isFinite(maxAge) && maxAge >= 0) state.staleDays = maxAge;
      } else if (Array.isArray(doc.findings)) {
        addApp(byKey, normalizeApp(doc, state.today));
      }
    }
    state.apps = labelApps([...byKey.values()]).sort((a, b) => a.app._label.localeCompare(b.app._label));
    render();
  }

  async function readFiles(files) {
    const docs = [], errors = [];
    for (const file of files) {
      try {
        const doc = JSON.parse(await file.text());
        if (doc && typeof doc === "object" && !Array.isArray(doc)) doc.__sourceFile = file.name;
        docs.push(doc);
      }
      catch (e) { errors.push(file.name + ": " + e.message); }
    }
    if (errors.length) alert("Could not read:\n" + errors.join("\n"));
    if (docs.length) ingest(docs);
  }

  // ---------- filters ----------
  function fillSelect(sel, values, allLabel) {
    const cur = sel.value;
    sel.replaceChildren(h("option", { value: "", text: allLabel }), ...values.map(([v, label]) => h("option", { value: v, text: label })));
    sel.value = values.some(([v]) => v === cur) ? cur : "";
  }
  function setupFilters() {
    const teams = [...new Set(state.apps.map((a) => a.app.team))].sort((a, b) => a.localeCompare(b));
    fillSelect($("f-team"), teams.map((t) => [t, t]), "All teams");
    const team = $("f-team").value;
    fillSelect($("f-app"), state.apps.filter((a) => !team || a.app.team === team).map((a) => [a.app._key, a.app._label]), "All applications");
    fillSelect($("f-sev"), SEVERITIES.map((v) => [v, SEV_LABEL[v]]), "All severities");
    fillSelect($("f-status"), [["unresolved", "All not fixed"], ...STATUSES.map((v) => [v, STATUS_LABEL[v]])], "All statuses");
  }
  function filters() {
    return { team: $("f-team").value, app: $("f-app").value, sev: $("f-sev").value, status: $("f-status").value, q: $("f-q").value.trim().toLowerCase() };
  }
  function appsInView(fl) {
    return state.apps.filter((a) => (!fl.team || a.app.team === fl.team) && (!fl.app || a.app._key === fl.app));
  }

  // ---------- render ----------
  function render() {
    state.today = todayUTC();
    cssCache = null;
    const has = state.apps.length > 0;
    $("empty").hidden = has;
    $("main").hidden = !has;
    $("generated").textContent = has
      ? `${state.apps.length} application${state.apps.length === 1 ? "" : "s"}` + (state.generatedAt ? ` · data generated ${state.generatedAt.replace("T", " ").slice(0, 16)} UTC` : "")
      : "No data loaded";
    if (!has) return;
    setupFilters();
    const fl = filters();
    const apps = appsInView(fl);
    const findings = apps.flatMap((a) => a.findings.filter((f) => matches(f, fl)));
    state.view = findings;
    renderTiles(apps, findings);
    renderStatusChart(apps, fl);
    renderTrend(apps);
    renderHeatmap(apps, fl);
    renderAttention(findings, apps);
    renderAppsTable(apps, fl);
    renderFindings();
  }
  const noApps = () => h("p", { class: "sub", text: "No applications match the filters." });

  function tile(label, value, note, noteClass) {
    return h("div", { class: "tile" }, h("div", { class: "label", text: label }), h("div", { class: "value", text: String(value) }), note ? h("div", { class: "note" + (noteClass ? " " + noteClass : ""), text: note }) : null);
  }
  function renderTiles(apps, fs) {
    const by = Object.fromEntries(STATUSES.map((st) => [st, 0]));
    let crit = 0, high = 0, overdue = 0, regressed = 0, expired = 0;
    for (const f of fs) {
      by[f.status]++;
      if (UNRESOLVED.has(f.status)) {
        if (f.severity === "critical") crit++; else if (f.severity === "high") high++;
        if (f.regressed === true) regressed++;
      }
      if (f._overdue) { overdue++; if (f.status === "accepted_risk") expired++; }
    }
    const unresolved = [...UNRESOLVED].reduce((n, st) => n + by[st], 0);
    const real = fs.length - by.false_positive;
    const stale = apps.filter(isStale).length;
    $("tiles").replaceChildren(
      tile("Applications", apps.length, stale ? `${stale} missed the audit schedule (> ${state.staleDays} days)` : `All audited in the last ${state.staleDays} days`, stale ? "" : "good"),
      tile("Not fixed", unresolved, by.fix_pending ? `${crit} critical · ${high} high · ${by.fix_pending} with a fix awaiting verification` : `${crit} critical · ${high} high`),
      tile("Fixed", by.fixed, real ? `${Math.round((by.fixed / real) * 100)}% of confirmed findings` : "—", "good"),
      tile("Can't fix yet", by.no_fix_available, `${by.mitigated} more mitigated by other controls`),
      tile("Risk accepted", by.accepted_risk, `${expired} approvals expired`),
      tile("Overdue decisions", overdue, "Expired acceptances, missed due or review dates"),
      tile("Regressions", regressed, "Fixed before, found again")
    );
  }

  // ---- tooltip ----
  const tip = () => $("tooltip");
  function showTip(evt, title, rows) {
    const t = tip();
    t.replaceChildren(h("div", { class: "t-title", text: title }),
      ...rows.map((r) => {
        let key = null;
        if (r.color) { key = h("span", { class: "ln" }); key.style.background = r.color; } // CSSOM: CSP-safe
        return h("div", { class: "t-row" }, key, h("strong", { text: r.value }), h("span", { text: r.label }));
      }));
    t.hidden = false;
    let x, y;
    if (evt.clientX != null && evt.type !== "focus") { x = evt.clientX; y = evt.clientY; }
    else { const r = evt.target.getBoundingClientRect(); x = r.left + r.width / 2; y = r.top; }
    const tw = t.offsetWidth, th = t.offsetHeight;
    t.style.left = Math.max(8, Math.min(window.innerWidth - tw - 8, x + 14)) + "px";
    t.style.top = (y - th - 12 < 8 ? y + 20 : y - th - 12) + "px";
  }
  const hideTip = () => { tip().hidden = true; };

  // ---- legend ----
  function legend(el, items, kind) {
    el.replaceChildren(...items.map((it) => {
      const sw = h("span", { class: kind === "line" ? "ln" : "sw" });
      sw.style.background = it.color;
      return h("span", { class: "key" }, sw, it.label);
    }));
  }

  // ---- stacked bars: findings by app x status ----
  function renderStatusChart(apps, fl) {
    const host = $("status-chart");
    const statuses = fl.status === "unresolved" ? STATUSES.filter((x) => UNRESOLVED.has(x)) : fl.status ? [fl.status] : STATUSES;
    const colors = Object.fromEntries(STATUSES.map((st) => [st, cssVar("--s-" + st)]));
    legend($("status-legend"), statuses.map((st) => ({ label: STATUS_LABEL[st], color: colors[st] })), "rect");
    if (!apps.length) { host.replaceChildren(noApps()); $("status-chart-table").replaceChildren(noApps()); return; }
    const flNoStatus = Object.assign({}, fl, { status: "" });
    const rows = apps.map((a) => {
      const counts = Object.fromEntries(statuses.map((st) => [st, 0]));
      for (const f of a.findings) if (f.status in counts && matches(f, flNoStatus)) counts[f.status]++;
      return { name: a.app._label, counts, total: statuses.reduce((n, st) => n + counts[st], 0) };
    });
    const W = Math.max(320, host.clientWidth || 800);
    const labelW = Math.min(Math.max(120, W * 0.3), Math.max(90, ...rows.map((r) => r.name.length * 7.4 + 16)));
    const maxChars = Math.max(4, Math.floor((labelW - 16) / 7.4));
    const many = rows.length > 30;
    const barH = many ? 14 : 22, gapY = many ? 6 : 14, top = 6, axisH = 24, right = 44;
    const H = top + rows.length * (barH + gapY) + axisH;
    const max = Math.max(1, ...rows.map((r) => r.total));
    const step = niceStep(max, 5);
    const xmax = Math.ceil(max / step) * step;
    const plotW = Math.max(40, W - labelW - right);
    const x = (v) => labelW + (v / xmax) * plotW;
    const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, height: H, role: "img", "aria-label": `Findings by application and status, stacked bar chart, ${rows.length} applications` });
    for (let v = 0; v <= xmax; v += step) {
      svg.appendChild(s("line", { x1: x(v), x2: x(v), y1: top - 4, y2: H - axisH + 2, stroke: v === 0 ? cssVar("--axis") : cssVar("--grid"), "stroke-width": 1 }));
      svg.appendChild(s("text", { x: x(v), y: H - 6, "text-anchor": "middle", class: "axis-label", text: String(v) }));
    }
    rows.forEach((r, i) => {
      const y = top + i * (barH + gapY);
      const label = s("text", { x: labelW - 10, y: y + barH / 2 + 4.5, "text-anchor": "end", class: "app-label" + (many ? " compact" : ""), text: truncate(r.name, maxChars) });
      if (r.name.length > maxChars) label.appendChild(s("title", { text: r.name }));
      svg.appendChild(label);
      let acc = 0;
      const segs = statuses.filter((st) => r.counts[st] > 0);
      segs.forEach((st, j) => {
        const v = r.counts[st];
        const x0 = x(acc), x1 = x(acc + v);
        acc += v;
        const last = j === segs.length - 1;
        const w = Math.max(1, x1 - x0 - (last ? 0 : 2)); // 2px surface gap between fills
        const shape = last ? s("path", { d: roundedRight(x0, y, w, barH, Math.min(4, w)) }) : s("rect", { x: x0, y, width: w, height: barH });
        shape.setAttribute("fill", colors[st]);
        shape.setAttribute("class", "seg");
        shape.setAttribute("tabindex", "0");
        shape.setAttribute("role", "img");
        shape.setAttribute("aria-label", `${r.name}: ${v} ${STATUS_LABEL[st]}`);
        const tipFn = (e) => showTip(e, r.name, [{ value: String(v), label: `${STATUS_LABEL[st]} · ${Math.round((v / r.total) * 100)}% of ${r.total}` }]);
        shape.addEventListener("pointermove", tipFn);
        shape.addEventListener("focus", tipFn);
        shape.addEventListener("pointerleave", hideTip);
        shape.addEventListener("blur", hideTip);
        svg.appendChild(shape);
        if (w >= 22 && !many) svg.appendChild(s("text", { x: x0 + w / 2, y: y + barH / 2 + 4, "text-anchor": "middle", class: "seg-label", fill: DARK_TEXT_ON.has(st) ? "#0b0b0b" : "#ffffff", text: String(v) }));
      });
      svg.appendChild(s("text", { x: x(r.total) + 6, y: y + barH / 2 + 4.5, class: "axis-label", text: String(r.total) }));
    });
    host.classList.toggle("tall", many);
    host.replaceChildren(svg);
    // table view
    $("status-chart-table").replaceChildren(h("div", { class: "table-wrap" }, h("table", null,
      h("thead", null, h("tr", null, h("th", { scope: "col", text: "Application" }), ...statuses.map((st) => h("th", { scope: "col", class: "num", text: STATUS_LABEL[st] })), h("th", { scope: "col", class: "num", text: "Total" }))),
      h("tbody", null, rows.map((r) => h("tr", null, h("th", { scope: "row", class: "app-name", text: r.name }), ...statuses.map((st) => h("td", { class: "num", text: String(r.counts[st]) })), h("td", { class: "num", text: String(r.total) })))))));
  }
  function roundedRight(x, y, w, hgt, r) {
    return `M${x},${y} H${x + w - r} Q${x + w},${y} ${x + w},${y + r} V${y + hgt - r} Q${x + w},${y + hgt} ${x + w - r},${y + hgt} H${x} Z`;
  }
  function niceStep(max, ticks) {
    const raw = max / ticks, mag = Math.pow(10, Math.floor(Math.log10(raw)));
    const n = raw / mag;
    return Math.max(1, (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * mag);
  }

  // ---- trend line chart ----
  function renderTrend(apps) {
    const host = $("trend-chart");
    const pts = trendPoints(state.history, apps);
    const series = [
      { key: "unresolved", label: "All not fixed", color: cssVar("--series-1") },
      { key: "ch", label: "Critical + high not fixed", color: cssVar("--series-2") },
    ];
    legend($("trend-legend"), series, "line");
    if (pts.length < 2) {
      host.replaceChildren(h("p", { class: "sub", text: apps.length ? "The trend appears once the aggregator has run on two or more days." : "No applications match the filters." }));
      $("trend-chart-table").replaceChildren();
      return;
    }
    const W = Math.max(300, host.clientWidth || 500), H = 240;
    const m = { l: 36, r: 132, t: 10, b: 26 };
    const max = Math.max(1, ...pts.map((p) => p.unresolved));
    const step = niceStep(max, 4), ymax = Math.ceil(max / step) * step;
    pts.forEach((p) => { p.t = parseDate(p.date).getTime(); });
    const t0 = pts[0].t, t1 = pts[pts.length - 1].t;
    const span = Math.max(1, t1 - t0);
    const x = (p) => m.l + ((p.t - t0) / span) * (W - m.l - m.r);
    const y = (v) => m.t + (1 - v / ymax) * (H - m.t - m.b);
    const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, height: H, role: "img", "aria-label": "Unresolved findings over time, line chart" });
    for (let v = 0; v <= ymax; v += step) {
      svg.appendChild(s("line", { x1: m.l, x2: W - m.r, y1: y(v), y2: y(v), stroke: v === 0 ? cssVar("--axis") : cssVar("--grid"), "stroke-width": 1 }));
      svg.appendChild(s("text", { x: m.l - 6, y: y(v) + 4, "text-anchor": "end", class: "axis-label", text: String(v) }));
    }
    const multiYear = pts[0].date.slice(0, 4) !== pts[pts.length - 1].date.slice(0, 4);
    const nT = Math.min(pts.length, Math.max(2, Math.floor((W - m.l - m.r) / (multiYear ? 110 : 90))));
    for (let i = 0; i < nT; i++) {
      const p = pts[Math.round((i * (pts.length - 1)) / (nT - 1))];
      svg.appendChild(s("text", { x: x(p), y: H - 6, "text-anchor": i === 0 ? "start" : i === nT - 1 ? "end" : "middle", class: "axis-label", text: multiYear ? p.date : p.date.slice(5) }));
    }
    for (const se of series) {
      svg.appendChild(s("path", { d: pts.map((p, i) => (i ? "L" : "M") + x(p).toFixed(1) + "," + y(p[se.key]).toFixed(1)).join(" "), fill: "none", stroke: se.color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
    }
    // direct end labels (2 series), nudged apart if they collide
    const last = pts[pts.length - 1];
    let ly = series.map((se) => y(last[se.key]));
    if (Math.abs(ly[0] - ly[1]) < 14) { const mid = (ly[0] + ly[1]) / 2; ly = ly[0] <= ly[1] ? [mid - 7, mid + 7] : [mid + 7, mid - 7]; }
    series.forEach((se, i) => svg.appendChild(s("text", { x: W - m.r + 8, y: ly[i] + 4, class: "axis-label", text: `${last[se.key]} ${se.label.replace(" not fixed", "")}` })));
    // crosshair + tooltip
    const cross = s("line", { y1: m.t, y2: H - m.b, stroke: cssVar("--axis"), "stroke-width": 1, visibility: "hidden" });
    const dots = series.map((se) => s("circle", { r: 4, fill: se.color, stroke: cssVar("--surface-1"), "stroke-width": 2, visibility: "hidden" }));
    svg.appendChild(cross); dots.forEach((d) => svg.appendChild(d));
    const hit = s("rect", { x: m.l, y: m.t, width: W - m.l - m.r, height: H - m.t - m.b, fill: "transparent", tabindex: 0, role: "img",
      "aria-label": `Trend from ${pts[0].date} to ${last.date}: ${last.unresolved} not fixed now. Use left and right arrow keys to step through dates.` });
    let idx = pts.length - 1;
    const show = (e) => {
      const p = pts[idx];
      cross.setAttribute("x1", x(p)); cross.setAttribute("x2", x(p)); cross.setAttribute("visibility", "visible");
      dots.forEach((d, k) => { d.setAttribute("cx", x(p)); d.setAttribute("cy", y(p[series[k].key])); d.setAttribute("visibility", "visible"); });
      showTip(e, p.date, series.map((se) => ({ value: String(p[se.key]), label: se.label, color: se.color })));
    };
    hit.addEventListener("pointermove", (e) => {
      const rect = svg.getBoundingClientRect();
      const px = ((e.clientX - rect.left) / rect.width) * W;
      let best = 0, bd = Infinity;
      pts.forEach((p, i) => { const d = Math.abs(x(p) - px); if (d < bd) { bd = d; best = i; } });
      idx = best; show(e);
    });
    hit.addEventListener("focus", show);
    hit.addEventListener("keydown", (e) => {
      if (e.key === "ArrowLeft") idx = Math.max(0, idx - 1);
      else if (e.key === "ArrowRight") idx = Math.min(pts.length - 1, idx + 1);
      else if (e.key === "Home") idx = 0;
      else if (e.key === "End") idx = pts.length - 1;
      else return;
      e.preventDefault(); show({ type: "focus", target: hit });
    });
    const hide = () => { cross.setAttribute("visibility", "hidden"); dots.forEach((d) => d.setAttribute("visibility", "hidden")); hideTip(); };
    hit.addEventListener("pointerleave", hide); hit.addEventListener("blur", hide);
    svg.appendChild(hit);
    host.replaceChildren(svg);
    $("trend-chart-table").replaceChildren(h("div", { class: "table-wrap" }, h("table", null,
      h("thead", null, h("tr", null, h("th", { scope: "col", text: "Date" }), ...series.map((se) => h("th", { scope: "col", class: "num", text: se.label })))),
      h("tbody", null, pts.map((p) => h("tr", null, h("td", { text: p.date }), ...series.map((se) => h("td", { class: "num", text: String(p[se.key]) }))))))));
  }

  // ---- heatmap (sequential blue) ----
  const RAMP_LIGHT = ["#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"];
  const RAMP_DARK = ["#0e3d7e", "#0f4a96", "#1757ac", "#2370cd", "#338ced", "#6aabf1", "#9dc8f7"];
  function renderHeatmap(apps, fl) {
    if (!apps.length) { $("heatmap").replaceChildren(noApps()); return; }
    const dark = isDark();
    const ramp = dark ? RAMP_DARK : RAMP_LIGHT;
    const flNoSevStatus = Object.assign({}, fl, { status: "", sev: "" });
    const rows = apps.map((a) => {
      const c = Object.fromEntries(SEVERITIES.map((sv) => [sv, 0]));
      for (const f of a.findings) if (UNRESOLVED.has(f.status) && matches(f, flNoSevStatus)) c[f.severity]++;
      return { name: a.app._label, c };
    });
    const max = Math.max(1, ...rows.flatMap((r) => SEVERITIES.map((sv) => r.c[sv])));
    const table = h("table", { class: "heat" },
      h("thead", null, h("tr", null, h("th", { scope: "col", text: "Application" }), ...SEVERITIES.map((sv) => h("th", { scope: "col", class: "num" }, sevBadge(sv))))),
      h("tbody", null, rows.map((r) => h("tr", null, h("th", { scope: "row", class: "app-name", text: r.name }), ...SEVERITIES.map((sv) => {
        const v = r.c[sv];
        if (!v) return h("td", { class: "cell zero", text: "—", title: `${r.name} ${SEV_LABEL[sv]}: 0` });
        const k = Math.min(ramp.length - 1, Math.round(((v - 1) / Math.max(1, max - 1)) * (ramp.length - 1)));
        const td = h("td", { class: "cell", text: String(v), title: `${r.name} ${SEV_LABEL[sv]}: ${v}` });
        td.style.background = ramp[k];
        td.style.color = dark ? (k >= 5 ? "#0b0b0b" : "#ffffff") : (k >= 3 ? "#ffffff" : "#0b0b0b");
        return td;
      })))));
    $("heatmap").replaceChildren(h("div", { class: "table-wrap" }, table));
  }

  // ---- severity badge with icon (status colors never carry meaning alone) ----
  function sevIcon(sv) {
    const fill = cssVar("--sev-" + sv);
    const svg = s("svg", { viewBox: "0 0 12 12", class: "sev-icon", "aria-hidden": "true", focusable: "false" });
    if (sv === "critical") svg.appendChild(s("polygon", { points: "3.5,0.5 8.5,0.5 11.5,3.5 11.5,8.5 8.5,11.5 3.5,11.5 0.5,8.5 0.5,3.5", fill }));
    else if (sv === "high") svg.appendChild(s("polygon", { points: "6,0.5 11.5,11 0.5,11", fill }));
    else if (sv === "medium") svg.appendChild(s("polygon", { points: "6,0.5 11.5,6 6,11.5 0.5,6", fill }));
    else if (sv === "low") svg.appendChild(s("circle", { cx: 6, cy: 6, r: 4.5, fill }));
    else svg.appendChild(s("circle", { cx: 6, cy: 6, r: 4, fill: "none", stroke: fill, "stroke-width": 1.5 }));
    return svg;
  }
  const sevBadge = (sv) => h("span", { class: "badge" }, sevIcon(sv), SEV_LABEL[sv]);
  function statusChip(st) {
    const sw = h("span", { class: "sw" }); sw.style.background = cssVar("--s-" + st);
    return h("span", { class: "status-chip" }, sw, STATUS_LABEL[st]);
  }

  // ---- needs attention ----
  function renderAttention(fs, apps) {
    const items = [];
    const staleItems = apps.filter(isStale).map((a) => ({
      stale: a,
      why: a.app._scanned ? `Last audit ${fmtDate(a.app._scanned)} (${daysBetween(a.app._scanned, state.today)} days ago). The scheduled run is failing or switched off.` : "No audit date recorded.",
    }));
    const sevRank = (f) => SEVERITIES.indexOf(f.severity);
    for (const f of fs) {
      const person = "Needs a person: " + (str(f.status_reason) || "action outside code.");
      if (f._overdue) items.push({ f, p: 0, why: f.status === "accepted_risk" ? `Risk acceptance expired ${fmtDate(f._deadline)}. Re-approve or fix.` : f.status === "deferred" ? `Fix was due ${fmtDate(f._deadline)}.` : `Review was due ${fmtDate(f._deadline)}. Check for an upstream fix.` });
      else if (f.regressed === true && UNRESOLVED.has(f.status)) items.push({ f, p: 1, why: "Fixed before, found again." });
      else if (f.status === "open" && (f.severity === "critical" || f.severity === "high")) items.push({ f, p: 2, why: f.action_owner === "user" ? person : "Open " + SEV_LABEL[f.severity].toLowerCase() + " finding." });
      else if (f.status === "open" && f.action_owner === "user") items.push({ f, p: 3, why: person });
    }
    items.sort((a, b) => a.p - b.p || sevRank(a.f) - sevRank(b.f) || a.f._app._label.localeCompare(b.f._app._label));
    const all = [...staleItems, ...items];
    const ul = $("attention");
    if (!all.length) { ul.replaceChildren(h("li", null, h("span", { class: "none", text: "Nothing needs attention in this view." }))); return; }
    const shown = all.slice(0, 12);
    ul.replaceChildren(...shown.map(({ f, why, stale }) => stale
      ? h("li", null, sevIcon("medium"), h("div", null, h("div", null, h("strong", { class: "app-name", text: "Missed audit schedule: " + stale.app._label })), h("div", { class: "why", text: why })), h("div", { class: "meta", text: stale.app.team }))
      : h("li", null, sevIcon(f.severity),
        h("div", null, h("div", null, h("span", { class: "visually-hidden", text: SEV_LABEL[f.severity] + ": " }), h("strong", { text: str(f.title) })), h("div", { class: "why", text: why })),
        h("div", { class: "meta", text: `${f._app._label} · ${str(f.id)}` }))),
      all.length > shown.length ? h("li", null, h("span"), h("span", { class: "why", text: `and ${all.length - shown.length} more. Narrow the filters to see them.` }), h("span")) : null);
  }

  // ---- applications table ----
  function renderAppsTable(apps, fl) {
    const t = $("apps-table");
    const head = ["Application", "Team", "Last audit", "Commit", "Total", "Not fixed", "Crit + high not fixed", "Fixed", "Can't fix yet", "Risk accepted", "Compliance targets"];
    const flNoStatus = Object.assign({}, fl, { status: "" });
    t.replaceChildren(
      h("thead", null, h("tr", null, head.map((x, i) => h("th", { scope: "col", class: i >= 4 && i <= 9 ? "num" : null, text: x })))),
      h("tbody", null, apps.length ? apps.map((a) => {
        const fs = a.findings.filter((f) => matches(f, flNoStatus));
        const un = fs.filter((f) => UNRESOLVED.has(f.status));
        const acc = fs.filter((f) => f.status === "accepted_risk");
        const expired = acc.filter((f) => f._overdue).length;
        const age = a.app._scanned ? daysBetween(a.app._scanned, state.today) : null;
        return h("tr", null,
          h("th", { scope: "row", class: "app-name" }, h("strong", { text: a.app._label }), a.app.repo ? h("div", { class: "sub", text: str(a.app.repo) }) : null),
          h("td", { text: a.app.team }),
          h("td", null, fmtDate(a.app._scanned), age == null || age > state.staleDays ? h("span", { class: "flag warn", text: age == null ? "no date" : `${age} days old` }) : null),
          h("td", null, h("code", { text: str(a.app.commit).slice(0, 10) || "—" })),
          h("td", { class: "num", text: String(fs.length) }),
          h("td", { class: "num", text: String(un.length) }),
          h("td", { class: "num", text: String(un.filter((f) => f.severity === "critical" || f.severity === "high").length) }),
          h("td", { class: "num", text: String(fs.filter((f) => f.status === "fixed").length) }),
          h("td", { class: "num", text: String(fs.filter((f) => f.status === "no_fix_available").length) }),
          h("td", { class: "num" }, String(acc.length), expired ? h("span", { class: "flag", text: `${expired} expired` }) : null),
          h("td", { text: arr(a.app.compliance_targets).map(str).join(", ") || "—" }));
      }) : h("tr", null, h("td", { colspan: head.length, class: "sub", text: "No applications match the filters." }))));
  }

  // ---- findings table ----
  // Re-rendered on its own for sort / expand so large views stay responsive.
  function renderFindings(focusKey) {
    const fs = state.view;
    const { key, dir } = state.sort;
    const sorted = sortFindings(fs, key, dir);
    $("findings-count").textContent = `${fs.length} finding${fs.length === 1 ? "" : "s"} in this view.` + (fs.length ? " Select an ID for details and evidence." : "");
    $("csv-download").disabled = fs.length === 0;
    const cols = [["id", "ID"], ["severity", "Severity"], ["title", "Finding"], ["app", "Application"], ["status", "Status"], [null, "Location"], ["age", "Age"]];
    const thead = h("thead", null, h("tr", null, cols.map(([k, label]) => {
      if (!k) return h("th", { scope: "col", text: label });
      const active = key === k;
      const btn = h("button", { type: "button", class: "sort-btn", "data-sort": k,
        onclick: () => { state.sort = { key: k, dir: active ? -dir : 1 }; renderFindings("sort:" + k); } },
      label, h("span", { "aria-hidden": "true", text: active ? (dir === 1 ? " ↑" : " ↓") : "" }));
      return h("th", { scope: "col", class: "sortable", "aria-sort": active ? (dir === 1 ? "ascending" : "descending") : "none" }, btn);
    })));
    const tbody = h("tbody");
    sorted.slice(0, MAX_ROWS).forEach((f, i) => {
      const loc = arr(f.locations)[0];
      const age = f._firstSeen ? daysBetween(f._firstSeen, state.today) : null;
      const open = state.open.has(f._key);
      const detailId = "fd-" + i;
      const toggle = () => { if (open) state.open.delete(f._key); else state.open.add(f._key); renderFindings("row:" + f._key); };
      const btn = h("button", { type: "button", class: "row-toggle", "aria-expanded": open ? "true" : "false", "aria-controls": open ? detailId : null,
        "aria-label": `${str(f.id) || "finding"}: ${open ? "hide" : "show"} details`, onclick: (e) => { e.stopPropagation(); toggle(); } },
      h("code", { text: str(f.id) || "—" }));
      btn.dataset.key = "row:" + f._key;
      const row = h("tr", { class: "row" + (open ? " is-open" : "") },
        h("td", null, btn),
        h("td", null, sevBadge(f.severity)),
        h("td", { class: "title" }, str(f.title), f._overdue ? h("span", { class: "flag", text: "overdue" }) : null, f.regressed === true ? h("span", { class: "flag warn", text: "regressed" }) : null),
        h("td", { class: "app-name", text: f._app._label }),
        h("td", null, statusChip(f.status)),
        h("td", { class: "loc" }, loc ? h("code", { text: str(loc.file) + (loc.line ? ":" + loc.line : "") }) : "—", arr(f.locations).length > 1 ? ` +${arr(f.locations).length - 1}` : null),
        h("td", { class: "num", text: age == null ? "—" : `${age}d` }));
      row.addEventListener("click", (e) => { if (!window.getSelection || !String(window.getSelection())) toggle(); void e; });
      tbody.appendChild(row);
      if (open) tbody.appendChild(h("tr", { class: "detail", id: detailId }, h("td", { colspan: cols.length }, detail(f))));
    });
    if (!sorted.length) tbody.appendChild(h("tr", null, h("td", { colspan: cols.length, class: "sub", text: "No findings match the filters." })));
    if (sorted.length > MAX_ROWS) tbody.appendChild(h("tr", null, h("td", { colspan: cols.length, class: "sub", text: `Showing first ${MAX_ROWS} of ${sorted.length}. Narrow the filters, or download the CSV for all of them.` })));
    $("findings-table").replaceChildren(thead, tbody);
    if (focusKey) {
      const target = focusKey.startsWith("sort:")
        ? [...thead.querySelectorAll("button")].find((b) => "sort:" + b.dataset.sort === focusKey)
        : [...tbody.querySelectorAll("button.row-toggle")].find((b) => b.dataset.key === focusKey);
      if (target) target.focus();
    }
  }
  function detail(f) {
    const dl = h("dl", { class: "detail-grid" });
    const add = (k, v) => { if (v == null || v === "" || (Array.isArray(v) && !v.length)) return; dl.append(h("dt", { text: k }), h("dd", null, v)); };
    add("Category", str(f.category));
    add("CWE / ASVS", [...arr(f.cwe), ...arr(f.asvs)].map(str).join(", "));
    add("Compliance", arr(f.compliance).map(str).join(", "));
    add("Confidence", str(f.confidence));
    add("Locations", arr(f.locations).map((l) => str(l && l.file) + (l && l.line ? ":" + l.line : "")).join("\n"));
    add("Recommended fix", str(f.remediation));
    add("Reason", str(f.status_reason));
    add("Compensating controls", arr(f.compensating_controls).map(str).join("; "));
    if (f.fix && typeof f.fix === "object") {
      const pr = safeUrl(f.fix.pr);
      add("Fix", h("span", null, f.fix.commit ? "commit " + str(f.fix.commit) : "", pr ? " · " : "", pr ? h("a", { href: pr, target: "_blank", rel: "noopener noreferrer", text: "pull request" }) : null, f.fix.test ? " · test " + str(f.fix.test) : "", f.fix.verification ? " · " + str(f.fix.verification) : ""));
    }
    if (f.risk_acceptance && typeof f.risk_acceptance === "object") {
      const ra = f.risk_acceptance;
      add("Risk acceptance", `Owner ${str(ra.owner) || "—"}, approved by ${str(ra.approved_by) || "—"} on ${str(ra.approved_on) || "—"}, expires ${str(ra.expires) || "—"}. ${str(ra.justification)}`);
    }
    add("Ticket", str(f.ticket));
    add("Due", str(f.due));
    add("Next review", str(f.next_review));
    add("Action owner", f.action_owner === "user" ? "A person (outside code)" : str(f.action_owner));
    add("First / last seen", `${str(f.first_seen) || "—"} / ${str(f.last_seen) || "—"}`);
    add("Repository", str(f._app.repo));
    add("History", arr(f.history).map((x) => x && typeof x === "object" ? (x.to ? `${str(x.date)}: ${str(x.from) || "new"} → ${str(x.to)} (${str(x.by)}) ${str(x.note)}` : `${str(x.date)}: note (${str(x.by)}) ${str(x.note)}`) : str(x)).join("\n"));
    return dl;
  }

  function downloadCSV() {
    const fs = sortFindings(state.view, state.sort.key, state.sort.dir);
    if (!fs.length) return;
    const blob = new Blob(["﻿" + toCSV(fs)], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = h("a", { href: url, download: `security-findings-${fmtDate(state.today)}.csv` });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // ---------- wiring ----------
  function init() {
    state.today = todayUTC();
    const theme = storage.get("secdash-theme") || "auto";
    $("theme").value = ["auto", "light", "dark"].includes(theme) ? theme : "auto";
    applyTheme($("theme").value);
    $("theme").addEventListener("change", (e) => { storage.set("secdash-theme", e.target.value); applyTheme(e.target.value); render(); });
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", render);
    ["f-team", "f-app", "f-sev", "f-status"].forEach((id) => $(id).addEventListener("change", () => { if (id === "f-team") $("f-app").value = ""; render(); }));
    let qt; $("f-q").addEventListener("input", () => { clearTimeout(qt); qt = setTimeout(render, 150); });
    $("f-reset").addEventListener("click", () => { ["f-team", "f-app", "f-sev", "f-status", "f-q"].forEach((id) => { $(id).value = ""; }); render(); });
    $("file-button").addEventListener("click", () => $("file-input").click());
    $("file-input").addEventListener("change", (e) => { readFiles([...e.target.files]); e.target.value = ""; });
    $("csv-download").addEventListener("click", downloadCSV);
    document.querySelectorAll("[data-toggle-table]").forEach((b) => b.addEventListener("click", () => {
      const id = b.getAttribute("data-toggle-table");
      const tv = $(id + "-table"), ch = $(id);
      const showTable = tv.hidden;
      tv.hidden = !showTable; ch.hidden = showTable;
      b.textContent = showTable ? "View as chart" : "View as table";
      b.setAttribute("aria-pressed", showTable ? "true" : "false");
    }));
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") hideTip(); });
    let dragDepth = 0;
    window.addEventListener("dragenter", (e) => { e.preventDefault(); dragDepth++; $("drop-overlay").hidden = false; });
    window.addEventListener("dragleave", () => { if (--dragDepth <= 0) { dragDepth = 0; $("drop-overlay").hidden = true; } });
    window.addEventListener("dragover", (e) => e.preventDefault());
    window.addEventListener("drop", (e) => { e.preventDefault(); dragDepth = 0; $("drop-overlay").hidden = true; readFiles([...e.dataTransfer.files]); });
    let rt, lastW = 0;
    if ("ResizeObserver" in window) {
      new ResizeObserver((entries) => {
        const w = Math.round(entries[0].contentRect.width);
        if (w === lastW) return; // only width changes re-render charts
        lastW = w;
        clearTimeout(rt); rt = setTimeout(() => { if (state.apps.length) render(); }, 120);
      }).observe(document.querySelector(".viz-root"));
    }

    fetch("data/portfolio.json", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error("HTTP " + r.status))))
      .then((doc) => ingest([doc]))
      .catch(() => render());
  }
  function applyTheme(t) {
    if (t === "auto") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", t);
  }

  init();
})();
