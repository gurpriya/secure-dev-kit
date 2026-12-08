// DOM-free tests for the pure helpers in dashboard/app.js.
// Run from the kit root:  node --test tests/test_dashboard.js   (Node 18+)
// Tip: run with TZ=Pacific/Kiritimati or TZ=America/Los_Angeles to check time-zone independence.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const H = require("../dashboard/app.js");

test("parseDate gives UTC midnight and round-trips through fmtDate in any TZ", () => {
  const d = H.parseDate("2026-12-05");
  assert.equal(d.toISOString(), "2026-12-05T00:00:00.000Z");
  assert.equal(H.fmtDate(d), "2026-12-05");
  assert.equal(H.fmtDate(H.parseDate("2026-12-05T23:59:59-11:00")), "2026-12-05");
  assert.equal(H.parseDate("2026-02-30"), null);
  assert.equal(H.parseDate("soon"), null);
  assert.equal(H.parseDate(null), null);
});

test("todayUTC uses the viewer's calendar date", () => {
  const local = new Date(2026, 11, 7, 23, 30); // 23:30 local on 7 Dec
  assert.equal(H.fmtDate(H.todayUTC(local)), "2026-12-07");
  assert.equal(H.daysBetween(H.parseDate("2026-12-01"), H.todayUTC(local)), 6);
});

test("parseInstant respects offsets; missing offset = UTC", () => {
  assert.equal(H.parseInstant("2026-12-07T01:00:00+02:00"), Date.UTC(2026, 11, 6, 23));
  assert.equal(H.parseInstant("2026-12-07T01:00:00"), Date.UTC(2026, 11, 7, 1));
  assert.equal(H.parseInstant("2026-12-07"), Date.UTC(2026, 11, 7));
  assert.equal(H.parseInstant("nope"), null);
  assert.equal(H.fmtDate(H.utcDay(H.parseInstant("2026-12-07T01:00:00+02:00"))), "2026-12-06");
});

test("normalizeRepo matches the Python implementation", () => {
  assert.equal(H.normalizeRepo("git@github.com:Acme/Billing.git"), "github.com/acme/billing");
  assert.equal(H.normalizeRepo("https://github.com/acme/billing/"), "github.com/acme/billing");
  assert.equal(H.normalizeRepo("ssh://git@github.com:22/acme/billing.git"), "github.com/acme/billing");
  assert.equal(H.normalizeRepo(""), null);
});

test("csvCell neutralises formula injection and quotes", () => {
  for (const bad of ["=1+1", "+cmd", "-2+3", "@SUM(A1)", "\tx", "\rx"]) {
    assert.equal(H.csvCell(bad)[1], "'", bad);
  }
  assert.equal(H.csvCell('say "hi"'), '"say ""hi"""');
  assert.equal(H.csvCell("a,b\nc"), '"a,b\nc"');
  assert.equal(H.csvCell(null), '""');
  assert.equal(H.csvCell(42), '"42"');
});

const today = H.parseDate("2026-12-07");
const docA = { app: { name: "api", repo: "git@h:t1/api.git", team: "T1", scanned_at: "2026-12-06T10:00:00Z" },
  findings: [
    { id: "A-1", title: "=HYPERLINK(\"http://x\")", severity: "high", status: "open", first_seen: "2026-11-01" },
    { id: "A-2", title: "old", severity: "low", status: "deferred", due: "2026-12-06", first_seen: "2026-10-01" },
    { id: "A-3", title: "no date", severity: "high", status: "fixed" },
    { id: "bad", title: "x", severity: "urgent", status: "open" },
    "junk",
  ] };
const docB = { app: { name: "api", repo: "git@h:t2/api.git", team: "T2", scanned_at: "2026-12-05T10:00:00Z" }, findings: [] };

test("normalizeApp: filters junk, overdue uses UTC dates, keys by repo", () => {
  const a = H.normalizeApp(docA, today);
  assert.equal(a.findings.length, 3);
  assert.equal(a.app._key, "repo:h/t1/api");
  assert.equal(a.findings[1]._overdue, true);
  assert.equal(a.findings[0]._overdue, false);
  const empty = H.normalizeApp(docB, today);
  assert.equal(empty.findings.length, 0);
  const noRepo = H.normalizeApp({ __sourceFile: "x.json", app: { name: "n" }, findings: [] }, today);
  assert.equal(noRepo.app._key, "file:x.json");
  assert.equal(H.normalizeApp({ app_key: "repo:k", app: { name: "n" }, findings: [] }, today).app._key, "repo:k");
  assert.equal(H.normalizeApp({ findings: null }, today).app.name, "unnamed-app");
});

test("labelApps disambiguates duplicate names", () => {
  const apps = H.labelApps([H.normalizeApp(docA, today), H.normalizeApp(docB, today)]);
  assert.deepEqual(apps.map((a) => a.app._label), ["api (t1/api)", "api (t2/api)"]);
});

test("sortFindings: stable, deterministic, missing values last in both directions", () => {
  const a = H.normalizeApp(docA, today);
  const asc = H.sortFindings(a.findings, "age", 1).map((f) => f.id);
  const desc = H.sortFindings(a.findings, "age", -1).map((f) => f.id);
  assert.deepEqual(asc, ["A-1", "A-2", "A-3"]);
  assert.deepEqual(desc, ["A-2", "A-1", "A-3"]);
  const sev = H.sortFindings(a.findings, "severity", 1).map((f) => f.id);
  assert.deepEqual(sev, ["A-1", "A-3", "A-2"]);
});

test("matches: filters combine; search uses cached haystack", () => {
  const [f] = H.normalizeApp(docA, today).findings;
  assert.ok(H.matches(f, { sev: "high", status: "unresolved", q: "hyperlink" }));
  assert.ok(!H.matches(f, { sev: "low", status: "", q: "" }));
  assert.ok(!H.matches(f, { sev: "", status: "fixed", q: "" }));
  assert.ok(H.matches(f, { sev: "", status: "", q: "t1/api" }));
});

test("trendPoints carries forward missing days and ignores apps not in view", () => {
  const a = H.normalizeApp(docA, today), b = H.normalizeApp(docB, today);
  H.labelApps([a, b]);
  const hist = [
    { date: "2026-12-01", app: "api", app_key: "repo:h/t1/api", unresolved: 5, unresolved_critical_high: 2 },
    { date: "2026-12-01", app: "api", app_key: "repo:h/t2/api", unresolved: 1, unresolved_critical_high: 0 },
    { date: "2026-12-02", app: "api", app_key: "repo:h/t1/api", unresolved: 4, unresolved_critical_high: 1 },
    { date: "2026-12-02", app: "gone", unresolved: 100 },
  ];
  assert.deepEqual(H.trendPoints(hist, [a, b]).map((p) => [p.date, p.unresolved, p.ch]),
    [["2026-12-01", 6, 2], ["2026-12-02", 5, 1]]);
  assert.deepEqual(H.trendPoints(hist, [b]).map((p) => p.unresolved), [1]);
  // legacy rows without app_key match by name only when the name is unambiguous
  const legacy = [{ date: "2026-12-01", app: "api", unresolved: 7 }];
  assert.equal(H.trendPoints(legacy, [a, b]).length, 0);
  assert.equal(H.trendPoints(legacy, [a])[0].unresolved, 7);
});

test("toCSV covers every finding with a header row", () => {
  const a = H.normalizeApp(docA, today);
  const csv = H.toCSV(a.findings);
  const lines = csv.trim().split("\r\n");
  assert.equal(lines.length, 4);
  assert.ok(lines[1].includes("\"'=HYPERLINK(\"\"http://x\"\")\""));
});

test("performance: 5,000 findings normalise, filter and sort quickly", () => {
  const findings = [];
  for (let i = 0; i < 5000; i++) findings.push({ id: "F-" + i, title: "t " + i, severity: ["critical", "high", "medium", "low", "info"][i % 5], status: "open", first_seen: "2026-01-01", locations: [{ file: "src/f" + i + ".js", line: i }] });
  const t0 = Date.now();
  const a = H.normalizeApp({ app: { name: "big" }, findings }, today);
  for (let k = 0; k < 10; k++) a.findings.filter((f) => H.matches(f, { sev: "", status: "unresolved", q: "f49" }));
  H.sortFindings(a.findings, "title", 1);
  assert.ok(Date.now() - t0 < 1500, "too slow");
});

test("app.js stays CSP-safe: no innerHTML, inline handlers or style attributes", () => {
  const src = fs.readFileSync(path.join(__dirname, "..", "dashboard", "app.js"), "utf8");
  assert.ok(!/\.innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/.test(src));
  assert.ok(!/setAttribute\(\s*["'](style|on\w+)["']/.test(src));
  const html = fs.readFileSync(path.join(__dirname, "..", "dashboard", "index.html"), "utf8");
  assert.ok(!/\son\w+=/.test(html), "inline handler in index.html");
  assert.ok(!/\sstyle=/.test(html), "inline style in index.html");
  assert.ok(!/<script>/.test(html), "inline script in index.html");
});
