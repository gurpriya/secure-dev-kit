"""Tests for scripts/aggregate_findings.py (stdlib unittest only).

Run from the kit root:  python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import contextlib
import copy
import datetime as dt
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

sys.dont_write_bytecode = True
import aggregate_findings as agg  # noqa: E402

SAMPLES = sorted((ROOT / "examples" / "sample-findings").glob("*.json"))
LIFECYCLE_DOC = ROOT / "skills" / "secure-code-auditor" / "references" / "findings-lifecycle.md"
HAVE_JSONSCHEMA = agg._jsonschema_validator() is not None


def base_doc(name="app-a", repo=None, scanned="2026-12-07T10:00:00Z", findings=None):
    app = {"name": name, "scanned_at": scanned, "team": "T"}
    if repo:
        app["repo"] = repo
    return {"schema_version": "1.0", "app": app, "findings": findings if findings is not None else []}


def finding(i=1, **kw):
    f = {"id": f"F-{i}", "title": f"finding {i}", "severity": "high", "status": "open",
         "first_seen": "2026-11-01"}
    f.update(kw)
    return f


VALID_BY_STATUS = {
    "open": finding(1),
    "fixed": finding(2, status="fixed", fix={"commit": "abc", "test": "t::x"}),
    "fixed_verification": finding(3, status="fixed", fix={"commit": "abc", "verification": "manual"}),
    "mitigated": finding(4, status="mitigated", status_reason="waf", compensating_controls=["WAF rule"]),
    "accepted_risk": finding(5, status="accepted_risk", risk_acceptance={
        "owner": "o", "approved_by": "ciso", "approved_on": "2026-10-01",
        "expires": "2026-12-01", "justification": "j"}),
    "no_fix_available": finding(6, status="no_fix_available", status_reason="no patch",
                                compensating_controls=["size cap"], next_review="2027-01-06"),
    "deferred": finding(7, status="deferred", ticket="SEC-1", due="2027-02-01"),
    "false_positive": finding(8, status="false_positive", status_reason="uuid only"),
    "fix_pending": finding(9, status="fix_pending", status_reason="test written, not run; key rotation pending",
                           fix={"commit": "uncommitted", "test": "t::y"}),
}


class ValidatorModes:
    """Mixin: run every validation test with the built-in validator and,
    when installed, with jsonschema, so both stay in agreement."""
    use_jsonschema = False

    def errs(self, doc):
        return agg.validate(doc, None, self.use_jsonschema)

    def assertValid(self, doc):
        self.assertEqual(self.errs(doc), [])

    def assertInvalid(self, doc, pattern=None):
        errs = self.errs(doc)
        self.assertTrue(errs, "expected validation errors")
        if pattern:
            self.assertTrue(any(re.search(pattern, e) for e in errs), f"{pattern!r} not in {errs}")
        return errs

    # -- tests ----------------------------------------------------------
    def test_samples_are_valid(self):
        self.assertTrue(SAMPLES)
        for p in SAMPLES:
            with self.subTest(sample=p.name):
                self.assertValid(json.loads(p.read_text()))

    def test_lifecycle_doc_example_is_valid(self):
        m = re.search(r"```json\n(.*?)```", LIFECYCLE_DOC.read_text(), re.S)
        self.assertIsNotNone(m)
        self.assertValid(json.loads(m.group(1)))

    def test_every_status_valid_when_complete(self):
        self.assertValid(base_doc(findings=list(copy.deepcopy(VALID_BY_STATUS).values())))

    def test_empty_findings_is_valid(self):
        self.assertValid(base_doc(findings=[]))

    def test_non_object_top_level(self):
        for doc in ([], "x", 3, None):
            with self.subTest(doc=doc):
                self.assertInvalid(doc)

    def test_missing_top_level_fields(self):
        self.assertInvalid({"findings": []}, "schema_version|app")
        self.assertInvalid({"schema_version": "2.0", "app": {"name": "a", "scanned_at": "2026-01-01T00:00:00Z"}, "findings": []})

    def test_missing_app_fields(self):
        d = base_doc(); del d["app"]["name"]
        self.assertInvalid(d, "name")
        d = base_doc(); del d["app"]["scanned_at"]
        self.assertInvalid(d, "scanned_at")
        d = base_doc(); d["app"] = "billing"
        self.assertInvalid(d)

    def test_findings_not_list(self):
        d = base_doc(); d["findings"] = {"a": 1}
        self.assertInvalid(d)
        d = base_doc(findings=["oops"])
        self.assertInvalid(d)

    def test_date_formats(self):
        self.assertInvalid(base_doc(scanned="2026-12-07"), "scanned_at")
        self.assertInvalid(base_doc(scanned="2026-12-07T10:00:00"), "scanned_at")  # no offset
        self.assertInvalid(base_doc(scanned="yesterday"), "scanned_at")
        self.assertValid(base_doc(scanned="2026-12-07T10:00:00+02:00"))
        self.assertValid(base_doc(scanned="2026-12-07T10:00:00.123Z"))
        self.assertInvalid(base_doc(findings=[finding(first_seen="2026-13-01")]), "first_seen")
        self.assertInvalid(base_doc(findings=[finding(first_seen="12/01/2026")]), "first_seen")
        f = copy.deepcopy(VALID_BY_STATUS["deferred"]); f["due"] = "next week"
        self.assertInvalid(base_doc(findings=[f]), "due")
        f = copy.deepcopy(VALID_BY_STATUS["accepted_risk"]); f["risk_acceptance"]["expires"] = "2026-02-30"
        self.assertInvalid(base_doc(findings=[f]), "expires")

    def test_duplicate_ids(self):
        self.assertInvalid(base_doc(findings=[finding(1), finding(1)]), "duplicate id")

    def test_duplicate_fingerprints(self):
        self.assertInvalid(base_doc(findings=[finding(1, fingerprint="aa11"), finding(2, fingerprint="aa11")]),
                           "duplicate fingerprint")
        self.assertValid(base_doc(findings=[finding(1, fingerprint="aa11"), finding(2, fingerprint="bb22"),
                                            finding(3), finding(4, fingerprint="")]))
        self.assertInvalid(base_doc(findings=[finding(1, fingerprint=["x"]), finding(2, fingerprint=["x"])]))

    def test_planned_test_and_group(self):
        self.assertValid(base_doc(findings=[finding(1, planned_test="viewer of A requests run of B -> 404",
                                                    group="tools-without-tenant-check")]))
        self.assertInvalid(base_doc(findings=[finding(1, planned_test=3)]))
        self.assertInvalid(base_doc(findings=[finding(1, group=["a"])]))

    def test_unhashable_id_does_not_crash(self):
        self.assertInvalid(base_doc(findings=[finding(id=["x"]), finding(id={"a": 1})]))

    def test_bad_enums_and_types(self):
        self.assertInvalid(base_doc(findings=[finding(severity="urgent")]), "severity|urgent")
        self.assertInvalid(base_doc(findings=[finding(status="done")]), "status|done")
        self.assertInvalid(base_doc(findings=[finding(regressed="yes")]), "regressed")
        self.assertInvalid(base_doc(findings=[finding(locations=[{"line": 3}])]), "file")
        self.assertInvalid(base_doc(findings=[finding(locations=[{"file": "a", "line": True}])]), "line")
        self.assertInvalid(base_doc(findings=[finding(title="")]), "title")

    def test_status_requirements(self):
        cases = {
            "fixed": ("fix", None),
            "accepted_risk": ("risk_acceptance", None),
            "mitigated": ("compensating_controls", None),
            "no_fix_available": ("next_review", None),
            "deferred": ("due", None),
            "false_positive": ("status_reason", None),
            "fix_pending": ("fix", None),
        }
        for st, (field, _) in cases.items():
            with self.subTest(status=st, missing=field):
                f = copy.deepcopy(VALID_BY_STATUS[st]); f.pop(field)
                self.assertInvalid(base_doc(findings=[f]), field if field != "fix" else "fix")

    def test_fixed_evidence_rule(self):
        # (commit OR verification) AND (test OR verification)
        for fix, ok in (({"commit": "abc", "test": "t"}, True), ({"verification": "manual retest"}, True),
                        ({"commit": "abc", "verification": "v"}, True), ({"commit": "abc"}, False),
                        ({"test": "t"}, False), ({"commit": "", "test": "t"}, False), ({}, False)):
            with self.subTest(fix=fix):
                doc = base_doc(findings=[finding(status="fixed", fix=fix)])
                (self.assertValid if ok else self.assertInvalid)(doc)

    def test_deferred_ticket_optional(self):
        f = copy.deepcopy(VALID_BY_STATUS["deferred"]); del f["ticket"]
        self.assertValid(base_doc(findings=[f]))

    def test_unresolved_needs_first_seen(self):
        for st in ("open", "deferred", "no_fix_available", "accepted_risk", "mitigated"):
            with self.subTest(status=st):
                f = copy.deepcopy(VALID_BY_STATUS[st]); del f["first_seen"]
                self.assertInvalid(base_doc(findings=[f]), "first_seen")
        for st in ("fixed", "false_positive"):
            with self.subTest(status=st):
                f = copy.deepcopy(VALID_BY_STATUS[st]); del f["first_seen"]
                self.assertValid(base_doc(findings=[f]))

    def test_accepted_risk_needs_approved_on(self):
        f = copy.deepcopy(VALID_BY_STATUS["accepted_risk"]); del f["risk_acceptance"]["approved_on"]
        self.assertInvalid(base_doc(findings=[f]), "approved_on")

    def test_empty_required_strings_rejected(self):
        f = copy.deepcopy(VALID_BY_STATUS["false_positive"]); f["status_reason"] = ""
        self.assertInvalid(base_doc(findings=[f]))
        f = copy.deepcopy(VALID_BY_STATUS["mitigated"]); f["compensating_controls"] = []
        self.assertInvalid(base_doc(findings=[f]))
        f = copy.deepcopy(VALID_BY_STATUS["accepted_risk"]); f["risk_acceptance"]["approved_by"] = ""
        self.assertInvalid(base_doc(findings=[f]), "approved_by")

    def test_history_rows(self):
        ok = finding(history=[{"date": "2026-11-01", "from": None, "to": "open", "by": "x", "note": "found"}])
        self.assertValid(base_doc(findings=[ok]))
        bad = finding(history=[{"date": "2026-11-01", "from": None, "to": "done"}])
        self.assertInvalid(base_doc(findings=[bad]))
        note_only = finding(history=[{"date": "2026-11-01", "by": "x", "note": "confidence likely -> confirmed"}])
        self.assertValid(base_doc(findings=[note_only]))
        empty = finding(history=[{"date": "2026-11-01", "by": "x"}])
        self.assertInvalid(base_doc(findings=[empty]))

    def test_fix_files_and_check(self):
        ok = finding(fix={"commit": "uncommitted", "test": "t::x", "files": ["a.py"], "check": "rg -n 'x' ."})
        self.assertValid(base_doc(findings=[ok]))
        self.assertInvalid(base_doc(findings=[finding(fix={"files": "a.py"})]))
        self.assertInvalid(base_doc(findings=[finding(fix={"check": 1})]))

    def test_fix_summary(self):
        ok = finding(fix={"summary": "Lookup is scoped to the caller's tenant.", "commit": "abc1234", "test": "t::x"})
        self.assertValid(base_doc(findings=[ok]))
        self.assertInvalid(base_doc(findings=[finding(fix={"summary": ["not", "a", "string"]})]))
        self.assertInvalid(base_doc(findings=[finding(fix={"summary": 5, "commit": "abc1234", "test": "t::x"})]))


class BuiltinValidationTests(ValidatorModes, unittest.TestCase):
    use_jsonschema = False


@unittest.skipUnless(HAVE_JSONSCHEMA, "jsonschema not installed")
class JsonschemaValidationTests(ValidatorModes, unittest.TestCase):
    use_jsonschema = True


class DateHelperTests(unittest.TestCase):
    def test_parse_datetime_normalises_to_utc(self):
        a = agg.parse_datetime("2026-12-07T01:00:00+02:00")
        b = agg.parse_datetime("2026-12-06T23:30:00Z")
        self.assertEqual(a.utcoffset(), dt.timedelta(0))
        self.assertLess(a, b)  # 23:00Z < 23:30Z although the strings sort the other way
        self.assertEqual(agg.parse_datetime("2026-12-07T00:00:00"), agg.parse_datetime("2026-12-07"))
        self.assertIsNone(agg.parse_datetime("garbage"))
        self.assertIsNone(agg.parse_datetime(None))

    def test_parse_date(self):
        self.assertEqual(agg.parse_date("2026-12-07T23:00:00Z"), dt.date(2026, 12, 7))
        self.assertIsNone(agg.parse_date("2026-02-30"))
        self.assertIsNone(agg.parse_date(20261207))

    def test_normalize_repo(self):
        n = agg.normalize_repo
        self.assertEqual(n("git@github.com:Acme/Billing.git"), "github.com/acme/billing")
        self.assertEqual(n("https://github.com/acme/billing/"), "github.com/acme/billing")
        self.assertEqual(n("ssh://git@github.com:22/acme/billing.git"), "github.com/acme/billing")
        self.assertEqual(n("acme/billing"), "acme/billing")
        self.assertIsNone(n(""))
        self.assertIsNone(n(None))


class OverdueTests(unittest.TestCase):
    today = dt.date(2026, 12, 7)

    def check(self, f, overdue, deadline):
        f = copy.deepcopy(f)
        agg.annotate(f, self.today)
        self.assertEqual(f["_overdue"], overdue)
        self.assertEqual(f["_deadline"], deadline)

    def test_accepted_risk_expiry(self):
        self.check(VALID_BY_STATUS["accepted_risk"], True, "2026-12-01")
        f = copy.deepcopy(VALID_BY_STATUS["accepted_risk"]); f["risk_acceptance"]["expires"] = "2026-12-07"
        self.check(f, False, "2026-12-07")  # expires today = still valid today

    def test_deferred_due(self):
        f = copy.deepcopy(VALID_BY_STATUS["deferred"]); f["due"] = "2026-12-06"
        self.check(f, True, "2026-12-06")
        self.check(VALID_BY_STATUS["deferred"], False, "2027-02-01")

    def test_no_fix_review(self):
        f = copy.deepcopy(VALID_BY_STATUS["no_fix_available"]); f["next_review"] = "2026-01-01"
        self.check(f, True, "2026-01-01")

    def test_other_statuses_never_overdue(self):
        for st in ("open", "fixed", "mitigated", "false_positive"):
            with self.subTest(status=st):
                f = copy.deepcopy(VALID_BY_STATUS[st]); f["due"] = "2000-01-01"
                self.check(f, False, None)

    def test_garbage_dates_not_overdue(self):
        f = copy.deepcopy(VALID_BY_STATUS["deferred"]); f["due"] = "soon"
        self.check(f, False, None)
        f = copy.deepcopy(VALID_BY_STATUS["accepted_risk"]); f["risk_acceptance"] = "approved"
        self.check(f, False, None)


class BuildTests(unittest.TestCase):
    today = dt.date(2026, 12, 7)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, doc):
        p = self.dir / name
        p.write_text(doc if isinstance(doc, str) else json.dumps(doc))
        return p

    def build(self, files, history=None, keep_days=365, today=None):
        sink = io.StringIO()

        def log(*a, **k):
            print(*a, file=sink)
        return agg.build_portfolio(files, today or self.today, history or [], max_bytes=10 * 1024 * 1024,
                                   keep_days=keep_days, max_audit_age_days=2, log=log)

    def test_empty_findings_app(self):
        p, problems = self.build([self.write("a.json", base_doc())])
        self.assertEqual(problems, 0)
        self.assertEqual(p["apps"][0]["summary"]["total"], 0)
        self.assertEqual(p["history"][0]["unresolved"], 0)

    def test_missing_app_fields_do_not_crash(self):
        d = base_doc(); d["app"] = {"scanned_at": 5}
        d2 = {"schema_version": "1.0", "findings": [finding()]}
        p, problems = self.build([self.write("x.json", d), self.write("y.json", d2)])
        self.assertEqual(problems, 2)
        names = sorted(a["app"]["name"] for a in p["apps"])
        self.assertEqual(names, ["x", "y"])  # fall back to file stem
        self.assertTrue(all(a["_validation_errors"] for a in p["apps"]))

    def test_non_dict_and_broken_json_skipped(self):
        files = [self.write("list.json", [1, 2]), self.write("bad.json", "{nope"),
                 self.write("ok.json", base_doc(findings=[finding()]))]
        p, problems = self.build(files)
        self.assertEqual(problems, 2)
        self.assertEqual([a["app"]["name"] for a in p["apps"]], ["app-a"])

    def test_invalid_findings_dropped_but_file_kept(self):
        d = base_doc(findings=[finding(1), finding(2, severity="urgent"), "junk", finding(3, status=None)])
        p, problems = self.build([self.write("a.json", d)])
        self.assertEqual(problems, 1)
        self.assertEqual([f["id"] for f in p["apps"][0]["findings"]], ["F-1"])

    def test_huge_file_skipped(self):
        f = self.write("big.json", base_doc(findings=[finding(i) for i in range(200)]))
        sink = io.StringIO()
        p, problems = agg.build_portfolio([f], self.today, [], max_bytes=100, keep_days=365,
                                          max_audit_age_days=2, log=lambda *a, **k: print(*a, file=sink))
        self.assertEqual(problems, 1)
        self.assertEqual(p["apps"], [])
        self.assertIn("limit", sink.getvalue())

    def test_dedup_same_app_keeps_newest_by_utc_instant(self):
        older = base_doc(repo="git@h:acme/a.git", scanned="2026-12-07T01:00:00+02:00",  # 23:00Z on the 6th
                         findings=[finding(1)])
        newer = base_doc(repo="https://h/acme/a", scanned="2026-12-06T23:30:00Z",
                         findings=[finding(1), finding(2)])
        for order in ((older, newer), (newer, older)):
            with self.subTest(first=order[0]["app"]["scanned_at"]):
                files = [self.write("1.json", order[0]), self.write("2.json", order[1])]
                p, _ = self.build(files)
                self.assertEqual(len(p["apps"]), 1)
                self.assertEqual(len(p["apps"][0]["findings"]), 2)

    def test_same_name_different_repos_are_kept_apart(self):
        a = base_doc(name="api", repo="git@h:team1/api.git", findings=[finding(1)])
        b = base_doc(name="api", repo="git@h:team2/api.git", findings=[finding(1), finding(2)])
        p, _ = self.build([self.write("a.json", a), self.write("b.json", b)])
        self.assertEqual(len(p["apps"]), 2)
        keys = {x["app_key"] for x in p["apps"]}
        self.assertEqual(keys, {"repo:h/team1/api", "repo:h/team2/api"})
        self.assertEqual(len(p["history"]), 2)
        self.assertEqual({h["app_key"] for h in p["history"]}, keys)

    def test_name_reuse_cannot_overwrite_another_app(self):
        # Without a repo the key is the source file, so a newer file reusing
        # another app's name does not replace it.
        a = base_doc(name="api", scanned="2026-12-01T00:00:00Z")
        b = base_doc(name="api", scanned="2026-12-05T00:00:00Z", findings=[finding()])
        c = base_doc(name="api", repo="git@h:evil/other.git", scanned="2027-01-01T00:00:00Z")
        p, _ = self.build([self.write("a.json", a), self.write("b.json", b), self.write("c.json", c)])
        self.assertEqual(len(p["apps"]), 3)
        self.assertEqual(sum(1 for x in p["apps"] if x["app_key"].startswith("file:")), 2)

    def test_same_file_listed_twice_is_read_once(self):
        f = self.write("a.json", base_doc())
        self.assertEqual(len(agg.find_inputs([str(f), str(self.dir)])), 1)

    def test_duplicate_names_warned(self):
        sink = io.StringIO()
        files = [self.write("a.json", base_doc(name="api", repo="h/x/a")),
                 self.write("b.json", base_doc(name="api", repo="h/y/a"))]
        agg.build_portfolio(files, self.today, [], max_bytes=10**7, keep_days=365, max_audit_age_days=2,
                            log=lambda *a, **k: print(*a, file=sink))
        self.assertIn("share the name 'api'", sink.getvalue())

    def test_summary_counts(self):
        d = base_doc(findings=list(copy.deepcopy(VALID_BY_STATUS).values()))
        p, _ = self.build([self.write("a.json", d)])
        s = p["apps"][0]["summary"]
        self.assertEqual(s["total"], 9)
        self.assertEqual(s["by_status"]["fixed"], 2)
        self.assertEqual(s["by_status"]["fix_pending"], 1)
        self.assertEqual(sum(s["unresolved_by_severity"].values()), 6)
        self.assertEqual(s["overdue"], 1)  # accepted_risk expired 2026-12-01

    def test_history_replaces_today_and_keeps_other_days(self):
        prev = [
            {"date": "2026-12-06", "app": "app-a", "unresolved": 9},
            {"date": "2026-12-07", "app": "app-a", "unresolved": 99},          # legacy row, no app_key
            {"date": "2026-12-07", "app": "gone-app", "unresolved": 3},        # not in this run: kept
        ]
        p, _ = self.build([self.write("a.json", base_doc(findings=[finding()]))], history=prev)
        today_rows = [h for h in p["history"] if h["date"] == "2026-12-07" and h["app"] == "app-a"]
        self.assertEqual(len(today_rows), 1)
        self.assertEqual(today_rows[0]["unresolved"], 1)
        self.assertIn("gone-app", {h["app"] for h in p["history"]})
        self.assertIn("2026-12-06", {h["date"] for h in p["history"]})

    def test_history_pruned_to_window(self):
        prev = [{"date": (self.today - dt.timedelta(days=d)).isoformat(), "app": "app-a", "unresolved": d}
                for d in range(1, 800)]
        p, _ = self.build([self.write("a.json", base_doc())], history=prev, keep_days=365)
        dates = sorted(h["date"] for h in p["history"])
        self.assertEqual(dates[0], (self.today - dt.timedelta(days=365)).isoformat())
        self.assertEqual(dates[-1], self.today.isoformat())
        self.assertEqual(len(dates), 366)
        p, _ = self.build([self.write("a.json", base_doc())], history=prev, keep_days=0)
        self.assertEqual(len(p["history"]), 800)  # 0 = keep everything

    def test_load_history_ignores_garbage(self):
        out = self.dir / "portfolio.json"
        out.write_text(json.dumps({"history": [{"date": "2026-12-01", "app": "a"}, {"date": "bad", "app": "a"},
                                               "x", {"app": "a"}, {"date": "2026-12-02", "app": 3}]}))
        self.assertEqual(len(agg.load_history(out)), 1)
        out.write_text("[]")
        self.assertEqual(agg.load_history(out), [])
        out.write_text("{broken")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(agg.load_history(out), [])


class AcceptanceLengthTests(unittest.TestCase):
    """findings-lifecycle.md: acceptances last <= 12 months, <= 90 days for critical/high."""

    def ra(self, sev, start, end):
        return base_doc(findings=[finding(severity=sev, status="accepted_risk", risk_acceptance={
            "owner": "o", "approved_by": "ciso", "approved_on": start, "expires": end, "justification": "j"})])

    def errs(self, doc):
        return agg.validate(doc, use_jsonschema=False)

    def test_high_over_90_days_rejected(self):
        self.assertTrue(any("limit for high" in e for e in self.errs(self.ra("high", "2026-01-01", "2026-06-01"))))

    def test_high_within_90_days_ok(self):
        self.assertEqual(self.errs(self.ra("high", "2026-01-01", "2026-03-31")), [])

    def test_medium_up_to_a_year_ok(self):
        self.assertEqual(self.errs(self.ra("medium", "2026-01-01", "2026-12-31")), [])

    def test_medium_over_a_year_rejected(self):
        self.assertTrue(any("limit for medium" in e for e in self.errs(self.ra("medium", "2026-01-01", "2027-03-01"))))

    def test_expiry_before_approval_rejected(self):
        self.assertTrue(any("before approved_on" in e for e in self.errs(self.ra("low", "2026-05-01", "2026-04-01"))))


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = agg.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_validate_only_samples_ok(self):
        rc, out, _ = self.run_main("--validate-only", str(ROOT / "examples" / "sample-findings"))
        self.assertEqual(rc, 0, out)
        self.assertFalse(any(self.dir.iterdir()))

    def test_validate_only_fails_on_invalid(self):
        bad = self.dir / "bad.json"
        bad.write_text(json.dumps(base_doc(findings=[finding(status="fixed")])))
        rc, _, err = self.run_main("--validate-only", str(bad))
        self.assertEqual(rc, 1)
        self.assertIn("fix", err)

    def test_no_inputs_exit_2_and_no_write(self):
        out = self.dir / "p.json"
        rc, _, _ = self.run_main(str(self.dir / "missing"), "-o", str(out))
        self.assertEqual(rc, 2)
        self.assertFalse(out.exists())

    def test_strict_exit_codes_and_output_is_excluded_from_inputs(self):
        good = self.dir / "in"; good.mkdir()
        (good / "a.json").write_text(json.dumps(base_doc(findings=[finding()])))
        out = good / "portfolio.json"  # output inside an input dir must not be read as input
        rc, _, _ = self.run_main(str(good), "-o", str(out), "--strict", "--today", "2026-12-07")
        self.assertEqual(rc, 0)
        rc, _, _ = self.run_main(str(good), "-o", str(out), "--strict", "--today", "2026-12-08")
        self.assertEqual(rc, 0)
        data = json.loads(out.read_text())
        self.assertEqual([h["date"] for h in data["history"]], ["2026-12-07", "2026-12-08"])
        (good / "b.json").write_text(json.dumps({"schema_version": "1.0", "app": {}, "findings": []}))
        rc, _, _ = self.run_main(str(good), "-o", str(out), "--strict")
        self.assertEqual(rc, 1)
        rc, _, _ = self.run_main(str(good), "-o", str(out))
        self.assertEqual(rc, 0)

    def test_zero_apps_does_not_overwrite(self):
        d = self.dir / "in"; d.mkdir()
        (d / "list.json").write_text("[1]")  # a file, but not a findings document
        out = self.dir / "p.json"; out.write_text('{"keep": true}')
        rc, _, err = self.run_main(str(d), "-o", str(out))
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out.read_text()), {"keep": True})
        rc, _, _ = self.run_main(str(d), "-o", str(out), "--allow-empty")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.read_text())["apps"], [])

    def test_bad_today_is_usage_error(self):
        with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(io.StringIO()):
            agg.main(["x", "--today", "12/07/2026"])
        self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
