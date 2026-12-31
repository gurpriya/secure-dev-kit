"""The completeness check must notice every way a finding can go missing."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "skills/secure-code-auditor/scripts/check_report.py"

REPORT = """# Security Audit Report: demo
## 4. Findings summary
| ID | Title | Fix needed |
|---|---|---|
| [SCA-2026-001](#sca-2026-001) | A | x |
| [SCA-2026-002](#sca-2026-002) | B | y |
## 5. Detailed findings
<a id="sca-2026-001"></a>
### SCA-2026-001: A
**Remediation.**
```python
# a comment that looks like a heading
```
<a id="sca-2026-002"></a>
### SCA-2026-002: B
- **Fix:** do y
## 7. Residual risk
## 8. Run log
"""


def finding(n, **extra):
    return {"id": f"SCA-2026-{n:03d}", "title": "t", "severity": "low", "status": "open",
            "remediation": "do it", **extra}


class CheckReport(unittest.TestCase):
    def run_check(self, findings, report=REPORT, plan="SCA-2026-001 SCA-2026-002", tables=None):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "findings.json").write_text(json.dumps({"findings": findings}))
            if report is not None:
                (d / "SECURITY_AUDIT_2026-01-01.md").write_text(report)
            (d / "FIX_PLAN.md").write_text(plan)
            if tables is not None:
                (d / "TABLES_2026-01-01.md").write_text(tables)
            p = subprocess.run([sys.executable, "-B", str(SCRIPT), str(d)], capture_output=True, text=True)
            return p.returncode, p.stdout + p.stderr

    def both(self):
        return [finding(1), finding(2)]

    def test_complete_report_passes(self):
        rc, out = self.run_check(self.both())
        self.assertEqual(rc, 0, out)

    def test_run_log_is_required(self):
        rc, out = self.run_check(self.both(), report=REPORT.replace("## 8. Run log\n", ""))
        self.assertEqual(rc, 1)
        self.assertIn('no "Run log" section', out)

    def test_finding_absent_from_report(self):
        rc, out = self.run_check(self.both() + [finding(3)], plan="SCA-2026-001 SCA-2026-002 SCA-2026-003")
        self.assertEqual(rc, 1)
        self.assertIn("SCA-2026-003: no section", out)
        self.assertIn("SCA-2026-003: no row", out)

    def test_section_without_a_fix(self):
        rc, out = self.run_check(self.both(), REPORT.replace("- **Fix:** do y", "see SCA-2026-001"))
        self.assertEqual(rc, 1)
        self.assertIn("SCA-2026-002: its report section has no labelled fix", out)

    def test_unresolved_finding_absent_from_plan(self):
        rc, out = self.run_check(self.both(), plan="SCA-2026-001")
        self.assertIn("SCA-2026-002: open, but not in FIX_PLAN.md", out)
        self.assertEqual(rc, 1)

    def test_fixed_finding_may_leave_the_plan(self):
        rc, out = self.run_check([finding(1), finding(2, status="fixed")], plan="SCA-2026-001")
        self.assertEqual(rc, 0, out)

    def test_no_recommended_fix_in_record(self):
        rc, out = self.run_check([finding(1), finding(2, remediation=" ")])
        self.assertIn("SCA-2026-002: no `remediation`", out)
        self.assertEqual(rc, 1)

    def test_report_mentions_unrecorded_finding(self):
        rc, out = self.run_check([finding(1)])
        self.assertIn("SCA-2026-002: in the report or plan, but not in findings.json", out)
        self.assertEqual(rc, 1)

    def test_false_positive_needs_only_its_record(self):
        rc, out = self.run_check(self.both() + [finding(3, status="false_positive", remediation="")])
        self.assertEqual(rc, 0, out)

    def five_lines(self, n, wrong, fix, test):
        return (f'<a id="sca-2026-{n:03d}"></a>\n### SCA-2026-{n:03d}: T\n- **What is wrong**: {wrong}\n'
                f"- **Fix**: {fix}\n- **Test and your part**: {test}\n\n")

    def many(self, rows):
        ids = [f"SCA-2026-{i + 1:03d}" for i in range(len(rows))]
        table = "## 4. Findings summary\n| ID |\n|---|\n" + "".join(f"| {i} |\n" for i in ids)
        body = "## 5. Detailed findings\n" + "".join(self.five_lines(i + 1, *r) for i, r in enumerate(rows))
        return self.run_check([finding(i + 1) for i in range(len(rows))], table + "\n## 8. Run log\n" + body, " ".join(ids))

    def test_wrong_that_repeats_the_fix(self):
        rc, out = self.many([("Escape message bodies and agent output with the escaped form.",
                              "Escape message bodies and agent output with the escaped form. Effort S.", "a")])
        self.assertEqual(rc, 1)
        self.assertIn('SCA-2026-001: "What is wrong" repeats the fix', out)

    def test_same_test_text_everywhere(self):
        same = "reproduce per the exploit for SCA-2026-00{}; expect a refusal"
        rc, out = self.many([(f"reads {w}", f"change {w}", same.format(i)) for i, w in enumerate(["ports", "cookies", "mail"])])
        self.assertEqual(rc, 1)
        self.assertIn("the same test text", out)

    def test_honest_short_findings_pass(self):
        rc, out = self.many([
            ("The invoice is loaded by number alone.", "Look it up by number and tenant.", "B reads A's invoice -> 404"),
            ("Anyone can list the bucket.", "Set the policy to private.", "anonymous listing -> 403"),
            ("The log line holds the token.", "Mask it before logging.", "log after a login has no token")])
        self.assertEqual(rc, 0, out)

    def test_high_finding_needs_code(self):
        high = [finding(1, severity="high"), finding(2, severity="high")]
        rc, out = self.run_check(high)
        self.assertEqual(rc, 1)
        self.assertIn("SCA-2026-002: high, but no code", out)
        self.assertNotIn("SCA-2026-001: high", out)
        rc, out = self.run_check(high, REPORT.replace("do y", "do y, see SCA-2026-001"))
        self.assertEqual(rc, 0, out)

    def test_checklist_rows(self):
        source = (SCRIPT.parent.parent / "references/web-pentest-checklist.md").read_text()
        rows = []
        for line in source.splitlines():
            if line.startswith("| ") and not line.startswith(("| Test |", "| Class |", "| No. |", "| L", "| First |")):
                rows.append("| " + line.split("|")[1].strip() + " | checked and fine | a.js:1 |")
        full = "## 7. Web test checklist\n" + "\n".join(rows)
        rc, out = self.run_check(self.both(), tables=full)
        self.assertEqual(rc, 0, out)
        rc, out = self.run_check(self.both(), tables="\n".join(r for r in full.splitlines() if "Race conditions" not in r))
        self.assertIn("1 of 21 extra classes have no row (Race conditions)", out)
        rc, out = self.run_check(self.both(), tables="\n".join(r for r in full.splitlines() if "WSTG-INFO-01" not in r))
        self.assertIn("1 of 134 tests have no row (WSTG-INFO-01)", out)
        rc, out = self.run_check(self.both(), tables=full + "\n| Ports | finding | open database port |")
        self.assertIn('row "ports" says finding but names none', out)

    def test_note_that_never_reached_its_finding(self):
        table = "| GET /callback | issuer unchecked SCA-2026-002 |\n| GET /y | do y SCA-2026-002 |"
        rc, out = self.run_check(self.both(), REPORT.replace("do y", "do y carefully"), tables=table.replace("do y", "carefully"))
        self.assertEqual(rc, 0, out)
        self.assertIn("LOOK     table note not found in its finding: issuer unchecked SCA-2026-002", out)
        self.assertIn("1 to look at", out)

    def test_missing_report_is_an_error(self):
        self.assertEqual(self.run_check(self.both(), report=None)[0], 2)


if __name__ == "__main__":
    unittest.main()
