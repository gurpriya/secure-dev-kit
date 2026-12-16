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
"""


def finding(n, **extra):
    return {"id": f"SCA-2026-{n:03d}", "title": "t", "severity": "low", "status": "open",
            "remediation": "do it", **extra}


class CheckReport(unittest.TestCase):
    def run_check(self, findings, report=REPORT, plan="SCA-2026-001 SCA-2026-002"):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "findings.json").write_text(json.dumps({"findings": findings}))
            if report is not None:
                (d / "SECURITY_AUDIT_2026-01-01.md").write_text(report)
            (d / "FIX_PLAN.md").write_text(plan)
            p = subprocess.run([sys.executable, "-B", str(SCRIPT), str(d)], capture_output=True, text=True)
            return p.returncode, p.stdout + p.stderr

    def both(self):
        return [finding(1), finding(2)]

    def test_complete_report_passes(self):
        rc, out = self.run_check(self.both())
        self.assertEqual(rc, 0, out)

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

    def test_missing_report_is_an_error(self):
        self.assertEqual(self.run_check(self.both(), report=None)[0], 2)


if __name__ == "__main__":
    unittest.main()
