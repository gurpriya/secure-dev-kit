#!/usr/bin/env python3
"""Check that an audit tells the developer everything it found, and the fix for each.

Usage:
  python3 scripts/check_report.py <repo>/security-audit

Compares findings.json with the newest SECURITY_AUDIT_<date>.md and FIX_PLAN.md:
  - every finding has its own heading in the report and a row in the summary table (section 4);
  - every finding has a recommended fix: `remediation` in findings.json, and a "Fix"
    or "Remediation" part in its own report section, group members included;
  - every unresolved finding is listed in FIX_PLAN.md;
  - the report and the plan mention no finding ID that findings.json lacks.

False positives need only their record. Standard library only; writes nothing.
Run `aggregate_findings.py --validate-only` first: it checks the record format.

Exit codes: 0 complete, 1 something is missing, 2 files cannot be read.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ID = re.compile(r"\bSCA-\d{4}-\d{3,}\b", re.I)
HEADING = re.compile(r"^(#{1,6})\s+(.*)$")
FIX = re.compile(r"\*\*(?:Fix|Remediation)\b|\*Fix:?\*|^#{2,6}\s+(?:Fix|Remediation)\b", re.M)
UNRESOLVED = {"open", "fix_pending", "deferred", "no_fix_available", "accepted_risk", "mitigated"}


def sections(text: str) -> dict[str, str]:
    """Finding ID -> text of its section. Headings inside code fences do not count."""
    out: dict[str, str] = {}
    current: str | None = None
    level = 0
    fence: str | None = None
    for line in text.splitlines():
        mark = re.match(r"^\s*(`{3,}|~{3,})", line)
        if mark:
            tick = mark.group(1)
            if fence is None:
                fence = tick
            elif tick[0] == fence[0] and len(tick) >= len(fence):
                fence = None
        head = HEADING.match(line) if fence is None and not mark else None
        if head:
            found = ID.match(head.group(2).strip())
            if found:
                current, level = found.group(0).upper(), len(head.group(1))
                out.setdefault(current, "")
                continue
            if current and len(head.group(1)) <= level:
                current = None
        if current:
            out[current] += line + "\n"
    return out


def summary_ids(text: str) -> set[str]:
    """IDs in the rows of the 'Findings summary' table."""
    ids: set[str] = set()
    inside = False
    for line in text.splitlines():
        head = HEADING.match(line)
        if head:
            inside = "findings summary" in head.group(2).lower()
        elif inside and line.lstrip().startswith("|"):
            first = ID.search(line)
            if first:
                ids.add(first.group(0).upper())
    return ids


def check(folder: Path) -> tuple[list[str], int]:
    findings = json.loads((folder / "findings.json").read_text(encoding="utf-8"))["findings"]
    reports = sorted(folder.glob("SECURITY_AUDIT_*.md"))
    if not reports:
        raise OSError(f"no SECURITY_AUDIT_<date>.md in {folder}")
    report = reports[-1].read_text(encoding="utf-8")
    plan_path = folder / "FIX_PLAN.md"
    plan = plan_path.read_text(encoding="utf-8") if plan_path.exists() else ""
    secs, rows = sections(report), summary_ids(report)
    in_plan = {x.upper() for x in ID.findall(plan)}
    problems: list[str] = []
    if not plan:
        problems.append("FIX_PLAN.md is missing")
    for f in findings:
        fid, status = f["id"].upper(), f["status"]
        if status == "false_positive":
            continue
        if fid not in secs:
            problems.append(f"{fid}: no section in {reports[-1].name}")
        elif not FIX.search(secs[fid]):
            problems.append(f"{fid}: its report section has no labelled fix")
        if fid not in rows:
            problems.append(f"{fid}: no row in the findings summary table")
        if not str(f.get("remediation") or "").strip():
            problems.append(f"{fid}: no `remediation` in findings.json")
        if status in UNRESOLVED and plan and fid not in in_plan:
            problems.append(f"{fid}: {status}, but not in FIX_PLAN.md")
    known = {f["id"].upper() for f in findings}
    for fid in sorted((set(secs) | rows | in_plan) - known):
        problems.append(f"{fid}: in the report or plan, but not in findings.json")
    return problems, len(findings)


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv and argv[0] in ("-h", "--help") else 2
    try:
        problems, total = check(Path(argv[0]))
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"cannot check: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    for p in problems:
        print(f"MISSING  {p}")
    print(f"{total} finding(s) checked, {len(problems)} gap(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
