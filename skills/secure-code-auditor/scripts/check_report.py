#!/usr/bin/env python3
"""Check that an audit tells the developer everything it found, and the fix for each.

Usage:
  python3 scripts/check_report.py <repo>/security-audit

Compares findings.json with the newest SECURITY_AUDIT_<date>.md and FIX_PLAN.md:
  - every finding has its own heading in the report and a row in the summary table (section 4);
  - every finding has a recommended fix: `remediation` in findings.json, and a "Fix"
    or "Remediation" part in its own report section, group members included;
  - every unresolved finding is listed in FIX_PLAN.md;
  - the report and the plan mention no finding ID that findings.json lacks;
  - the text says something: "What is wrong" is not the fix again, the test is not
    the same sentence in finding after finding, and unresolved critical and high
    findings show code (a diff, a config snippet or a command) in their own section
    or in the group section they point to;
  - when TABLES_<date>.md holds the web test checklist: every row of
    web-pentest-checklist.md is in it, and a row that says "finding" names one.

Lines starting with LOOK are hints, not gaps: a note in TABLES_<date>.md points to a
finding whose text has none of the note's words ("iss unchecked SCA-2026-065"), so the
weakness may never have reached the report. Open each one; abbreviations cause false hints.

False positives need only their record. Standard library only; writes nothing.
Run `aggregate_findings.py --validate-only` first: it checks the record format.

Exit codes: 0 complete, 1 something is missing, 2 files cannot be read.
"""
from __future__ import annotations

import difflib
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
                out[current] = out.get(current, "") + head.group(2) + "\n"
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


def part(body: str, label: str) -> str:
    """Text of one labelled part of a section, up to the next label or blank line."""
    m = re.search(r"\*\*" + label + r"[^*\n]*\*\*:?[ \t]*(.*?)(?=\n[-*] \*\*|\n\*\*|\n\s*\n|\Z)", body, re.S | re.I)
    return " ".join(m.group(1).split()) if m else ""


def shape(text: str) -> str:
    return re.sub(r"\W+", " ", ID.sub("", text)).strip().lower()


def has_code(fid: str, secs: dict[str, str]) -> bool:
    if "```" in secs[fid] or "~~~" in secs[fid]:
        return True
    refs = [r.upper() for r in ID.findall(secs[fid])] if re.search(r"\bsee\b|write-up", secs[fid], re.I) else []
    return any("```" in secs.get(r, "") for r in refs if r != fid)


def substance(findings: list, secs: dict[str, str]) -> list[str]:
    out: list[str] = []
    tests: dict[str, list[str]] = {}
    for f in findings:
        fid = f["id"].upper()
        if f["status"] == "false_positive" or fid not in secs:
            continue
        wrong, fix = shape(part(secs[fid], "What is wrong")), shape(part(secs[fid], "Fix"))
        if wrong and fix and difflib.SequenceMatcher(None, wrong, fix, autojunk=False).ratio() > 0.55:
            out.append(f"{fid}: \"What is wrong\" repeats the fix; say what the code does now")
        test = shape(part(secs[fid], "Test"))
        if test:
            tests.setdefault(test[:60], []).append(fid)
        if f["severity"] in ("critical", "high") and f["status"] in UNRESOLVED and not has_code(fid, secs):
            out.append(f"{fid}: {f['severity']}, but no code, config or command for the fix")
    for ids in tests.values():
        if len(ids) >= 3:
            out.append(f"{ids[0]} and {len(ids) - 1} more: the same test text; name the request and the expected answer of each")
    return out


def checklist(folder: Path, known: set[str]) -> list[str]:
    tables = sorted(folder.glob("TABLES_*.md"))
    source = Path(__file__).resolve().parent.parent / "references" / "web-pentest-checklist.md"
    if not tables or not source.exists():
        return []
    table_text = tables[-1].read_text(encoding="utf-8")
    m = re.search(r"^## [^\n]*(?:Web test checklist|WSTG|penetration).*?(?=^## |\Z)", table_text, re.S | re.M | re.I)
    if not m and "WSTG-" not in table_text:
        return []
    done = m.group(0) if m else table_text
    text = source.read_text(encoding="utf-8")
    tests = list(dict.fromkeys(re.findall(r"^\| \*\*(WSTG-[A-Z]+-\d+)\*\*", text, re.M)))
    extra_part = text[text.index("## Classes testers check"):text.index("## Live check list")]
    extra = [r for r in re.findall(r"^\| ([^|]+?) \|", extra_part, re.M) if r != "Class" and set(r) != {"-"}]
    out: list[str] = []
    absent = [t for t in tests if not re.search(re.escape(t) + r"(?!\d)", done)]
    if absent:
        out.append(f"web checklist: {len(absent)} of {len(tests)} tests have no row ({', '.join(absent[:5])}{' ...' if len(absent) > 5 else ''})")
    absent = [e for e in extra if e.lower() not in done.lower()]
    if absent:
        out.append(f"web checklist: {len(absent)} of {len(extra)} extra classes have no row ({'; '.join(absent)})")
    for line in done.splitlines():
        cells = [c.strip(" *").lower() for c in line.strip().strip("|").split("|")]
        if line.lstrip().startswith("|") and "finding" in cells[1:]:
            ids = {x.upper() for x in ID.findall(line)}
            if not ids & known:
                out.append(f"web checklist: row \"{cells[0][:60]}\" says finding but names none from findings.json")
    return out


NOTE_STOP = set("""with from that this does into only each same also than none finding findings the and
for not has are see under tracked root shared yes above dos high critical medium low""".split())
SHORT = {"sqli": "sql", "idor": "tenant", "bola": "tenant", "xss": "html", "ssrf": "ssrf", "bfla": "role"}


def lost_notes(folder: Path, secs: dict[str, str]) -> list[str]:
    """Table notes whose words do not occur in the finding they cite."""
    tables = sorted(folder.glob("TABLES_*.md"))
    out: list[str] = []
    for line in tables[-1].read_text(encoding="utf-8").splitlines() if tables else []:
        if not line.lstrip().startswith("|"):
            continue
        for note in re.split(r"[|;]", line):
            ids = [i.upper() for i in ID.findall(note) if i.upper() in secs]
            words = [SHORT.get(w, w) for w in re.findall(r"[a-z][a-z_-]{2,}", ID.sub(" ", note).lower()) if w not in NOTE_STOP]
            text = " ".join(secs[i] for i in ids).lower()
            if ids and words and not any(w[:5] in text for w in words):
                out.append(" ".join(note.split())[:140])
    return list(dict.fromkeys(out))


def check(folder: Path) -> tuple[list[str], int, list[str]]:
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
    if not re.search(r"^#{1,3}\s.*\brun log\b", report, re.M | re.I):
        problems.append(f"no \"Run log\" section in {reports[-1].name}; `fix` and `verify` add their line there")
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
    problems += substance(findings, secs) + checklist(folder, known)
    return problems, len(findings), lost_notes(folder, secs)


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv and argv[0] in ("-h", "--help") else 2
    try:
        problems, total, hints = check(Path(argv[0]))
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"cannot check: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    for p in problems:
        print(f"MISSING  {p}")
    for h in hints:
        print(f"LOOK     table note not found in its finding: {h}")
    print(f"{total} finding(s) checked, {len(problems)} gap(s), {len(hints)} to look at")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
