#!/usr/bin/env python3
"""Collect findings.json files from many applications into one portfolio file
for the dashboard.

Usage:
  python3 scripts/aggregate_findings.py <path> [<path> ...] [-o dashboard/data/portfolio.json]
  python3 scripts/aggregate_findings.py --validate-only <path> [<path> ...]

Each <path> can be:
  - a findings.json file,
  - an application repo directory (reads <dir>/security-audit/findings.json),
  - a directory of collected files (reads every *.json inside it).

Validates each file against schemas/findings.schema.json. If the `jsonschema`
package is installed it is used for the structural checks; otherwise an
equivalent built-in validator runs (standard library only). Date and
date-time formats, duplicate IDs and fingerprints, and file-level sanity checks always use the
built-in code, so results do not depend on optional format-checker packages.

Applications are keyed by their repository (normalised) when `app.repo` is
present, otherwise by the source file path -- never by `app.name`, which the
app team controls: one repo must not be able to replace another app's entry
by reusing its name. Apps that share a display name are reported and the
dashboard shows them as "name (repo)". When the same application appears twice, the newest
`app.scanned_at` wins (timestamps are compared as UTC instants).

"Today" is the current UTC date (override with --today for reproducible
runs). Overdue flags use it, and one dated snapshot per application per day is
added to `history`; snapshots older than --history-days (default 365) are
pruned.

Exit codes:
  0  success (validation issues are reported but tolerated unless --strict)
  1  validation issues found and --strict or --validate-only was given
  2  usage error, no findings files / no applications found (the existing
     portfolio is left untouched unless --allow-empty), or the output could
     not be written
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
from pathlib import Path

SEVERITIES = ["critical", "high", "medium", "low", "info"]
STATUSES = ["open", "deferred", "no_fix_available", "accepted_risk",
            "mitigated", "fixed", "false_positive", "fix_pending"]
CONFIDENCES = ["confirmed", "likely", "possible"]
# Statuses that still carry risk (shown as "not fixed").
UNRESOLVED = {"open", "fix_pending", "deferred", "no_fix_available", "accepted_risk", "mitigated"}

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "findings.schema.json"
DEFAULT_MAX_FILE_MB = 50
DEFAULT_HISTORY_DAYS = 365
MAX_ERRORS_SHOWN = 20

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_DATETIME_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")


# ---------------------------------------------------------------- dates
def is_date(s: object) -> bool:
    """True for a strict RFC 3339 full-date (YYYY-MM-DD) that exists."""
    if not isinstance(s, str) or not _DATE_RE.match(s):
        return False
    try:
        dt.date.fromisoformat(s)
        return True
    except ValueError:
        return False


def parse_datetime(s: object) -> dt.datetime | None:
    """Parse an RFC 3339 date-time to an aware UTC datetime.

    Lenient for comparisons: a value without an offset is treated as UTC, and
    a bare date is treated as midnight UTC. Returns None if unparseable."""
    if not isinstance(s, str) or not s:
        return None
    txt = s.strip()
    if _DATE_RE.match(txt):
        txt += "T00:00:00"
    txt = re.sub(r"[Zz]$", "+00:00", txt)
    try:
        val = dt.datetime.fromisoformat(txt)
    except ValueError:
        return None
    if val.tzinfo is None:
        val = val.replace(tzinfo=dt.timezone.utc)
    return val.astimezone(dt.timezone.utc)


def is_datetime(s: object) -> bool:
    """True for a strict RFC 3339 date-time (offset required)."""
    if not isinstance(s, str):
        return False
    m = _DATETIME_RE.match(s)
    if not m or not is_date(m.group(1)):
        return False
    hh, mm, ss = int(m.group(2)), int(m.group(3)), int(m.group(4))
    return hh <= 23 and mm <= 59 and ss <= 60


def parse_date(s: object) -> dt.date | None:
    """Parse the date part of a date or date-time string; None if invalid."""
    if not isinstance(s, str) or len(s) < 10:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None


def utc_today() -> dt.date:
    return dt.datetime.now(dt.timezone.utc).date()


# ---------------------------------------------------------------- inputs
def find_inputs(paths: list[str], exclude: Path | None = None) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    excl = exclude.resolve() if exclude else None

    def add(p: Path) -> None:
        rp = p.resolve()
        if rp in seen or rp == excl:
            return
        seen.add(rp)
        files.append(p)

    for raw in paths:
        p = Path(raw).expanduser()
        if p.is_file():
            add(p)
        elif (p / "security-audit" / "findings.json").is_file():
            add(p / "security-audit" / "findings.json")
        elif p.is_dir():
            for x in sorted(p.glob("*.json")):
                if x.is_file():
                    add(x)
        else:
            print(f"warning: nothing found at {p}", file=sys.stderr)
    return files


def load_json(src: Path, max_bytes: int) -> object:
    size = src.stat().st_size
    if size > max_bytes:
        raise ValueError(f"file is {size} bytes, over the {max_bytes} byte limit (--max-file-mb)")
    return json.loads(src.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- validation
def _is_str(x: object) -> bool:
    return isinstance(x, str)


def _is_int(x: object) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _str_list(x: object) -> bool:
    return isinstance(x, list) and all(isinstance(i, str) for i in x)


def _nonempty(x: object) -> bool:
    return isinstance(x, str) and x != ""


def builtin_structural(doc: object) -> list[str]:
    """Structural checks equivalent to schemas/findings.schema.json."""
    if not isinstance(doc, dict):
        return ["top level must be a JSON object"]
    errs: list[str] = []
    for k in ("schema_version", "app", "findings"):
        if k not in doc:
            errs.append(f"{k} is required")
    if "schema_version" in doc and doc["schema_version"] != "1.0":
        errs.append('schema_version must be "1.0"')

    app = doc.get("app")
    if "app" in doc and not isinstance(app, dict):
        errs.append("app must be an object")
    if isinstance(app, dict):
        if not _nonempty(app.get("name")):
            errs.append("app.name is required (non-empty string)")
        if "scanned_at" not in app:
            errs.append("app.scanned_at is required")
        elif not _is_str(app["scanned_at"]):
            errs.append("app.scanned_at must be a string")
        for k in ("repo", "team", "commit", "branch", "scope", "auditor"):
            if k in app and not _is_str(app[k]):
                errs.append(f"app.{k} must be a string")
        for k in ("tools", "compliance_targets"):
            if k in app and not _str_list(app[k]):
                errs.append(f"app.{k} must be a list of strings")

    findings = doc.get("findings")
    if "findings" in doc and not isinstance(findings, list):
        errs.append("findings must be a list")
        return errs
    for i, f in enumerate(findings or []):
        if not isinstance(f, dict):
            errs.append(f"findings[{i}]: must be an object")
            continue
        fid = f.get("id")
        where = f"findings[{i}] ({fid if isinstance(fid, str) else '?'})"
        for k in ("id", "title"):
            if not _nonempty(f.get(k)):
                errs.append(f"{where}: {k} is required (non-empty string)")
        sev, st = f.get("severity"), f.get("status")
        if "severity" not in f:
            errs.append(f"{where}: severity is required")
        elif sev not in SEVERITIES:
            errs.append(f"{where}: unknown severity {sev!r}")
        if "status" not in f:
            errs.append(f"{where}: status is required")
        elif st not in STATUSES:
            errs.append(f"{where}: unknown status {st!r}")
        if "confidence" in f and f["confidence"] not in CONFIDENCES:
            errs.append(f"{where}: unknown confidence {f['confidence']!r}")
        for k in ("fingerprint", "category", "status_reason", "action_owner", "ticket",
                  "planned_test", "remediation", "group", "due", "next_review", "first_seen", "last_seen"):
            if k in f and not _is_str(f[k]):
                errs.append(f"{where}: {k} must be a string")
        for k in ("cwe", "asvs", "compliance", "compensating_controls"):
            if k in f and not _str_list(f[k]):
                errs.append(f"{where}: {k} must be a list of strings")
        if "regressed" in f and not isinstance(f["regressed"], bool):
            errs.append(f"{where}: regressed must be true or false")
        if "locations" in f:
            locs = f["locations"]
            if not isinstance(locs, list):
                errs.append(f"{where}: locations must be a list")
            else:
                for j, loc in enumerate(locs):
                    if not isinstance(loc, dict) or not _is_str(loc.get("file")):
                        errs.append(f"{where}: locations[{j}].file is required")
                    elif "line" in loc and not (_is_int(loc["line"]) and loc["line"] >= 0):
                        errs.append(f"{where}: locations[{j}].line must be a non-negative integer")
        fix = f.get("fix")
        if "fix" in f:
            if not isinstance(fix, dict):
                errs.append(f"{where}: fix must be an object")
            else:
                for k in ("summary", "commit", "pr", "test", "verification", "check"):
                    if k in fix and not _is_str(fix[k]):
                        errs.append(f"{where}: fix.{k} must be a string")
                if "files" in fix and not _str_list(fix["files"]):
                    errs.append(f"{where}: fix.files must be a list of strings")
        ra = f.get("risk_acceptance")
        if "risk_acceptance" in f:
            if not isinstance(ra, dict):
                errs.append(f"{where}: risk_acceptance must be an object")
            else:
                for k in ("owner", "approved_by", "approved_on", "expires", "justification"):
                    if k in ra and not _is_str(ra[k]):
                        errs.append(f"{where}: risk_acceptance.{k} must be a string")
        if "history" in f:
            hist = f["history"]
            if not isinstance(hist, list):
                errs.append(f"{where}: history must be a list")
            else:
                for j, hrow in enumerate(hist):
                    if not isinstance(hrow, dict):
                        errs.append(f"{where}: history[{j}] must be an object")
                        continue
                    if "date" not in hrow:
                        errs.append(f"{where}: history[{j}].date is required")
                    # A row is a status change (has "to") or a note-only entry
                    # (e.g. confidence likely -> confirmed): one of the two is required.
                    if "to" not in hrow and not _nonempty(hrow.get("note")):
                        errs.append(f"{where}: history[{j}] needs 'to' (status change) or a non-empty 'note'")
                    if "to" in hrow and hrow["to"] not in STATUSES:
                        errs.append(f"{where}: history[{j}].to unknown status {hrow['to']!r}")
                    if "from" in hrow and hrow["from"] is not None and hrow["from"] not in STATUSES:
                        errs.append(f"{where}: history[{j}].from unknown status {hrow['from']!r}")
                    for k in ("date", "by", "note"):
                        if k in hrow and not _is_str(hrow[k]):
                            errs.append(f"{where}: history[{j}].{k} must be a string")

        # Status-dependent requirements (findings-lifecycle.md).
        if st == "fixed":
            fx = fix if isinstance(fix, dict) else {}
            verified = _nonempty(fx.get("verification"))
            # (commit OR verification) AND (test OR verification)
            if not (verified or (_nonempty(fx.get("commit")) and _nonempty(fx.get("test")))):
                errs.append(f"{where}: status fixed needs fix.commit + fix.test, or fix.verification")
        elif st == "accepted_risk":
            ra_d = ra if isinstance(ra, dict) else {}
            missing = [k for k in ("owner", "approved_by", "approved_on", "expires", "justification")
                       if not _nonempty(ra_d.get(k))]
            if missing:
                errs.append(f"{where}: accepted_risk missing risk_acceptance.{', '.join(missing)}")
        if st == "fix_pending" and not isinstance(f.get("fix"), dict):
            errs.append(f"{where}: status fix_pending needs a fix object (what was changed, which test)")
        if st in ("mitigated", "no_fix_available", "false_positive", "fix_pending") and not _nonempty(f.get("status_reason")):
            errs.append(f"{where}: status {st} needs status_reason")
        if st in ("mitigated", "no_fix_available"):
            cc = f.get("compensating_controls")
            if not (isinstance(cc, list) and len(cc) > 0):
                errs.append(f"{where}: status {st} needs compensating_controls (at least one)")
        if st in UNRESOLVED and "first_seen" not in f:
            errs.append(f"{where}: status {st} needs first_seen")
        if st == "no_fix_available" and "next_review" not in f:
            errs.append(f"{where}: no_fix_available needs a next_review date")
        if st == "deferred":
            if "due" not in f:
                errs.append(f"{where}: deferred needs a due date")
    return errs


def format_and_semantic_checks(doc: object) -> list[str]:
    """Checks JSON Schema can't (or won't by default) enforce: date formats,
    unique finding IDs and the risk-acceptance length policy."""
    if not isinstance(doc, dict):
        return []
    errs: list[str] = []
    app = doc.get("app")
    if isinstance(app, dict) and _is_str(app.get("scanned_at")) and not is_datetime(app["scanned_at"]):
        errs.append(f"app.scanned_at {app['scanned_at']!r} is not an RFC 3339 date-time with offset "
                    "(e.g. 2026-12-07T14:03:00Z)")
    findings = doc.get("findings")
    if not isinstance(findings, list):
        return errs
    seen: set[str] = set()
    seen_fp: dict[str, str] = {}
    for i, f in enumerate(findings):
        if not isinstance(f, dict):
            continue
        fid = f.get("id")
        where = f"findings[{i}] ({fid if isinstance(fid, str) else '?'})"
        if isinstance(fid, str) and fid:
            if fid in seen:
                errs.append(f"{where}: duplicate id")
            seen.add(fid)
        # Two findings with one fingerprint cannot be told apart on a re-audit
        # (findings-lifecycle.md, "Stable IDs"): the symbol is too coarse.
        fp = f.get("fingerprint")
        if _is_str(fp) and fp:
            if fp in seen_fp:
                errs.append(f"{where}: duplicate fingerprint {fp!r} (also on {seen_fp[fp]}); "
                            "make the symbol more specific or merge the two findings")
            else:
                seen_fp[fp] = fid if isinstance(fid, str) else f"findings[{i}]"
        for k in ("due", "next_review", "first_seen", "last_seen"):
            if _is_str(f.get(k)) and not is_date(f[k]):
                errs.append(f"{where}: {k} {f[k]!r} is not a date (YYYY-MM-DD)")
        ra = f.get("risk_acceptance")
        if isinstance(ra, dict):
            for k in ("approved_on", "expires"):
                if _is_str(ra.get(k)) and ra[k] and not is_date(ra[k]):
                    errs.append(f"{where}: risk_acceptance.{k} {ra[k]!r} is not a date (YYYY-MM-DD)")
            # Acceptance length policy (findings-lifecycle.md): <= 12 months, <= 90 days for critical/high.
            start, end = parse_date(ra.get("approved_on")), parse_date(ra.get("expires"))
            if start and end and f.get("status") == "accepted_risk":
                limit = 92 if f.get("severity") in ("critical", "high") else 366
                if (end - start).days > limit:
                    errs.append(f"{where}: risk acceptance runs {(end - start).days} days; the limit for "
                                f"{f.get('severity')} findings is {limit} days (findings-lifecycle.md)")
                elif end < start:
                    errs.append(f"{where}: risk_acceptance.expires is before approved_on")
        hist = f.get("history")
        if isinstance(hist, list):
            for j, hrow in enumerate(hist):
                if isinstance(hrow, dict) and _is_str(hrow.get("date")) \
                        and not (is_date(hrow["date"]) or is_datetime(hrow["date"])):
                    errs.append(f"{where}: history[{j}].date {hrow['date']!r} is not a date")
    return errs


_SCHEMA_VALIDATOR: object = None


def _jsonschema_validator():
    """Return a jsonschema validator, or None if the package/schema is unavailable."""
    global _SCHEMA_VALIDATOR
    if _SCHEMA_VALIDATOR is None:
        _SCHEMA_VALIDATOR = False
        try:
            import jsonschema  # type: ignore
            schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
            cls = jsonschema.validators.validator_for(schema)
            cls.check_schema(schema)
            _SCHEMA_VALIDATOR = cls(schema)
        except Exception:  # ImportError, missing schema, old jsonschema...
            _SCHEMA_VALIDATOR = False
    return _SCHEMA_VALIDATOR or None


def validate(doc: object, src: Path | None = None, use_jsonschema: bool = True) -> list[str]:
    """Return a list of human-readable validation errors (empty = valid)."""
    validator = _jsonschema_validator() if use_jsonschema else None
    if validator is not None:
        errs = []
        for e in sorted(validator.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path))):
            if e.validator == "pattern":
                continue  # date patterns: reported (more readably) by format_and_semantic_checks
            path = "/".join(str(p) for p in e.absolute_path) or "(root)"
            errs.append(f"{path}: {e.message}")
    else:
        errs = builtin_structural(doc)
    return errs + format_and_semantic_checks(doc)


def validator_name(use_jsonschema: bool = True) -> str:
    return "jsonschema" if (use_jsonschema and _jsonschema_validator() is not None) else "built-in"


# ---------------------------------------------------------------- aggregation
def normalize_repo(repo: object) -> str | None:
    """git@host:org/x.git, https://host/org/x(.git)/, ssh://git@host/org/x -> host/org/x"""
    if not isinstance(repo, str) or not repo.strip():
        return None
    r = repo.strip()
    r = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", r)   # scheme
    r = re.sub(r"^[^@/]+@", "", r)                      # user@
    m = re.match(r"^([^/:]+):(?!\d+/)(.*)$", r)          # scp-like host:path (not host:port/)
    if m:
        r = m.group(1) + "/" + m.group(2)
    r = re.sub(r"^([^/:]+):\d+/", r"\1/", r)            # drop :port
    r = r.rstrip("/")
    r = re.sub(r"\.git$", "", r)
    return r.lower() or None


def app_key(app: dict, src: Path | str) -> str:
    """Identity of an application: its repo if given, else the input file path."""
    repo = normalize_repo(app.get("repo"))
    if repo:
        return "repo:" + repo
    return "file:" + Path(src).as_posix()


def annotate(f: dict, today: dt.date) -> None:
    """Add dashboard-only fields: overdue flag and the date that drives it."""
    st = f.get("status")
    deadline = None
    if st == "accepted_risk":
        ra = f.get("risk_acceptance")
        deadline = parse_date(ra.get("expires") if isinstance(ra, dict) else None)
    elif st == "deferred":
        deadline = parse_date(f.get("due"))
    elif st == "no_fix_available":
        deadline = parse_date(f.get("next_review"))
    elif st == "fix_pending":
        deadline = parse_date(f.get("due"))
    f["_deadline"] = deadline.isoformat() if deadline else None
    f["_overdue"] = bool(deadline and deadline < today)


def summarize(findings: list[dict]) -> dict:
    by_status = {s: 0 for s in STATUSES}
    open_by_sev = {s: 0 for s in SEVERITIES}
    for f in findings:
        by_status[f["status"]] += 1
        if f["status"] in UNRESOLVED:
            open_by_sev[f["severity"]] += 1
    return {
        "total": len(findings),
        "by_status": by_status,
        "unresolved_by_severity": open_by_sev,
        "overdue": sum(1 for f in findings if f.get("_overdue")),
        "regressed": sum(1 for f in findings if f.get("regressed") is True),
    }


def prepare_app(doc: dict, src: Path, errs: list[str], today: dt.date) -> dict:
    """Normalise a findings document (which may have failed validation) into
    the shape the dashboard expects. Never raises on odd input."""
    app = doc.get("app") if isinstance(doc.get("app"), dict) else {}
    app = dict(app)
    name = app.get("name")
    app["name"] = name.strip() if isinstance(name, str) and name.strip() else src.stem
    if not isinstance(app.get("scanned_at"), str):
        app.pop("scanned_at", None)
    raw = doc.get("findings") if isinstance(doc.get("findings"), list) else []
    findings = [f for f in raw if isinstance(f, dict)
                and f.get("status") in STATUSES and f.get("severity") in SEVERITIES]
    for f in findings:
        annotate(f, today)
    out = dict(doc)
    out["app"] = app
    out["findings"] = findings
    out["app_key"] = app_key(app, src)
    out["summary"] = summarize(findings)
    out["_validation_errors"] = errs
    out["_source"] = src.name
    return out


def newer(a: dict, b: dict) -> bool:
    """True if app doc a was scanned at or after b (UTC instants)."""
    epoch = dt.datetime.min.replace(tzinfo=dt.timezone.utc)
    ta = parse_datetime(a["app"].get("scanned_at")) or epoch
    tb = parse_datetime(b["app"].get("scanned_at")) or epoch
    return ta >= tb


def load_history(out: Path) -> list[dict]:
    if not out.is_file():
        return []
    try:
        prev = json.loads(out.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"warning: could not read previous history from {out}: {e}", file=sys.stderr)
        return []
    hist = prev.get("history") if isinstance(prev, dict) else None
    if not isinstance(hist, list):
        return []
    return [h for h in hist if isinstance(h, dict) and is_date(h.get("date"))
            and isinstance(h.get("app"), str)]


def update_history(history: list[dict], apps: dict[str, dict], today: dt.date,
                   keep_days: int) -> list[dict]:
    day = today.isoformat()

    def hkey(h: dict) -> str:
        return h.get("app_key") or ("name:" + h["app"])

    # Old rows written before app_key existed are matched by name.
    current_keys = set(apps)
    current_names = {d["app"]["name"] for d in apps.values()}
    history = [h for h in history
               if not (h["date"] == day and (hkey(h) in current_keys
                                             or ("app_key" not in h and h["app"] in current_names)))]
    for key, doc in apps.items():
        s = doc["summary"]
        history.append({
            "date": day, "app": doc["app"]["name"], "app_key": key,
            "unresolved": sum(s["unresolved_by_severity"].values()),
            "unresolved_critical_high": s["unresolved_by_severity"]["critical"]
            + s["unresolved_by_severity"]["high"],
            "fixed": s["by_status"]["fixed"],
        })
    if keep_days > 0:
        cutoff = (today - dt.timedelta(days=keep_days)).isoformat()
        history = [h for h in history if h["date"] >= cutoff]
    history.sort(key=lambda h: (h["date"], h["app"], hkey(h)))
    return history


def build_portfolio(files: list[Path], today: dt.date, prev_history: list[dict], *,
                    max_bytes: int, keep_days: int, max_audit_age_days: int,
                    use_jsonschema: bool = True, log=print) -> tuple[dict, int]:
    """Return (portfolio, number_of_problem_files)."""
    apps: dict[str, dict] = {}
    problems = 0
    for src in files:
        try:
            doc = load_json(src, max_bytes)
        except (OSError, ValueError, UnicodeDecodeError, RecursionError) as e:
            log(f"skip {src}: {e}", file=sys.stderr)
            problems += 1
            continue
        if isinstance(doc, dict) and "findings" not in doc and isinstance(doc.get("apps"), list):
            continue  # a portfolio.json, not a findings file
        errs = validate(doc, src, use_jsonschema)
        if errs:
            problems += 1
            log(f"{src}: {len(errs)} validation issue(s)", file=sys.stderr)
            for e in errs[:MAX_ERRORS_SHOWN]:
                log(f"  - {e}", file=sys.stderr)
            if len(errs) > MAX_ERRORS_SHOWN:
                log(f"  ... and {len(errs) - MAX_ERRORS_SHOWN} more", file=sys.stderr)
        if not isinstance(doc, dict):
            continue
        entry = prepare_app(doc, src, errs, today)
        key = entry["app_key"]
        prev = apps.get(key)
        if prev is not None:
            keep, drop = (entry, prev) if newer(entry, prev) else (prev, entry)
            log(f"note: {key} appears more than once; using {keep['_source']} "
                f"(scanned {keep['app'].get('scanned_at', '?')}), ignoring {drop['_source']}",
                file=sys.stderr)
            apps[key] = keep
        else:
            apps[key] = entry

    names: dict[str, list[str]] = {}
    for key, d in apps.items():
        names.setdefault(d["app"]["name"], []).append(key)
    for name, keys in sorted(names.items()):
        if len(keys) > 1:
            log(f"warning: {len(keys)} applications share the name {name!r} ({', '.join(sorted(keys))}); "
                "they are kept apart and shown as \"name (repo)\" on the dashboard", file=sys.stderr)

    portfolio = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "policy": {"max_audit_age_days": max_audit_age_days, "history_days": keep_days},
        "apps": sorted(apps.values(), key=lambda d: (d["app"]["name"].lower(), d["app_key"])),
        "history": update_history(prev_history, apps, today, keep_days),
    }
    return portfolio, problems


def write_atomic(out: Path, text: str) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(f".{out.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, out)
    finally:
        if tmp.exists():
            tmp.unlink()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("-o", "--out", default="dashboard/data/portfolio.json")
    ap.add_argument("--strict", action="store_true", help="exit 1 if any file fails validation")
    ap.add_argument("--validate-only", action="store_true",
                    help="only validate the inputs (no output written); exit 1 on any issue. For CI.")
    ap.add_argument("--no-jsonschema", action="store_true",
                    help="use the built-in validator even if the jsonschema package is installed")
    ap.add_argument("--max-audit-age-days", type=int, default=2,
                    help="audits older than this are flagged as stale on the dashboard (default 2 = daily runs expected)")
    ap.add_argument("--history-days", type=int, default=DEFAULT_HISTORY_DAYS,
                    help=f"keep this many days of trend history (default {DEFAULT_HISTORY_DAYS}; 0 = keep all)")
    ap.add_argument("--max-file-mb", type=float, default=DEFAULT_MAX_FILE_MB,
                    help=f"skip input files larger than this (default {DEFAULT_MAX_FILE_MB})")
    ap.add_argument("--today", help="override today's date (YYYY-MM-DD, UTC) for reproducible runs")
    ap.add_argument("--allow-empty", action="store_true",
                    help="write a portfolio even if no findings files were found")
    args = ap.parse_args(argv)

    if args.max_audit_age_days < 0 or args.history_days < 0 or args.max_file_mb <= 0:
        ap.error("--max-audit-age-days/--history-days must be >= 0 and --max-file-mb > 0")
    if args.today is not None and not is_date(args.today):
        ap.error("--today must be YYYY-MM-DD")
    today = dt.date.fromisoformat(args.today) if args.today else utc_today()
    use_js = not args.no_jsonschema
    max_bytes = int(args.max_file_mb * 1024 * 1024)
    out = Path(args.out)

    files = find_inputs(args.paths, exclude=None if args.validate_only else out)
    if not files:
        print("error: no findings files found in the given paths", file=sys.stderr)
        if not (args.allow_empty and not args.validate_only):
            return 2

    if args.validate_only:
        problems = checked = 0
        for src in files:
            try:
                doc = load_json(src, max_bytes)
            except (OSError, ValueError, UnicodeDecodeError, RecursionError) as e:
                print(f"FAIL {src}: {e}", file=sys.stderr)
                problems += 1
                checked += 1
                continue
            if isinstance(doc, dict) and "findings" not in doc and isinstance(doc.get("apps"), list):
                print(f"skip {src}: portfolio file, not a findings file")
                continue
            checked += 1
            errs = validate(doc, src, use_js)
            if errs:
                problems += 1
                print(f"FAIL {src}: {len(errs)} issue(s)", file=sys.stderr)
                for e in errs[:MAX_ERRORS_SHOWN]:
                    print(f"  - {e}", file=sys.stderr)
                if len(errs) > MAX_ERRORS_SHOWN:
                    print(f"  ... and {len(errs) - MAX_ERRORS_SHOWN} more", file=sys.stderr)
            else:
                print(f"ok   {src}")
        print(f"{checked - problems}/{checked} file(s) valid ({validator_name(use_js)} validator)")
        if not checked:
            print("error: no findings files to validate", file=sys.stderr)
            return 2
        return 1 if problems else 0

    portfolio, problems = build_portfolio(
        files, today, load_history(out), max_bytes=max_bytes, keep_days=args.history_days,
        max_audit_age_days=args.max_audit_age_days, use_jsonschema=use_js)
    if not portfolio["apps"] and not args.allow_empty:
        print(f"error: no applications found; not overwriting {out} (use --allow-empty to force)",
              file=sys.stderr)
        return 2
    try:
        write_atomic(out, json.dumps(portfolio, indent=2))
    except OSError as e:
        print(f"error: cannot write {out}: {e}", file=sys.stderr)
        return 2
    n_apps = len(portfolio["apps"])
    n_find = sum(len(a["findings"]) for a in portfolio["apps"])
    print(f"wrote {out} ({n_apps} app(s), {n_find} finding(s), {problems} file(s) with issues, "
          f"{validator_name(use_js)} validator)")
    return 1 if (args.strict and problems) else 0


if __name__ == "__main__":
    sys.exit(main())
