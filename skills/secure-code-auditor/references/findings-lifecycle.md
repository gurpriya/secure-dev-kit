# Findings lifecycle: fixed, not fixed, and can't be fixed

**Load when:** writing or updating `security-audit/findings.json`, re-auditing an app that has earlier findings, or when a finding can't be fixed in code right now.

Not every finding ends in a code fix. Auditors don't expect zero findings. They expect every finding to have **a status, an owner, a reason and a date**. An undocumented open Critical fails an audit; a documented, approved, time-boxed risk acceptance with compensating controls usually passes.

## Statuses (use exactly these values)

| Status | Meaning | Required fields |
|---|---|---|
| `open` | Confirmed, not yet addressed. | `severity`, `first_seen` (required for every status except `fixed` and `false_positive`) |
| `fix_pending` | A fix is written but not yet proven or not yet complete: the test has not been run or ran only on a stand-in ("Which run counts as proof" below), the change is not in the tree that ships (CI runs: not on the audit branch), a human action that closes the exposure (rotate the key, lock the bucket) is still outstanding, or part of the root cause still needs design or code work. Counts as unresolved. | `fix` (`fix.summary`: what changed; `fix.test`: which test), `status_reason` (exactly what it is waiting for), `first_seen`; optional `due` |
| `fixed` | Code/config changed **and** the regression test passed (locally or in CI) **and** every human action needed to close the exposure is confirmed done. | `fix.commit` (a SHA, or `"uncommitted"` plus `fix.files`), `fix.test` (or `fix.verification` when no test is possible) |
| `mitigated` | Root cause still present, but a compensating control blocks exploitation (WAF rule, feature flag off, network isolation, input gate upstream). | `status_reason`, `compensating_controls` |
| `accepted_risk` | Business owner knowingly accepts the risk for a limited time. | `risk_acceptance.owner`, `.approved_by`, `.approved_on`, `.expires` (≤ 12 months; ≤ 90 days for Critical/High; the validator rejects longer), `.justification` |
| `no_fix_available` | No upstream patch or no feasible fix exists yet (vulnerable dependency without release, vendor/legacy system, hardware/protocol limit). Always paired with a mitigation plan. | `status_reason`, `compensating_controls`, `next_review` |
| `deferred` | Will be fixed, scheduled later. | `due` (and a `ticket` link, strongly recommended) |
| `false_positive` | Investigated, not exploitable. | `status_reason` with the proof (e.g. "input is a server-generated UUID, never user-controlled; see file:line") |

**A finding whose `accepted_risk`, `deferred` or `no_fix_available` date has passed counts as `open` again for reporting.** The dashboard flags it as expired.

## What to do when something can't be fixed

Work down this list and record what you did:

1. **Is it really unfixable?** Most "can't fix" cases are "can't fix the easy way." Look for: a patched fork or backport; a different library; disabling the vulnerable feature/endpoint; removing the dependency; a framework setting that neutralises the sink.
2. **Vulnerable dependency with no fixed version.**
   - Check reachability: is the vulnerable function actually called? (`govulncheck`, `osv-scanner --call-analysis`, manual trace). If not reachable, record it as `low` and `mitigated` with the evidence (`false_positive` only when the vulnerable part is not installed or not shipped), and consider a VEX statement (`not_affected` + justification such as `vulnerable_code_not_in_execute_path`).
   - If reachable: wrap or validate input before it reaches the library, pin and monitor, watch the advisory, set `next_review` to 30 days.
3. **Design-level issue (e.g. IDs are sequential, no tenant column, legacy auth protocol).** Add a compensating control now (authorization check at the gateway, rate limits, monitoring/alerting on enumeration patterns) and open a `deferred` ticket for the redesign. This route is for a finding where no code change closed any part of the root cause yet. When this run fixed part of it and the remainder is the design change, use `fix_pending` instead ("Partly fixed finding" below); one finding never gets both.
4. **Third-party / vendor / platform issue you don't control.** Record the vendor ticket, restrict exposure (network allowlist, least privilege credentials), add detection, mark `no_fix_available`.
5. **Fix would break a customer contract or needs a migration.** Ship the safe default for new clients behind a flag, set a deprecation date, mark `deferred` with `due`.
6. **Needs a human outside code** (rotate a leaked key, change a cloud org policy, enable branch protection, buy a WAF). If nothing has been changed yet, keep it `open`; once the code/config part is written, use `fix_pending`. Either way set `action_owner: "user"`, give exact steps, and never mark it `fixed` until the user confirms.

**What blocks `fixed`, and what doesn't.**

Blocking:
- The regression test has not passed, or has passed only in a way that does not count as proof (next paragraph).
- The change is not in the working tree the developer will ship from. Interactive runs: an uncommitted or unmerged change whose test passed counts as `fixed`, with `fix.commit: "uncommitted"` and `fix.files` listing every changed file. CI runs: the change must be on the audit branch.
- A human action that *closes the exposure* is outstanding: a credential whose disclosure is certain is not yet rotated, a public bucket is not yet locked, a CI or cloud setting is not yet changed, the fixed version of an app or program on other people's devices is not yet released, an object removed from a manifest is not yet deleted from the cluster.

Not blocking (track these in `FIX_PLAN.md` as follow-ups): "was it exploited?" log checks, breach-notification assessments, purging git history after rotation, clean-up of old data, the live check that goes with a passed static policy test, hardening beyond the finding.

**Which run counts as proof.** A test proves a fix when the line that was vulnerable has run, on what it runs on in production. The status follows that line. These are `fix_pending`, however green the tests are:
- **Stand-ins**: the test passed only against a hand-written replacement for a library or server, and the control depends on how the real one behaves (a fake gRPC library under an interceptor, an in-memory table in place of the database whose locking does the work). A stub that only supplies input or records calls (a scripted fake model, a fake payment provider) is not a stand-in in this sense: your own code makes the decision, and that code ran.
- **Never compiled or run on its platform**: Swift, Kotlin, or any source whose toolchain or device is missing here. A source-level or parse-only check counts as a check, not as proof.
- **Matched as text**: the checking function ran in a test, but the component or route that calls it was only searched for with a pattern. The function may be proven; the finding is not.

Say in `status_reason` which run is missing, and write it as a closing action in `FIX_PLAN.md` ("run these tests with the real library in CI", "run this check on a device"). Only `verify` moves such a finding to `fixed`, and only when the run on the real runtime is **recorded** in `fix.verification`: **what** ran (the command or the device steps), **where** (CI job, device and system version), the **date** and the **result**. A bare tick is not enough here. Configuration, CI and infrastructure files keep their own rule (static policy test, below).

**When rotation is a closing action.** Only when disclosure is certain: the value is in the repo, an image or a log, or a route returned it to callers who needed no credential (an unauthenticated debug or config route). A route that returned it to any logged-in user or any API key of a multi-tenant or open-sign-up service counts the same: closing, because anyone could get such an account. A route that needed a specific role inside one trusted team (operators of the platform itself) made the value *reachable*, not disclosed: follow-up after the log check. When a secret was merely *reachable* through a vulnerability that is now fixed (path traversal, SQL injection, code execution that needed a crafted request), nobody can tell from the code whether it was read. Rotation is then a follow-up: the developer decides after the "Was it exploited?" log checks. Record that follow-up in `FIX_PLAN.md` section 1 with Type `follow-up`; the finding can be `fixed`.

**Closing or follow-up when the code now fails closed.** An action is closing only if the weakness stays exploitable until it is done: a leaked credential still works, a setting outside the repo is still open. If the fixed code refuses to run the risky path until the action is done (the MCP server rejects every call until a token is set; a third-party server is refused until its URL is https; the app will not start without a secret), the weakness is gone and the action only restores a feature: it is a follow-up and the finding can be `fixed`. Say in `FIX_PLAN.md` which feature is off until then.

**One action, several findings.** When one human action closes several findings (the same key is committed in a config file, baked into an image and pasted into a prompt), write one action row that lists every finding ID. Each of those findings stays `fix_pending` until the row is ticked; `verify` then moves them together.

**Pins that need the network.** Never invent a commit SHA or digest. Pinning is all the finding needs and it cannot be looked up: the finding stays `open` with an expected-failure test naming the finding. Another part of the same finding was fixed: `fix_pending`, with the lookup as a closing action (methodology file, safe-fix protocol 13).

**Config, CI and IaC findings proven by a static policy test.** If the test passed and the playbook has no `[You]` step that changes a setting or rotates something, the finding is `fixed`; the live check (a fork-PR run, `docker run ... id`, a scanner) goes to `FIX_PLAN.md` as a follow-up. If the playbook has such a `[You]` step, the finding is `fix_pending` until that step is ticked.

**How an action gets ticked.** The developer ticks the row in `FIX_PLAN.md` (`[x]`) or says so in chat. A tick is enough (except for a run on the real runtime, which needs the four facts in "Which run counts as proof"): `verify` mode and the nightly run then move `fix_pending` to `fixed` once the test passes, and copy the row's "How to confirm" text plus "ticked by developer on <date>" into `fix.verification`. If the developer pasted non-secret output of the check, add it there too. If the fix is gone, the finding goes back to `open`. A `fix_pending` finding with no action row (it waits on remaining design or code work, see "Partly fixed finding") is not moved by `verify`: its `status_reason` keeps saying what it waits on.

**Never** mark something `accepted_risk` yourself. Claude can draft the justification and compensating controls; a named human approves it. Leave `approved_by` empty and `status` as `open` until they do, and tell them.

## Stable IDs across re-audits

When `security-audit/findings.json` already exists, **update it rather than replacing it**:
- Each finding has a stable `id` (e.g. `SCA-2026-014`) and a `fingerprint`: the first 16 hex characters of `sha256("<CWE>|<path>|<symbol>")`, three parts joined by `|`, UTF-8, no spaces around the bars. Line numbers move; never put them in.
  - **CWE**: the first entry of the finding's `cwe` array (put the root-cause CWE first), written `CWE-639`. A scanner-only finding with no CWE uses the rule id.
  - **path**: `locations[0].file`, repo-relative with forward slashes and no leading `./`. Make `locations[0]` the sink, or for a missing control the handler that lacks it.
  - **symbol**: the smallest named thing that contains the weakness. `module` is the file name without folder and extension. Pick the first row that fits:

    | The weakness is in… | symbol | Example |
    |---|---|---|
    | a named function | `module.function` | `invoices.show` |
    | a method of a class | `Class.method` | `Auth.revokeKey` |
    | an anonymous route handler (arrow function or closure registered on a router) | `module.METHOD path`, the path pattern exactly as the router has it | `api.GET /api/v1/runs/:id` |
    | a GraphQL field or resolver | `Type.field` | `Query.node`, `Mutation.updateUser` |
    | a gRPC method, a message handler, a queue consumer | `Service/Method`, or `module.on <event or queue name>` | `Billing/Refund`, `socket.on message` |
    | a model-callable tool defined inline in a registry | `module.tool <tool name>` | `builtin.tool audit_annotate` |
    | a missing control | the handler that lacks it, named by the rows above | |
    | a config, compose, Helm or workflow file | the key path | `on.pull_request_target`, `services.web.environment.DEBUG`, `jobs.build.permissions` |
    | a Dockerfile | the instruction and its first token, without tag or value | `ENV APP_SECRET_KEY`, `FROM node`, `USER` |
    | a dependency | the package name without version | `lodash` |

    Never use a wrapper that holds many handlers (`api.buildHandler`, `routes.register`) as the symbol: every finding in that file would get the same fingerprint.
  - **Two findings never share a fingerprint.** If two would (same CWE, file and symbol, for two different weaknesses in one handler), add a short suffix to the symbol of the later one that names what differs: `api.GET /api/v1/runs/:id#bulk`, `Auth.login#lockout`. If they are the same weakness, they are one finding with two locations. The validator rejects duplicate fingerprints.
  - Examples: `CWE-639|app/handlers/invoices.py|invoices.show` → `02d5ac2a5043629a`; `CWE-829|.github/workflows/ci.yml|on.pull_request_target` → `17c6d57262369522`; `CWE-798|Dockerfile|ENV APP_SECRET_KEY` → `1ceeb8dbf92f7a7d`; `CWE-639|src/http/api.js|api.GET /api/v1/runs/:id` → `2d1de20ae32c7ea2`; `CWE-639|src/http/graphql.js|Query.node` → `f16efe624b54d702`.
  - Compute it, don't invent it: `printf '%s' 'CWE-639|app/handlers/invoices.py|invoices.show' | shasum -a 256 | cut -c1-16` (or `sha256sum`).
  - An existing file whose fingerprints were made another way: keep them. Match old findings on CWE + file + symbol by eye, and use this recipe for new findings only.
- Same fingerprint found again → keep the `id`, `first_seen`, and any human-entered fields; update `last_seen` and locations.
- A previously `fixed` finding found again → status `open`, set `regressed: true`.
- A previously `open` finding no longer found → don't silently mark it `fixed`; confirm the code path is gone or patched, then set `fixed` with the commit that changed it.
- Append a line to `history` for every status change: `{ "date", "from", "to", "by", "note" }`. A fix attempt always changes status (`open` → `fix_pending` or `fixed`), so it always gets an entry. Dates are UTC (`YYYY-MM-DD`).
- A change that is not a status change but that a reader should be able to trace (confidence `likely` → `confirmed` after a test reproduced it, a severity change, a re-scoped finding) gets a note-only entry: `{ "date", "by", "note" }` with no `from`/`to`.
- **Partly fixed finding** (most of the root cause closed, a remainder needs information or another team): keep one ID, status `fix_pending`, and say in `status_reason` exactly what remains and its review date. Nothing fixed at all (for example only a pin that cannot be looked up offline) is not "partly fixed": it stays `open` with an expected-failure test naming the finding. Split the remainder into a new finding only when it has a different owner or a different root cause; link the two in `history` notes.
- **The remainder is design or code work, with no human action to tick** (the command tool lost its shell and its secrets, but agent-written code still runs as the service user until an isolation boundary exists): still `fix_pending`, not `deferred`. Set `due`, add a row in `FIX_PLAN.md` section 3 (what remains, options, stop-gap, review date) and say in `status_reason` what it waits on. `verify` and nightly runs leave it `fix_pending` even when its test passes; only a later `fix` run that closes the remainder moves it to `fixed`.
- A `verify` or nightly run that changes no status adds no `history` entry; it only updates `app.scanned_at` and adds a line to the report's `## Run log`.
- After a fix, keep `locations` pointing at where the weakness was (so the finding can be re-found if it regresses) and name the new control in `fix.summary` and the test in `fix.test`. Also record `fix.check`: one command or test id that shows the weakness is gone, so `verify` and nightly runs repeat the same check instead of inventing one. Leave `fix.check` out while a finding is `open`: an expected-failure test makes the runner exit 0, which would look like a passed check. Format of `fix.check`:
  - It is a **command that can be run verbatim from the repo root and exits 0 when the weakness is gone**. No prose, no "(must print nothing)" note, no expected output to compare by eye.
  - **Prefer the regression test**, written as the full command for that one test: `python3 -m unittest tests.test_security.BillingTools.test_foreign_credit_refused`, `pytest tests/test_invoices.py::test_other_tenant_404`, `npx jest -t "other tenant gets 404"`, `go test ./billing -run TestForeignCredit`, `node --test --test-name-pattern='SCA-2026-015' test/security/agent.test.js`.
  - **Node built-in test runner** (`node:test`): name the test **file**, never a folder (`node --test test/security/` fails on current Node versions); filter by test name with `--test-name-pattern`, and put the finding ID in the test's name so the filter survives a rename of the rest; keep helper modules outside any folder named `test` (for example `test-helpers/`), because a bare `node --test` runs every `.js` file under `test/` as a test file.
  - **A check that runs zero tests has not passed**, whatever its exit code. Several runners exit 0 when a name filter matches nothing: `node --test --test-name-pattern` (its summary even counts the file as one passed test, so look for the test's own name in the output), `npx jest -t` (the tests show as skipped), `go test -run` (prints "no tests to run") and `python3 -m unittest` before Python 3.12 ("Ran 0 tests"). When you record `fix.check`, run it once and confirm that the output names the regression test as run and passed; `verify` and nightly runs do the same, and treat "nothing ran" as a failed check: find the test's new name, correct `fix.check`, and run it again before deciding anything.
  - **A failing test must end, not hang.** Release servers, sockets and timers in a hook (`t.after(...)` or `afterEach` in Node, `addCleanup` in Python, `t.Cleanup` in Go), never in the last line of the test body: a failed assertion skips that line and the runner waits for the open server for ever. This shows up when you run the new test on the old code. Give the run an outer time limit too. In Node `--test-timeout` did not end such a run (the test itself was over); `--test-force-exit` did (tried on Node 24).
  - A grep is allowed only in the negated form `! rg -q 'pattern' path` (exit 0 when nothing matches), and only when the pattern cannot match a comment, a docstring or the explanation you wrote next to the fix. Never use a grep when the check needs expected output or when the pattern would contain part of a secret; use the test.

## The findings.json format

The schema is `schemas/findings.schema.json` inside this skill's folder (the kit repo has the same file at its top level). Minimal example:

```json
{
  "schema_version": "1.0",
  "app": {
    "name": "billing-api",
    "repo": "git@github.com:acme/billing-api.git",
    "team": "Payments",
    "commit": "9f1c2ab",
    "branch": "main",
    "scanned_at": "2026-12-07T14:03:00Z",
    "scope": "full repository",
    "auditor": "secure-code-auditor 1.0",
    "tools": ["semgrep 1.9x", "osv-scanner 2.x", "gitleaks 8.x"],
    "compliance_targets": ["PCI DSS 4.0.1", "SOC 2"]
  },
  "findings": [
    {
      "id": "SCA-2026-001",
      "fingerprint": "a3f9c2d17be04e55",
      "title": "Any user can read any invoice (missing ownership check)",
      "severity": "high",
      "confidence": "confirmed",
      "category": "A01:2025 Broken Access Control",
      "cwe": ["CWE-639"],
      "asvs": ["v5.0.0-8.2.2"],
      "compliance": ["PCI DSS 6.2.4", "SOC 2 CC6.1"],
      "locations": [{ "file": "src/routes/invoices.ts", "line": 42 }],
      "status": "fixed",
      "status_reason": "",
      "fix": { "commit": "b71e0d4", "pr": "https://github.com/acme/billing-api/pull/311", "summary": "Invoice lookup is now scoped to the caller's account; another user's invoice id returns 404.", "test": "tests/invoices.authz.test.ts::user_cannot_read_other_users_invoice", "files": ["src/routes/invoices.ts", "tests/invoices.authz.test.ts"], "check": "tests/invoices.authz.test.ts::user_cannot_read_other_users_invoice" },
      "first_seen": "2026-11-02",
      "last_seen": "2026-12-07",
      "history": [
        { "date": "2026-11-02", "from": null, "to": "open", "by": "secure-code-auditor", "note": "found" },
        { "date": "2026-11-03", "by": "secure-code-auditor", "note": "confidence likely -> confirmed: the new test reproduces it" },
        { "date": "2026-11-04", "from": "open", "to": "fixed", "by": "dev@acme", "note": "PR #311" }
      ]
    },
    {
      "id": "SCA-2026-007",
      "fingerprint": "0c8de1f4a2b9774e",
      "title": "xml parser dependency vulnerable to entity expansion, no patched release",
      "severity": "high",
      "confidence": "likely",
      "category": "A03:2025 Software Supply Chain Failures",
      "cwe": ["CWE-776"],
      "locations": [{ "file": "package-lock.json", "line": 1 }],
      "status": "no_fix_available",
      "status_reason": "Upstream advisory has no fixed version yet.",
      "compensating_controls": ["Request body size capped at 256 KB at the gateway", "DTD processing disabled in parser options"],
      "next_review": "2027-01-06",
      "first_seen": "2026-12-07",
      "last_seen": "2026-12-07"
    }
  ]
}
```

Fields of `fix` and the owner field:

| Field | What goes in it | When |
|---|---|---|
| `fix.summary` | One or two sentences in plain words: what changed (the new control and where it sits). Not the test, not how it was proven | Always once a fix is written; a `fix_pending` finding needs it most |
| `fix.commit` | Commit SHA of the fix, or `"uncommitted"` | Always once a fix is written. `"uncommitted"` when there is no git repo or the change is still in the working tree |
| `fix.files` | Array of every file the fix changed or added, tests included. A file that several fixes share (schema, test helper) is listed under each of them. Without git, get the list from the copy made before the first edit: `diff -rq ../<project>-prefix .` (leave out dependency and build folders with `--exclude`), run after **each** finding and compared with the list of the one before | **Required when `fix.commit` is `"uncommitted"`**; useful otherwise |
| `fix.test` | Id of the regression test (`file::name`) | Whenever a test exists |
| `fix.verification` | How it was proven when no test is possible, what a human action's tick confirmed, or "test written, not executed; run in CI" | No test, unrun test, or ticked human action |
| `fix.check` | One command, runnable verbatim, that exits 0 when the weakness is gone: the command for the regression test, or `! rg -q '…' <path>` (format rules above) | Optional; record it at fix time for `verify` and nightly |
| `fix.pr` | Pull request URL | When there is one |
| `action_owner` | `"user"` when a person must act outside code (rotate, change a setting, approve); leave it out when the next step is code | Any status that waits on a person |
| `remediation` | The recommended fix in one or two sentences: what to change and where ("look the invoice up by id **and** tenant in `invoices.get`"). It says what *should* be done; `fix.summary` says what *was* done | Write it for every finding; `check_report.py` lists findings without it |
| `planned_test` | One line: the test that will prove the fix ("viewer of project A requests a run of project B → 404"), same as the Proof column of `FIX_PLAN.md` | Optional; write it for every `open` finding so `fix`, `verify` and nightly runs find it without the plan file. Once the test exists, `fix.test` takes over |
| `group` | Short name of the root-cause group the report writes up once (`tools-without-tenant-check`) | Optional; the same value on every member of the group |

Severity values: `critical`, `high`, `medium`, `low`, `info`. Confidence values: `confirmed`, `likely`, `possible` (definitions and the report-side template are in audit-methodology-and-reporting.md).

Rules for the file:
- `app.commit` is the audited commit SHA. A folder that is not a git repository: write `"uncommitted"` from the first write on (not only at fix time), and leave `app.branch` out. `verify` and nightly runs on such a folder cannot compare commits: a `fixed` finding with `fix.commit: "uncommitted"` is still fixed when every file in `fix.files` exists and `fix.check` (or the test) passes, and regressed when it does not.
- `asvs` has two forms only: `v5.0.0-x.y.z` (a requirement, standards-map.md §5.1) or, when none fits, `v5.0.0 Vn` (the chapter).
- `cwe`, `asvs`, `compliance`, `locations` and `compensating_controls` are arrays even with one entry. `compliance` is `[]` (or left out) when no compliance target was named. Dates are `YYYY-MM-DD`; `app.scanned_at` is a UTC date-time. Get it from the clock, don't estimate it: `date -u +%FT%TZ` (and `date -u +%F` for dates).
- Never delete a finding from the file. Status changes only, each with a `history` entry.
- **No secret values anywhere in it** (titles, `status_reason`, notes). The file is pushed to a branch and aggregated into the dashboard. Use type + file:line + a masked value by the SKILL.md rule: at most 4 leading and 4 trailing characters, never more than a quarter of the value in total (both ends together), a vendor prefix such as `ghp_` or `sk_live_` counts towards the leading 4, and values under 16 characters get type and length only. The same goes for `fix.check` and `fix.test`: no secret or part of one in a pattern.
- It must stay valid JSON even when the run is cut short: write it early, update it as you go. Where you may run commands, validate it after every write with the kit's validator, run from this skill's folder: `python3 scripts/aggregate_findings.py --validate-only <repo>/security-audit/findings.json`. It checks the schema and the status-dependent fields (for example a `fix_pending` without `fix`), needs only the standard library, and writes nothing. The nightly workflow fails the run if the file isn't valid.

## What to tell the user at the end of a run

Give counts by status, then list separately:
- what you fixed (with commit/test),
- what needs their action (rotations, approvals, cloud/org settings), each with where, exact steps and how to confirm; the same list is section 1 of `security-audit/FIX_PLAN.md`,
- what can't be fixed now and the compensating control you put in place or recommend,
- any expired acceptances or regressions.
