# Secure Dev Kit

A Claude Code skill that audits an application like a senior security engineer and fixes what it finds, plus a dashboard that shows, across every application, what was fixed and what wasn't.

- **`secure-code-auditor` skill**: reviews frontend, backend, middleware, APIs, login/session/JWT/OAuth, AI/LLM features, dependencies, CI/CD, secrets, Docker/Kubernetes/Terraform/cloud config. It explains how an attacker would exploit each issue, fixes it with a test, and writes an audit report and a machine-readable `findings.json`. Findings are mapped to OWASP Top 10:2025, OWASP API Top 10, OWASP LLM Top 10, CWE Top 25, ASVS 5.0, and on request PCI DSS 4.0.1, SOC 2, ISO 27001, HIPAA, GDPR, NIST SSDF and the EU CRA.
- **Portfolio dashboard**: reads every app's `findings.json` and shows fixed vs not fixed, what can't be fixed yet, risk acceptances that expired, regressions, and trends.

## What it can and can't do

It will catch and fix a large share of real issues, especially the ones developers most often miss (missing authorization checks, injection, unsafe deserialization, weak auth and token handling, secrets, insecure CI and cloud defaults). It is **not** a guarantee that an app is secure, and it won't by itself get you through an audit:

- An AI reviewer can miss things and can be wrong. Keep the deterministic scanners in CI (`examples/ci/app-security-gate.yml`), keep human code review on security-sensitive changes, and still pen-test high-risk apps.
- Auditors check **process** as well as code: reviewed changes, branch protection, access reviews, incident response, vendor management. `skills/secure-code-auditor/references/compliance-map.md` lists what each framework asks for and what this kit produces as evidence.
- Standards and attacks change. Items marked "verify" in the reference files were not confirmed against a primary source. Review them before you rely on them, and refresh the references at least twice a year.

## Quick start

```bash
git clone <this repo> secure-dev-kit
cd secure-dev-kit
./scripts/install.sh --user                 # for you, in every project
# or, so a whole team gets it from the app repo:
./scripts/install.sh --project ../my-app    # then commit my-app/.claude/skills
# options: --dry-run shows what would change; --link symlinks to this kit instead of copying
#          (updates follow `git pull`; don't use --link for a skill you commit into an app repo)
```

Re-running the installer updates the skill in place.

Then, in Claude Code inside an application repo, ask for example:

- "Run a full security audit of this repo and fix what you safely can."
- "Review this PR for security issues."
- "We're preparing for PCI DSS 4.0.1. Audit the payment service and map findings to the requirements."
- "Is our JWT and OAuth handling secure?"

For developers without a security team, the skill also has modes that cover the whole job, not just the audit:

| Ask | What you get |
|---|---|
| `/secure-code-auditor fix` (or `fix critical`, `fix SCA-2026-004`) | Fixes findings in risk order, one root cause at a time: failing test first, the framework's own fix, a rollout that doesn't break existing users, and the steps only you can do. |
| `/secure-code-auditor explain SCA-2026-004` (or `explain SSRF`) | A plain-language explanation: what it is, how it would be used against your code, the right fix, the fixes that look right but aren't, and how to test it. |
| `/secure-code-auditor build password reset` | Security requirements and abuse-case tests for a feature *before* you write it (34 recipes: login, sign-up, uploads, payments, webhooks, multi-tenant data, OAuth login, LLM features, and more). |
| `/secure-code-auditor verify` | Re-checks that every fix and its test are still in place. |

Each run writes to the app repo:

- `security-audit/SECURITY_AUDIT_<YYYY-MM-DD>.md`: the human-readable report (tied to the commit, lists the tools used, and has a coverage section saying what was and wasn't checked).
- `security-audit/TABLES_<YYYY-MM-DD>.md`: the evidence tables the report links to (every API operation with its checks; for AI apps, every model-callable tool and every route text takes into a prompt; for two or more services, what one service passes and another believes, and who checks it; for large repositories, which files were read fully, partly and not at all).
- `security-audit/FIX_PLAN.md`: the worklist for developers. First the actions only a person can do (rotate a key, change a cloud setting) with exact steps and how to confirm; then code fixes in order with who does each and the test that proves it (effort and what could break are in the report's developer brief); then anything that needs a decision. Every finding in the report also has a short "developer brief" in plain words.
- `security-audit/findings.json`: one record per finding with status and evidence. Re-running the audit updates this file instead of replacing it.

## What happens to issues that can't be fixed

Every finding ends in one of these statuses (`references/findings-lifecycle.md` has the rules):

| Status | When | What must be recorded |
|---|---|---|
| Fixed | Code or config changed and verified | Commit and the test that proves it |
| Open | Not yet addressed, or needs a person (rotate a key, change a cloud setting) | Severity; who must act |
| Deferred | Will be fixed later | Ticket and due date |
| Fix written, not proven yet (`fix_pending`) | Tests not run yet or run only against stand-ins, change not deployed, or a step only a person can do (rotate a key) is outstanding | What was changed, which test, and exactly what it is waiting for. Still counts as not fixed; `verify` or the nightly run closes it |
| Can't fix yet (`no_fix_available`) | No patched version upstream, vendor-controlled system, protocol limit | Reason, compensating controls, next review date |
| Mitigated | Root cause remains but exploitation is blocked another way | Reason and the controls |
| Risk accepted | The business knowingly accepts it for a limited time | Owner, **human** approver, expiry, justification |
| False positive | Investigated, not exploitable | The proof |

Before giving up on a fix, the skill looks for alternatives: a backport, a different library, turning the feature off, or checking that the vulnerable code is actually reachable. It never approves a risk acceptance itself. A named person has to. When a due date, review date or acceptance expires, the dashboard flags it as overdue and it counts as not fixed again.

## Dashboard

```bash
# Combine findings from any number of apps (files, repo folders, or a folder of collected files)
python3 scripts/aggregate_findings.py ../billing-api ../customer-portal collected/ -o dashboard/data/portfolio.json

# View it (fetching data needs a local web server, not file://)
python3 -m http.server 8765 --bind 127.0.0.1 --directory dashboard
# open http://127.0.0.1:8765
```

You can also drag `findings.json` files straight onto the page. They're read in the browser and never uploaded. To see a demo, run the aggregator on `examples/sample-findings`.

What it shows:
- Summary: apps, not fixed (critical/high), fixed %, can't fix yet, risk accepted (and expired), overdue decisions, regressions, stale audits.
- Findings by application and status, a trend of unresolved findings over time, and unresolved findings by severity per app.
- A "Needs attention" list, an applications table, and a searchable findings table with the evidence for each one.
- Filters for team, application, severity, status and free-text search. Light and dark themes, plus a table view for every chart.

The aggregator adds a dated snapshot each time it runs. The trend line appears once it has run on two or more days.

Aggregator options worth knowing:
- `--validate-only <files>`: check findings files against the rules (exit 1 on problems). Useful in CI.
- `--max-audit-age-days N` (default 2): audits older than this are flagged as missed on the dashboard.
- `--history-days N` (default 365): how much trend history to keep.
- `--allow-empty`: by default it refuses to overwrite the portfolio when it finds no apps, so a broken collection run can't blank the dashboard.
- Apps are identified by `app.repo` (or file path), never by display name, so one repo can't overwrite another app's entry.

The validator enforces the lifecycle rules: a fixed finding needs evidence, a risk acceptance needs a named approver and expires within 90 days for Critical/High (12 months otherwise), and so on. It uses `jsonschema` if installed, otherwise a built-in equivalent.

**Treat dashboard data as sensitive.** `portfolio.json` is a list of your open vulnerabilities. Keep it in a private repo or behind SSO. Don't put it on public GitHub Pages.

## Running it every day (without relying on developers to remember)

Don't depend on people running it by hand. Make it a scheduled job, make it hard to switch off, and make it visible when it stops. The workflows are in `examples/ci/`. Each file's header lists its setup steps.

**1. Automate it in every app repo.** Commit the skill into the repo (`./scripts/install.sh --project <app-repo>`), then copy these two workflows into `.github/workflows/`:

| Workflow | When | What it does |
|---|---|---|
| `nightly-security-audit.yml` | Nightly (Mon–Sat), full audit on Sunday | Runs the scanners, then Claude in `nightly` mode: re-checks every known finding, catches regressions, picks up new CVEs in dependencies, audits only what changed since the last run, and makes safe fixes. Commits `findings.json` and the report to the `security-findings` branch every run, puts code fixes in one PR (`security-audit/nightly`) for a human to review, and keeps the raw scanner output as a 30-day workflow artifact (`scan-evidence`). |
| `app-security-gate.yml` (save as `security-gate.yml`) | Every pull request and push to `main` | Two checks, no AI: `scanners` (secrets in new commits, dependencies, SAST, IaC) and `findings-policy`, which blocks the merge while a Critical finding is overdue (see step 4). |

How the nightly job is protected:
- It is split in two. The **audit** job (scanners + Claude) has a read-only token, so even if something in the repo tricks Claude, it can't push, open PRs or change settings. The **publish** job has write access but runs no scanners and no AI. It checks the output, then commits and opens the PR.
- Claude runs with an allow-list of tools: read and edit files, read-only `git`, the recon script, and optionally your test command. It can't use the network, push, commit, or edit `.github/`, `.claude/`, `CODEOWNERS` or scanner ignore files. The publish job also refuses a patch that touches those paths.
- Before anything is published, `findings.json` is checked for valid structure and scanned for secrets. If the audit didn't finish (for example it hit the budget cap and didn't update `app.scanned_at`), nothing is published and the app shows as stale on the dashboard.
- Scanner containers get no secrets, see the repo read-only, and run as the runner user.

Required settings in each app repo:
- **Private repo.** The `security-findings` branch and workflow artifacts can be read by anyone who can read the repo.
- Secret `ANTHROPIC_API_KEY`, or Bedrock/Vertex/Foundry via OIDC.
- Settings > Actions > General > Workflow permissions: "Allow GitHub Actions to create and approve pull requests".
- Optional variables: `SECURITY_TEST_RULE` (e.g. `Bash(npm test *)`, so Claude can run tests to prove fixes; this runs repo code inside the Claude job), `SECURITY_AUDIT_MODEL`, `SECURITY_GATE_SEVERITIES`, `SECURITY_GATE_GRACE_DAYS`.
- Pin every action to a commit SHA and every image to a digest (`image@sha256:<digest>`) before enabling. The files use tags only so they are readable.

The fix PR is created with the workflow token, and GitHub doesn't start other workflows from that token's pushes. The publish job therefore starts the gate on the fix branch itself (`workflow_dispatch`). If the gate's checks don't appear on the PR, close and reopen it.

**2. Control cost.** Each run has a turn cap and a spending cap (`--max-budget-usd`: 6 nightly, 25 on Sunday). The default model is `claude-sonnet-5-5`; `claude-opus-5-5` is more thorough and costs more. Nightly runs only look at what changed, so they cost much less than full audits. Check actual spend during the pilot and adjust the caps in the workflow.

**3. Roll out in stages.**
1. **Pilot (2–4 weeks):** two or three repos with active owners. Run the nightly job by hand first (Actions > nightly-security-audit > Run workflow, mode `full`), read the report, and check that the fix PR, the `security-findings` branch and the gate all work. Fix false positives (`.gitleaksignore`, `osv-scanner.toml`, semgrep rule choice) before making the gate required.
2. **Make it required in the pilot repos:** require the `scanners` and `findings-policy` checks, start the central collector and dashboard.
3. **Org-wide:** add the workflows and skill to your repo template, roll them out to the rest in batches, and add each repo to the collector's `apps.txt`.

**4. Make it hard to skip.**
- Branch protection or a ruleset on the default branch: require the `scanners` and `findings-policy` checks and at least one review, with no bypass for admins.
- Org-wide, use a ruleset that requires the security workflows on every repo, if your GitHub plan supports it (verify for your plan). Otherwise rely on the repo template and the collector's overdue issue (step 5).
- CODEOWNERS: make the security team owners of `.github/workflows/` and `.claude/skills/`, so nobody can quietly remove or weaken them.
- `security-findings` branch: you may block deletion and force-pushes, but don't require pull requests or restrict who can push, or the nightly job can't write to it. Each run adds a commit, so the branch history shows who changed what. Don't protect `security-audit/nightly`: it is rebuilt every night, so don't push to it by hand.
- The policy check reads findings from a branch that people with write access can change. It stops forgetting, not a determined insider. Branch history and code review cover that.

**5. Make gaps visible.** The central repo's `collect-findings.yml` pulls every app's `findings.json` each night (read-only token), rebuilds `portfolio.json`, and commits only that file. Apps whose last audit is older than `MAX_AUDIT_AGE_DAYS` (repo variable, default 2) are flagged on the dashboard under "Needs attention" and listed in a single "Security audits overdue" issue, together with repos it couldn't read. The issue closes itself when everything is current. A broken or disabled nightly job therefore shows up within two days. Review the dashboard in a weekly security stand-up and make each team own its row.

**6. Set clear expectations (policy).** For example: Critical fixed or mitigated within 7 days, High within 30, Medium within 90. Risk acceptances need a named approver and expire after 90 days for High/Critical. The nightly fix PR is reviewed within 2 working days. The gate's `findings-policy` check enforces the Critical part: it blocks merges when a Critical is open for more than 7 days (from `first_seen`), or its deferral due date, risk-acceptance expiry or `no_fix_available` review date has passed. The 7-day grace period exists so the gate doesn't block the PR that fixes a new Critical. The dashboard makes the rest visible.

**What still needs people:** reviewing and merging fix PRs, approving risk acceptances and deferrals (recorded in `findings.json` on the `security-findings` branch), rotating leaked secrets, triaging scanner false positives, watching cost, and anything the skill marks "needs a person". The automation finds and prepares. It doesn't ship changes on its own.

## Repository layout

```
skills/secure-code-auditor/      the Claude Code skill
  SKILL.md                       workflow, rules, severity guide
  references/                    29 deep-dive files (languages, mobile, desktop and browser extensions, APIs, auth, web, LLM, supply chain, secrets, IaC, data stores and edge, fix playbooks for code, platform and mobile, secure feature recipes, standards, compliance, methodology, tooling, findings lifecycle)
  scripts/recon.sh               read-only repo fingerprinting
  scripts/check_report.py        checks that every finding and its fix reached the report and the plan
  scripts/aggregate_findings.py  validator + portfolio builder (stdlib only); ships with the skill so app repos can validate
  schemas/findings.schema.json   the findings.json format (JSON Schema 2020-12)
schemas/, scripts/aggregate_findings.py   symlinks to the copies inside the skill (one source of truth)
scripts/install.sh               installs the skill (--user | --project, --link, --dry-run)
tests/                           Python tests (validator, aggregator, search-command checks), dashboard tests (node), recon tests; run: bash tests/run_all.sh
dashboard/                       static dashboard (no dependencies, strict CSP)
examples/sample-findings/        four sample apps for the demo
examples/ci/                     nightly audit, PR gate, and central collector workflows
```
