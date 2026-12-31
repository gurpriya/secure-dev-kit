# Audit methodology, severity, finding format, report, safe-fix protocol

The sequence follows the OWASP threat-modeling process and the OWASP Code Review Guide v2 source/sink approach: **scope → recon → attack surface → threat model → scan + grep → taint trace → missing-control review → verify → rate → report → fix → re-verify**. Go depth-first into high-risk components. Do not spread effort evenly.

## Scope and rules of engagement (SKILL phase 1)
Record before starting:
- Repo, branch, **commit SHA** (`git rev-parse HEAD`), date/time in UTC (read the clock with `date -u +%FT%TZ`; never estimate a timestamp), auditor ("Claude, secure-code-auditor skill").
- In scope: directories, services, IaC, CI workflows. Out of scope: vendored code, generated code, test fixtures (still scan fixtures for secrets and real PAN/PHI). See "Large repos, exclusions and coverage" below.
- Target assurance: ASVS level (default L2; L3 for PAN, PHI or safety-critical systems) and compliance frameworks the user names.
- Data classes handled: credentials, PAN/SAD, PHI, PII, special-category data, secrets, money movement.
- Constraints: **static review only unless the user authorizes dynamic testing against a named target they own**. No network calls to production. Do not run the project's install scripts, build hooks or fork code (see tooling.md).
- Deliverables: report only, or report plus fix PRs.

## Large repos, exclusions and coverage
You will rarely read every line. Spend depth where an attacker gets the most, and say what you skipped.
- **Fixed priority order.** Work through these steps in this order and finish one before starting the next. Inside a step, take internet-facing code without login first, then the service with the most sensitive data:
  1. the gateway and all authentication code (login, sessions, tokens, reset, interceptors);
  2. the service contract table (two or more deployable services; section below);
  3. every operation whose role or ownership cell in the API inventory says `none` or is still empty;
  4. CI workflows and cloud trust (who can deploy, who can assume a role, what is open to the internet);
  5. money: payments, refunds, credits, prices;
  6. parsers: file uploads, archives, XML, deserialization, server-side URL fetches;
  7. tools of assistants and agents;
  8. web and mobile clients, then batch jobs and developer tooling.
- **Large repository (above roughly 10,000 lines or 200 files; `recon.sh` prints both numbers): stopping rule.** You may stop when all of these are true: steps 1 to 4 are done with every file in them read fully; every required table has a row for everything that exists; every "Grep first" hit in steps 5 to 8 was opened or ruled out; and the last two services or folders you read gave no new critical or high root cause. If time or budget ends earlier, finish the step you are in, write the report, and name the steps that were not reached. Never stop only because there are already many findings.
- **Large repository: files read (required).** The tables file gets a "Files read" list with three groups: **read fully**, **read partly** (which part, or which search led there) and **not read** (why: generated, sampled, not reached). Folders may stand for their files when every file in them is in the same group. The three counts add up to the number of files in scope, and the report's Coverage paragraph states them. A file that only appeared in search output counts as read partly.
- **Shared code once**: auth middleware, base controllers, query helpers and HTTP clients used by many services are reviewed first and in full; a bug there is one root cause with many locations.
- **Sample the long tail**: for many near-identical handlers, review a representative sample per pattern (e.g. 5 of 60 CRUD controllers), then grep for deviations from the safe pattern. State the sample in the report.
- **Exclude by default** (still grep for secrets): vendored dependencies (`vendor/`, `third_party/`, `node_modules/`), generated code (protobuf/OpenAPI/GraphQL client stubs, `*.min.js`, `dist/`, `build/`), lockfiles beyond SCA. Audit generated code's **generator config and templates** instead. A vendored copy that was locally patched is in scope.
- **Versions nobody could check** (no scanner, no lockfile, no network): one line under "Not covered" with the command to run, not a finding. A version you **know** is affected or out of support is a finding.
- **Test fixtures and examples**: fake secrets (`AKIAIOSFODNN7EXAMPLE`, `sk_test_`, `changeme`) are not findings; record them as `false_positive` only if a scanner reports them. Treat a fixture as a real finding when the credential looks live, the file ships in the production image/package, or it contains real-looking PAN, PHI or personal data. **Exception:** a placeholder used as a runtime fallback in production code (`process.env.JWT_SECRET || 'changeme'`, `os.getenv('KEY', 'dev-secret')`) is a fail-open finding (CWE-1188/CWE-798), not a fixture: if the variable is unset in production, the app runs with a public secret. **Deployment files are not fixtures either:** a literal secret in a Dockerfile (`ENV`/`ARG`), compose file, Helm values or CI file is a finding however fake it looks, because it is the value the deployment actually runs with. Use confidence `likely` when it looks like a placeholder. **Its severity:** low at most when the file is only for development and the code refuses that value elsewhere (cite the line that refuses it); otherwise rate by what the value opens.
- **Record coverage**: list reviewed in depth / sampled / excluded / not reached (budget) in the report's Scope section and `app.scope`. "No findings" is only meaningful next to what was covered.

## Recon (SKILL phase 1)
| Question | Where to look |
|---|---|
| Languages, frameworks, versions | `package.json`, `pyproject.toml`/`requirements*.txt`, `go.mod`, `pom.xml`/`build.gradle`, `*.csproj`, `Gemfile`, `composer.json`, `Cargo.toml` |
| Entry points | Route files, controllers, `urls.py`, `@app.route`, `router.*`, `[Http*]`, GraphQL schema/resolvers, gRPC protos, queue consumers, cron jobs, CLI `main`, webhooks, serverless handlers, LLM tool definitions, file parsers |
| AuthN/AuthZ mechanism | Middleware chain, decorators, policy classes, JWT/OAuth config, session config |
| Data stores | ORM models, migrations, raw SQL, Redis, object storage, vector DBs, search indexes |
| Outbound calls | HTTP clients, SDKs, LLM APIs, email/SMS, payment providers |
| Deploy and config | Dockerfile, compose, Helm/K8s, Terraform/CFN/Bicep, `.github/workflows`, `.gitlab-ci.yml`, env templates |
| Existing security controls | CSP/headers middleware, rate limiters, validators, CSRF, logging setup, secret manager clients |
| Tests | Test runner and command; whether security tests exist |

**Hand-written routing or tools.** If `recon.sh` lists no routes for an app that clearly serves HTTP or runs an agent, find the dispatcher and list entry points by hand: `rg -n -e 'PATH_INFO|REQUEST_METHOD|ROUTES\s*=|routes\s*=\s*[\[{]|def (do_GET|do_POST|application|dispatch)\b|startswith\(.?/' .` for routes, and the tool-registry greps in llm-and-ai-apps.md for model-callable tools. Each route and each tool is a row in the attack-surface map. An empty "Frameworks" section for an app that serves HTTP means the router is hand-written (`node:http`, `http.server`, `net/http` with a custom mux): build the inventory from its registration calls (`router.add("GET", …)`). For an AI app, `recon.sh` prints which agent parts it saw (agent loop, MCP client, MCP server, agent-to-agent endpoint, plugin loader); each one names a section of llm-and-ai-apps.md to read (§11, §10, §10, §12, §13).

Useful commands: `git ls-files | sed 's/.*\.//' | sort | uniq -c | sort -rn | head`; `rg -n "route|@app\.|router\.|@(Get|Post|Put|Delete)Mapping|\[Http(Get|Post)" --type-add ...`.

## Attack surface map (SKILL phase 2)
Build a table. Every row is a candidate for depth-first review.

| # | Entry point | Method/trigger | AuthN | AuthZ check | Inputs (source) | Sensitive sinks reached | Data class | Exposure |
|---|---|---|---|---|---|---|---|---|
| E1 | `/api/orders/{id}` | GET | session | ? | path `id` | ORM `findById` | PII | internet |

**Trust boundaries** to mark: internet → app; app → DB; app → third-party API; service → service; user → admin; tenant A → tenant B; CI fork PR → privileged job; LLM output → tool or interpreter; uploaded file → parser.

## Service contract table (SKILL phases 2 and 7)
Required whenever the repository has **two or more deployable services** (a service that runs as its own process: own Dockerfile, Kubernetes Deployment, function or compose entry). Fill it before tracing. Many serious flaws are correct on each side alone: the gateway strips the headers it knows, the service believes one more. The API inventory has one row per operation, so such a flaw has no cell there.

| What is passed | Written by | Believed by | Who strips or verifies it | What the other side assumes |
|---|---|---|---|---|
| header `X-Acme-Scopes` | gateway, only when the token has scopes `edge/forward.ts:18` | orders API `orders/principal.py:9` | **none**: the client's copy passes through | "the gateway always sets it" |
| share-link token | orders API `orders/links.py:52` | orders API; gateway login `edge/login.ts:40` | signature yes, purpose **no** | "every signed token is a session" |

Write one row for each of these:
- **each header** that a service reads and a client could send. List every identity header the services read, list every header the gateway removes, and compare the two lists: each difference is a finding candidate;
- **each token type** (session, refresh, share link, service token, partner token): which services accept it, and do they check what it was issued for?
- **each path rule**: do both sides decode `%2F`, merge double slashes, and treat case and `;` the same way?
- **each cache rule**: is everything that decides who may see the answer (tenant, role, user) in the key?
- **each event, message or callback** between services, and each **amount with its currency**;
- **each text** that one service stores or produces and another shows as HTML, Markdown or a prompt;
- **each direct way in**: can the service be reached without the gateway (load balancer, NodePort, second host name)? If so, the gateway verifies nothing for that row;
- **each comment or document** that says "the other side checks this". Open the other side and look.

Web and mobile clients count as writers and as believers, but every value they send is untrusted. The "who strips or verifies it" cell holds `file:line` or the word `none`; "probably the gateway" is not an entry. **A row with no verifier is a candidate finding.** Trace it like any other (who can send the value, what they get). The table goes into `TABLES_<date>.md`, section 5.

## STRIDE threat model (SKILL phase 2)
Apply per boundary crossing or DFD element. Keep it short: one row per credible threat.

| Threat | Property violated | Code-level questions | Typical CWE |
|---|---|---|---|
| **S**poofing | Authentication | Unauthenticated routes? Token signature, `alg`, `aud`, `iss` checked? Webhook signatures verified? Session fixation? | 287, 306, 347, 384 |
| **T**ampering | Integrity | Mass assignment? Client-sent price/role trusted? Deserialization? Unsigned artifacts? SQL/command injection? | 915, 602, 502, 89, 78 |
| **R**epudiation | Non-repudiation | Are security events logged with who/what/when/outcome? Can logs be forged (CRLF)? | 778, 117 |
| **I**nformation disclosure | Confidentiality | IDOR? Over-broad serializers? Secrets or PII in logs, errors or prompts? Weak crypto? SSRF to metadata? | 639, 200, 532, 209, 327, 918 |
| **D**enial of service | Availability | Unbounded pagination, uploads, regex (ReDoS), GraphQL depth, LLM tokens, agent loops? Missing timeouts? | 770, 400, 1333 |
| **E**levation of privilege | Authorization | Function-level checks? Role from client? Fail-open catch? Path traversal to code exec? Excessive agent tools? | 862, 863, 269, 636, 22 |

Threat status for each: not mitigated / partially mitigated / mitigated (cite the control file:line). Unmitigated threats on internet-facing boundaries get reviewed first.

## Tools and escape-hatch grep (SKILL phases 3 and 5)
Run available scanners (tooling.md) and grep for framework opt-outs (`dangerouslySetInnerHTML`, `|safe`, `mark_safe`, `permit!`, `$guarded = []`, `csrf.disable()`, `@csrf_exempt`, `shell=True`, `verify=False`, `pickle.loads`, `yaml.load(`, `eval(`, `BinaryFormatter`, `bypassSecurityTrust`, `v-html`, `InsecureSkipVerify`). Every hit is a **candidate**, not a finding.

## Source → sink taint tracing (SKILL phase 6)
1. **Enumerate sources**: request params, path, query, body, headers, cookies; uploaded files and filenames; queue messages; webhook payloads; DB values that originated from users (stored XSS/second-order SQLi); env and config only if attacker-influenced; third-party API responses (API10); **LLM completions and tool-call arguments**; CI event fields (`github.event.pull_request.title`, branch names).
2. **Enumerate sinks**: SQL/NoSQL/ORM raw, shell/exec/spawn, eval/`Function`/template compile, deserializers, XML parsers, file path open/write/`send_file`, redirects, outbound HTTP (SSRF), HTML/DOM output, response headers, log writers, crypto APIs (key/IV from input), `setattr`/reflection, LLM prompt assembly (indirect injection), privileged tool execution.
3. **Trace** each candidate backward from sink to source, or forward from source. At each hop note: function, file:line, transformation.
4. **Check sanitizers on the path**: are they right for this sink's context? HTML-escaping does not protect a SQL sink or a `href`. A regex with `^…$` in Ruby is per-line. `startswith` path checks before canonicalization are bypassable. Validation before decoding is bypassable.
5. **Record the path** as `source (file:line) → hop → … → sink (file:line)`.

## Missing-control review (SKILL phase 7)
Absence of a control does not show up as a sink. Check explicitly:
- AuthZ on **every** handler and every HTTP method; ownership/tenant predicate on every object fetch.
- The table "Compare the pairs" in `access-control-and-apis.md` §7, row by row: no search finds these flaws.
- CSRF on state-changing cookie-authenticated routes; CORS policy.
- Rate limits on login, OTP, reset, signup, expensive endpoints; pagination caps.
- Security headers/CSP; cookie flags.
- Audit logging on auth, admin, sensitive-data access and every bulk export.
- Encryption of sensitive columns; TLS verification on clients.
- Error handling that fails closed; transactions around multi-step state changes.

## Verify (avoid false positives) (SKILL phase 8)
A finding is reportable only if you can state all three:
1. **Reachability**: the code runs in production configuration (not test-only, not behind a disabled feature flag, route actually mounted). Shipped code that nothing calls today is still reported, by the "Code nobody calls" rule below.
2. **Attacker control**: the attacker you name (unauthenticated user, any authenticated user, tenant user, malicious PR author, poisoned document) can influence the source, with the shape needed to exploit.
3. **No effective control on the path**: no parameterization, type coercion (`int(id)`), allow-list, framework auto-escape, upstream middleware, DB constraint or RLS that neutralizes it.

Common false-positive traps: ORM methods that are already parameterized; `int()`/UUID parsing that kills injection; React text interpolation (auto-escaped); global middleware that enforces auth (check the router config); `verify=False` only in a test helper; secrets that are documented examples/placeholders; IaC for a sandbox module never instantiated. Also traps in the other direction (false negatives): authorization in middleware that matches paths by prefix (`/admin` vs `/Admin`, trailing slash, `;`); framework defaults turned off in a config file you have not opened.

Where useful and safe, prove it with a **local unit/integration test** that sends the payload. Never exploit live systems. In `full` and `pr` runs stay static: do not import or run the project's code unless the user already allowed running it. Write the reproduction down as the planned test (the "Proof" column of `FIX_PLAN.md` and the finding's `planned_test`) and run it in `fix`, where permission is asked. If an existing test asserts the insecure behaviour (it expects the 200 that should be a 403), name that test in the finding's write-up in one line; changing it is `fix` work (safe-fix protocol 7). Timing a regex or parsing a file on a copy outside the repo is not running project code. Neither is a **one-line experiment that uses no project code and no project files**, run in an empty temporary directory, to settle how the runtime or a standard tool behaves (does `execFile` look a bare command name up in the `PATH` you pass in `env`? does `git fetch` accept an option where a ref is expected?). Use it when a finding hinges on such a fact; without it, rate the finding `likely` and name the fact in the rationale.

**Code nobody calls (one rule, used everywhere in this skill).**
- Your own shipped code with a weakness that no route, job or tool reaches today: report it, `low`, `possible`, "not connected yet", and say which severity it gets once it is connected.
- A dependency with a known flaw whose vulnerable function you never call: `low`; status `mitigated` with the evidence, and upgrade anyway. `false_positive` only when the vulnerable part is not installed or not shipped at all.
- Tests, samples and code that never ships: no finding; one line under "Reviewed and judged safe".

**Confidence levels** (these are the `confidence` values in findings.json)
| `confidence` | Meaning |
|---|---|
| `confirmed` | Full source→sink path read and proven by reading alone (every link visible in the code); or reproduced with a local test. A static run can reach `confirmed` without running anything |
| `likely` | Path read, one link inferred (e.g., config not visible, dynamic dispatch) |
| `possible` | Pattern match or partial path ("needs verification"); state exactly what must be checked in `status_reason` |

Report `possible` items in their own report section ("Needs verification") and keep them out of the headline severity counts; do not inflate the findings count with them. This applies to the markdown report. In `findings.json` record them with `"confidence": "possible"` and `status: "open"`; the dashboard counts them as unresolved so they are not lost, and the report's headline counts must say "excluding N needing verification".

**False positives and scanner noise.** When a candidate turns out not to be exploitable, record why. If a scanner or an earlier run reported it (so it will come back), add it to findings.json with `status: "false_positive"` and the proof in `status_reason` (e.g. "`id` parsed with `int()` at orders.py:80; no string reaches the query"), so the next run does not re-raise it. Candidates that only you considered and dismissed need no findings.json record, but dismissing takes a reason: name which of the three points above fails and where. "Probably fine" is not a reason; without one the candidate is a `possible` finding. Give the number of dismissed candidates in section 2 of the report. When one looked alarming enough that the next auditor would stop at it too (an `evalExpression` function that turns out to be a safe parser, a `new Function` in a build script, a test-only `verify=False`), add one line to the report's "Reviewed and judged safe" list in section 2: `file:line`, what it looked like, why it is safe. It saves the next run the same investigation and shows the reader it was not missed. Never add suppressions (`nosemgrep`, `.gitleaksignore`) without a justification comment.

## Severity rating (SKILL phase 9)
Primary rating = **Likelihood × Impact**, adjusted for context. CVSS v4.0 is optional and secondary. The result is the `severity` value in findings.json: `critical`, `high`, `medium`, `low` or `info` (the matrix's "Info/Low" cell means pick one and justify it).

**Likelihood** (H/M/L): High = internet-facing, automatable and no special conditions, for a visitor without login **or** any account a stranger can simply open (free sign-up). Medium = requires an account that somebody has to grant, a specific role, user interaction, or non-default config; also a race that any logged-in user can win reliably by sending requests in parallel (no lock, no unique constraint), and a fallback secret that is used whenever one environment variable is missing. Low = requires admin/insider, local access, a narrow race window that needs many attempts or luck, or chained bugs.
**Impact** (H/M/L): High = RCE, full DB read/write, auth bypass/account takeover, cross-tenant access, PAN/PHI/credential exposure at scale, money movement. Medium = limited data exposure, single-user takeover requiring interaction, stored XSS in a low-privilege area, DoS of one feature. Low = information leaks aiding other attacks, missing hardening with no direct exploit.

| | Impact H | Impact M | Impact L |
|---|---|---|---|
| **Likelihood H** | Critical | High | Medium |
| **Likelihood M** | High | Medium | Low |
| **Likelihood L** | Medium | Low | Info/Low |

Adjust **up one level** for regulated data (PAN, PHI, special-category PII) or mass exploitability (wormable, automatable). The regulated-data adjustment applies **once** per finding: when Impact is already High because of the health or card data, or when an anchor or rule below already names sensitive records (the by-ID rule, for example), it has been used. Adjust **down** for internal-only exposure or privileged-auth requirements. State the rationale in one sentence.

**Critical check (do this for every finding before you write `critical`).** `critical` means "stop other work today". Impact is High enough for it only when the attacker ends with one of these four:
1. **control:** code execution, an administrator or support account, or any account they choose;
2. **bulk data:** sensitive records of many people or tenants, in one request or by a simple loop that nothing stops;
3. **unlimited money:** a gain they can repeat without a ceiling (minted balance, claims paid at any amount, goods at a price they choose);
4. **live secrets** that give one of the above.

Otherwise the ceiling is `high`: one record or one person at a time, a gain capped by one bill, coupon or visit, a condition the attacker cannot bring about (a victim must act, the target must have used a certain feature), or data of little sensitivity (numbers and amounts without names). Write the matching number in the rationale ("critical: 3, unlimited money"). The fixed anchors (†) and the rules below already passed this check. When more than about a quarter of all findings are critical, go through them once more against this list; keep those that pass, there is no quota. In the report, order the criticals by what to fix first.

**Anchors and the matrix.** The anchors in SKILL.md ("Severity quick guide") and the calibration examples below are worked examples of this matrix for the common case. When your likelihood or impact differs from the common case (the race needs a narrow window and the gain is capped; the IDs are random; the service is internal only), the matrix wins: rate by the matrix and say why in the one-line rationale. Never pick the anchor silently when the matrix disagrees.

**Fixed anchors (†).** Two auditors can read the matrix differently for these common cases ("needs an account", "needs a tap"), so the rating is decided here. Use it as written; the matrix does not override it.
| Case | Rating |
|---|---|
| Mass assignment | critical when an ordinary account can make itself an administrator of a tenant or of the platform; high for price, balance and approval fields (a checkout that charges the amount the client sends is a different case and stays critical); medium for fields with a small effect (place in a queue, display settings) |
| Predictable password-reset codes | critical when an administrator account can be taken over without login; otherwise high |
| Authentication skipped for a whole class of methods (for example all gRPC streams, or every path under one prefix) | critical when it exposes other tenants' sensitive records; otherwise by the matrix |
| File read without login that reaches secrets, XXE included | critical |
| An external caller chooses its own role (header, metadata, request body, agent card) | critical |
| A mobile link that hands over the session or switches the app to another server | critical when one tap is enough; high when the app first asks and shows the host |

**Rules for cases the anchors leave open** (multi-tenant services especially):
- **A non-secret identifier is not a barrier.** A project, tenant or record ID that appears in URLs, links, logs, webhooks or other users' screens does not lower likelihood, however random it is: rate an endpoint whose only precondition is knowing such an ID as unauthenticated. Only a value that is generated as a secret, never shown to others and compared as a credential counts as one.
- **The lowest role counts as "any user".** If the lowest role of any tenant (viewer, free sign-up, guest) can read live secrets or the platform's config with secrets in it, that is **critical**, the same as "without login": anyone can get that role.
- **From a granted role to administrator of the same tenant** (a locum who passes every role check, a read-only API key that works as the admin who made it): **high**, because somebody had to grant the first role. Critical when anyone can sign up for the starting role, or when it reaches other tenants or the platform.
- **A mass dump that needs a high role in the caller's own tenant.** One request by a tenant owner or admin that returns many *other* tenants' records is **critical** when tenants are customers, because every customer has an owner and the role is no barrier between tenants. It is **high** only when that role is held by the platform's own staff alone (likelihood M: a specific internal role; impact H).
- **A tenant role reaching the shared host or other tenants is critical.** In a multi-tenant service, any tenant role, tenant admin and owner included, that gains code execution on the shared host, platform secrets, or other tenants' data in bulk has crossed the boundary the platform exists to keep: rate the impact as if the caller were unauthenticated. The "already-authorized operator gains nothing" reduction applies only to operators of the platform itself or to a single-tenant deployment. Single records fetched by ID follow the IDOR rule below.
- **Critical only under a non-default configuration.** Rate for the configuration the repo ships (defaults in code, the sample env file, compose or Helm values) and say so: "high as shipped; critical when `X` is enabled". When the deciding setting is not visible at all, rate for the setting that makes it exploitable, set confidence `likely`, and name the setting in the rationale.
- **Confidence does not lower severity.** `likely` says how sure you are, not how bad it would be. Never drop a severity level because one link is inferred; state the unknown in the rationale and in `status_reason`.

**By-ID access to other people's records (IDOR).** High by default. Critical only when all three hold: the IDs can be enumerated (sequential or guessable), nothing throttles enumeration, and the records are sensitive or span tenants. Any one missing: high. Access by number through a model that has a limit on calls counts as throttled. An ID or link the attacker first has to compute or prepare (many uploads, a matching number) counts as enumerable only when that work can be scripted for any victim; otherwise high.

**Classes the short guide does not spell out**
| Class | Rating | Why |
|---|---|---|
| Secret or config disclosure without login, or to the lowest role any tenant can hold (debug route, diagnostics endpoint, exposed `.env`, config dump) | critical when it yields live secrets; high when only internal settings | L H, I H |
| Arbitrary file read or write (path traversal, XXE) | critical if it reaches secrets or code (config, keys, templates, the app's own files); else high | impact decides |
| Predictable or non-expiring password-reset or invite tokens | critical when the codes are predictable and an administrator account can be taken over without login; otherwise high | account takeover |
| CI script injection (untrusted PR title, branch name) with secrets or a write token in scope | high; critical if it publishes artifacts or reaches deploy credentials | needs a PR, impact H |
| ReDoS, unbounded input, other denial of service | medium; high only when unauthenticated and trivially repeatable against a critical service | availability only |
| Cookie without `Secure`/`HttpOnly`/`SameSite` on the session cookie | medium | needs another weakness to use |
| Missing security headers (CSP, HSTS, `nosniff`, frame options), flags on a non-session cookie | low | hardening, no direct exploit |
| Money race (double spend, double refund) | high when parallel requests win reliably; medium when the window is narrow and the gain capped | see Likelihood |
| Fallback secret in code (`env or 'changeme'`) | high; critical when the deployment files show the variable is not set | see Likelihood |
| Cross-site request forgery | medium; high when the request moves money, changes a role, password or address, or deletes data | the victim must visit a page (L M) |
| Weak password hashing | medium | needs a database leak first (L), impact H |

**Agent and LLM findings.** "Untrusted content" is text the developer and the signed-in user did not write: an inbound email, a web page, a knowledge-base upload, an MCP tool description or result, a record another party wrote. Rate by what a steered model can make a tool do and whether a person stands in between.
| Finding | Rating | Why |
|---|---|---|
| Untrusted content can drive a tool that runs code, moves money, changes roles or sends data out, with no human in between (unattended agent, auto-ingested document, auto-loaded remote tool) | critical | the attacker needs no account: L H, I H |
| Same, but a signed-in user has to paste or open the content first (a clinician who opens the patient's message, an agent who asks for a summary); or the reachable tools are read-only within the caller's tenant | high | needs interaction, or impact is bounded |
| Code execution through a tool, a plugin or a configured command (`eval`, shell, unsafe deserialization, file write into code, plugin code in the host process, a stdio `command` from tenant config) | rate as the underlying sink: critical when any ordinary role can type the input, and critical when any tenant role (admin and owner included) reaches the shared host of a multi-tenant service; high or lower by the matrix only when an operator of the platform itself, or the single tenant of a single-tenant deployment, must type it and gains nothing they did not have | the model adds no barrier; it is a route to the sink |
| Agent-to-agent or trigger endpoint that starts a run with tools for an unauthenticated or self-described caller | critical; high only when the run it starts is read-only inside one tenant and the caller cannot choose its user or role | no account needed; a known project ID is not a secret |
| Model output dispatched to internal functions, or a model plan merged into config, that can grant approvals, raise budgets or re-enable a blocked action | as the action it unlocks: critical when untrusted content can reach it and the action deploys, pays or runs code; else high | the control the design relied on is gone |
| Model-result cache shared across tenants | high; critical when one planted entry is served to every tenant or carries tool calls | cross-tenant disclosure and poisoning |
| Guardrail that fails open or skips tool arguments | medium on its own (a guardrail is detection); the severity of what it was the only control for when the design has nothing else | depends on what stands behind it |
| Agent tool that can rewrite the audit log; reviewer that accepts a self-reported pass | high when it removes the only human approval or the evidence for a critical action; else medium | integrity of the control |
| Tool without its own tenant or role check (cross-tenant read or write by asking) | high; critical under the IDOR rule above (enumerable, unthrottled, sensitive) or when it moves money | same as IDOR/BFLA |
| Cross-tenant retrieval (RAG without a tenant filter) | high; critical when one request dumps many tenants' documents | same as cross-tenant access |
| Secrets in the system prompt | high (critical if it is a live cloud or admin credential any user can extract) | one question leaks it |
| Approval the model can forge or replay; hand-off that raises the role; MCP server that accepts a caller-claimed tenant | high; critical when no login is needed, when an external caller chooses its own role, or when the action moves money without limit | privilege escalation |
| Third-party MCP server can shadow a built-in tool or change approved definitions | high | needs a hostile or compromised server |
| Memory or notes poisoning across users | high; medium when it only affects the writer's own later sessions | persistence |
| Prompt trace or log containing PII or secrets readable by other tenants | high (medium when only the tenant's own staff can read it) | cross-tenant disclosure |
| Prompt injection possible but no privileged tool and no way to send data out | medium | the model can only mislead its own user |
| Missing step, time or cost limit on an agent loop | medium | cost and availability only |

**Calibration examples**
- **Critical**: unauthenticated SQLi on `/login`; RCE via `pickle.loads` of a cookie; `pull_request_target` workflow that runs fork code with a publish token; mass assignment that lets any account set `role=admin`; JWT accepted with `alg:none`; hard-coded live cloud admin key in a public repo; LLM agent with a `run_shell` tool that acts on retrieved web content or inbound email with no human in between.
- **High**: IDOR returning any customer's invoices to any logged-in user; SSRF reaching IMDSv1; mass assignment that changes a price or discount; stored XSS in an admin-viewed field; an agent whose tools read the caller's tenant data and render markdown images, steered by a document the user uploads.
- **Medium**: reflected XSS requiring a click with CSP partially mitigating; missing rate limit on login (credential stuffing); open redirect used in OAuth flow; verbose stack traces exposing internals; known-CVE dependency with plausible but unconfirmed reachability.
- **Low**: missing `HttpOnly` on a non-session cookie; `X-Powered-By` disclosure; weak hash used for non-security cache keys flagged by a scanner; missing HSTS `preload`.
- **Info**: defence-in-depth suggestions; ASVS documentation requirements needing manual verification; a weakness in code that never ships.

**Optional CVSS v4.0** (FIRST spec). Always label the nomenclature: `CVSS-B` (Base only), `CVSS-BT`, `CVSS-BE`, `CVSS-BTE`. Base metrics: AV, AC, AT (attack requirements, new), PR, UI, VC/VI/VA (vulnerable system), SC/SI/SA (subsequent systems, replacing v3 "Scope"). Threat: E (Attacked/POC/Unreported). Example: `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` (CVSS-B). Bands: None 0.0; Low 0.1–3.9; Medium 4.0–6.9; High 7.0–8.9; Critical 9.0–10.0. Compute the numeric score with the FIRST calculator; do not guess it (MacroVector scoring is not linear). CVSS is not a risk score: regulatory and monetary impact are outside CVSS, which is why likelihood × impact stays primary.

## Finding template (SKILL phase 9)
Each finding appears twice: as a record in `security-audit/findings.json` (machine-readable, schema in findings-lifecycle.md) and as a section in the report (human-readable). Use the **same `id`** in both. The table rows below use the findings.json field names, so the two never drift.

**How much to write per finding (the size budget).** One rule per severity; nothing is added on top of it.
- **Critical and high: the full template below, once per root cause, about 1.5–2.5 KB each.** The developer brief is part of it. When the brief's "what is wrong" says the same as the description, keep only the brief.
- **More than 15 critical and high findings together:** the full template is for every critical that stands alone and for the lead finding of each root-cause group (a critical that is a group member uses the group form below). Every other high gets the five-line form plus a short diff of the fix. Say so in one line at the top of report section 5.
- **Medium, low and info: the five-line form, about 0.4–0.8 KB.** It **replaces** the field table and the developer brief; it is not added to them. A heading (`### <id>: <title>` with severity and confidence in brackets), then five labelled lines: **What is wrong** (one plain sentence about what the code does today; not the fix turned round) · **Where** (`file:line`, source → sink in one line) · **What an attacker gets** (and who can do it) · **Fix** (the steps, effort S/M/L, what could break) · **Test and your part** (the test that proves it, with its request and expected answer, for example "B's session reads A's invoice -> 404"; "repeat the exploit, expect a refusal" is not a test; what you must do outside code, or "nothing outside code"). CWE, OWASP and ASVS labels for these findings are in the summary table (report section 4) and in findings.json.
- **Appendices and the required tables do not count** towards any budget. The API inventory, the tool-by-tool table, the prompt-route table and the service contract table go in their own file, `security-audit/TABLES_<date>.md`, which the report links to; they are evidence to look things up in, not text to read through.
- There is no fixed total. Expect about 2 KB × critical/high root causes + 0.6 KB × other findings + 6 KB for sections 1–4 and 6–8. A report much larger than that says something twice: usually a description that repeats the brief, exploit steps repeated across a group, or table rows copied into the findings. `FIX_PLAN.md` links to the report section instead of repeating it.

**Many critical/high findings: write per root cause.** Group findings that share a root cause or a control (six tools with no tenant check; three files with the same committed key) under **one** full write-up: the full template once, for the group, with a small table of the member findings (ID, location, one-line difference, test). Each finding keeps its own ID and its own findings.json record (with the shared `group` name); in the report the other members are an anchor line, a heading, one line **Fix:** with what changes for this member (the file and the change, not "same as above"), and "see <group section>". Do not shorten a critical or high root cause below the full template to save space: the budget above already assumes one write-up per root cause. The only exception is the rule for more than 15 critical and high findings.

**One finding, several defects.** When a finding merges defects (retry skips the approval; the requester can approve), each one has its own clause in "What is wrong", its own fix step and its own test. A defect with no test of its own gets its own finding.

**What `check_report.py` reads.** The heading starts with the ID (`### SCA-2026-012: ...`); the labels are bold (`**What is wrong**`, `**Fix**` or `**Remediation**`, `**Test and your part**`); the summary table sits under a heading containing "Findings summary"; a checklist row whose result is `finding` names an ID; code stands in a fenced block.

**Anchor line.** Put `<a id="sca-2026-012"></a>` (the ID in lower case) on the line before **every** finding heading: full template, five-line form and group members. `FIX_PLAN.md` links to `#sca-2026-012`. Without this line the link does not work, because the anchor that GitHub makes from a heading contains the whole title.

~~~~markdown
<a id="sca-2026-012"></a>
### SCA-2026-012: SQL injection in `GET /api/orders?sort=` allows reading all customer records
| Field (findings.json) | Value |
|---|---|
| `severity` | **critical** (Likelihood H: unauthenticated, internet-facing, automatable; Impact H: full DB read incl. PII). Optional: CVSS-B 9.3 `CVSS:4.0/...` |
| `confidence` | confirmed (local test `test_orders_sort_injection` reproduces) |
| `category` | A05:2025 Injection (A03:2021) |
| `cwe` | CWE-89 |
| `asvs` | `v5.0.0-1.2.4` (exact IDs: standards-map.md §5.1; when none fits, the chapter as `v5.0.0 V1`; no other form) |
| `compliance` | PCI DSS 4.0.1 6.2.4 (only when a compliance target was named) |
| `locations` | `db/query.py:47` (sink); `app/api/orders.py:81` (source) |
| `status` | open · `status_reason`: (required for mitigated / no_fix_available / false_positive) |
| `fix` | `commit` (or "uncommitted" plus `files`), `pr`, `test` (or `verification` when no test is possible), `check`; filled once fixed |
| `planned_test` | while `open`: the test that will prove the fix, in one line ("viewer of project A requests run of project B → 404"); the same text as the Proof column of `FIX_PLAN.md` |

**Source → sink.** `request.args["sort"]` (orders.py:81) → `build_query(sort)` (db/query.py:40) → `cursor.execute(f"... ORDER BY {sort}")` (db/query.py:47)

**Description.** What is wrong and why existing controls (ORM, validation, WAF) do not stop it.

**Exploit scenario (attacker's view).** Preconditions: none. 1) I request `/api/orders?sort=id` and note normal ordering. 2) I send `sort=(CASE WHEN (SELECT substr(password_hash,1,1) FROM users LIMIT 1)='$' THEN id ELSE total END)` and observe ordering changes, giving me a boolean oracle. 3) I script extraction of the `users` table. No destructive payloads used; described conceptually.

**Impact.** Full read of `users`, `orders` (names, addresses, emails). Regulatory: personal data breach → GDPR Art 32/33 notification assessment; if PAN were present → PCI DSS Req 3/6.2.4.

**Remediation.**
```diff
- cursor.execute(f"SELECT ... ORDER BY {sort}")
+ ALLOWED = {"id": "id", "date": "created_at", "total": "total"}
+ col = ALLOWED.get(sort, "id")          # identifiers cannot be bound; allow-list them
+ cursor.execute(f"SELECT ... ORDER BY {col}")
```
Defence in depth: least-privilege DB role; generic error responses.

**References.** CWE-89; OWASP SQL Injection Prevention Cheat Sheet; OWASP Query Parameterization Cheat Sheet.

**Developer brief.** *What is wrong:* the "sort by" option is pasted straight into a database query, so a visitor can make the database run their own query. *What an attacker gets:* every customer's name, address and password hash, without logging in. *Fix:* only accept the three column names we support (done in the diff above); 1 file, effort S. *Could break:* clients sending any other `sort` value now get the default order. *You must do:* nothing outside code; if logs show odd `sort=` values with `SELECT`/`CASE`, treat it as a possible breach (fix-playbooks-code.md, "Was it exploited?").

**Verification.** `test_orders_sort_rejects_expression`: sends the payload, asserts ordering falls back to `id` and response is 200 with no data change. Fails before fix, passes after. Re-run semgrep rule `<id>`: 0 results.
~~~~

The matching findings.json record carries `id`, `fingerprint`, `title`, `severity`, `confidence`, `category`, `cwe` (array), `asvs` (array), `compliance` (array), `locations` (array of `{file, line}`), `status`, `status_reason`, `fix` (`commit`, `files`, `test`, `verification`, `check`, `pr`: see the table in findings-lifecycle.md), `first_seen`, `last_seen`, `history`; `remediation` (the recommended fix in one or two sentences; every finding); optionally `planned_test` (open findings) and `group` (the root-cause group the report writes up once); plus `compensating_controls`, `risk_acceptance`, `ticket`, `due`, `next_review`, `action_owner`, `regressed` when the status needs them. Description, exploit scenario, impact and the detailed remediation with its diff live only in the report. `scripts/check_report.py <repo>/security-audit` compares the three files and lists any finding that is missing a section, a summary row, a fix or a place in the plan.

IDs: `SCA-<year>-<nnn>`, never reused; keep the existing ID when re-finding the same issue (findings-lifecycle.md). Title formula: **vulnerability + location + impact**. Group findings with one root cause (e.g., "no ownership check in `BaseController.get_object`, affects 14 endpoints") under one ID, listing each location in `locations`.

**Scanner results and duplicates.** A scanner hit you confirm becomes a normal finding with your own severity and confidence, not the tool's. When several tools (and your manual review) flag the same root cause, write one finding and list the tools in the report's evidence line. Match duplicates on CWE + file + symbol (the same three parts as the `fingerprint`; recipe in findings-lifecycle.md), not on line number.

## Report skeleton (SKILL phase 9)
Write it to `security-audit/SECURITY_AUDIT_<YYYY-MM-DD>.md` (the nightly CI job uses the newest such file as the fix-PR body). Optional extras go in the same folder: `findings.sarif`, `sbom.cdx.json`. Raw scanner output stays out of `security-audit/` (see tooling.md, ground rule 8).
```markdown
# Security Audit Report: <project>
Commit: <full SHA> · Branch: <branch> · Date: <YYYY-MM-DD HH:MM UTC> · Auditor: Claude (secure-code-auditor)

## 1. Executive summary
3–6 sentences for non-engineers: overall posture, count by severity, top 3 risks in business terms, what was fixed, what remains.
| Critical | High | Medium | Low | Info |

## 2. Scope
In/out of scope paths, ASVS target level, frameworks requested, run mode (full / nightly / pr), limitations (static only, no prod access, tools unavailable).
**Coverage**: what was reviewed in depth, what was sampled, what was excluded and why (vendored, generated, fixtures, budget ran out). A reader must be able to tell "no findings" from "not looked at". Large repository: files read fully / partly / not at all, as three counts, with a link to the list in the tables file, and the steps of the priority order that were not reached.
**Reviewed and judged safe** (optional): one line each for code that looks dangerous and is not: `file:line`, what it looks like, why it is safe.

## 3. Methodology
Phases above; tools and versions run; manual review areas; threat model summary (STRIDE table); attack surface in numbers (operations, tools, prompt routes, service contracts: how many exist, how many rows were filled) with a link to the tables file.

## 4. Findings summary
Every finding has a row, `possible` ones included (marked as such and left out of the headline counts). "Fix needed" is the `remediation` text from findings.json, shortened to one phrase.
| ID | Title | Severity | Confidence | CWE | OWASP 2025 | Location | Fix needed | Status (findings.json `status`; for `fixed` add the commit) |

## 5. Detailed findings
(Ordered by severity, then exposure: internet + unauthenticated first. Full template for critical/high, once per root cause; the five-line form for medium, low and info, and for single highs when there are more than 15 critical and high findings. `<a id="sca-…"></a>` on the line before each heading. Each section carries a labelled **Fix** or **Remediation**. `possible` findings come last under the heading "Needs verification", in the five-line form, with what must be checked.)

## 6. Compliance mapping
Table: finding ID → PCI / SOC 2 / ISO / HIPAA / GDPR / SSDF / CRA controls (from compliance-map.md). Statement that code review alone does not establish compliance.

## 7. Residual risk and recommendations
Unfixed findings with owner and rationale; areas not reviewed; `possible` (needs verification) items; process recommendations (branch protection, CI gates, SBOM per release).

## 8. Run log
One line per run, newest last; every mode appends here (`fix` and `verify` update this report in place and do not start a new one). A `verify` line says whether the fixes were made in the same session ("verifier = fixer") or by another one ("fresh session").
A weakness first noticed while fixing becomes a new `open` finding in findings.json with a report row and a place in the plan, unless it was fixed in the same change; a product question that is no weakness goes to `FIX_PLAN.md` section 3.
| Date (UTC) | Mode | What changed (status changes by finding ID; "no change" if none) | Tests run and result |

## Appendix
A. Tool commands, versions, raw output locations (redacted secrets)
B. Tables file: link to `TABLES_<YYYY-MM-DD>.md` (API inventory, tool-by-tool table, prompt-route table, attack-surface and threat-model tables, service contract table, files read). The tables live only there
C. SBOM reference
D. Fix PRs and verification evidence (PR URL, reviewer, head/merge SHA)
```

**Updating the report in place.** `fix`, `verify` and `nightly` runs do not start a new report when a dated one exists. In the latest one they change four things and leave everything else as audited:
1. **Status cells**: in section 4, the Status cell of every finding that moved (for `fixed` add the commit, or "uncommitted").
2. **Counts**: under the severity table in section 1, one line "Still unresolved after the <date> run: N critical, N high, …" (replace the earlier such line; keep the as-audited row).
3. **A dated update paragraph at the top of section 1**, newest first: `**Update <YYYY-MM-DD HH:MM UTC>, <mode>:** N fixed, N fix_pending, N open; what still needs the developer.` A reader then knows at once that the holes described below may already be closed.
4. **The run log**: one line in section 8.
Do not rewrite the summary's narrative or the detailed findings: they are the record of what was found. The current state of each finding is in findings.json and `FIX_PLAN.md`.

**Tables file.** `security-audit/TABLES_<YYYY-MM-DD>.md`, same date as the report, written in every `full` run and updated in place by later runs:
```markdown
# Audit tables: <project> (<date>, commit <sha>)
Evidence for [SECURITY_AUDIT_<date>.md](SECURITY_AUDIT_<date>.md). Every cell comes from code that was read, with file:line.
## 1. API inventory          (access-control-and-apis.md §1a; N operations, N rows)
## 2. Tool by tool           (llm-and-ai-apps.md; includes the non-tool channels: structured-output actions, plans, checkpoint files)
## 3. Prompt routes          (llm-and-ai-apps.md)
## 4. Attack surface and threat model   (trust boundaries, STRIDE rows)
## 5. Service contracts      (methodology, "Service contract table"; N values passed, N rows)
## 6. Files read             (read fully / read partly / not read, with counts)
## 7. Web test checklist     (web app or API: one row per test and per extra class in web-pentest-checklist.md (134 + 21 rows): test, result, evidence `file:line`, reason or live check; N tests, N finding / fine / n.a. / open)
```
Section 1 is required for every API. Sections 2 and 3 are required when the app has model-callable tools or an agent loop, section 5 when there are two or more deployable services, section 6 when the repository is above roughly 10,000 lines or 200 files. A section that does not apply keeps its number and one line that says why. A cell that is a finding candidate names the finding ID once it has one.

## Developer brief (every finding) and FIX_PLAN.md
The reader is a developer without a security background and nobody to ask. Each full critical or high write-up ends with a **developer brief** of five short parts (findings in the five-line form carry the same five points there, see "How much to write per finding"), in words a new team member would understand (explain a term the first time it appears):
1. **What is wrong**: one sentence, no acronyms.
2. **What an attacker gets**: the concrete outcome for this app ("can download any customer's invoice"), and who can do it (anyone on the internet / any logged-in user / an admin).
3. **Fix**: the steps, the files and the effort. In a `full` audit take the effort and "needs a human?" from the Index table at the top of each playbook file (all three files, code, platform and mobile, have these columns for every section) and the steps from the topic reference you already loaded. Open a playbook section only in two cases: leaked-secret and CI findings, where the human steps must be exact, and agent findings (fix-playbooks-code.md §41–§50, §63–§71), where the topic reference only names the fix: read that section's **Root-cause fix** bullet. In `fix`, take them from the playbook section. Effort scale (the same everywhere in this skill): **S** = an hour or a few, one place; **M** = about a day, several files or a staged change; **L** = days to weeks: a migration, a design change or coordination with other teams.
4. **Could break**: the legitimate behaviour that changes, and the rollout step that avoids an outage.
5. **You must do**: actions outside the code, or "nothing outside code".

Also write `security-audit/FIX_PLAN.md` on every `full`, `nightly` and `fix` run (update it in place; tick items as they are done). It is the worklist; the report is the evidence. Skeleton:

~~~~markdown
# Security fix plan: <app> (<date>, commit <sha>)
**Where things stand:** 3 critical, 5 high open. 2 need action from you today (section 1).

## 1. Do these first (only a person can)
| # | Action | Type | Why | Where | Exact steps | How to confirm | Finding | Done |
|---|---|---|---|---|---|---|---|---|
| 1 | Rotate the Stripe secret key | closing (blocks `fixed`) | It is in git history; anyone with repo access can charge cards | Stripe dashboard → Developers → API keys | 1) Roll key 2) update `STRIPE_KEY` in the secret manager 3) redeploy 4) revoke the old key | Old key returns 401 | SCA-2026-003 | [ ] |

## 2. Code fixes, in order
| Order | Finding | In plain words | Who | Proof (test) | Status |
|---|---|---|---|---|---|
| 1 | [SCA-2026-001](SECURITY_AUDIT_2026-12-07.md#sca-2026-001) | Anyone can read any invoice by changing the number in the URL | Claude | `test_invoice_other_tenant_404` | fixed |

## 3. Needs a decision or more time
| Finding | Why it can't just be fixed | Options (recommended first) | Stop-gap in place | Review by |
|---|---|---|---|---|

## 3a. Decisions taken for you, and behaviour that changed
| Finding | Decision (the safest option that keeps existing users working) | What users or other systems will notice | How to reverse or choose differently |
|---|---|---|---|

**Pre-existing tests changed** (never deleted). Assertions: `<test file::name>`: old expectation → new expectation, and why (finding ID). Setup only (the test now supplies a token, a signature, a tenant): `<test file::name>`: what was added. Renamed (the old name stated the insecure behaviour): `<test file>`: old name → new name. "None" if none.
**New files**: `<path>`: what it is (test, helper, migration). "None" if none.
**Schema changes**: `<table.column>`: what was added, how it is applied (migration file or start-up statement) and how to undo it. "None" if none.

## 3b. Prove the fixes
The exact commands to install test dependencies and run the new tests, per service, and what a pass looks like. Name test files, not folders (`node --test test/security/` fails on current Node versions), and say how many tests should run: a command that runs zero tests proves nothing. Findings stay `fix_pending` until these pass; then run `/secure-code-auditor verify`.

## 4. Was anything already exploited?
Checks to run on production logs for the critical/high items above, and what result means "get help now".

## 5. Keeping it fixed
Tests added, CI gate status, next scheduled audit.
~~~~

Action **Type** is `closing` (the finding cannot be `fixed` until it is done) or `follow-up` (log checks, notifications, clean-up, live checks after a static test, rotation of secrets that were only reachable through a now-fixed hole; does not block `fixed`). The developer ticks `[x]` in the Done column; that tick is what `verify` reads. An action is `closing` only while the weakness stays usable until it is done; when the code now fails closed and the action only switches a feature back on (set the MCP token, move a server to https), it is `follow-up` (findings-lifecycle.md, "What blocks `fixed`"). One action that closes several findings (one key rotation for three findings that expose the same key) is **one row** whose Finding cell lists every ID; each of those findings stays `fix_pending` until that row is ticked. A `fix_pending` finding that waits on remaining design or code work instead of a person's action (findings-lifecycle.md, "Partly fixed finding") has no row in section 1: it gets a row in section 3, with the finding's `due` as its review date.

Keep the plan short. Section 2 has exactly these six columns, one short phrase per cell, and its Finding cell links to the finding's section in the report. Never copy developer-brief text (fix steps, effort, "could break") into the plan: the report holds it once. Changed files go in `fix.files` in findings.json, not in the table. Other rules for the plan: order by risk, then by dependency (a central auth fix before the 14 routes that need it); group by root cause; every row names its proof; never write "consult a security expert" as a step: write the decision that is needed and the information the decider needs.

## Optional SARIF 2.1.0 output
Emit when the user wants code-scanning integration (e.g., GitHub upload). Shape (verify against the SARIF 2.1.0 schema and GitHub's ingestion docs before relying on extra properties):
```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": {
      "name": "secure-code-auditor", "version": "1.0.0",
      "rules": [{
        "id": "SCA-2026-012", "name": "SqlInjectionOrderBy",
        "shortDescription": { "text": "SQL injection in ORDER BY" },
        "helpUri": "https://cwe.mitre.org/data/definitions/89.html",
        "properties": { "tags": ["security", "CWE-89", "A05:2025"], "security-severity": "9.3" }
      }]
    }},
    "versionControlProvenance": [{ "repositoryUri": "<repo>", "revisionId": "<full SHA>" }],
    "results": [{
      "ruleId": "SCA-2026-012", "level": "error",
      "message": { "text": "request.args['sort'] reaches cursor.execute unparameterized" },
      "locations": [{ "physicalLocation": {
        "artifactLocation": { "uri": "db/query.py" },
        "region": { "startLine": 47 } } }],
      "codeFlows": [{ "threadFlows": [{ "locations": [
        { "location": { "physicalLocation": { "artifactLocation": { "uri": "app/api/orders.py" }, "region": { "startLine": 81 } } } },
        { "location": { "physicalLocation": { "artifactLocation": { "uri": "db/query.py" }, "region": { "startLine": 47 } } } }
      ]}]}],
      "partialFingerprints": { "primaryLocationLineHash": "<stable hash>" }
    }]
  }]
}
```
Level mapping: Critical/High → `error`, Medium → `warning`, Low/Info → `note`.

## Safe-fix protocol
Apply to every fix. Fixes must not break functionality and must produce evidence.
1. **Branch** (git repos; in a plain folder skip branch/commit/PR steps, set `fix.commit` to `uncommitted` and list the changed files per finding in `fix.files`): interactive, work on a branch such as `security/SCA-2026-012-orders-sort-sqli` from the audited SHA, and commit only if the user asked for commits. In CI, stay on the branch the workflow checked out (e.g. `security-audit/nightly`) and never push. Never commit to the default branch.
2. **Failing test first**: add a test that sends the exploit payload (or asserts the missing check) and fails on current code. Whenever the test can run, run it before the fix and see it fail; with no git (or when you will not commit), take a **pre-fix snapshot** before the first edit: copy the whole project tree to a sibling folder outside the repo, leaving out dependency, build and version-control folders (`rsync -a --exclude node_modules --exclude .venv --exclude target --exclude .git ./ ../<project>-prefix/`), and never edit it. Copying only the files you expect to change is not enough, because a test needs the whole tree to run. To show that a test fails before its fix (also a test written after the fix): make a working copy of the snapshot in a scratch folder, copy in the new test file and any new test helper it imports (not the fixed source), make dependencies available the same way as in the project, and run that one test there. It must fail on the assertion about the weakness; a failure from a missing module or a syntax error is not the proof, so write tests against what the old code already has (the route, the tool call), not against a helper the fix adds. With git, a worktree of the audited commit (`git worktree add ../<project>-prefix <sha>`) serves as the snapshot. Tell the developer where the snapshot is; it holds the vulnerable code, so it stays out of the repo and is deleted once `verify` has passed. If nothing can run, write the test first anyway and record it as not executed. Commit it with the fix or just before.
3. **Check the recommendation before you apply it.** The diff in a report is a sketch: open the file, confirm that the names and lines exist, and compare the change with the project's docs and existing tests. If it contradicts them (a role table, an instant-approval feature with a test), keep the feature, close the hole another way and record the decision in `FIX_PLAN.md` section 3a. **Minimal, framework-native fix**: bound parameters, ORM query API, auto-escaping templates, built-in CSRF, DTO/allow-list binding, policy objects, `execFile` argv. No hand-rolled sanitizers when the framework has one. Keep the diff small and scoped to the finding.
4. **Preserve contracts**: same API shape and status codes for legitimate input. If legitimate-but-dangerous input must now be rejected, say so in the PR and offer a feature flag or deprecation path.
5. **Run the full test suite** plus linters/type checks. All previously passing tests must still pass. Keep the run from dirtying the repo: `PYTHONDONTWRITEBYTECODE=1` for Python (plus `-p no:cacheprovider` with pytest), `--no-cache` or `--cache=false` style flags where the runner has them, coverage and snapshot writing off.
6. **Re-scan and re-exploit**: re-run the relevant scanner rule and the original exploit test; both must be clean. No scanner installed: re-run the "Grep first" line of the reference that found the weakness, confirm the old hit is gone, and record `fix.check` by the rule in findings-lifecycle.md: a command that runs verbatim and exits 0 when the weakness is gone, preferably the command that runs the regression test. Run it once and confirm that it ran the test: a command that exits 0 after running zero tests (a name filter that matches nothing) has not passed.
7. **Never weaken a control to make tests pass**: do not disable CSRF, loosen CORS, skip auth in tests globally, add broad `# nosec`/`nosemgrep`/allow-list entries, lower a scanner gate, or delete a failing test. When a previously passing test fails after a fix, decide which of two cases it is:
   - *It relied on the insecure path* (posted an unsigned webhook, logged in without a CSRF token): change the test's **setup** so it uses the secure path (sign the request), and keep its assertions.
   - *It shows a legitimate feature that went through the hole* (a redirect to the help centre, a client sending an extra field): keep the feature working through an allowlist or flag, and keep the test.
   - *A test asserts the insecure behaviour itself* (it expects the note inside the system message, or that a remote server can replace a built-in tool). It may fail after the fix, or still pass because the fix missed that path: search the existing tests for such assertions before you call a fix done. Change the **smallest assertion that conflicts**, keep what the test checks about the feature (the note still reaches the prompt, now in the data block), and never delete it. If the test's **name** states the insecure behaviour ("webhooks that do not sign deliveries are accepted"), rename it to the new expectation, and update any `fix.check` or CI filter that selects it by name.
   Never delete the test. List every changed pre-existing test with the reason in `FIX_PLAN.md` section 3a, assertion changes as "old expectation → new expectation, why", renames as "old name → new name", and setup-only changes separately (and in the PR when there is one). Test-only speed settings (a lower password-hash cost in the test helper) are allowed when one test asserts the production value. A test for a finding you are leaving `open` may be added only as an expected failure or a skip whose reason names the finding ID; say so in `FIX_PLAN.md` section 5. That is not lowering a gate: the suite stays green and the gap stays visible.
8. **Group by root cause**: one central fix (middleware, base class, query helper) beats 14 local patches. But never bundle unrelated fixes; reviewers must be able to approve each change.
9. **Record evidence**: PR description includes finding ID, CWE/OWASP IDs, before/after test names, scan diff, and links back to the report. After merge, record PR URL, **independent reviewer** (not the author, not Claude), head SHA, merge SHA, and date in the report's Appendix D. Set the finding's `status` to `fixed` with `fix.commit`, `fix.pr` and `fix.test` (or `fix.verification`) once the test has passed and closing human actions are done; until then `fix_pending` (findings-lifecycle.md).
10. **Secrets**: rotation/revocation comes first and is done by the user; code changes (moving to a secret manager) follow; history rewriting is last and optional. Never print the secret value: mask it by the SKILL.md rule (at most 4 leading and 4 trailing characters, never more than a quarter of the value in total (both ends together), a vendor prefix such as `ghp_` or `sk_live_` counts towards the leading 4, and values under 16 characters get type and length only). Regression tests and `fix.check` must not contain the secret or a recognisable part of it: compare SHA-256 hashes, or match the vendor's format.
11. **Stop and ask** when a fix needs a design decision (new authorization model, breaking API change, data migration, key rotation) rather than guessing. Unattended, don't ask: record it as an `open` finding with the recommendation.
12. **Schema changes without a migration framework**: only additive changes (a new nullable column or a new table), written so they can run twice without harm (`CREATE TABLE IF NOT EXISTS`; for a column, check that it is missing before `ALTER TABLE ... ADD COLUMN`), placed next to the app's existing schema set-up. Never drop or rewrite data. Record it under "Schema changes" in `FIX_PLAN.md` section 3a with how to undo it. Interactive runs ask first (it is a schema change); unattended runs leave the finding `open`.
13. **Pins you cannot look up** (action commit SHAs, image digests, model revisions, with no network): never invent a commit SHA or digest, and never copy one from memory. If pinning is all the finding needs, leave it `open` with an expected-failure test naming the finding, and put the lookup command in `FIX_PLAN.md` section 3. If another part of the same finding was fixed in code (the container now runs as non-root, the digest is still missing), the finding is `fix_pending`: the passing test covers the fixed part, the expected-failure test covers the pin, and the lookup is a closing action for the developer.
14. **Static policy tests without a parser**: parse the file when the standard toolchain can (JSON, TOML, HCL via the tool). When no parser is available without installing something (YAML with the Python standard library only), a line-based check is acceptable; keep it strict (ignore comment lines, fail when the key is missing) and say "line-based check, no YAML parser" in `fix.verification`.
15. **A fix that spans services** (one side sends something new, the other insists on it): list sender and receiver first, follow the deploy order in fix-playbooks-code.md §75, change the test helpers of all services in the same batch, and keep the finding `fix_pending` until both sides are changed. One change that closes several findings names all of them.
