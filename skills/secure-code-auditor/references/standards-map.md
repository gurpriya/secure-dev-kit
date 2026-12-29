# Standards map: OWASP, CWE, ASVS IDs for findings

Use this file to label every finding with the right IDs. Labels matter: assessors, ticket systems and SARIF consumers key on them. State as of December 2026.

**Labelling rules (apply to every finding)**
1. Give the **most specific (base-level) CWE** you can justify. Prefer CWE-639 over CWE-284 and CWE-89 over CWE-20. MITRE's 2025 list replaced CWE-119 with 120/121/122 for this reason.
2. **Dual-label OWASP Top 10**: `A01:2025 (A10:2021)` for SSRF, `A03:2025 (A06:2021)` for vulnerable components, `A03:2025 (A08:2021)` for CI/CD pipeline findings, and so on. Many orgs still report against 2021.
3. **Dual-label LLM risks**: `LLM06:2025 / LLM03:2026` for Excessive Agency. The 2026 list renumbered the entries.
4. **Version-prefix ASVS IDs**: `v5.0.0-8.2.1`, never bare `8.2.1`. Numbering changes between ASVS versions.
5. Take exact ASVS requirement IDs from the verified table in §5.1. If none fits, use the chapter: `v5.0.0 V8`. These two forms, `v5.0.0-x.y.z` and `v5.0.0 Vn`, are the only ones, in the report and in findings.json: no section form (`V8.2`), no chapter name, no `ASVS` in front. A wrong specific ID is worse than a correct chapter.
6. **Where labels go in findings.json**: `category` = one OWASP Top 10:2025 label (e.g. `A01:2025 Broken Access Control`; API/LLM/CICD IDs may be appended after it). Exactly one: where §6 names alternatives, pick by the rule in that row (hard-coded password, API key or token: A07; hard-coded crypto key: A04; secret literal in a Dockerfile, compose, Helm or CI file: A02; CI/CD pipeline weakness: A03); `cwe` = array of `CWE-<n>`; `asvs` = array of `v5.0.0-x.y.z` from §5.1 (or the chapter, `v5.0.0 V8`, when none fits; no other form); `compliance` = control IDs only when a target was named.

| List | Current edition | Notes |
|---|---|---|
| OWASP Top 10 (web) | 2025 (8th edition) | RC Nov 6 2025; final reported ~Jan 2026. The official site states no date |
| OWASP API Security Top 10 | 2023 | No later edition found |
| OWASP Top 10 for LLM Apps | 2026 (released Aug 4 2026) | 2025 edition (Nov 2024) still widely cited. The 2026 IDs below match the final list OWASP published |
| CWE Top 25 | 2026 (December 2026) | A new list comes out each year around December: check cwe.mitre.org/top25 |
| OWASP ASVS | 5.0.0 (May 30 2025) | ~350 requirements, 17 chapters, levels L1–L3 |
| OWASP Top 10 CI/CD Security Risks | CICD-SEC-1..10 | Use for pipeline findings (see supply-chain-and-cicd.md) |

---

## 1. OWASP Top 10:2025

The ranking draws on 2.8M+ applications. 589 CWEs were analysed and 248 map into the 10 categories. Per-category CWE counts and lists below are from the 2025 release notes; verify against owasp.org/Top10 before quoting a count. Categories are ranked by the share of apps with at least one instance, not by raw counts. A03 and A09 were chosen through the community survey.

### A01:2025 Broken Access Control (2021: A01 + A10 SSRF)
- **What**: users act outside their intended permissions. Covers IDOR, missing function-level checks, CSRF, path traversal, open redirect, CORS misconfiguration and **SSRF** (moved in from A10:2021).
- **How exploited**: change `?acct=123` to `124`; browse to `/admin`; bypass checks that run only in client JS by calling the API with curl; `../../etc/passwd`; `?next=//evil.com`; a URL fetcher pointed at `http://169.254.169.254/latest/meta-data/`; a CSRF auto-submitting form.
- **Code indicators**: `findById(req.params.id)` or `Model.objects.get(pk=...)` with no owner or tenant predicate; handlers missing `@login_required`, `[Authorize]`, `@PreAuthorize` or `requireAuth`; reflected `Origin` together with `Allow-Credentials: true`; `redirect(request.args.get('next'))`; `path.join(root, req.query.f)` without a canonicalize-and-prefix check; `requests.get(user_url)` or `fetch(req.body.url)`; `@csrf_exempt` or `csrf: false`; `chmod 777`; `tempfile.mktemp`.
- **Key CWEs (40 mapped)**: 22, 23, 59, 200, 201, 276, 284, 285, 352, 359, 425, 441, 538, 548, 552, 566, 601, 639, 668, 732, 862, 863, 918, 922, 1275.

### A02:2025 Security Misconfiguration (2021: A05)
- **What**: insecure defaults, debug mode, verbose errors, unneeded features, missing hardening headers, XXE-enabled parsers, permissive cloud storage.
- **How exploited**: default admin credentials; reading `/.git/` or `/.env`; stack traces revealing versions; XXE `<!ENTITY x SYSTEM "file:///etc/passwd">`; billion laughs; Spring Actuator `/heapdump`; public buckets.
- **Code indicators**: `DEBUG = True`, `app.run(debug=True)`, `ALLOWED_HOSTS = ['*']`, `DocumentBuilderFactory` without `disallow-doctype-decl`, `resolve_entities=True`, cookies without `Secure`/`HttpOnly`, missing CSP/HSTS, `management.endpoints.web.exposure.include=*`, `"Principal": "*"`.
- **Key CWEs (16 mapped)**: 15, 16, 260, 315, 489, 526, 547, 611, 614, 776, 942, 1004, 1174.

### A03:2025 Software Supply Chain Failures (2021: A06 Vulnerable and Outdated Components, broadened)
- **What**: compromised or vulnerable build, distribution and update processes; untracked transitive dependencies; weak CI/CD change control. It has the fewest occurrences in the data but the highest average exploit and impact scores.
- **How exploited**: malicious package versions with `preinstall`/`postinstall` payloads (Shai-Hulud worm, 2025; TanStack, May 2026, which shipped with valid SLSA L3 provenance); dependency confusion; poisoned GitHub Actions tags (tj-actions, CVE-2025-30066); pwn-request workflows.
- **Code indicators**: no lockfile; `*`, `latest` or wide ranges on critical deps; `curl ... | sh` in Dockerfiles or CI; `pip install --extra-index-url`; `uses: org/action@main` instead of a full SHA; `pull_request_target` that checks out PR head; `FROM image:latest`.
- **Key CWEs**: 447, 1035, 1104, 1329, 1357, 1395.

### A04:2025 Cryptographic Failures (2021: A02)
- **What**: missing or weak encryption, weak hashing, bad randomness, disabled certificate validation, poor key management.
- **How exploited**: sniffing cleartext; cracking unsalted MD5 or SHA-1 password hashes; predicting `Math.random()` tokens; ECB pattern leakage; padding oracles; MITM when TLS verification is off.
- **Code indicators**: `md5(`, `sha1(` used for passwords, `DES`, `RC4`, `AES/ECB`, `Cipher.getInstance("AES")` (defaults to ECB), static IVs or nonces, `random.random()` for tokens, `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, hard-coded keys, bcrypt cost < 10.
- **Key CWEs (32 mapped)**: 319, 321, 326, 327, 328, 329, 330, 331, 338, 347, 523, 757, 759, 760, 916.

### A05:2025 Injection, including XSS (2021: A03)
- **What**: untrusted data interpreted as code or a command: SQL, NoSQL, OS command, argument, LDAP, XPath, template, expression language, header/CRLF, XSS.
- **How exploited**: `' OR '1'='1' --`, `UNION SELECT`, `SLEEP(5)`; `; id`, `$(whoami)`; `--output=/tmp/x` (argument injection, CWE-88); `"><img src=x onerror=...>`; `{{7*7}}` (SSTI); `{"$ne": null}`; `%0d%0a`.
- **Code indicators**: string-built queries (`f"SELECT`, `+` concatenation, `.raw(`, `.extra(`, `Sequelize.literal`, `$where`); `shell=True`, `child_process.exec`, `Runtime.exec`; `eval`, `new Function`; `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `|safe`, `mark_safe`, `Html.Raw`, `bypassSecurityTrustHtml`; `render_template_string(user)`.
- **Key CWEs (38 mapped)**: 20, 74, 77, 78, 79, 88, 89, 90, 91, 94, 95, 113, 116, 470, 643, 917, 1336.

### A06:2025 Insecure Design (2021: A04)
- **What**: the design itself lacks a control, so fixing the code alone cannot repair it. Covers business logic, missing limits and trust-boundary errors.
- **How exploited**: tampering with a client-computed `price`; reusing a coupon through a race; weak recovery questions; unrestricted file upload; bots scalping inventory.
- **Code indicators**: trusting client-sent `price`, `total`, `role` or `isAdmin`; multi-step flows without server-side state checks; read-modify-write balance updates with no transaction or `FOR UPDATE`; upload handlers that check only `Content-Type` or the extension.
- **Key CWEs**: 73, 256, 266, 269, 311, 312, 362, 434, 436, 501, 522, 602, 693, 799, 841, 1021.

### A07:2025 Authentication Failures (2021: A07 Identification and Authentication Failures, renamed)
- **What**: weak login, session or token handling that allows impersonation.
- **How exploited**: credential stuffing; brute force with no throttling; session fixation; JWT `alg:none` or RS256→HS256 confusion; guessable reset tokens; skipping an MFA step.
- **Code indicators**: login with no rate limit; `jwt.decode(..., verify=False)`, algorithms not pinned, `ignoreExpiration`; no session regeneration after login; `password ==` (non-constant-time); hard-coded `password=`; reset tokens derived from timestamps or user IDs.
- **Key CWEs (36 mapped)**: 259, 287, 288, 290, 294, 295, 306, 307, 346, 384, 521, 620, 640, 798, 1390. Certificate checks that are switched off (295) belong here, not in A04.

### A08:2025 Software or Data Integrity Failures (2021: A08)
- **What**: code or data trusted without integrity checks: insecure deserialization, unsigned updates, CDN scripts without SRI, mass assignment, tampered client state.
- **How exploited**: Java gadget chains (ysoserial); Python `pickle` `__reduce__` RCE; YAML `!!python/object`; `PATCH {"role":"admin"}`; a swapped CDN script.
- **Code indicators**: `pickle.loads`, `yaml.load(` without SafeLoader, `ObjectInputStream.readObject`, `BinaryFormatter`, `TypeNameHandling.All/Auto`, PHP `unserialize(`, `Marshal.load`; `<script src=https://cdn...>` with no `integrity=`; `Object.assign(model, req.body)`, `Model(**request.json)`.
- **Key CWEs (verify)**: 345, 353, 426, 494, 502, 565, 829, 915.

### A09:2025 Security Logging and Alerting Failures (2021: A09 ...Monitoring Failures, renamed)
- **What**: security events not logged, logs without alerting, sensitive data in logs, log injection. OWASP's position is that logging without alerting has minimal value.
- **How exploited**: brute force or IDOR enumeration goes unnoticed; CRLF forges log lines; tokens harvested from logs.
- **Code indicators**: no logging on auth or access-control failures; `log.info(password|token|ssn)`; user input logged without CR/LF neutralization; empty `catch {}`.
- **Key CWEs (5 mapped)**: 117, 221 (verify), 223, 532, 778.

### A10:2025 Mishandling of Exceptional Conditions (new; 2021 had no equivalent)
- **What**: failing open, swallowed errors, unchecked return values, missing rollback, error details leaked to clients.
- **How exploited**: an exception inside an auth check falls through to "allow"; DB error text helps SQLi; a network drop midway through a multi-step transfer with no rollback lets an attacker double-spend; resources leak after an upload error, causing DoS.
- **Code indicators**: `except: pass`, `catch (Exception e) {}`, ignored `err` in Go (`_ = err`); auth logic inside `try` whose `catch` returns true; `printStackTrace()` or `traceback.format_exc()` in responses; `switch` without `default`; missing `finally`/`with`/`defer`; non-transactional multi-step writes.
- **Key CWEs (24 mapped)**: 209, 215, 248, 252, 280, 369, 390, 391, 396, 476, 550, 636, 703, 754, 755, 756.

---

## 2. OWASP API Security Top 10 2023

| ID | Name | Exploit | Code indicator | CWE |
|---|---|---|---|---|
| API1 | Broken Object Level Authorization (BOLA) | Swap IDs: `GET /users/1002/orders`, `DELETE /docs/77`, GraphQL `node(id:)` | Data access keyed on a route or body ID with no owner or tenant predicate and no policy call | 639, 285, 862 |
| API2 | Broken Authentication | Credential stuffing, token forgery, missing token validation | Unverified JWTs, missing `aud`/`iss` checks, no throttling on login or OTP | 287, 307, 347 |
| API3 | Broken Object Property Level Authorization (BOPLA) | Over-exposure (`passwordHash` in a response) or mass assignment `{"role":"admin"}` | `res.json(user)`, `fields='__all__'`, `params.permit!`, `Object.assign(e, req.body)`, `@RequestBody Entity` | 213, 915, 200 |
| API4 | Unrestricted Resource Consumption | `?limit=1000000`, GraphQL alias batching, SMS bombing, huge uploads | No page-size cap, no body limit, no query depth or cost limit, no timeouts, no rate limit | 770, 400, 799 |
| API5 | Broken Function Level Authorization (BFLA) | Regular user calls `POST /api/admin/users`, or swaps `GET` for `DELETE` | Admin routes outside role middleware; role checks only in the UI | 285, 862, 863 |
| API6 | Unrestricted Access to Sensitive Business Flows | Scalping, referral or coupon abuse, comment spam | Purchase or signup flows with no anti-automation | 799, 837 |
| API7 | Server-Side Request Forgery | Webhook or avatar URL pointing at IMDS, localhost, `gopher://`, DNS rebinding | `requests.get(url)`, `axios(req.body.url)`, `RestTemplate.getForObject(userUrl)`, `curl_exec` | 918 |
| API8 | Security Misconfiguration | CORS `*` with credentials, verbose errors, unneeded verbs | Same as A02:2025 | 16, 942, 209 |
| API9 | Improper Inventory Management | Old `/v1` without new auth fixes; `staging.` hosts with prod data | Unrouted or legacy versions still mounted; debug endpoints | 1059 (verify) |
| API10 | Unsafe Consumption of APIs | A partner response carries an injection payload; redirects are followed | Third-party data used in queries or HTML without validation; no timeout or size limit | 20, 345 |

BOLA, BOPLA and BFLA are the highest-yield checks and mostly invisible to SAST. They need route→data-access→ownership reasoning (see access-control-and-apis.md).

### 2.1 Each API Top 10 item → where this skill detects, fixes, builds and proves it

Short names: **AC** = access-control-and-apis.md, **AUTHN** = authn-sessions-tokens.md, **WEB** = web-frontend-and-middleware.md, **PB** = fix-playbooks-code.md, **PLAT** = fix-playbooks-platform.md, **MOB** = fix-playbooks-mobile.md, **R** = recipe number in secure-feature-recipes.md. The CWE column lists only numbers this skill is sure of; "verify" means check cwe.mitre.org before citing. Start every API audit with the inventory table in AC §1a: an endpoint without a row has not been reviewed.

| ID | Detect (sections + their "Grep first" lines) | Fix playbook | Build recipe | Test that proves the fix | CWE |
|---|---|---|---|---|---|
| API1 BOLA | AC §1, §1a, §2, §3, §5a; GraphQL `node` AC §11; gRPC AC §12; sockets AC §13 | PB §13 (also §39, §60, §61) | R1, R2, R24, R31 | User A requests B's object on every verb, nested, bulk and `include` path, and every API version → 404/403 | 639, 862, 863 |
| API2 Broken Authentication | AUTHN §4, §6 (JWT), §7 (OAuth/OIDC), §9–§9c (API keys, mTLS, signing, cookie vs token); AC §14 | PB §17, §18, §20, §23, §51, §52, §62 | R4, R6, R8, R9, R33, R34 | Forged, expired, wrong-audience or wrong-type token → 401; N+1th guess → 429; replayed code, refresh token or signed request → refused | 287, 306, 307, 347 |
| API3 BOPLA (mass assignment + data exposure) | AC §4, §11 (field-level), §12 (field masks), §15 (typed input, schema) | PB §15, §16 | R1, R12, R24 | Body with `role`/`tenantId` → ignored or 400; response has no field outside the DTO; hidden field not sortable or filterable | 915, 213 |
| API4 Unrestricted Resource Consumption | AC §6, §11, §12, §13, §19 | PB §23, §31, §39, §50, §53 | R12, R18, R24, R26 | Over-limit page, body, bulk, depth, alias count or message size → rejected before the work; spoofed `X-Forwarded-For` still limited | 770, 400, 799 |
| API5 BFLA | AC §5 (incl. verb tricks), §14, §15 (method override) | PB §14, §57, §58, §60 | R1, R10, R31, R32 | Wrong role on every admin operation → 403, for every verb, version and entry path (gateway, direct, gRPC) | 285, 862 |
| API6 Sensitive Business Flows | AC §7; WEB §14 | PB §32, §33, §54 | R17, R18 | Step called out of order → refused; coupon twice in parallel → one success; existing vs unknown account → identical response | 841, 799, 837 |
| API7 SSRF | AC §8, §16 (outbound webhooks), §18 (WS-Addressing) | PB §12 | R15 | Internal, encoded and redirecting URLs, and a name that re-resolves to a private address → refused | 918 |
| API8 Security Misconfiguration | WEB §3 (CSRF on JSON APIs), §4 (CORS), §5 (headers, HSTS), §11–§13, §16; AC §14, §15, §18 | PB §6, §9, §10, §28, §35, §58, §59; PLAT §4, §21, §24 | R20, R21, R23, R32 | Cross-origin request with credentials → no CORS grant; non-JSON body → 415; error → generic; authenticated response → `no-store` | 942, 352, 209, 611, 444, 524 |
| API9 Improper Inventory Management | AC §1a (inventory table), §9 | PB §55; PLAT §20, §24 | R32 | Every mounted version passes the same authz tests; a route missing from the spec fails CI; docs and debug URLs → 404 in production config | 1059 (verify) |
| API10 Unsafe Consumption of APIs | AC §10, §16 (inbound webhooks) | PB §56, §26, §34 | R15, R16 | Fake upstream sends wrong types, script text, a redirect to an internal host, an endless body → each handled safely | 20, 345, 295 |

### 2.2 API attack classes beyond the Top 10 names → section, playbook, recipe

| Class | Detect | Fix playbook | Recipe |
|---|---|---|---|
| IDOR via nested, bulk/batch, include/expand/fields/sort, second lookup paths; UUID vs sequential IDs | AC §2 | PB §13 | R1, R12 |
| Verb tampering, HEAD/OPTIONS, method-override headers | AC §5, §15 | PB §14, §58 | R1 |
| Content-type confusion (JSON vs form vs XML), duplicate parameters and JSON keys, type juggling, NoSQL operators | AC §15; WEB §14a | PB §58, §2, §6 | R1 |
| Schema validation missing (request and response) | AC §15, §4 | PB §15, §16, §58 | R1, R32 |
| Pagination and size caps, time limits | AC §6 | PB §53 | R12 |
| Rate-limit bypass (forwarded-IP spoofing, wrong key, path variants, aliases) | AC §6 | PB §23 | R18 |
| Race conditions, limit overrun, double spend | WEB §14 | PB §32 | R17 |
| Idempotency keys, replay, HMAC request signing | AC §17; AUTHN §9b | PB §62 | R33 |
| Price/quantity tampering, step skipping, coupon stacking, enumeration, scraping | AC §7 | PB §33, §54 | R17, R18 |
| Cache headers on authenticated responses, web cache deception and poisoning | WEB §12 | PB §59 | R20 |
| CORS (reflected, `null`, regex mistakes, credentials) | WEB §4 | PB §10 | R23 |
| CSRF on cookie-authenticated JSON APIs | WEB §3 | PB §9 | R1, R23 |
| Open redirect; Host header | WEB §7, §13 | PB §11, §35 | R8 |
| Request smuggling, hop-by-hop header trust | WEB §11 | PB §57 (mostly infrastructure) | R32 |
| Gateway-only auth, identity headers, path-normalisation mismatch, internal/admin APIs | AC §14 | PB §57; PLAT §20 | R32 |
| Old versions, shadow and zombie APIs, documentation drift, exposed Swagger/GraphiQL, debug endpoints | AC §1a, §9 | PB §55; PLAT §24 | R32 |
| JWT (alg none, RS/HS confusion, `kid`/`jku`/`x5u`/`jwk`, missing claims, weak secret, in URL, no revocation) | AUTHN §6 | PB §18 | R4 |
| OAuth 2.0 / OIDC (redirect URI, state/PKCE, implicit, Referer leak, scopes, mix-up, refresh reuse, public-client secret, device code) | AUTHN §7 | PB §51 | R8, R34 |
| API keys (query string, unhashed, compare, scope/rotation/expiry, leaks) | AUTHN §9 | PB §52 | R9 |
| mTLS and service-to-service trust; cookie vs token confusion | AUTHN §9a, §9c | PB §17, §57 | R9, R32 |
| GraphQL (introspection, depth/cost/alias/batch, field authz, `node`, mutations, CSRF, subscriptions, errors, persisted queries, federation, injection, uploads) | AC §11 | PB §39 | R24 |
| gRPC (reflection, per-method authz, plaintext, size limits, metadata trust, transcoding) | AC §12 | PB §60 | R31 |
| WebSocket and SSE (origin, handshake-only auth, per-message authz, limits, token in URL) | AC §13 | PB §61 | R25 |
| Webhooks inbound (signature, replay, raw body) and outbound (SSRF, secrets, redirects, rebinding) | AC §16 | PB §34, §12 | R16, R15 |
| SOAP/XML (XXE, SOAPAction spoofing, WS-Security signature wrapping) | AC §18 | PB §6 | — |
| Tenant isolation; file upload/download; export endpoints | AC §3, §5a; WEB §10 | PB §13, §29, §4, §36 | R2, R11, R13 |
| Verbose errors; tokens and PII in logs; TLS/HSTS; default credentials | WEB §16, §5 | PB §27, §28; PLAT §4, §21 | R21, R28 |
| Mobile-only APIs relying on client checks; certificate pinning assumptions | mobile-apps.md §3, §11; AC §9 | PB §14, §33 | R27 |
| LLM and agent endpoints (cost-based DoS, tool-call APIs) | AC §19; llm-and-ai-apps.md §4, §8 | PB §49, §50 | R26 |
| Agent-to-agent (A2A) task endpoints; MCP client sampling and token stores; model caches, guardrails, plugins | llm-and-ai-apps.md §10, §12, §13 | PB §63, §42, §65, §66, §70 | R26 |
| Home-made signed links (expiry or object outside the signature) | AC §5a | PB §62 | — |

---

## 3. OWASP Top 10 for LLM Applications: 2025 and 2026

| Risk | 2025 ID | 2026 ID | Code indicator |
|---|---|---|---|
| Prompt Injection (2026 adds cross-modal: images and audio) | LLM01 | LLM01 | Retrieved docs, emails or tool output concatenated into prompts unmarked; user text placed in a `system` message |
| Sensitive Information Disclosure | LLM02 | LLM02 | Secrets or PII in prompts; full prompt and completion logging; RAG with no per-user filter |
| Supply Chain | LLM03 | LLM04 | `torch.load` without `weights_only=True`; `trust_remote_code=True`; unpinned model revisions |
| Data and Model Poisoning (2026 adds fine-tuning subversion) | LLM04 | LLM05 | Ingestion of untrusted uploads into training or RAG with no validation or provenance |
| Improper Output Handling | LLM05 | LLM10 | `eval(completion)`, `cursor.execute(llm_sql)`, `innerHTML = completion`, `shell=True` with model output; markdown-image exfiltration |
| Excessive Agency | LLM06 | LLM03 | Generic `run_shell`/`execute_sql`/`http_request` tools; broad service tokens; no confirmation on destructive tools |
| System Prompt Leakage → Hidden Context Exposure | LLM07 | LLM08 | API keys, connection strings or authorization rules in prompt templates |
| Vector and Embedding Weaknesses | LLM08 | LLM09 | `similarity_search(q)` with no `tenant_id` or ACL filter; shared index across tenants |
| Misinformation | LLM09 | LLM07 | Auto-installing LLM-suggested packages (slopsquatting); unreviewed generated code |
| Unbounded Consumption | LLM10 | LLM06 | No `max_tokens`, no per-user quota, uncapped agent loops |

At the code level, LLM output handling is an ordinary A05 injection with the model as the taint source. Add `completion.choices[0].message.content`, `response.text` and tool-call arguments to the source list. Any authorization decision delegated to the model is a design flaw (A06 + A01). OWASP also publishes an Agentic Top 10 (2026); read it alongside the LLM list for agent tooling (llm-and-ai-apps.md maps ASI01 to ASI10 to its sections). Detail lives in llm-and-ai-apps.md.

---

## 4. CWE Top 25 (2026)

| Rank | CWE | Name | Δ vs 2025 | OWASP 2025 home |
|---|---|---|---|---|
| 1 | 79 | Cross-site Scripting | 0 | A05 |
| 2 | 78 | OS Command Injection | +7 | A05 |
| 3 | 89 | SQL Injection | −1 | A05 |
| 4 | 306 | Missing Authentication for Critical Function | +17 | A07 |
| 5 | 284 | Improper Access Control | +14 | A01 |
| 6 | 94 | Code Injection | +4 | A05 |
| 7 | 22 | Path Traversal | −1 | A01 |
| 8 | 502 | Deserialization of Untrusted Data | +7 | A08 |
| 9 | 416 | Use After Free | −2 | memory safety |
| 10 | 862 | Missing Authorization | −6 | A01 |
| 11 | 20 | Improper Input Validation | +7 | A05 |
| 12 | 787 | Out-of-bounds Write | −7 | memory safety |
| 13 | 918 | Server-Side Request Forgery | +9 | A01 |
| 14 | 287 | Improper Authentication | new | A07 |
| 15 | 434 | Unrestricted Upload of Dangerous File Type | −3 | A06 |
| 16 | 122 | Heap-based Buffer Overflow | 0 | memory safety |
| 17 | 288 | Authentication Bypass Using an Alternate Path or Channel | new | A07 |
| 18 | 269 | Improper Privilege Management | new | A06 |
| 19 | 121 | Stack-based Buffer Overflow | −5 | memory safety |
| 20 | 125 | Out-of-bounds Read | −12 | memory safety |
| 21 | 200 | Exposure of Sensitive Information | −1 | A01 |
| 22 | 863 | Incorrect Authorization | −5 | A01 |
| 23 | 693 | Protection Mechanism Failure | new | A06 |
| 24 | 77 | Command Injection | −1 | A05 |
| 25 | 98 | PHP Remote File Inclusion (user input in `include`/`require`) | new | A05 |

Source: cwe.mitre.org/top25, 2026 list (December 2026). Dropped since the 2025 list: 352 (CSRF), 476, 639 (IDOR), 770, 120. They are still valid CWEs to cite, and IDOR is still one of the most common findings: a lower rank is no reason to look less. Six of the 25 fall under A01:2025 Broken Access Control (22, 200, 284, 862, 863, 918), and three of those are pure authorization checks (284, 862, 863). Scanners find few of them, which is why the audit prioritizes access control.

**Retired CWEs, never cite:** 613 (session expiry): use 1463 for a timeout that is too long or missing, 1464 for a session that logout or a password change does not end. 377 (temporary files): use 367 for the race on a predictable name, 378 for loose permissions. OWASP's own category pages may still list the old numbers.

---

## 5. OWASP ASVS 5.0.0

- **Levels** (cumulative): **L1** is the minimum first layer of defence and the most critical, easily testable controls. **L2** is the recommended standard for most apps handling sensitive data. **L3** is high assurance: high-value transactions, medical, critical infrastructure. Default the audit to L2 unless the user specifies otherwise. Use L3 for PAN, PHI or safety-critical systems.
- **ID format**: `v5.0.0-<chapter>.<section>.<requirement>`, e.g. `v5.0.0-1.2.5`. The 4.x chapter numbering (V1 Architecture … V14 Config) is obsolete. Do not mix 4.x and 5.x IDs.
- **Documentation requirements** (documented decisions, threat models) cannot be verified from code. Report them as "Manual verification needed", not as pass or fail.

| Chapter | What an automated code audit checks | Maps to |
|---|---|---|
| V1 Encoding and Sanitization | Context-aware output encoding; parameterized queries; command, LDAP, XPath and template injection; HTML sanitization of rich text; safe deserialization | A05, A08; CWE-79/89/78/94/502 |
| V2 Validation and Business Logic | Server-side allow-list validation; step sequencing; anti-automation; race conditions and atomic updates | A06, API6; CWE-20/841/362 |
| V3 Web Frontend Security | CSP, cookie flags, HSTS, CORS, CSRF defences, `nosniff`, `frame-ancestors`, SRI on external scripts | A02, A01; CWE-352/1021/1275 |
| V4 API and Web Service | HTTP method handling, content-type checks, GraphQL depth and cost limits, WebSocket auth | API4, API8 |
| V5 File Handling | Upload type and size limits, filename traversal, storage outside webroot, zip-slip and zip bombs | A01, A06; CWE-22/434/409 |
| V6 Authentication | No composition rules, breached-password check, MFA, brute-force throttling, no default or hard-coded credentials | A07, API2; CWE-287/307/798 |
| V7 Session Management | ID rotation on login, timeouts, server-side logout invalidation, cookie attributes | A07; CWE-384/1463/1464 |
| V8 Authorization | Object, function and field-level checks; deny by default; tenant isolation | A01, API1/3/5; CWE-862/863/639/915 |
| V9 Self-contained Tokens | Signature verification, algorithm allow-list, `exp`/`nbf`/`aud`/`iss` validation, key confusion | A07, A08; CWE-347 |
| V10 OAuth and OIDC | PKCE, exact redirect URI match, `state`/`nonce`, audience, no implicit or ROPC grant | A07; CWE-601/352 |
| V11 Cryptography | Approved algorithms, CSPRNG, password hashing (Argon2id/scrypt/bcrypt/PBKDF2), no ECB, unique IVs, key management, crypto inventory | A04; CWE-327/328/330/916 |
| V12 Secure Communication | TLS 1.2+; certificate validation enabled in every outbound client | A04; CWE-295/319 |
| V13 Configuration | No secrets in source; debug off; minimal exposed endpoints; dependency hygiene | A02, A03, API9; CWE-798/489/1104 |
| V14 Data Protection | Data classification; no sensitive data in URLs, logs or caches; client-side storage | A04, LLM02; CWE-200/359/532 |
| V15 Secure Coding and Architecture | Dependency management and SBOM, mass-assignment protection, concurrency safety, isolating dangerous functionality | A03, A06, A08; CWE-915/362/1104 |
| V16 Security Logging and Error Handling | Security event logging, log-injection prevention, no secrets in logs, generic errors, fail closed | A09, A10; CWE-117/209/532/636/755 |
| V17 WebRTC | TURN, SRTP and DTLS settings; only if WebRTC is used | n/a |

Exact requirement IDs for common findings are in §5.1 below, verified against the official ASVS 5.0.0 export. For anything not in that table, cite the chapter as `v5.0.0 Vn`.

### 5.1 Exact requirement IDs for common findings

Every ID and level below was checked against the official ASVS 5.0.0 export. Paraphrases are this skill's own wording, not the requirement text. Levels are listed in the same order as the IDs. "No exact match found" means the standard has no single requirement for that finding: cite its chapter as `v5.0.0 Vn` (the section name in the cell is only for finding the place), and do not invent a number.

| Finding type | ASVS 5.0.0 requirement ID(s) | Level | What the requirement asks for (paraphrase) |
|---|---|---|---|
| SQL / NoSQL / ORM injection | `v5.0.0-1.2.4` | L1 | Database queries are parameterized or otherwise injection-safe |
| OS command injection | `v5.0.0-1.2.5` | L1 | OS calls use parameterized invocation or contextual escaping |
| LDAP injection | `v5.0.0-1.2.6` | L2 | LDAP queries are protected against injected input |
| XPath injection | `v5.0.0-1.2.7` | L2 | XPath queries are parameterized or precompiled |
| XML external entities (XXE) | `v5.0.0-1.5.1` | L1 | XML parsers run restrictively with external entity resolution off |
| Server-side template injection | `v5.0.0-1.3.7` | L2 | Templates are never built from untrusted input |
| `eval` / dynamic code or expression-language execution | `v5.0.0-1.3.2` | L1 | Dynamic code execution is avoided; unavoidable input is sanitized first |
| Unsafe deserialization | `v5.0.0-1.5.2` | L2 | Untrusted data is deserialized only with type allowlists and safe mechanisms |
| XSS, stored or reflected (HTML output encoding) | `v5.0.0-1.2.1` | L1 | Output is encoded for the exact HTML, attribute, CSS or header context |
| XSS in JavaScript / JSON context | `v5.0.0-1.2.3` | L1 | Data placed into script or JSON content is escaped |
| XSS via `javascript:` / unsafe URL building | `v5.0.0-1.2.2` | L1 | Built URLs are context-encoded and limited to safe schemes |
| DOM XSS (`innerHTML` and similar sinks) | `v5.0.0-3.2.2` | L1 | Text content is rendered with safe DOM functions, not as HTML |
| HTML sanitization of rich text (and SVG) | `v5.0.0-1.3.1`, `v5.0.0-1.3.4` | L1, L2 | Untrusted HTML goes through a proven sanitizer; SVG scripting is stripped |
| HTTP header / CRLF injection | `v5.0.0-1.2.1`, `v5.0.0-4.2.4` | L1, L3 | Header values are encoded; CR and LF in header fields are rejected |
| CSRF | `v5.0.0-3.5.1`, `v5.0.0-3.5.2`, `v5.0.0-3.5.3` | L1, L1, L1 | Sensitive requests are proven same-origin and use non-safe HTTP methods |
| CORS misconfiguration | `v5.0.0-3.4.2` | L1 | Allowed origin is fixed or allowlisted; wildcard only for non-sensitive responses |
| `postMessage` without origin check | `v5.0.0-3.5.5` | L2 | Messages from untrusted origins or with bad syntax are dropped |
| Open redirect | `v5.0.0-3.7.2` | L2 | Automatic redirects to external hosts are limited to an allowlist |
| SSRF | `v5.0.0-1.3.6`, `v5.0.0-13.2.4`, `v5.0.0-15.3.2` | L2, L2, L2 | Outbound targets are allowlisted and validated; backend clients do not follow redirects |
| Path traversal / LFI / RFI | `v5.0.0-5.3.2` | L1 | File paths come from trusted data, or user filenames are strictly validated |
| Zip slip (archive path traversal) | `v5.0.0-5.3.3` | L3 | Decompression ignores path information supplied inside the archive |
| File upload: type validation | `v5.0.0-5.2.2` | L1 | Extension is expected and file content matches that type |
| File upload: size limits and zip bombs | `v5.0.0-5.2.1`, `v5.0.0-5.2.3` | L1, L2 | File size is capped; archives are checked for unpacked size and count |
| File upload: storage and execution | `v5.0.0-5.3.1`, `v5.0.0-3.2.1` | L1, L1 | Uploaded files never execute server-side or render in the wrong browser context |
| Mass assignment | `v5.0.0-15.3.3` | L2 | Writable fields are restricted per controller and action |
| IDOR / object-level authorization (BOLA) | `v5.0.0-8.2.2` | L1 | Access to each data item requires explicit permission for that item |
| Function-level authorization (BFLA) | `v5.0.0-8.2.1` | L1 | Each function is restricted to consumers explicitly permitted to call it |
| Field-level authorization (BOPLA) | `v5.0.0-8.2.3` | L2 | Read and write access to individual fields is permission-checked |
| Excess data in responses (data minimization) | `v5.0.0-15.3.1`, `v5.0.0-14.2.6` | L1, L3 | Responses carry only needed fields; sensitive values are minimized or masked |
| Authorization enforced only client-side | `v5.0.0-8.3.1` | L1 | Authorization rules run in a trusted server-side layer |
| Tenant isolation failure | `v5.0.0-8.4.1` | L2 | Cross-tenant controls stop operations from touching other tenants |
| Missing authentication on an endpoint | V6.3 General Authentication Security: no exact match found | n/a | Nearest: `v5.0.0-6.3.4` (L2, consistent pathways) and `v5.0.0-8.2.1` (L1) |
| Unauthenticated service-to-service calls | `v5.0.0-13.2.1` | L2 | Backend component calls are authenticated with non-static, individual credentials |
| Password hashing / storage | `v5.0.0-11.4.2` | L2 | Passwords are stored with an approved slow key-derivation function |
| Password policy: length and composition | `v5.0.0-6.2.1`, `v5.0.0-6.2.5`, `v5.0.0-6.2.9` | L1, L1, L2 | Minimum 8 characters, no composition rules, 64 or more allowed |
| Password policy: common and breached passwords | `v5.0.0-6.2.4`, `v5.0.0-6.2.12` | L1, L2 | New passwords are checked against common and breached password sets |
| Credential stuffing / login rate limiting | `v5.0.0-6.3.1` | L1 | Brute-force and stuffing controls are implemented as documented |
| Missing MFA | `v5.0.0-6.3.3` | L2 | Access needs multi-factor or combined single-factor authentication |
| OTP reuse or OTP brute force | `v5.0.0-6.5.1`, `v5.0.0-6.6.3` | L2, L2 | One-time codes work once; out-of-band codes are rate limited |
| Password reset flow and tokens | `v5.0.0-6.4.3`, `v5.0.0-6.4.1` | L2, L1 | Reset cannot bypass MFA; system-issued codes are random and short-lived |
| Default accounts / default credentials | `v5.0.0-6.3.2`, `v5.0.0-13.2.3` | L1, L2 | No default user accounts; service credentials are not vendor defaults |
| User enumeration | `v5.0.0-6.3.8` | L3 | Failed logins, registration and reset do not reveal valid accounts |
| Session ID generation | `v5.0.0-7.2.3` | L1 | Session reference tokens are unique, CSPRNG-made, with 128 bits of entropy |
| Session fixation / no rotation on login | `v5.0.0-7.2.4` | L1 | A fresh session token is issued at authentication; the old one ends |
| Session timeout | `v5.0.0-7.3.1`, `v5.0.0-7.3.2` | L2, L2 | Inactivity and absolute lifetime limits force re-authentication |
| Logout does not invalidate session | `v5.0.0-7.4.1` | L1 | Terminated sessions, including self-contained tokens, cannot be used again |
| Cookie attributes: `Secure` and name prefixes | `v5.0.0-3.3.1`, `v5.0.0-3.3.3` | L1, L2 | Cookies are `Secure` with `__Secure-` or `__Host-` prefix |
| Cookie attributes: `HttpOnly` | `v5.0.0-3.3.4` | L2 | Script-inaccessible values use `HttpOnly` and travel only via `Set-Cookie` |
| Cookie attributes: `SameSite` | `v5.0.0-3.3.2` | L2 | `SameSite` is set to suit each cookie's purpose |
| JWT signature not verified | `v5.0.0-9.1.1` | L1 | Token signature or MAC is validated before contents are trusted |
| JWT algorithm confusion / `alg: none` / untrusted key | `v5.0.0-9.1.2`, `v5.0.0-9.1.3` | L1, L1 | Algorithms are allowlisted without `none`; keys come from preconfigured trusted sources |
| JWT expiry not checked | `v5.0.0-9.2.1` | L1 | Tokens are accepted only inside their `nbf`/`exp` window |
| JWT audience or token type not checked | `v5.0.0-9.2.3`, `v5.0.0-9.2.2` | L2, L2 | Service accepts only tokens meant for it and of the right type |
| OAuth redirect URI validation | `v5.0.0-10.4.1` | L1 | Redirect URIs match a per-client pre-registered list exactly |
| OAuth: PKCE missing | `v5.0.0-10.4.6`, `v5.0.0-10.2.1` | L2, L2 | Authorization server requires PKCE for code grant; client uses PKCE or `state` |
| OAuth: `state` / login CSRF / `nonce` | `v5.0.0-10.2.1`, `v5.0.0-10.1.2`, `v5.0.0-10.5.1` | L2, L2, L2 | Flow values are unguessable and session-bound; ID Token `nonce` is checked |
| OAuth: implicit or password grant enabled | `v5.0.0-10.4.4` | L1 | Clients get only needed grants; implicit and password grants are barred |
| Secrets in source code / secret management | `v5.0.0-13.3.1` | L2 | Secrets live in a secrets manager, never in source or build artifacts |
| Weak cipher or mode (ECB, unauthenticated encryption) | `v5.0.0-11.3.1`, `v5.0.0-11.3.2`, `v5.0.0-11.3.3` | L1, L1, L2 | No ECB or weak padding; approved ciphers; ciphertext is integrity-protected |
| Weak hash (MD5, SHA-1) | `v5.0.0-11.4.1` | L1 | Only approved hash functions are used for cryptographic purposes |
| IV or nonce reuse | `v5.0.0-11.3.4` | L3 | Nonces and IVs are never reused for a key and data pair |
| Insecure random number generation | `v5.0.0-11.5.1` | L2 | Unguessable values come from a CSPRNG with 128 bits of entropy |
| Non-constant-time secret comparison | `v5.0.0-11.2.4` | L3 | Cryptographic operations and comparisons do not short-circuit |
| Key management and key strength | `v5.0.0-11.1.1`, `v5.0.0-11.2.3`, `v5.0.0-13.3.3` | L2, L2, L3 | Key lifecycle policy exists; 128-bit security minimum; keys stay in an isolated module |
| Missing TLS / cleartext transport / old TLS versions | `v5.0.0-12.2.1`, `v5.0.0-12.3.1`, `v5.0.0-12.1.1` | L1, L2, L1 | TLS on all external and internal connections; only current TLS versions |
| TLS certificate validation disabled | `v5.0.0-12.3.2`, `v5.0.0-12.3.4` | L2, L2 | TLS clients validate server certificates; internal services trust specific CAs only |
| Security headers: CSP | `v5.0.0-3.4.3` | L2 | A CSP restricts script and resource loading to trusted sources |
| Security headers: HSTS | `v5.0.0-3.4.1` | L1 | HSTS is sent on all responses with at least one year max-age |
| Security headers: `X-Content-Type-Options` | `v5.0.0-3.4.4` | L2 | Every response sends `nosniff` |
| Security headers: clickjacking / `frame-ancestors` | `v5.0.0-3.4.6` | L2 | CSP `frame-ancestors` blocks embedding by default |
| Missing Subresource Integrity on external assets | `v5.0.0-3.6.1` | L3 | Externally hosted assets are static, versioned and SRI-checked |
| Sensitive data in logs | `v5.0.0-16.2.5` | L2 | Logging honours data protection level; credentials are not logged, tokens masked |
| Security event logging missing | `v5.0.0-16.3.1`, `v5.0.0-16.3.2`, `v5.0.0-16.3.3` | L2, L2, L2 | Authentication events, authorization failures and control-bypass attempts are logged |
| Log injection | `v5.0.0-16.4.1` | L2 | Logged data is encoded so entries cannot be forged |
| Error handling: stack traces and internals leaked | `v5.0.0-16.5.1` | L2 | Clients get a generic error without internal details |
| Fail-open / swallowed exceptions | `v5.0.0-16.5.3` | L2 | Errors fail closed; exceptions never let a transaction proceed |
| Debug features or dev code in production | `v5.0.0-13.4.2`, `v5.0.0-15.2.3`, `v5.0.0-13.4.5` | L2, L2, L2 | Debug modes off; no test or dev functionality; internal docs and monitoring endpoints hidden |
| Exposed `.git` / source control metadata | `v5.0.0-13.4.1` | L1 | Deployments contain no reachable source control folders |
| Vulnerable or outdated components | `v5.0.0-15.2.1` | L1 | Components stay within documented update and remediation time frames |
| No SBOM / dependency confusion | `v5.0.0-15.1.2`, `v5.0.0-15.2.4` | L2, L3 | Third-party inventory is kept; dependencies resolve from expected repositories |
| Race conditions / TOCTOU | `v5.0.0-15.4.2`, `v5.0.0-15.4.1`, `v5.0.0-2.3.4`, `v5.0.0-2.3.3` | L3, L3, L2, L2 | Check-and-use is atomic; shared state synchronized; business operations lock and roll back |
| Business-logic limits and step skipping | `v5.0.0-2.3.2`, `v5.0.0-2.3.1` | L2, L1 | Documented business limits are enforced; flows run in order without skipped steps |
| Anti-automation / resource exhaustion | `v5.0.0-2.4.1`, `v5.0.0-15.2.2` | L2, L2 | Excessive calls are throttled; costly functionality is protected against overuse |
| Validation only client-side / missing input validation | `v5.0.0-2.2.2`, `v5.0.0-2.2.1` | L1, L1 | Input is validated server-side against allowlists or expected structure |
| GraphQL query limits and introspection | `v5.0.0-4.3.1`, `v5.0.0-4.3.2` | L2, L2 | Depth, amount or cost limits apply; introspection is off in production |
| WebSocket origin check / plaintext WebSocket | `v5.0.0-4.4.2`, `v5.0.0-4.4.1` | L2, L1 | Handshake `Origin` is allowlisted; all connections use WSS |
| Sensitive data in URL / query string | `v5.0.0-14.2.1` | L1 | Sensitive values travel in body or headers, never the URL |
| Client-side storage of tokens or sensitive data | `v5.0.0-14.3.3`, `v5.0.0-3.3.4`, `v5.0.0-10.1.1` | L2, L2, L2 | Browser storage holds no sensitive data; session tokens stay script-inaccessible; OAuth tokens kept server-side |
| Cache controls for sensitive data | `v5.0.0-14.3.2`, `v5.0.0-14.2.2` | L2, L2 | `Cache-Control: no-store` for browsers; server-side caches hold no sensitive data |
| HTTP request smuggling / message parsing | `v5.0.0-4.2.1`, `v5.0.0-4.2.2` | L2, L3 | All components agree on message boundaries; `Content-Length` matches framing |
| Host header validation | V4.1 Generic Web Service Security: no exact match found | n/a | Nearest: `v5.0.0-4.1.3` (L2), which covers intermediary-set headers, not `Host` |
| Spoofable `X-Forwarded-*` / client IP headers | `v5.0.0-4.1.3`, `v5.0.0-15.3.4` | L2, L2 | End users cannot override proxy-set headers; real client IP is passed reliably |
| Prototype pollution | `v5.0.0-15.3.6` | L2 | JavaScript is written to prevent prototype pollution |
| ReDoS | `v5.0.0-1.3.12` | L3 | Regular expressions avoid exponential backtracking on untrusted input |
| Memory safety (overflow, use-after-free) | `v5.0.0-1.4.1`, `v5.0.0-1.4.2`, `v5.0.0-1.4.3` | L2, L2, L2 | Memory-safe operations, integer overflow checks, freed memory not reused |
| Webhook signature not verified | V13 Configuration (no exact requirement) | n/a | Nearest: `v5.0.0-13.2.1` (L2, calls between components are authenticated). Lead with CWE-345/347 |
| Client-controlled price, amount or total | V2 Validation and Business Logic (no exact requirement) | n/a | Nearest: `v5.0.0-2.2.2` (L1, server-side validation) and `v5.0.0-2.3.2` (L2, business limits enforced). Lead with CWE-602/472 |
| CSV / formula injection in exports | V1 Encoding and Sanitization, V1.2 (exact ID not verified here) | n/a | Cite `v5.0.0 V1`; cells starting with `=`, `+`, `-`, `@`, tab or CR must be neutralised. Lead with CWE-1236 |
| CI/CD pipeline findings (untrusted PR code with secrets, script injection, unpinned actions, over-privileged token) | V15 Secure Coding and Architecture (no exact requirement) | n/a | ASVS is an application standard: lead with `CICD-SEC-<n>` and the CWE; nearest `v5.0.0-15.2.4` (L3) only for dependency or action sources |
| Hard-coded fallback secret (`env or 'changeme'`) | `v5.0.0-13.3.1` | L2 | Same requirement as secrets in source; add CWE-1188 |
| Agent and LLM findings (tools, MCP, memory, approvals, agent-to-agent endpoints, plugins, guardrails, model caches) | ASVS 5.0.0 has no requirements written for LLM features | n/a | Cite the row of the web class the weakness comes down to (a tool or endpoint without its own check: the BFLA, BOLA or tenant-isolation row; an unauthenticated agent endpoint: the "Missing authentication" row; code or command execution through a tool or plugin: the `eval` or OS command row; outbound fetch: the SSRF row; rendering: the XSS rows) and lead with the LLM Top 10 IDs of both editions and the CWE |
| Dynamic dispatch on a name chosen by a user or a model (unsafe reflection) | V1 Encoding and Sanitization (no exact requirement) | n/a | Nearest: `v5.0.0-1.3.2` (L1, dynamic code execution avoided). Lead with CWE-470 |
| Argument injection (a value read as a command-line option) | `v5.0.0-1.2.5` | L1 | Same requirement as OS command injection; add CWE-88 |
| Untrusted search path or environment for a child process (`PATH`, `HOME`, working directory) | V15 Secure Coding and Architecture (no exact requirement) | n/a | Cite `v5.0.0 V15`; lead with CWE-426/CWE-427 |
| Audit log that the application, a tenant or an agent can change or delete | V16 Security Logging and Error Handling (exact ID not verified here) | n/a | Cite `v5.0.0 V16` (protection of logs); lead with A09:2025 and CWE-862 for the missing restriction |
| API inventory gaps: undocumented (shadow) routes, old versions still mounted, spec drift | V4 API and Web Service / V13 Configuration (no exact requirement) | n/a | Lead with API9:2023 and the CWE of the missing check on that route (CWE-306/862); cite `v5.0.0 V13` for exposed endpoints that should not exist |
| Signed link or request where a value the server acts on is outside the signature | V11 Cryptography (no exact requirement) | n/a | Cite the chapter; lead with CWE-345/CWE-347 (playbook §62) |

For anything not in this table, cite the chapter (for example `v5.0.0 V10`), not a guessed requirement number. Requirements whose text says "documentation defines" (V2.1, V6.1, V7.1, V8.1, V11.1, V13.1, V15.1, V16.1) stay "Manual verification needed".

Source: official OWASP ASVS 5.0.0 export, tag `v5.0.0`, https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json (345 requirements, V1–V17), fetched 2026-12-07.

---

## 6. Cross-mapping: category → APIs → CWE → ASVS → skill reference file

| OWASP Top 10:2025 | 2021 | API 2023 | LLM 2025 / 2026 | Primary CWEs (Top-25 rank) | ASVS 5.0 | Skill reference file |
|---|---|---|---|---|---|---|
| A01 Broken Access Control: IDOR, BFLA, tenant isolation | A01 | API1, API3, API5 | LLM06/LLM03, LLM08/LLM09 | 862 (#10), 863 (#22), 284 (#5), 639, 200 (#21) | V8 | access-control-and-apis.md |
| A01: CSRF, CORS, open redirect (A02 when the only CWE is 942) | A01 | API8 | — | 352, 601, 942, 1275 | V3, V10 | web-frontend-and-middleware.md |
| A01: path traversal | A01 | — | — | 22 (#7) | V5 | lang-*.md, access-control-and-apis.md |
| A01: SSRF | A10 | API7 | LLM05/LLM10, LLM06/LLM03 | 918 (#13) | V1, V5, V12 | access-control-and-apis.md, iac-cloud-containers.md (IMDSv2) |
| A02 Security Misconfiguration: app (debug, headers, XXE) | A05 | API8, API9 | — | 611, 16, 489, 942 | V3, V13 | web-frontend-and-middleware.md, lang-*.md |
| A02 Security Misconfiguration: infra (cloud, K8s, Docker) | A05 | API8 | — | 732, 276, 250 | V13 | iac-cloud-containers.md |
| A03 Software Supply Chain Failures | A06 (+A08) | API10 | LLM03/LLM04 | 1104, 1357, 1395, 829 | V13, V15 | supply-chain-and-cicd.md |
| A04 Cryptographic Failures | A02 | — | — | 327, 328, 330, 347, 916, 319 | V11, V12, V14 | lang-*.md, authn-sessions-tokens.md (password hashing) |
| A07 Authentication Failures: hard-coded credentials and secrets (A04 instead for a hard-coded crypto key; A02 for a literal in deployment config) | A07 (A02 for crypto keys, A05 for config) | — | LLM07/LLM08 | 798, 321, 259 | V13 | secrets-management.md |
| A05 Injection: SQL, command, code, template | A03 | API8, API10 | LLM01, LLM05/LLM10 | 89 (#3), 78 (#2), 94 (#6), 77 (#24), 20 (#11) | V1 | lang-*.md |
| A05 Injection: XSS and DOM sinks | A03 | — | LLM05/LLM10 | 79 (#1) | V1, V3 | web-frontend-and-middleware.md, lang-*.md |
| A06: file upload of a dangerous type | A04 | — | — | 434 (#15) | V5 | web-frontend-and-middleware.md §10, lang-*.md |
| A06 Insecure Design: business logic, races, limits | A04 | API4, API6 | LLM10/LLM06 | 841, 362, 770, 602 | V2, V4 | access-control-and-apis.md |
| A07 Authentication Failures | A07 | API2 | — | 306 (#4), 287 (#14), 295, 307, 384, 1463, 1464 | V6, V7, V9, V10 | authn-sessions-tokens.md |
| A07 / A01: OAuth flows, API keys, signed requests, gateway-only auth (playbooks §51, §52, §57, §62) | A07, A01 | API2, API5 | — | 287, 306 (#4), 352, 522, 294, 290 | V6, V9, V10 | authn-sessions-tokens.md §7, §9–§9c; access-control-and-apis.md §14, §17 |
| A02 / A06: API surface: old versions, parsing gaps, cached private responses, gRPC and socket defaults (§55, §58–§61) | A05, A04 | API8, API9, API4 | — | 436, 524, 1385, 770 | V4, V13 | access-control-and-apis.md §9, §12–§15; web-frontend-and-middleware.md §12 |
| A08 Integrity: deserialization | A08 | — | LLM03/LLM04 | 502 (#8) | V1, V15 | lang-*.md |
| A08 Integrity: mass assignment | A08 | API3 | — | 915 | V8, V15 | access-control-and-apis.md |
| A08 Integrity: SRI, unsigned artifacts | A08 | — | — | 829, 494, 353 | V3, V15 | web-frontend-and-middleware.md, supply-chain-and-cicd.md |
| A09 Logging and Alerting Failures | A09 | — | LLM02 | 117, 532, 778, 223 | V16 | audit-methodology-and-reporting.md, compliance-map.md |
| A10 Exceptional Conditions: fail-open, swallowed errors | (A04/A05) | API8 | — | 636, 755, 209, 476, 252 | V16 | lang-*.md |
| LLM-specific: prompt injection, agency, RAG | — | — | all | 77, 94, 862, 200 | V8, V1 | llm-and-ai-apps.md |
| A01 / A07: MCP server exposed, caller-claimed tenant or role (playbook §41) | A01, A07 | API1, API2 | LLM06/LLM03 | 306 (#4), 287, 639 | V6, V8 | llm-and-ai-apps.md §10 |
| A03 / A08: MCP client trusts remote tools: shadowing, unpinned definitions, cleartext (§42) | A06, A08 | API10 | LLM03/LLM04, LLM01 | 829, 494, 345 | V12, V15 | llm-and-ai-apps.md §10 |
| A01: agent memory or notes poisoning (§43) | A01 | API1 | LLM01, LLM04/LLM05 | 639, 1427 | V8 | llm-and-ai-apps.md §11 |
| A01: agent hand-off raises privileges (§44) | A01 | API5 | LLM06/LLM03 | 269, 266 | V8 | llm-and-ai-apps.md §11 |
| A01 / A06: human approval the model can forge or replay (§45) | A01, A04 | API5, API6 | LLM06/LLM03 | 862 (#10), 294, 345 | V2, V8 | llm-and-ai-apps.md §4 |
| A01: RAG retrieval not tenant-filtered, untrusted ingestion (§46) | A01 | API1 | LLM08/LLM09, LLM04/LLM05, LLM01 | 639, 1427 | V8 | llm-and-ai-apps.md §5, §6 |
| A05: model output rendering, image/link exfiltration (§47) | A03 | — | LLM05/LLM10, LLM02 | 79 (#1), 201 | V1, V3 | llm-and-ai-apps.md §2 |
| A06 / A01: unattended or triggered agent with powerful tools (§48) | A04, A01 | API5, API6 | LLM06/LLM03, LLM01 | 250, 345, 306 (#4) | V2, V8 | llm-and-ai-apps.md §4, §11 |
| A01: model-called tool without its own authorization or argument checks (§49) | A01 | API1, API5 | LLM06/LLM03 | 862 (#10), 639, 20 (#11) | V2, V8 | llm-and-ai-apps.md §4 |
| A06: agent loop without step, time or cost limits (§50) | A04 | API4 | LLM10/LLM06 | 770, 400 | V2 | llm-and-ai-apps.md §8 |
| Memory safety (C/C++/unsafe Rust) | — | — | — | 787 (#12), 416 (#9), 125 (#20), 120, 121 (#19), 122 (#16) | V15 | lang-rust-c-cpp.md (plus tooling.md for clang-tidy, sanitizers, clippy) |
| A03 Software Supply Chain Failures: CI/CD pipeline (append CICD-SEC-1..10) | A08 | — | — | 1395, 829, 269 | V15 | supply-chain-and-cicd.md |

Compliance control IDs for each row are in compliance-map.md. Finding format and severity rules are in audit-methodology-and-reporting.md.

### Worked label example
`SCA-2026-007 IDOR on GET /api/invoices/{id}`: CWE-639 · A01:2025 (A01:2021) · API1:2023 · ASVS `v5.0.0-8.2.2` (from §5.1) · PCI DSS 4.0.1 6.2.4 (access control) · SOC 2 CC6.1.
