# Access control and API security playbook

**Load when:** the target exposes HTTP/REST, GraphQL, gRPC or WebSocket endpoints; has multiple users, roles or tenants; fetches URLs on the server; or calls third-party APIs. Load it on almost every web/API audit. Authorization is the #1 class in OWASP Top 10:2025 (A01, which now includes SSRF) and three of the OWASP API Top 10 2023 entries (API1/3/5). Missing Authorization (CWE-862) is #4 in the 2025 CWE Top 25.

## Grep first (run from the repo root; every hit is a candidate for the per-route trace in §1)
```bash
# Routes, including sub-routers (invoiceRouter.get), decorators and attribute routing
rg -n -i -e '\b\w*(router|app|server)\.(get|post|put|patch|delete|all|use|route)\(' -e '@(Get|Post|Put|Patch|Delete|Request)Mapping|\[Http(Get|Post|Put|Patch|Delete)\]|Route::(get|post|put|patch|delete|resource)|@(app|router|bp)\.(get|post|put|patch|delete|route)\(' \
  -e '\.(add|register|handle|on)\(\s*["\x27](GET|POST|PUT|PATCH|DELETE)["\x27]' -e 'add_url_rule\(|add_route\(|add_api_route\(|\.add_(get|post|put|patch|delete)\(' .
# Object fetched by a client-supplied ID (BOLA): ORM finders, raw SQL, direct param use
rg -n -e 'findById\(|findByPk\(|findUnique\(|objects\.get\(pk=|get_object_or_404\(|Model::find\(|\.find\(params\[:id\]\)|FindAsync\(' -e 'WHERE\s+id\s*=\s*(\?|\$1|%s|:id)' -e 'req\.params\.id' -g '!*test*' -g '!*spec*' . | rg -v -i 'tenant|owner|user_id|account_id|org_id'
# The filter above drops lines that already scope by owner or tenant. A fetch scoped on a later line still shows up: read it before reporting.
# Identity or tenant taken from the client
rg -n -i 'req\.(params|query|body)\.(user_?id|owner_?id|tenant_?id|account_?id|org_?id)|x-user-id|x-tenant-id' .
# Mass assignment / whole-entity binding
rg -n -e 'Object\.(keys|entries)\(req\.body\)' -e 'Object\.assign\(\w+, *req\.body|\.(update|create)\(req\.body|\{\.\.\.req\.body|permit[!]|[$]guarded *= *\[\]|forceFill|@RequestBody +\w+Entity' .
# Auth opt-outs and debug/inventory surface
rg -n 'permitAll|AllowAnonymous|skip_before_action :authenticate|skip_authorization|@Public\(\)|auth: *false' .
rg -n 'exposure\.include|/actuator|pprof|debug_toolbar|graphiql|playground|introspection: *true|reflection\.Register|CheckOrigin' .
# Server-side fetches (SSRF) and signed URLs
rg -n 'requests\.(get|post|request)\(|urlopen|httpx\.|axios(\.get)?\(|(^|[^>\w.])fetch\(|got\(|RestTemplate|WebClient|HttpClient|curl_exec|http\.Get\(|puppeteer.*goto' .
rg -n 'generate_presigned_(url|post)|getSignedUrl|createPresignedPost|generateSignedUrl|GenerateSasUri|generate_(blob|container|account)_sas' .
rg -n -t go -e '\b(r|router|mux|e|g|app|api)\.(Get|Post|Put|Patch|Delete|Handle|HandleFunc|Group|Route|Mount)\(\s*"' -e 'http\.HandleFunc\(' .   # Go routes (chi, gorilla, echo, gin, net/http)
rg --files -g '*.php' . | rg '(^|/)(public|web|www|htdocs)/'   # PHP file-per-page entry points: each needs its own auth/role/CSRF check
rg -n -e '(/role|/roles|/admin|/promote|/permissions)\b' -g '!*.md' -g '!*test*' -g '!*spec*' . | rg -i 'mapping|route|get|post|put|patch|handle'   # function-level authz (BFLA): confirm a role check on each
rg -n -i -e '(body|req|request|dto|input|params|data|payload)\W{1,3}\w*(amount|price|total|fee|discount|currency|quantity|qty)\w*' -g '!*.md' -g '!*test*' .   # money/quantity from the client: must be recomputed server-side
rg -n -i -e '\b(refund|withdraw|payout|redeem|transfer|balance|coupon|voucher)\w*' -g '*.cs' -g '*.py' -g '*.rb' -g '*.ts' -g '*.js' -g '*.go' -g '*.java' -g '*.kt' -g '*.php' -g '*.rs' . | rg -i 'if|<|>|update|save|-=|\+='   # check-then-act on money: needs a lock, atomic update or idempotency key
rg -n -i -e 'x-forwarded-for|x-real-ip|forwarded-host|req\.ips\b|trust proxy|ForwardedHeaders|remote_ip|REMOTE_ADDR|use-forwarded-headers' -g '!*.md' .   # client-IP or host trust used for allowlists/rate limits
rg -n -i -e '\b(iban|bank_?account|account_?number|routing|ssn|tax_?id|card_?number|password_?hash|api_?key)\b' -g '*.graphql' -g '*.gql' -g '*resolver*' -g '*serializer*' -g '*dto*' -g '*schema*' .   # sensitive fields exposed in API types: need field-level authz
rg -n -e 'reqwest::|ureq::|hyper::Client|surf::|ktor\.client|OkHttpClient|\.get\(&?\w*(url|uri|source|target)' -g '*.rs' -g '*.kt' .   # outbound HTTP in Rust/Kotlin (SSRF)
```

**Why this file is different:** scanners almost never find these bugs. A missing `WHERE owner_id = ?` looks like normal code, so it cannot be grepped. You have to reason route by route. The greps below only find *candidates*. Every finding needs the per-route trace in the method below.

Labels to attach: A01:2025 (A01:2021, or A10:2021 for SSRF); API1–API10:2023; CWE-862/863/639/915/213/285/770/918; ASVS `v5.0.0-` V8 (Authorization), V4 (API), V2 (business logic).

---

## 1. Method: per-route authorization trace (do this, don't skim)

1. **Enumerate every entry point.** Use the router, not the docs. Sources: route decorators/annotations (`@app.route`, `@GetMapping`, `router.get(`, `Route::`, `[HttpGet]`, `urls.py`, `routes.rb`), GraphQL resolvers (Query/Mutation/Subscription + `node`/`nodes`), gRPC service impls, WebSocket message handlers, queue/webhook consumers, admin panels, server actions (`"use server"`), and file/CLI handlers. Write a table: method, path, handler, middleware chain.
   ```
   rg -n -i -e '\b\w*(router|app|server)\.(get|post|put|patch|delete|all|use|route)\(' -e '@(Get|Post|Put|Patch|Delete|Request)Mapping|Route::(get|post|put|patch|delete|resource)|\[Http(Get|Post|Put|Patch|Delete)\]|\bpath\(|resources? :' -e '\.(add|register|handle|on)\(\s*["\x27](GET|POST|PUT|PATCH|DELETE)["\x27]|add_url_rule\(|add_route\(' .
   ```
   A hand-written router (`router.add("GET", "/x", handler)`) is still a router: its registration table is the list of entry points.
2. **Identify the principal.** Where does the handler get "who is calling"? It must come from the verified session or token (`req.user`, `request.user`, `@AuthenticationPrincipal`, `ctx.state.user`). A **red flag** is any identity taken from the client: `req.body.userId`, `?user_id=`, `X-User-Id` header, a tenant ID in the body, or a JWT claim decoded without verification.
3. **Identify the object(s).** List every identifier the handler accepts (path param, query, body, GraphQL arg, nested IDs such as `items[].productId`) and every data-access call it makes with those IDs.
4. **Check the ownership or role check.** It must sit *in* the query (`WHERE id=? AND owner_id=?`), or *before* the use, as a policy call on the loaded object (`authorize(user, order)`, `@PreAuthorize`, Pundit/CanCan, `Gate::allows`). Also check:
   - every HTTP method on the route (GET may be guarded while PUT/DELETE is not);
   - nested and child objects (the parent is checked but `/orders/{o}/items/{i}` never checks that `i` belongs to `o`);
   - bulk endpoints (`ids=[...]`), exports, search and count endpoints;
   - indirect references, such as an attachment fetched by file key or a signed-URL generator;
   - **siblings**: compare each handler's guard with the other handlers in the same module. Write one line per handler: `handler → guard` (`require_role("admin")`, `require_user`, none). A handler whose guard is weaker than its siblings' (`require_user` where the others use `require_role`), or that has none, is a candidate for a missing role check (§5). No grep finds this; the table does.
5. **Check response serialization.** Is the response built from an explicit allowlist (DTO, serializer `fields=[...]`, response schema)? Or is the whole entity serialized?
6. **Check write binding.** Which fields can the request set? Is there an allowlist DTO, or does `req.body` flow into the model?
7. **Record and group.** One missing middleware behind 20 routes is one root-cause finding listing 20 locations. Set `confidence` to `confirmed` only when you have traced the route to a data call with no predicate and no policy (ideally with the two-user test below). Use `likely` when the code path is clear but a control you cannot see might exist (DB RLS policy, API gateway, service mesh), and `possible` when reachability itself is unproven.

Proof of exploit (non-destructive): two test users A and B. As A, request B's object ID. Expect 403/404, not 200. Turn this into the regression test.

---

## 2. BOLA / IDOR (API1:2023, CWE-639/862/863)

**Exploit.** An authenticated user swaps IDs: `GET /api/users/1002/orders`, `PUT /invoices/77`, `DELETE /files/abc`, GraphQL `node(id:"T3JkZXI6MTAwMg==")` (base64 global IDs are trivially decoded and incremented). UUIDs leak through other endpoints, emails, logs and URLs, so they are not a control.

**Indicators.**
```
rg -n "findById\(|findByPk\(|findOne\(\{ *(where: *)?\{ *id|\.get\(id=|objects\.get\(pk=|get_object_or_404\(\w+, *(pk|id)=|Model::find\(|\.find\(params\[:id\]\)|FindAsync\(id\)|db\.(Query|Get)\(.*id" .
rg -n -e 'WHERE\s+id\s*=\s*(\?|\$1|%s|:id)' -e 'req\.params\.id' .   # raw SQL by ID, direct param use
rg -n "req\.(params|query|body)\.(user_?id|userId|owner|tenant|account|org)" . # identity from client
```
Then confirm there is no owner/tenant predicate and no policy call before the data is used or returned.

**Fix.** Scope the query to the principal, or load then authorize with a central policy. Use 404 rather than 403 if existence itself is sensitive.
```js
// Express + Prisma - VULNERABLE
app.get('/orders/:id', auth, async (req, res) => {
  res.json(await prisma.order.findUnique({ where: { id: req.params.id } }));
});
// FIXED: ownership in the query + response allowlist
app.get('/orders/:id', auth, async (req, res) => {
  const order = await prisma.order.findFirst({
    where: { id: req.params.id, ownerId: req.user.id, tenantId: req.user.tenantId },
    select: { id: true, status: true, total: true, createdAt: true },
  });
  if (!order) return res.sendStatus(404);
  res.json(order);
});
```
```python
# Django - VULNERABLE
def invoice(request, pk):
    return JsonResponse(model_to_dict(Invoice.objects.get(pk=pk)))
# FIXED
@login_required
def invoice(request, pk):
    inv = get_object_or_404(Invoice, pk=pk, tenant_id=request.user.tenant_id, owner=request.user)
    return JsonResponse(InvoiceOut.model_validate(inv, from_attributes=True).model_dump(mode="json"))
# DRF: override get_queryset() to filter on request.user; never rely on queryset = Model.objects.all()
```
```java
// Spring - FIXED: method security with an object-level check
@PreAuthorize("@orderPolicy.canRead(authentication, #id)")
@GetMapping("/orders/{id}") OrderDto get(@PathVariable UUID id) { ... }
// or repository method: findByIdAndOwnerId(id, principal.getId())
```
Rails: `current_user.orders.find(params[:id])`, not `Order.find(params[:id])` (Brakeman flags "Unscoped Find"). Laravel: policies + `$this->authorize('view', $order)`, or `auth()->user()->orders()->findOrFail($id)`.

## 3. Multi-tenant isolation

**Exploit.** Tenant A reads tenant B's data through any query that forgets the tenant predicate, through caches keyed without the tenant, through search indexes, background jobs, exports, or vector stores (see llm-and-ai-apps.md §5). Typical attacker steps:
1. Find an async path: "export my data", "regenerate report", a webhook replay, a bulk import.
2. Put another tenant's object ID in the job payload (`{"reportId": 991}`). The HTTP handler checked nothing because "the worker does it"; the worker runs with a service identity and no tenant context, so it checks nothing either.
3. Collect the result from a shared cache key, a predictable export URL, or the email the job sends.

**Indicators.** The tenant ID comes from the body, header or subdomain without being bound to the session. Raw queries bypass the ORM's tenant scope (`.unscoped`, `withoutGlobalScopes`, `objects.raw`, `$queryRaw`). Cache keys lack the tenant (`cache.get("report:"+id)`), or HTTP caches/CDNs cache tenant data without `Vary`/`private`. Queue consumers (Celery, Sidekiq, BullMQ, SQS/Kafka handlers, cron) load objects by ID from the message without re-checking the tenant, or run with an admin DB role that bypasses RLS. Thread-locals/async-context holding the tenant are not reset between jobs on a reused worker. Admin "impersonate" features have no audit trail.

**Fix.** Derive the tenant from the authenticated principal only. Enforce it at the data layer with PostgreSQL Row-Level Security as defence in depth:
```sql
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders FORCE ROW LEVEL SECURITY;   -- applies to the table owner too
CREATE POLICY tenant_iso ON orders
  USING (tenant_id = current_setting('app.tenant_id')::uuid);
-- per transaction, parameterized (SET cannot take bind parameters, so don't string-build it):
-- SELECT set_config('app.tenant_id', $1, true);   -- true = transaction-local, like SET LOCAL
```
Verify that the app role is not a superuser, the table owner (without `FORCE`), or `BYPASSRLS`, and that the setting is transaction-local (with pooled connections a session-level `SET` leaks to the next request). Include the tenant in every cache key and search filter.

**Background jobs and queues.** Put `tenant_id` and the acting `user_id` in the job payload from the *server-side* principal at enqueue time, and in the worker re-load objects with the tenant predicate (or re-run the policy) instead of trusting IDs in the message. Set and clear the tenant context per job (`try/finally`). Workers use the same RLS-enforced role as the web tier, not an owner/admin role. Sign or authenticate messages if producers outside your trust boundary can write to the queue. Write cross-tenant tests, including for jobs.

## 4. BOPLA: excessive data exposure + mass assignment (API3:2023, CWE-213/915)

**Exploit (read).** The response serializes the whole entity and the UI hides fields. The attacker reads `passwordHash`, `mfaSecret`, `isAdmin`, `email` and internal notes from the raw JSON. **Exploit (write).** `PATCH /users/me {"role":"admin","isVerified":true,"balance":99999,"tenantId":"other"}`.

**Indicators.**
```
rg -n "res\.(json|send)\((user|account|entity|.*Entity|.*Model)\)|to_json\b|model_to_dict|fields *= *['\"]__all__['\"]|exclude *= *\[" .
rg -n -e 'Object\.(keys|entries)\(req\.body\)' -e "Object\.assign\(\w+, *req\.body|\.update\(req\.body|\.create\(req\.body|\{\.\.\.req\.body|permit[!]|[$]guarded *= *\[\]|forceFill|@RequestBody +\w+Entity|json\.Unmarshal\(.*&(user|account|model)" .
```
**Fix.** Use explicit request and response DTOs with allowlisted fields. Reject unknown fields rather than silently dropping them, so that attacks show up in logs.
```ts
// NestJS
app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true }));
class UpdateProfileDto { @IsString() @MaxLength(80) displayName: string; }   // no role, no tenantId
```
```python
class ProfileIn(BaseModel):            # pydantic v2
    model_config = ConfigDict(extra='forbid')
    display_name: constr(max_length=80)
class UserOut(BaseModel):              # response allowlist
    id: UUID; display_name: str
```
Rails: `params.require(:user).permit(:display_name)`. Laravel: `$fillable = ['display_name']` (never `$guarded = []`). Spring: bind to a DTO record, never to a JPA entity. Mark privileged fields `readOnly` in OpenAPI and validate responses against the schema in tests.

## 5. BFLA: function-level authorization (API5:2023, CWE-285/862)

**Exploit.** A regular user calls `POST /api/admin/users/invite`, `DELETE /api/users/123`, or `/internal/*` routes that are "protected" only by not being linked in the UI. They guess paths from naming patterns or the JS bundle. They change the method (GET→DELETE), or switch versions (`/v1/` lacks the guard that `/v2/` has).

**Indicators.** Admin routes outside the role middleware group. Handlers that check `isAuthenticated` but not role. Role checks only in front-end code (`if (user.isAdmin)` in React). `permitAll()` or `@AllowAnonymous` on sensitive controllers. Spring `requestMatchers` ordering mistakes. Missing method-level checks on `@RestController` classes.
```
rg -n "permitAll|AllowAnonymous|skip_before_action :authenticate|skip_authorization|public_route|@Public\(\)|auth: *false" .
```
**Fix.** Deny by default: a global auth plus policy middleware where every route must declare a permission, and a CI test that fails if a route lacks one. Admin controllers inherit from an admin-guarded base. Enforce on the server per method. **Never make middleware the only layer.** CVE-2025-29927 (Next.js: the `x-middleware-subrequest` header skipped middleware on self-hosted deployments; secondary source, verify the affected versions) shows that edge or middleware auth can be bypassed. Re-check in the handler or data layer.

## 5a. Signed URLs and object-storage references (CWE-639/284/613)

**Exploit.** 1) The app hands out a pre-signed S3/GCS/Azure SAS URL valid for 7 days (or a SAS with account-level scope, `sp=rwdl`), it lands in logs, Referer headers, chat or email forwards, and anyone holding it reads the object long after the user's access was revoked. 2) The "get download URL" endpoint signs whatever key the client sends (`key=tenants/other/invoice.pdf`), so it is a BOLA with extra steps. 3) Uploads via pre-signed PUT/POST without a fixed key, content-type or size let users overwrite other objects or upload HTML that is served from your domain.

**Indicators.** `generate_presigned_url`/`getSignedUrl`/`generateSignedUrl`/`GenerateSasUri`/`generate_blob_sas` with `ExpiresIn`/`expires` above minutes, or with a key built from request input; SAS tokens with `srt=sco` or long `se=`; HMAC-signed links of your own with no expiry or no binding to user and resource.
```
rg -n "generate_presigned_(url|post)|getSignedUrl|createPresignedPost|generateSignedUrl|GenerateSasUri|generate_(blob|container|account)_sas|ExpiresIn|expires_in" .
```
**Fix.** Authorize the object first, then sign: derive the key server-side from the DB row the caller is allowed to see. Short expiry (seconds to ~15 min for downloads), least permission (read-only, single object; never account SAS), `Content-Disposition: attachment` for user content, fixed key/content-type/size conditions on pre-signed uploads. Prefer user-delegation SAS (Entra ID) over account-key SAS so it can be revoked. For your own signed links: HMAC over (resource, user, expiry, purpose) with constant-time verify; they cannot be revoked before expiry, so keep expiry short or check a server-side version.

## 6. Unrestricted resource consumption (API4:2023, CWE-770/400/799)

**Exploit.** `?limit=1000000`, huge JSON bodies, zip bombs, regex DoS, GraphQL batching, SMS/email OTP bombing (denial of wallet), and expensive report exports in a loop.

**Indicators.** `limit`/`page_size`/`first` with no max. No body-size limit (`express.json()` without `limit`, `client_max_body_size` missing). No timeouts on outbound calls. No rate-limit middleware on login, OTP, reset, signup, or paid-integration endpoints.

**Fix.** Cap pagination server-side (`Math.min(limit, 100)`). Set body/upload limits and timeouts. Key rate limits on account + IP/device, not IP alone. Add per-tenant quotas, spending caps on SMS/email/LLM providers, and cost limits on expensive operations. Return 429 + `Retry-After`.

## 7. Sensitive business flows (API6:2023)

**Exploit.** Bots scalp inventory, farm referral credits, spam comments, mass-create accounts, or enumerate gift cards. The flow works "as designed", just at machine speed.

**Fix (design).** Identify the flows whose abuse costs money (checkout, signup bonus, voting, booking). Add per-account and per-device limits, anomaly detection, bot detection or human verification, and delays. Server-side state machines must reject out-of-order steps (pay → ship without confirm). This is often a design finding: report it with the business impact. See also race conditions in web-frontend-and-middleware.md.

## 8. SSRF (API7:2023; A01:2025, A10:2021; CWE-918)

**Exploit.** Features that fetch a URL (avatar by URL, webhooks, link previews, PDF/HTML renderers, import-from-URL, OAuth `jku`/`x5u`, XML entities) are pointed at:
- `http://169.254.169.254/latest/meta-data/iam/security-credentials/` (AWS IMDSv1), `http://metadata.google.internal/computeMetadata/v1/` (needs a header), `http://169.254.170.2` (ECS credentials);
- `http://localhost:8080/admin`, `gopher://127.0.0.1:6379/_...` (Redis), `file:///etc/passwd`, `dict://`.

**Bypasses.** Validate-then-fetch TOCTOU via DNS rebinding (the check resolves to a public IP, the HTTP client resolves again and gets `127.0.0.1`). Redirects to internal hosts (`302 Location: http://169.254.169.254/`). Alternative IPv4 encodings that `inet_aton`/WHATWG parsers accept: `0x7f000001`, `2130706433`, `0177.0.0.1`, `127.1`, `0.0.0.0` (reaches localhost on Linux/macOS). IPv4-mapped/compatible IPv6 `[::ffff:127.0.0.1]`, `[::ffff:7f00:1]`, `[::127.0.0.1]`. NAT64 `64:ff9b::/96`, 6to4 `2002::/16`. Wildcard-DNS services that map names to any IP (`127.0.0.1.nip.io`). String/regex checks on the hostname miss all of these: only check the *resolved* address. Parser differentials: in CPython, `urlsplit("http://example.com\@evil.com").hostname` is `evil.com`, while WHATWG parsers read `example.com`. Userinfo tricks: `http://allowed.com@evil.com`.

**Indicators.**
```
rg -n "requests\.(get|post|request)\(|urllib\.request\.urlopen|httpx\.|aiohttp\..*get\(|axios(\.get)?\(|fetch\(|got\(|node-fetch|RestTemplate|WebClient|HttpClient\.(Get|Send)|curl_exec|file_get_contents\([$]|Net::HTTP|open-uri|URI\.open|http\.Get\(|wkhtmltopdf|puppeteer.*goto|ImageIO\.read\(new URL" .
```
Then check whether the URL or host is user-influenced (body, query, DB field set by a user, webhook config, document content).

**Fix: blocklist (minimum, after normalizing to an IP).**
`0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10` (CGNAT; some clouds use it internally), `127.0.0.0/8, 169.254.0.0/16` (link-local; IMDS, ECS/EKS credential endpoints), `172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4`; IPv6 `::/96` (unspecified, loopback, IPv4-compatible), `::ffff:0:0/96` (unwrap mapped v4 and recheck), `64:ff9b::/96` and `64:ff9b:1::/48` (NAT64), `2002::/16` (6to4), `2001::/32` (Teredo), `fc00::/7` (ULA; includes AWS IMDS `fd00:ec2::254`), `fe80::/10, ff00::/8`; plus any internal *public* ranges your own VPCs/VPNs use. Name-based blocks (`metadata.google.internal`) are a bonus, not the control. Prefer an **allowlist** of destination hosts. Use a blocklist only when arbitrary destinations are a product requirement.

**Fix: resolve-then-connect pattern.**
1. Accept an ID or host from a fixed set rather than a URL if possible. Otherwise parse with one parser and allow only `http`/`https`; reject userinfo (`user@host`).
2. Resolve DNS **once** yourself and check **every** A/AAAA record (after unwrapping IPv4-mapped IPv6) against the blocklist. Reject if any record is bad.
3. Connect to the **validated IP**, sending the original `Host` header and using the hostname for SNI and certificate verification, so the name is never re-resolved (rebinding).
4. Disable automatic redirects; for each hop re-run steps 1–3 on the `Location` URL, with a hop limit.
5. Set connect/read timeouts and a response-size cap. Never return the raw body or detailed errors to the user.
6. Ignore `HTTP(S)_PROXY` env in the guarded client (or make the egress proxy the enforcement point). Network layer: egress proxy or firewall that denies internal ranges; IMDSv2 (see iac-cloud-containers.md §4).
```python
# Python (urllib3 2.x) - resolve once, validate all records, pin the connection, re-check every redirect
# No packages allowed: the same pattern with only http.client is in lang-python.md, "Standard library only".
import ipaddress, socket
from urllib.parse import urlsplit, urljoin
import urllib3
BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
    "::/96", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16",
    "fc00::/7", "fe80::/10", "ff00::/8")]

def check_ip(raw: str) -> str:
    ip = ipaddress.ip_address(raw.split("%")[0])          # drop IPv6 zone id
    if ip.version == 6 and ip.ipv4_mapped: ip = ip.ipv4_mapped
    if not ip.is_global or any(ip in n for n in BLOCKED): raise ValueError("blocked destination")
    return str(ip)

def safe_get(url: str, max_bytes=5_000_000, max_hops=3) -> bytes:
    for _ in range(max_hops + 1):
        u = urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
            raise ValueError("bad url")
        port = u.port or (443 if u.scheme == "https" else 80)
        # getaddrinfo normalizes literals like 2130706433 / 127.1 / 0x7f000001 (octal handling is libc-specific);
        # we check and connect to exactly what it returned, so parser differences cannot split check vs use
        ips = [check_ip(ai[4][0]) for ai in socket.getaddrinfo(u.hostname, port, type=socket.SOCK_STREAM)]
        tls = {"server_hostname": u.hostname, "assert_hostname": u.hostname} if u.scheme == "https" else {}
        pool_cls = urllib3.HTTPSConnectionPool if u.scheme == "https" else urllib3.HTTPConnectionPool
        pool = pool_cls(ips[0], port, timeout=urllib3.Timeout(connect=3, read=5), retries=False, **tls)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        r = pool.urlopen("GET", path, headers={"Host": u.netloc}, redirect=False, preload_content=False)
        try:
            if r.status in (301, 302, 303, 307, 308):
                url = urljoin(url, r.headers.get("Location", "")); continue
            body = r.read(max_bytes + 1)
            if len(body) > max_bytes: raise ValueError("response too large")
            return body
        finally:
            r.release_conn()
    raise ValueError("too many redirects")
```
Node: give `http(s).Agent` a `lookup` function that resolves with `{all: true}`, rejects if any address is non-public (e.g. `ipaddr.js` `range() !== 'unicast'` after `toIPv4Address()` for mapped addresses), and returns only validated addresses; Node connects to what `lookup` returns, so there is no second resolution. **Pitfall:** Node skips `lookup` when the host is already an IP literal (and the WHATWG URL parser turns `0177.0.0.1` into `127.0.0.1`), so validate IP-literal hosts separately. Set `maxRedirects: 0` (axios) / `redirect: 'manual'` (fetch) and re-validate each hop. Libraries exist (Node `request-filtering-agent`, Python `advocate`); **verify** that any library you recommend is maintained, pins the connection to the validated IP and covers redirects. A pre-flight check followed by a normal `requests.get(url)` does **not** stop rebinding: that is a finding, not a fix.

## 9. Improper inventory (API9:2023)

**Exploit.** An old `/v1/` still routes to handlers without the new auth fix. `beta.`/`staging.` hosts run with production data. Debug endpoints are exposed: `/actuator/*` (`management.endpoints.web.exposure.include=*`), `/debug/pprof`, `/__debug__`, `/graphiql`, `/swagger-ui` with try-it-out against prod, `/.env`, `/phpinfo.php`.

**Fix.** Keep an OpenAPI and route inventory generated from code and diff it against the gateway config. Retire old versions or apply the same middleware. Gate debug tooling on environment.
```
rg -n "exposure\.include|/actuator|pprof|debug_toolbar|DEBUG *= *True|graphiql|playground|swagger|/v1/|/internal/|/test/" .
```

## 10. Unsafe consumption of third-party APIs (API10:2023)

**Exploit.** A partner or upstream API response is trusted more than user input. It carries SQLi/XSS payloads that get stored and rendered, redirects you to internal hosts, or returns huge or slow bodies. A compromised upstream becomes your compromise.

**Fix.** Validate upstream responses against a schema. Encode on output. Use TLS only with verification on (`verify=False` / `rejectUnauthorized:false` is a finding). Do not follow redirects blindly. Set timeouts and size limits. Verify webhook signatures (HMAC with constant-time compare + timestamp tolerance to stop replay).

---

## 11. GraphQL

**Exploits.**
- **Alias and array batching:** `{a:login(u:"x",p:"1"){t} b:login(u:"x",p:"2"){t} ...}`, or a JSON array of operations. Hundreds of password or OTP guesses in one HTTP request evade per-request rate limits and WAFs.
- **DoS:** deep nesting (`user{friends{friends{...}}}`), wide queries, huge `first: 99999999`, fragment cycles.
- **Authorization gaps:** edges are checked but `node(id:)`/`nodes(ids:)` return any object. Mutations skip checks that REST equivalents have.
- **Field-level authorization:** the parent object is authorized, but a sensitive field or nested edge is not. Attacker steps: (1) find a type reachable from a public or own-account query, e.g. `post { author { email phone passwordResetToken } }` or `order { customer { orders { ... } } }`; (2) walk the graph from an object they may see into objects or fields they may not; (3) read them, because the nested resolver (or the default field resolver over a full ORM row) never re-checks. Also: DataLoader caches shared across requests leak one user's objects to another.
- **Schema leakage:** introspection, GraphiQL/Playground, and "Did you mean ...?" field suggestions.

**Indicators.** `ApolloServer({` without `validationRules`. `introspection: true` or not gated on env. No `graphql-depth-limit` / cost analysis. A `node` resolver that does `loaders[type].load(id)` with no auth. `includeStacktraceInErrorResponses` true in prod. `allowBatchedHttpRequests: true` (Apollo Server 4; off by default, verify) on a schema with login/OTP mutations.

**Fix.**
```js
const server = new ApolloServer({
  schema,
  introspection: process.env.NODE_ENV === 'development',
  includeStacktraceInErrorResponses: false,
  validationRules: [depthLimit(8), costLimit({ maximumCost: 1000 })], // e.g. graphql-depth-limit + a cost plugin; verify package names/versions
});
// node/nodes: authorize after type resolution
node: async (_, { id }, ctx) => { const obj = await load(id); return policy.canRead(ctx.user, obj) ? obj : null; }
```
Put authorization in the business layer that every resolver calls, not per resolver by hand. For fields: resolve sensitive fields through resolvers that check the viewer (or schema directives/permission layers such as `@auth`/graphql-shield; verify the library), never expose ORM rows directly, and authorize each nested edge as if it were a top-level query. DataLoaders are created per request, keyed by the viewer. Cap operations per request, disable batching for auth mutations, and rate-limit by operation and argument (login attempts per username), not per HTTP request. Disable field suggestions in prod (server-specific; verify the option). Add a timeout of about 10 s. Persisted queries or an operation allowlist for first-party clients is the strongest control. Java: `MaxQueryDepthInstrumentation`, `MaxQueryComplexityInstrumentation`, `NO_INTROSPECTION_FIELD_VISIBILITY`.

## 12. gRPC

**Exploit.** Server reflection left on in prod maps the API. Auth is applied in a unary interceptor but not the stream interceptor. Internal services are reachable without mTLS. Per-method role checks are missing, so any authenticated caller can invoke admin RPCs.

**Indicators.** `reflection.Register(` / `ProtoReflectionService` / `AddGrpcReflection` not gated on env. `grpc.Insecure()`/`insecure.NewCredentials()` on non-loopback. `UnaryInterceptor` without a matching `StreamInterceptor`. No per-method authz map.

**Fix.** Deny-by-default interceptors (unary + stream) that map `info.FullMethod` to required permissions and fail closed for unknown methods. Object-level checks inside handlers, as for REST. mTLS between services. Message size limits (`MaxRecvMsgSize`) and deadlines. Reflection only in dev. (gRPC guidance was not researched in depth; verify framework specifics.)

## 13. WebSockets

**Exploit.** Cross-site WebSocket hijacking (CSWSH): the handshake is cookie-authenticated with no `Origin` check, so `evil.com` opens a socket as the victim and reads or sends messages. Another pattern: a socket authenticated once, after which every message is trusted (subscribe to `room:other-tenant`, send `{"action":"deleteUser","id":5}`). Messages are injected into HTML.

**Indicators.** `new WebSocketServer({` without `verifyClient`. Socket.IO `cors: { origin: "*" }` or `origin: true` with credentials. `CheckOrigin: func(r *http.Request) bool { return true }` (gorilla). `setAllowedOrigins("*")` (Spring). Message handlers that switch on `msg.type` with no permission check. Channel names built from client input.

**Fix.**
```go
upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool {
    return allowedOrigins[r.Header.Get("Origin")]   // exact match
}}
```
Authenticate the handshake (session cookie + Origin check, or a short-lived single-use ticket). Authorize **every message** and every subscription against the principal. Validate message schemas. Rate-limit messages per connection. Cap message size. Re-check authorization or drop connections on logout or role change.

---

## Checklist

- [ ] Route inventory built from code (REST, GraphQL incl. `node`, gRPC, WS, webhooks, server actions, jobs)
- [ ] Every route has authentication **and** an explicit authorization policy; deny by default; CI guard for routes without a policy
- [ ] Principal comes only from the verified session or token, never from body, query or header
- [ ] Every object access by ID carries an owner/tenant predicate or a policy check, on every HTTP method, nested resource and bulk/export/search path
- [ ] Tenant is derived from the session; RLS or ORM global scope as backstop; cache and search keys include the tenant
- [ ] Background jobs, queue consumers, exports and cron re-check tenant/ownership from a server-set principal; tenant context reset per job; workers don't run as an RLS-bypassing role
- [ ] Pre-signed/SAS URLs issued only after authorization, keys derived server-side, short expiry, least permission, upload conditions fixed
- [ ] Request DTOs allowlist writable fields (unknown fields rejected); response DTOs allowlist readable fields
- [ ] Admin/internal functions are server-side role-guarded; middleware is not the sole layer
- [ ] Pagination caps, body/upload limits, timeouts, rate limits on account + IP, quotas and spend caps on paid providers
- [ ] Sensitive business flows have anti-automation and server-side state machines
- [ ] Any server-side fetch: allowlist, or resolve once + validate every A/AAAA (mapped IPv6 unwrapped) + connect to the validated IP with SNI/Host preserved; redirects off or re-validated per hop; http/https only; size and time caps; IMDSv2 required
- [ ] Old API versions, staging hosts and debug endpoints inventoried and closed or protected
- [ ] Third-party responses schema-validated; TLS verification on; webhook signatures verified with constant-time compare + timestamp
- [ ] GraphQL: depth/cost/amount limits, batching limits (off for auth), introspection/GraphiQL/suggestions off in prod, authz in the business layer incl. `node`/`nodes`, sensitive fields and nested edges; per-request DataLoaders
- [ ] gRPC: unary + stream interceptors deny by default, reflection off in prod, mTLS, size limits and deadlines
- [ ] WebSockets: exact Origin check, authenticated handshake, per-message and per-subscription authorization, size and rate limits
- [ ] Two-user / two-tenant regression tests written for each fixed finding
