# Access control and API security playbook

**Load when:** the target exposes HTTP/REST, GraphQL, gRPC or WebSocket endpoints; has multiple users, roles or tenants; lets the app talk to Supabase, Firebase or another database service directly (§22); fetches URLs on the server; or calls third-party APIs. Load it on almost every web/API audit. Authorization is the #1 class in OWASP Top 10:2025 (A01, which now includes SSRF) and three of the OWASP API Top 10 2023 entries (API1/3/5). Missing Authorization (CWE-862) is #10 in the 2026 CWE Top 25.

## Grep first (run from the repo root; every hit is a candidate for the per-route trace in §1)
```bash
# Routes, including sub-routers (invoiceRouter.get), decorators and attribute routing
rg -n -i -e '\b\w*(router|app|server)\.(get|post|put|patch|delete|all|use|route)\(' -e '@(Get|Post|Put|Patch|Delete|Request)Mapping|\[Http(Get|Post|Put|Patch|Delete)\]|Route::(get|post|put|patch|delete|resource)|@(app|router|bp)\.(get|post|put|patch|delete|route)\(' \
  -e '\.(add|register|handle|on)\(\s*["\x27](GET|POST|PUT|PATCH|DELETE)["\x27]' -e 'add_url_rule\(|add_route\(|add_api_route\(|\.add_(get|post|put|patch|delete)\(' .
# Object fetched by a client-supplied ID (BOLA): ORM finders, raw SQL, direct param use
rg -n -e 'findById\(|findByPk\(|findUnique\(|objects\.get\(pk=|get_object_or_404\(|Model::find\(|\.find\(params\[:id\]\)|FindAsync\(' -e 'WHERE\s+id\s*=\s*(\?|\$1|%s|:id)' -e 'req\.params\.id' -e '\.(get|find\w*|load|fetch|read)\(\s*(String\(|Number\(|parseInt\()?\s*\w+(\.\w+)*\.(params|args)\b' -g '!*test*' -g '!*spec*' . | rg -v -i 'tenant|owner|user_id|account_id|org_id'
# The last pattern is for servers without a framework (`store.runs.get(ctx.params.id)`, `repo.find(args.id)`): a by-id lookup straight from a route or resolver argument.
# The filter above drops lines that already scope by owner or tenant. A fetch scoped on a later line still shows up: read it before reporting.
# Identity or tenant taken from the client
rg -n -i 'req\.(params|query|body)\.(user_?id|owner_?id|tenant_?id|account_?id|org_?id)|(\b|http_)x[-_]([a-z0-9]+[-_]){0,2}(user|tenant|account|org)([-_]id)?\b' .   # header names with a company or product prefix count too (`x-acme-user`)
# Mass assignment / whole-entity binding
rg -n -e 'Object\.(keys|entries)\(req\.body\)' -e 'Object\.assign\(\w+, *req\.body|\.(update|create)\(req\.body|\{\.\.\.req\.body|permit[!]|[$]guarded *= *\[\]|forceFill|@RequestBody +\w+Entity' -e 'Object\.assign\(\s*[\w.\[\]]+\s*,\s*[^{\s)]' .   # last pattern: any Object.assign(target, value); check whether argument 2 is request data (`parseJson(ctx.body)`, `await readBody()`)
# Auth opt-outs and debug/inventory surface
rg -n 'permitAll|AllowAnonymous|skip_before_action :authenticate|skip_authorization|@Public\(\)|auth: *false' .
rg -n 'exposure\.include|/actuator|pprof|debug_toolbar|graphiql|playground|introspection: *true|reflection\.Register|CheckOrigin' .
rg -n -i -g '!*.md' -g '!*lock*' -e '["\x27/](internal|debug|diagnostics?|_?admin|metrics|env|config|status)\b["\x27/]' . | rg -i 'route|router|path|url|get|post|add|handle|mapping'   # home-made debug, diagnostics and admin routes: who can call them, and do they return config or secrets?
# Server-side fetches (SSRF) and signed URLs
rg -n -e 'requests\.(get|post|request)\(|urlopen|httpx\.|axios(\.get)?\(|(^|[^>\w.])fetch\(|got\(|RestTemplate|WebClient|HttpClient|curl_exec|http\.Get\(|puppeteer.*goto' -e '\bhttps?\.(get|request)\(|require\(\s*["\x27](node:)?https?["\x27]\s*\)' .   # second pattern: Node core http/https (often behind an alias such as `client.get(url)`: open the file)
rg -n 'generate_presigned_(url|post)|getSignedUrl|createPresignedPost|generateSignedUrl|GenerateSasUri|generate_(blob|container|account)_sas' .
rg -n -i -g '!*.md' -g '!*lock*' -e '[?&](expires|expiry|exp|sig|signature)=' -e '\.get\(\s*["\x27](expires|expiry|exp|sig|signature)["\x27]' -e '\b(sign|verify)\w*\([^)]{0,80}(expir|sig)' .   # §5a home-made signed links: is EVERY value the server acts on (expiry, object, user, method) inside the signed string?
rg -n -t go -e '\b(r|router|mux|e|g|app|api)\.(Get|Post|Put|Patch|Delete|Handle|HandleFunc|Group|Route|Mount)\(\s*"' -e 'http\.HandleFunc\(' .   # Go routes (chi, gorilla, echo, gin, net/http)
rg --files -g '*.php' . | rg '(^|/)(public|web|www|htdocs)/'   # PHP file-per-page entry points: each needs its own auth/role/CSRF check
rg -n -e '(/role|/roles|/admin|/promote|/permissions)\b' -g '!*.md' -g '!*test*' -g '!*spec*' . | rg -i 'mapping|route|get|post|put|patch|handle'   # function-level authz (BFLA): confirm a role check on each
rg -n -i -e '(body|req|request|dto|input|params|data|payload)\W{1,3}\w*(amount|price|total|fee|discount|currency|quantity|qty)\w*' -g '!*.md' -g '!*test*' .   # money/quantity from the client: must be recomputed server-side
rg -n -i -e '\b(refund|withdraw|payout|redeem|transfer|balance|coupon|voucher)\w*' -g '*.cs' -g '*.py' -g '*.rb' -g '*.ts' -g '*.js' -g '*.go' -g '*.java' -g '*.kt' -g '*.php' -g '*.rs' . | rg -i 'if|<|>|update|save|-=|\+='   # check-then-act on money: needs a lock, atomic update or idempotency key
rg -n -i -e 'x-forwarded-for|x-real-ip|forwarded-host|req\.ips\b|trust proxy|ForwardedHeaders|remote_ip|REMOTE_ADDR|use-forwarded-headers' -g '!*.md' .   # client-IP or host trust used for allowlists/rate limits
rg -n -i -e '\b(iban|bank_?account|account_?number|routing|ssn|tax_?id|card_?number|password_?hash|api_?key)\b' -g '*.graphql' -g '*.gql' -g '*resolver*' -g '*serializer*' -g '*dto*' -g '*schema*' .   # sensitive fields exposed in API types: need field-level authz
rg -n -e 'reqwest::|ureq::|hyper::Client|surf::|ktor\.client|OkHttpClient|\.get\(&?\w*(url|uri|source|target)' -g '*.rs' -g '*.kt' .   # outbound HTTP in Rust/Kotlin (SSRF)
# API-specific request handling (§2, §5, §9, §15)
rg -n -i -e 'x-http-method(-override)?|x-method-override|methodOverride|HiddenHttpMethodFilter|http_method_override|UseHttpMethodOverride|["\x27]_method["\x27]' .   # §15 a header or field that changes the HTTP method after the gateway, CSRF or CORS check saw another one
rg -n --no-heading -i -e '\b(route|get|post|put|patch|delete|all|use|handle\w*|group|mount|register\w*|add_\w+|include_router|path|prefix|url_prefix|\w*Mapping)["\x27]?\s*[(=:]\s*.{0,60}["\x27\x60/]v[0-9]+(/|["\x27\x60])' -e '^\s*namespace\s+:v[0-9]' -g '!*.md' -g '!*lock*' -g '!*test*' -g '!*spec*' -g '!openapi*' -g '!swagger*' . | rg -v -i 'https?://|fetch\(|axios|\b(client|http|requests|session)\.(get|post|put|patch|delete|blob)\b|\.(swift|kt|dart|tsx|jsx|vue|svelte):' | sed -E 's#^(.*[/"])v([0-9]+)(/[^",) ]*)(.*)$#\3  [v\2]  &#' | sort   # §9 versioned route definitions only, sorted by the path WITHOUT the version, so v1 and v2 twins stand next to each other: same checks on both? Clients are filtered out; a Kotlin server (Ktor, Spring) needs `kt` taken out of the filter
rg -n -i -e '\b(deprecated|legacy|sunset)\b' -g '!*.md' -g '!*lock*' -g '!*test*' -g '!openapi*' -g '!swagger*' .   # §9 old versions still mounted
rg -n -i -e '\b(ids|batch|bulk)\b\s*[=:\[(]' -e '/(batch|bulk)\b' -e '\b(include|expand|embed|fields|populate)\b.{0,40}(req|request|query|params|args)\b' -g '!*.md' -g '!*test*' .   # §2 bulk ids and include/expand/fields parameters: every id and every expanded relation needs the ownership check
rg -n -e '\[\$(ne|gt|gte|lt|in|nin|regex|where|or)\]' -e '\.(find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments)\(\s*(req\.(body|query)\s*[,)]|\{[^}]*req\.(body|query|params)\.\w+\s*[,}])' .   # §15 request value used as a database filter without a type check (NoSQL operator injection)
rg -n -i -e 'bodyParser\.(text|raw|urlencoded|xml)|express\.(text|urlencoded)\(|type:\s*["\x27]\*/\*|get_json\(\s*force|consumes\s*=|@Consumes|\[Consumes\(|\[FromForm\]|application/xml|text/xml|xml2js|xml-bodyparser|AddXmlSerializerFormatters|jackson-dataformat-xml|soapaction|wsdl|WSHandler|WSSecurity|SignedXml' -g '!*.md' -g '!*lock*' .   # §15, §18 content types each endpoint accepts: a JSON endpoint must refuse form, text and XML bodies
rg -n -i -e 'swagger|openapi|redoc|api-docs|springdoc|UseSwagger|docs_url|openapi_url|SwaggerModule\.setup|drf_spectacular|rswag|l5-swagger' -g '!*.md' -g '!*lock*' .   # §9 API docs: served in production? does the spec match the routes in the §1a table?
# GraphQL (§11), gRPC (§12), WebSocket and SSE (§13)
rg -n -i -e 'introspection|playground|graphiql|depth_?limit|max_?(query_?)?depth|max_?complexity|complexity_?limit|costLimit|allowBatchedHttpRequests|csrfPrevention|persisted_?quer|_entities|__resolveReference|resolve_reference|graphqlUpload|scalar\s+Upload' -g '!*.md' -g '!*lock*' .   # §11 which GraphQL limits and switches exist at all? none of them = finding candidates
rg -n -e 'Subscription\s*[:={]|@Subscription\(|\bsubscribe\s*[:(]|withFilter\(|asyncIterator|asyncIterableIterator|connectionParams|onConnect' -g '!*.md' -g '!*lock*' .   # §11 subscriptions: authorized at connect, at subscribe and per event?
rg -n -e 'grpc\.NewServer\(|ServerBuilder|ServerInterceptor|UnaryInterceptor|StreamInterceptor|ChainUnaryInterceptor|ChainStreamInterceptor|AddGrpc\(|MapGrpcService|MapGrpcReflectionService|ProtoReflectionService|grpc\.server\(|grpc\.aio\.server\(|add_insecure_port|insecure\.NewCredentials|grpc\.WithInsecure|usePlaintext\(|MaxRecvMsgSize|max_receive_message_length|maxInboundMessageSize|max_decoding_message_size|metadata\.FromIncomingContext|invocation_metadata|runtime\.NewServeMux|google\.api\.http|tonic::transport::Server|channelz' .   # §12 gRPC servers, interceptors, plaintext, size limits, metadata, REST transcoding
rg -n -e 'request_streaming|response_streaming|IsClientStream|IsServerStream|StreamServerInfo|ServerStreamingServerHandler|stream_stream|unary_stream|stream_unary|max_workers|maximum_concurrent_rpcs|MaxConcurrentStreams' -e '^\s*rpc\s+\w+.*\bstream\b' .   # §12 streaming methods: does each interceptor check them too, and how many open streams does one caller get?
rg -n -e 'abort\(.*(traceback|str\(e|repr\()' -e 'set_details\(.*(traceback|str\(e|repr\()' -e 'status\.(Errorf?|New)\(codes\.(Internal|Unknown),.*err' .   # §12 internal error text or a stack trace sent to the caller
rg -n -i -e 'CDATA' -e 'XMLParser\(|XMLPullParser|TreeBuilder|expat|resolve_entities|no_network|load_dtd|DocumentBuilderFactory|SAXParser|XMLInputFactory|XmlReaderSettings|DtdProcessing|libxml|\.fromstring\(' -e 'wsu:|\bTimestamp["\x27]|SignedInfo|DigestValue' -g '!*.md' -g '!*lock*' -g '!*test*' .   # §18 every XML parser in the service (not only the main one), hand-built XML, what the signature covers
rg -n -i -e 'WebSocketServer\(|websocket\.Upgrader|websocket\.Accept\(|InsecureSkipVerify|OriginPatterns|verifyClient|setAllowedOrigins|setAllowedOriginPatterns|allowed_request_origins|OriginValidator|\.on\(["\x27]message|@SubscribeMessage|@MessageMapping|MapHub<|maxPayload|SetReadLimit|maxHttpBufferSize' -e 'text/event-stream|EventSource\(|SseEmitter|EventSourceResponse|StreamingHttpResponse' .   # §13 WebSocket/SSE: origin check, per-message authorization, size limits
rg -n -i -e '(wss?|https?)://[^\s"\x27]*[?&](access_?token|token|api_?key|apikey|jwt|auth)=' -e '(query|args|_GET|searchParams|getParameter|Query\(\))(\.get)?\s*[.\[(]\s*["\x27]?(access_?token|token|api_?key|apikey|jwt)\b' .   # §13 and authn-sessions-tokens.md §9: credentials carried in a URL end up in logs
# Gateway and service-to-service trust (§14), webhooks and signed requests (§16, §17)
rg -n -i -e '(\b|http_)x[-_]([a-z0-9]+[-_]){0,2}(user|tenant|account|org|organi[sz]ation|customer|company|branch|site|store|workspace|role|roles|scopes?|permissions?|groups?|admin|authenticated|internal|service|consumer|remote[-_]user|forwarded[-_]user|forwarded[-_]client[-_]cert|original[-_]url|rewrite[-_]url)([-_]id)?\b' -e 'starts_?with\(\s*["\x27]x-' -g '!*.md' .   # §14 identity or routing headers, also with a company prefix (`x-acme-scopes`). List every one the services read and compare with the list the gateway strips: each difference is a finding
rg -n -i -e 'proxy_pass|merge_slashes|allow_encoded_slashes|AllowEncodedSlashes|path_with_escaped_slashes_action|normalize_path|setAllowUrlEncodedSlash|setAllowSemicolon|setRemoveSemicolonContent|useTrailingSlashMatch|strict_slashes|StrictSlash|RedirectTrailingSlash|caseSensitive|case_sensitive|LowercaseUrls' .   # §14 path handling: does the gateway match the same path the service routes?
rg -n -i -e 'webhook|x-hub-signature|stripe-signature|x-slack-signature|x-twilio-signature|svix-|constructEvent|x-signature|x-timestamp|x-nonce|idempotency[-_]?key' -g '!*.md' -g '!*lock*' .   # §16 inbound and outbound webhooks; §17 signed requests and idempotency keys
rg -n -i -e '\.xpath\(|\.at_xpath\(|XPathFactory|XPathExpression|xpath\.(compile|evaluate|select\w*|parse)\(|SelectNodes\(|SelectSingleNode\(|XPathSelectElements?\(|document\.evaluate\(|DOMXPath|xpathEval|xmlquery\.|htmlquery\.' -g '!*.md' -g '!*lock*' .   # §20 XPath: value joined into the expression, or passed as a variable?
rg -n -i -e '\b(hold|reserve|reservation|release|quote|offer|voucher)\w*(_?(until|expires?(_?at)?|valid\w*|ttl|minutes))\b' -e '\b(create|place|add|extend|renew|release)_?(hold|reservation|booking)\w*\s*\(' -e '(body|input|params|data|payload)\W{1,3}\w*(timestamp|client_?time|booked_?at|created_?at|expires?_?at)\b' -g '!*.md' -g '!*test*' .   # §21 holds and offers: end time set by the server, checked at the last step, limited per account?
# Business rules and signed values in hand-written code (§7 "Compare the pairs")
rg -n -e '\[\w+(\.\w+)*\.?(role|level|tier|plan)\]\s*(<|>)' -e '(RANK|ROLES?|LEVELS?|ORDER)\w*\[[^\]]+\]\s*(<|>)' -g '!*.md' .   # role rank from a map: a role that is missing from the map gives `undefined < 3`, which is false, so the refusal never runs
rg -n -i -e '\b(seal|sign|encode|issue|mint)\w*\(\s*\{\s*\.\.\.' -e '(jwt\.encode|seal|sign)\w*\(\s*\{\s*\*\*' -g '!*.md' .   # caller-chosen fields spread into a signed token: can they add the fields another token type is recognised by (user id, role)?
rg -n -e '\.join\(\s*(""|\x27\x27)\s*\)' -e '(sign|hmac|digest|mac)\w*\([^)]*\$\{[^}]+\}\$\{' -g '!*.md' -g '!*test*' . | rg -i 'sign|hmac|digest|mac|link|token'   # signed parts joined with no separator: id 12 + expiry 3 signs the same text as id 1 + expiry 23
rg -n -U -i -e '\.(all|get|query|run|exec|execute|prepare)\(\s*`[^`]*\b(select|update|delete|insert)\b[^`]*\$\{' -e '\.(execute|query)\(\s*f("""|")[^"]*\b(select|update|delete|insert)\b[^"]*\{' -g '!*.md' -g '!*test*' .   # SQL built in a template that starts on a later line: who fills each placeholder, on create AND on update?
rg -n -i -e '\b(row|item|entry|record|line)\.\w*(clinic|tenant|org|account|company|team|shop|store)\w*\s*(\?\?|\|\|)' -e '\b(row|item|entry|record|line)\.get\(["\x27]\w*(clinic|tenant|org|account|company|team|shop|store)\w*["\x27]\s*,' -g '!*.md' .   # import row that names its own tenant
rg -n -i -e '\b\w*(tip|amount|price|qty|quantity|discount|credit)\w*\s*:\s*(money|int|num|number|integer|decimal)\w*\(' -g '!*.md' -g '!*test*' .   # amount fields in a home-made validator: does the helper refuse negative values, and is the currency checked too?
# Rules kept in the database or platform (§22), filters, patches, limits
rg -n -i -g '*.sql' -e 'create table|create (or replace )?(materialized )?view|security_invoker|security definer|search_path|(enable|force|disable) row level security|create policy' .   # §22 Postgres and Supabase: every exposed table with its policies, views and definer functions
rg -n -i -g '*.sql' -e '(using|with check)\s*\(\s*true\s*\)|user_meta_?data|bypassrls|auth\.uid\(\)\s+is\s+null' .   # §22 policies that let everyone in, or trust a value the user can edit
rg -n -g '*.rules' -e 'allow [^:;]*(:\s*if\s+(true|request\.auth(\.uid)?\s*!=\s*null)\s*)?;' -e 'allow\s+[^:;]*\b(update|write)\b' .   # §22 Firebase: open rules, and every update rule to read by hand
rg -n -g '*rules*.json' -e '"\.(read|write)"\s*:\s*("?true"?|"\s*auth(\.uid)?\s*!==?\s*null\s*")' .   # §22 Realtime Database: a grant on a parent cannot be taken back below
rg -n -i -e 'EnableQuery|odata|ransack\(|filterset_fields|\$expand' -e '(filter|where|find\w*|order_by)\(\s*(\*\*\s*)?\(?\s*(req|request|params)\b' -g '!*.md' -g '!*lock*' .   # §2 filter languages: may the caller choose field and operator?
rg -n -i -e 'json-?patch|JsonPatchDocument|merge-patch|applyPatch\(|\.ApplyTo\(' -g '!*.md' -g '!*lock*' .   # §4 patch documents applied to a stored record
rg -n -i -e 'response-?(content-?(type|disposition|encoding)|cache-?control)' -g '!*.md' -g '!*lock*' .   # §5a who chooses the content type of a signed download?
rg -n -i -e 'openfga|spicedb|casbin|\bopa\b|\.rego\b|cedar|default allow\s*:?=\s*true|user:\*' -g '!*.md' -g '!*lock*' .   # §5 policy engines: default, error case, cache key
rg -n -i -e '(fetch|axios(\.\w+)?|got(\.\w+)?|requests\.\w+|httpx\.\w+|http\.(Get|Post)|\w*client\.\w+)\(\s*f?[`"\x27](\$?\{[^}]+\}|https?://)[^`"\x27\s]*/\$?\{' -e '(_URL|_API|BASE\w*|baseUrl)\s*\+\s*["\x27]/[^"\x27]*["\x27]\s*\+' -e 'Sprintf\(\s*"(%s|https?://)[^"\s]*/%[sv]' -g '!*.md' -g '!*test*' .   # §8 user value inside the path of an internal or partner API call
rg -n -i -e 'referr(al|ed_?by|er_?id)|trial_?(ends?|start|used)|sign_?up_?(bonus|credit)|prorat|billing_?cycle|days_?left' -g '!*.md' -g '!*lock*' .   # §7 rewards, trials, plan changes
rg -n -U -i -g '!*.md' -g '!*lock*' -e 'on conflict[^;`]*?do update\s+set[^;`]*?\b(company|tenant|org\w*|account|owner|role|is_staff|is_admin|password\w*)(_id)?\s*=' -e 'on duplicate key update[^;`]*?\b(company|tenant|org\w*|account|owner|role|is_admin|password\w*)(_id)?\s*=' -e '\.upsert\(' .   # an insert that takes over an existing row: can the caller name a key that belongs to another tenant?
rg -n -g '*.{js,ts,mjs,jsx,tsx,py,go,java,kt,cs,rb,php}' -e '(startsWith|startswith|HasPrefix|StartsWith|start_with\?|str_starts_with)\([^)\n]*["\x27`]https?://[^"\x27`/]*["\x27`]' .   # an address judged by its beginning: `https://` alone allows every server, a host without a closing slash allows host.attacker.example
rg -n -g '*middleware.*' -g '*proxy.*' -g '!node_modules' -e 'matcher\s*:|pathname\.startsWith\(' .   # compare the covered paths with every route file: `/ops` does not cover `/api/ops`
```

**Why this file is different:** scanners almost never find these bugs. A missing `WHERE owner_id = ?` looks like normal code, so it cannot be grepped. You have to reason route by route. The greps below only find *candidates*. Every finding needs the per-route trace in the method below.

Labels to attach: A01:2025 (A01:2021, or A10:2021 for SSRF); API1–API10:2023 (each item mapped to sections and playbooks in standards-map.md §2.1); CWE-862/863/639/915/213/285/770/918; ASVS `v5.0.0`: V8 (Authorization), V4 (API), V2 (business logic).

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

## 1a. API inventory table (mandatory on every API audit)

Fill this table **before** judging any single endpoint. One row per operation the server can be asked to perform: a REST method + path, a GraphQL field (`Query.x`, `Mutation.y`, `Subscription.z`, plus `node`/`nodes` and `_entities`), a gRPC `Service/Method`, a WebSocket or SSE message type or channel, a webhook receiver, a queue consumer, a tool an agent can call.

| Operation (method + path, GraphQL field, or RPC) | Version | In spec? | Auth required? (where enforced) | Role / permission check (where) | Object ownership check (where) | Body fields accepted | Rate limit | Notes |
|---|---|---|---|---|---|---|---|---|
| `PUT /api/v2/invoices/{id}` | v2 | yes | yes, global middleware `auth.ts:12` | `requireRole("billing")` `routes/invoices.ts:40` | **none**: `findById(id)` `invoices.ts:44` | whole body (`update(req.body)`) | none | v1 twin still mounted without the role check |
| `Mutation.updateUser` | n/a | no (shadow) | yes, context builder | none | `policy.canEdit` in service layer | `UpdateUserInput` (4 fields) | per account | |

Rules:
- **Where the table goes.** In the tables file `security-audit/TABLES_<date>.md` (audit-methodology-and-reporting.md, "Report skeleton"), together with the two agent tables from llm-and-ai-apps.md and the service contract table (methodology file, "Service contract table"). The report links to it and states the totals; it does not repeat the rows, and the tables do not count towards the report's size budget.
- **"In spec?"** is `yes`, `no` (a shadow endpoint) or `no spec` when the repo has no OpenAPI or GraphQL schema file. List operations that are in the spec but not in code underneath the table (documentation drift).
- **An endpoint without a row has not been reviewed.** Say in the report how many operations exist and how many rows you filled. If you stopped early, list what is left.
- Build the rows from the router and handler code (the "Grep first" block), never from the API docs. Then compare with the OpenAPI/GraphQL schema and any gateway config in the repo: a route in code but not in the spec is a **shadow** endpoint, a route in the spec or gateway but gone from code is **documentation drift**, an old version still mounted is a **zombie** (§9).
- Write the **file:line** of each check, or the word `none`. "Probably in middleware" is not an entry; open the middleware and confirm it runs for this route and this HTTP method.
- "Body fields accepted" is the DTO or schema name, or `whole body` when the request object goes straight to the model (§4).
- You may group routes into one row only when they share the same handler pattern and the same middleware chain, and you list how many routes the row stands for.
- Each cell that says `none`, `whole body`, `client-supplied` or "In spec? no" is a finding candidate: §2 (ownership), §4 (fields), §5 (role), §6 (rate limit), §9 (version).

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

**REST shapes that hide the same bug.** Check each one for every resource in the §1a table:
- **Nested resources.** `/orgs/{org}/invoices/{id}` checks that the caller belongs to `org`, then loads the invoice by `id` alone. The query needs both: `WHERE id = ? AND org_id = ?`.
- **Bulk and batch.** `POST /invoices/batch {"ids":[1,2,3]}`, `DELETE /files?ids=1,2`, or a `/batch` endpoint that replays sub-requests inside the server (often skipping the middleware). Every ID gets the check; an ID that is not the caller's is never processed.
- **Filter, sort, expand, include, fields.** `?include=owner.apiKeys`, `?expand=customer`, `?fields=passwordHash`, `?filter[tenant_id]=2`, `?sort=resetToken`. A relation pulled in by `include`/`expand` skips the check made on the parent. A filter or sort on a hidden field leaks it one character at a time. Allowlist the names and authorize each expanded relation as its own read. Check the **whole** expression: keys that walk relations (`user__password__startswith`, `owner.resetToken`), operators such as `startsWith`, `gt` and `lt` (they reveal a value step by step even when `contains` is off), nested `and`/`or` parts, OData (`[EnableQuery]`, `$filter`, `$expand`), Ransack, Prisma `where`. A list of **forbidden** names is not a fix; allow pairs of field and operator, and keep secrets out of the queryable model. Test: `?filter[resetToken][startsWith]=a` → 400.
- **Sequential vs random IDs.** Sequential IDs make guessing trivial. Random UUIDs (v4) only slow it down, and time-based ones (v1, v7) are partly guessable. Neither replaces the check.
- **Second lookup paths.** The same object reached by slug, email, external reference or file key, or a `/me` route that also honours `?user_id=`.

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

**Features that span several tenants** (a group of branches, a reseller, a parent company). Such a feature is only intended if the code can **look up the membership**: a table, claim or setting that says which tenants belong together, checked on the server for this caller. A comment, a screen text or an existing test that calls the access intended is not that proof. If the code cannot look it up, report it as missing tenant isolation, name the test that expects it, and put the choice into section 3 of `FIX_PLAN.md` ("needs a decision": add a membership model, recommended, or limit the feature to one tenant).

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

**Patch documents (JSON Patch, Merge Patch).** `PATCH` with `[{"op":"replace","path":"/role","value":"admin"}]` applied straight to the stored record goes around the field list of the normal update. `copy` and `move` also **read**: `from: "/passwordHash"` puts a secret into a field the caller can see. Fix: apply the patch to the input DTO (allowed fields only), validate the result, then copy the fields over; or allow a fixed list of `op`, `path` **and** `from`. Look also at the content types a framework adds by itself (`application/json-patch+json`, `application/merge-patch+json`). Test: `replace` on `/role`, `copy` from a hidden field, a nested path → 400.

**Go struct tags.** A field without a tag is still filled from JSON under its own name; `json:"-,omitempty"` does not hide the field but names it `-`; `json:"omitempty"` names it `omitempty`. Only `json:"-"` hides it. Use a separate input struct (`rg -n -e 'json:"-,' -e '(json|yaml|xml):"omitempty"' -g '*.go' .`).

## 5. BFLA: function-level authorization (API5:2023, CWE-285/862)

**Exploit.** A regular user calls `POST /api/admin/users/invite`, `DELETE /api/users/123`, or `/internal/*` routes that are "protected" only by not being linked in the UI. They guess paths from naming patterns or the JS bundle. They change the method (GET→DELETE), or switch versions (`/v1/` lacks the guard that `/v2/` has).

**Indicators.** Admin routes outside the role middleware group. Handlers that check `isAuthenticated` but not role. Role checks only in front-end code (`if (user.isAdmin)` in React). `permitAll()` or `@AllowAnonymous` on sensitive controllers. Spring `requestMatchers` ordering mistakes. Missing method-level checks on `@RestController` classes.
```
rg -n "permitAll|AllowAnonymous|skip_before_action :authenticate|skip_authorization|public_route|@Public\(\)|auth: *false" .
```
**Verb tricks.** Check what the guard is keyed on:
- **Verb tampering.** A guard that lists methods (`only: [:create]`, `methods: ["GET", "POST"]`, a `<security-constraint>` with `<http-method>` entries, `if (req.method === "POST") check()`) leaves every unlisted verb unguarded: PUT, PATCH, DELETE, or a made-up verb such as `FOO` that some servers pass to the default handler. Routes registered for all methods (`app.all`, `@RequestMapping` with no `method`, `Route::any`) have the same problem in reverse.
- **HEAD and OPTIONS.** Most frameworks route HEAD to the GET handler, so a GET handler with side effects can be triggered by HEAD, and a guard that names only GET may not cover HEAD. OPTIONS is answered by CORS middleware before authentication, which is fine as long as it returns headers only and never runs the handler or lists data.
- **Method override.** A header or field that rewrites the method after the gateway looked at it (§15).
- **Old versions.** `/v1/` mounted without the guard `/v2/` has (§9).

**Fix.** Deny by default: a global auth plus policy middleware where every route must declare a permission, and a CI test that fails if a route lacks one. Admin controllers inherit from an admin-guarded base. Enforce on the server per method. **Never make middleware the only layer.** CVE-2025-29927 (Next.js: the `x-middleware-subrequest` header skipped middleware on self-hosted deployments; secondary source, verify the affected versions) shows that edge or middleware auth can be bypassed. Re-check in the handler or data layer. Next.js itself has said since December 2026 that its proxy (middleware) is not an authorization boundary, so such a bypass counts as the app's own bug.

**Policy engines (OpenFGA, SpiceDB, Casbin, OPA, Cedar).** The rules sit in a service or file, and the mistakes move there: a missing attribute makes a deny rule not apply; an engine error or timeout is treated as "allowed"; a relation is given to everyone (`user:*`); a cached decision is reused because the key leaves out the context (time, tenant, IP). Fix: default deny, error and timeout deny, every input of the decision in the cache key, policy files reviewed and tested like code. OpenFGA: 1.14.1 or later (CVE-2024-56323, CVE-2025-48371, CVE-2026-41131). Test: one request with each attribute missing, and one with the engine stopped → 403.

## 5a. Signed URLs and object-storage references (CWE-639/284/1463/1464)

**Exploit.** 1) The app hands out a pre-signed S3/GCS/Azure SAS URL valid for 7 days (or a SAS with account-level scope, `sp=rwdl`), it lands in logs, Referer headers, chat or email forwards, and anyone holding it reads the object long after the user's access was revoked. 2) The "get download URL" endpoint signs whatever key the client sends (`key=tenants/other/invoice.pdf`), so it is a BOLA with extra steps. 3) Uploads via pre-signed PUT/POST without a fixed key, content-type or size let users overwrite other objects or upload HTML that is served from your domain.

**Indicators.** `generate_presigned_url`/`getSignedUrl`/`generateSignedUrl`/`GenerateSasUri`/`generate_blob_sas` with `ExpiresIn`/`expires` above minutes, or with a key built from request input; SAS tokens with `srt=sco` or long `se=`; HMAC-signed links of your own with no expiry, no binding to user and resource, or **an expiry that is checked but not signed**: `sig = hmac(key, object)` while `expires` travels beside it in the URL, so anyone holding an old link changes `expires` to next year and it works for ever.
```
rg -n "generate_presigned_(url|post)|getSignedUrl|createPresignedPost|generateSignedUrl|GenerateSasUri|generate_(blob|container|account)_sas|ExpiresIn|expires_in" .
rg -n -i -e '[?&](expires|expiry|exp|sig|signature)=' -e '\b(sign|verify)\w*\([^)]{0,80}(expir|sig)' .   # home-made links: open the sign and verify functions and compare what is signed with what is read
```
**How to check a home-made signed link.** Open the function that signs and the one that verifies. List every value the server reads from the link and acts on (object or path, tenant or user, expiry, HTTP method, content disposition) and tick each one that is part of the signed string. **Every parameter the server acts on must be inside the signed string**; any value that is read but not signed is under the caller's control.
**Fix.** Authorize the object first, then sign: derive the key server-side from the DB row the caller is allowed to see. Short expiry (seconds to ~15 min for downloads), least permission (read-only, single object; never account SAS), `Content-Disposition: attachment` for user content, fixed key/content-type/size conditions on pre-signed uploads. Prefer user-delegation SAS (Entra ID) over account-key SAS so it can be revoked. For your own signed links: HMAC over one canonical string that contains every value the server acts on (resource, tenant or user, expiry, method, purpose) with unambiguous separators and a constant-time verify; they cannot be revoked before expiry, so keep expiry short or check a server-side version. Test: change `expires` and replay the link → rejected; swap the object name or tenant with the old signature → rejected; use it after expiry → rejected. Playbook: fix-playbooks-code.md §62.

**Who chooses how the file is shown?** Object stores let a request override the response (`response-content-type`, `response-content-disposition`). If your signing endpoint passes the caller's values on, a stored text file is delivered as HTML from a domain you trust (XSS), and a cache that leaves these parameters out of its key keeps that version for everyone. Fix: the server sets them from the stored type, they are inside the signature **and** in the cache key, and files come from a separate domain. Test: add `response-content-type=text/html` to a link → refused or ignored.

## 6. Unrestricted resource consumption (API4:2023, CWE-770/400/799)

**Exploit.** `?limit=1000000`, huge JSON bodies, zip bombs, regex DoS, GraphQL batching, SMS/email OTP bombing (denial of wallet), and expensive report exports in a loop.

**Indicators.** `limit`/`page_size`/`first` with no max. No body-size limit (`express.json()` without `limit`, `client_max_body_size` missing). No timeouts on outbound calls. No rate-limit middleware on login, OTP, reset, signup, or paid-integration endpoints.

**Fix.** Cap pagination server-side (`Math.min(limit, 100)`). Set body/upload limits and timeouts. Key rate limits on account + IP/device, not IP alone. Add per-tenant quotas, spending caps on SMS/email/LLM providers, and cost limits on expensive operations. Return 429 + `Retry-After`.

**Rate-limit bypasses to check for** (a limiter that exists is not a limiter that works):
1. **Spoofed client IP.** The key comes from `X-Forwarded-For`, `X-Real-IP` or `req.ip` with every proxy trusted. A new header value on each request is a new bucket. Take the address from the socket, or from the header only as written by proxies you configured.
2. **Wrong key.** Per IP only: the attacker rotates addresses, and one office behind NAT gets locked out. Per API key or account only: the attacker signs up for more accounts or keys. Sensitive endpoints need both, plus a key on the *target* (the username, phone number or coupon being guessed).
3. **Path variants.** The key includes the raw path, so `/login`, `/login/`, `/LOGIN`, `/login?x=1` and `/v1/login` each get their own budget. Key on the matched route name.
4. **Many operations in one request.** GraphQL aliases and batches (§11), bulk endpoints, or an array where one value was expected (`{"otp":["0000","0001", …]}`). Count the work, not the HTTP request.
5. **Counter in process memory** with several instances: the real limit is N times the configured one.
6. **Reset tricks.** A counter cleared on any success lets the attacker log in to their own account between guesses.
7. **Fail open.** The limiter lets everything through when its store (Redis) is down.
8. **IPv6.** One customer usually has a whole /64 network, so a limit per full address is no limit. Count per /64 (and more loosely per /48).
9. **Many spellings of one account.** `Anna@x.example`, `anna@x.example` and `a.n.n.a+1@x.example` each get their own counter while the login treats them as one. Build the key from the value after the same conversion the login uses.

**Time limits.** No server read/header timeout (slow-body requests hold connections open), no per-request deadline, no database statement timeout, no timeout on outbound calls. One slow query per request is enough to exhaust a pool. LLM-backed endpoints need cost limits as well as request limits (§19).

**Streams and sockets.** A stream that goes on producing after the client has left, or a HEAD request that the framework answers by starting the GET stream, fills the memory without anyone reading. A socket error without a handler ends the whole process. Fix: stop on disconnect, produce only when the reader asks, a HEAD handler without a body, an error handler on every socket, a maximum duration.

## 7. Sensitive business flows (API6:2023)

**Exploit.** Bots scalp inventory, farm referral credits, spam comments, mass-create accounts, or enumerate gift cards. The flow works "as designed", just at machine speed.

**Fix (design).** Identify the flows whose abuse costs money (checkout, signup bonus, voting, booking). Add per-account and per-device limits, anomaly detection, bot detection or human verification, and delays. Server-side state machines must reject out-of-order steps (pay → ship without confirm). This is often a design finding: report it with the business impact. See also race conditions in web-frontend-and-middleware.md.

**What to look for in code.**
- **Price or quantity from the client:** `price`, `total`, `discount`, `currency` read from the body; negative or fractional quantities accepted (playbook §33).
- **Step skipping:** each step of a flow is its own endpoint and none checks that the previous one happened (`POST /checkout/confirm` without a paid order; `POST /kyc/approve` without an upload). A status field settable from the body (`{"status":"paid"}`) is the same bug.
- **Coupon stacking and reuse:** no unique constraint on (coupon, user) or (coupon, order); several codes applied to one order; a code applied, the cart changed, the discount kept; parallel redemption (web-frontend-and-middleware.md §14).
- **Enumeration:** an endpoint answers differently for "exists" and "does not exist" (users, emails, order numbers, gift cards, invite codes), or short sequential codes can be walked without a limit.
- **Scraping:** list or search endpoints that return everything to any account (or to nobody at all), with no page cap, no per-account quota and no need to know an ID first.
- **Compare the pairs.** Business-rule flaws look right on their own and show only next to their neighbour. For each item find both sides in the code and write down the line that makes them agree; no line means a candidate finding.
  | Compare | With | Typical flaw |
  |---|---|---|
  | What **create** validates | What update, PUT, import, bulk, job and old routes validate for the same record | Report columns, review conditions or limits are checked on one path only |
  | A shared access helper | **Every** place that calls it | One helper that is too broad opens notes, files, prescriptions and exports. Name every kind of data it opens in the finding: a fix in one query leaves the others open |
  | The first item of a list | All other items | Bulk action checks the tenant of `ids[0]` only |
  | Who **asks** | Who **approves** | The requester may approve their own request (guardian, refund, role, membership) |
  | The tenant in the route | A tenant named inside the body, import row, signed cursor or webhook payload | The inner one wins; a list position from one list opens another |
  | The value that was **checked** | The value that is **used** | Folded or trimmed for the look-up, raw afterwards: the reset mail goes to the typed address, a coupon is new again in lower case |
  | The fields a signature covers | The fields the code acts on | `amount` is signed, `amount_minor` is credited; one purpose's token is accepted for another; parts joined without a separator |
  | Every role that can be stored | The table that ranks roles | An unranked role passes every check |
  | What the customer **paid** | What refund, claim and cancellation pay **back** | Refund of the price before discount; refund and insurance claim for one bill; negative tip; other currency credited one to one; instalments that lose the remainder |
  | The time zone a date was stored in | The clock it is compared with | Local time read as UTC moves every deadline |
  | A cached answer's key | Everything the answer depends on (role, tenant, language) | Staff view served to customers |
  | Actions that write an audit entry | Bulk export, view-as, settings and role changes | The largest data export leaves no trace |
  | What **deleting** or leaving removes | Everything that hangs on it (projects, secrets, keys, tokens, jobs, files, search index, caches) | The organisation is gone, but its projects and keys still answer by ID |
  | Whom a limit **counts** | Whom it **blocks** | A login limit by address only: a stranger behind the same address or proxy locks everybody out, and one account can be attacked from many addresses |
- **Referral, trial and signup rewards:** a person refers themselves with a second address; the reward is paid before the first payment has settled and stays after a refund; the trial starts again after cancelling. Fix: reward only after settlement, take it back on refund, one trial per normalised address **and** payment method, a "trial used" mark that survives cancelling and deleting the account. Test: refer yourself; refund the referred order → no reward left.
- **Plan changes:** upgrade, use, downgrade and receive the full price as credit; access that starts from an unpaid invoice; dates taken from the client. Fix: credit only the unused part, minus what was consumed; rights follow the **settled** billing state and the server's clock. Test: upgrade and downgrade within a minute → credit is not above the amount paid.
```
rg -n -i -e '\b(status|state|step|stage)\b\W{1,4}(req|request|body|input|dto|params)\b' -e '(req|request|body|input|dto|params)\W{1,3}(status|state|is_?paid|paid|approved|verified)\b' -g '!*.md' -g '!*test*' .   # workflow state taken from the client
```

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

### 8a. User value in the path of an internal API call (CWE-22, CWE-441)

**Exploit.** The host is fixed, so the SSRF check passes, but the path is joined from input: `` fetch(`${ORDERS_API}/orders/${id}`) ``. With `../admin/users`, `..%2f`, `?` or `#` in `id` the call reaches **another** internal address, with your service's own credentials. (The same mistake in the browser: web-frontend-and-middleware.md §24.)

**Fix.** Check the format of the value, encode each segment, in one client function for all internal calls. `encodeURIComponent` leaves `.` and `..` as they are and many HTTP clients then resolve them, so a format check is required. The called service also checks the end user, not only the calling service (§14).
```js
const segment = (v) => {
  if (typeof v !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(v)) throw new Error('bad id');   // no dot, slash, %, ? or #
  return encodeURIComponent(v);
};
const url = `${ORDERS_API}/orders/${segment(id)}`;
```
**Test:** `..`, `../users`, `..%2fusers`, `%2e%2e`, `1?x=`, `1#` → 400 and no call to the internal service.

## 9. Improper inventory (API9:2023)

**Exploit.** An old `/v1/` still routes to handlers without the new auth fix. `beta.`/`staging.` hosts run with production data. Debug endpoints are exposed: `/actuator/*` (`management.endpoints.web.exposure.include=*`), `/debug/pprof`, `/__debug__`, `/graphiql`, `/swagger-ui` with try-it-out against prod, `/.env`, `/phpinfo.php`.

**Names for what you find.** *Shadow API:* a route that exists in code but in no spec, gateway config or doc (test helpers, `/internal/*`, a partner integration nobody remembers). *Zombie API:* a deprecated version or host that is still mounted and still answers. *Documentation drift:* the published spec says a field is read-only or an endpoint needs a scope, and the code does not enforce it. All three come out of the §1a table when you compare it with the spec and the gateway config.

**Also check.** Swagger UI, ReDoc, `/openapi.json`, `/v3/api-docs`, GraphiQL and gRPC reflection served in production for a private API. Gateway stages (`dev`, `test`) that point at production backends. Mobile-only or partner-only endpoints with weaker checks because "only our app calls them". Admin consoles and tools shipped with default credentials (fix-playbooks-platform.md §4). Feature-flagged or commented-out routes that are still registered.

**Fix.** Keep an OpenAPI and route inventory generated from code and diff it against the gateway config. Retire old versions or apply the same middleware. Gate debug tooling on environment.
```
rg -n "exposure\.include|/actuator|pprof|debug_toolbar|DEBUG *= *True|graphiql|playground|swagger|/v1/|/internal/|/test/" .
```

## 10. Unsafe consumption of third-party APIs (API10:2023)

**Exploit.** A partner or upstream API response is trusted more than user input. It carries SQLi/XSS payloads that get stored and rendered, redirects you to internal hosts, or returns huge or slow bodies. A compromised upstream becomes your compromise.

**Fix.** Validate upstream responses against a schema. Encode on output. Use TLS only with verification on (`verify=False` / `rejectUnauthorized:false` is a finding). Do not follow redirects blindly. Set timeouts and size limits. Verify webhook signatures (HMAC with constant-time compare + timestamp tolerance to stop replay).

**Indicators.** A client call with no timeout argument. Redirect following left on for a call that carries an `Authorization` header or API key (some HTTP clients forward credentials to the redirect target; verify for the client in use). The caller's own cookies or bearer token forwarded to a third party. Upstream JSON spread into your own model or database row (`Object.assign(order, upstream)`), or used to build SQL, HTML, shell commands, file paths or the next request's URL. The upstream's status or error text passed back to your user. Retries with no cap or backoff. Third-party secrets read in handlers and logged with the request. Treat the response exactly like a request body from a stranger: same schema validation, same encoding at the sink.

---

## 11. GraphQL

**Exploits.**
- **Alias and array batching:** `{a:login(u:"x",p:"1"){t} b:login(u:"x",p:"2"){t} ...}`, or a JSON array of operations. Hundreds of password or OTP guesses in one HTTP request evade per-request rate limits and WAFs.
- **DoS:** deep nesting (`user{friends{friends{...}}}`), wide queries, huge `first: 99999999`, fragment cycles.
- **Authorization gaps:** edges are checked but `node(id:)`/`nodes(ids:)` return any object. Mutations skip checks that REST equivalents have.
- **Field-level authorization:** the parent object is authorized, but a sensitive field or nested edge is not. Attacker steps: (1) find a type reachable from a public or own-account query, e.g. `post { author { email phone passwordResetToken } }` or `order { customer { orders { ... } } }`; (2) walk the graph from an object they may see into objects or fields they may not; (3) read them, because the nested resolver (or the default field resolver over a full ORM row) never re-checks. Also: DataLoader caches shared across requests leak one user's objects to another.
- **Schema leakage:** introspection, GraphiQL/Playground, and "Did you mean ...?" field suggestions.
- **Mutations without authorization:** the REST endpoint for the same action has a role check and the mutation resolver does not, or only `Query` fields pass through the permission layer.
- **CSRF:** the server accepts operations over GET (`?query=mutation{…}`), or over POST with `application/x-www-form-urlencoded`, `multipart/form-data` or `text/plain`. A cross-site form can send all of these without a CORS preflight, so with cookie authentication any site can run mutations as the victim.
- **Subscriptions:** authorization runs once at connect (`connectionParams`) and never at subscribe time or per event; the event filter uses a client argument (`orderUpdated(userId: 5)`); the WebSocket path builds its context differently from HTTP and skips the auth middleware; no Origin check on the socket (§13).
- **Federation:** a subgraph that can be reached directly exposes `_entities(representations: …)` and `_service { sdl }`. `_entities` fetches any entity by its key and bypasses whatever the router enforces (BOLA); `_service` returns the schema even with introspection off.
- **Injection in resolvers:** arguments concatenated into SQL or `ORDER BY`, or a `JSON`/custom scalar argument passed as a MongoDB filter (operator injection, §15). GraphQL types check shape, not content.
- **File uploads (multipart request spec):** the `Upload` scalar makes the endpoint accept `multipart/form-data` (the CSRF problem above) and needs its own file count and size limits; all upload rules apply (web-frontend-and-middleware.md §10).
- **Error leakage:** stack traces, SQL errors and internal paths in `errors[].extensions`.
- **Persisted queries mistaken for an allowlist:** *automatic* persisted queries are a cache; any client can still register a new query. Only a build-time list of trusted operations restricts what runs.

**Indicators.** `ApolloServer({` without `validationRules`. `introspection: true` or not gated on env. No `graphql-depth-limit` / cost analysis. A `node` resolver that does `loaders[type].load(id)` with no auth. `includeStacktraceInErrorResponses` true in prod. `allowBatchedHttpRequests: true` (Apollo Server 4; off by default, verify) on a schema with login/OTP mutations. `csrfPrevention: false`, a GET route for the GraphQL endpoint, or a body parser for form or text content in front of it. Subscription resolvers with no check inside `subscribe`. `__resolveReference`/`resolve_reference` with no viewer check, and no network rule or shared secret limiting a subgraph to the router. `graphqlUploadExpress()` without `maxFileSize`/`maxFiles` (verify option names).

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
Put authorization in the business layer that every resolver calls, not per resolver by hand. For fields: resolve sensitive fields through resolvers that check the viewer (or schema directives/permission layers such as `@auth`/graphql-shield; verify the library), never expose ORM rows directly, and authorize each nested edge as if it were a top-level query. DataLoaders are created per request, keyed by the viewer. Cap operations per request, disable batching for auth mutations, and rate-limit by operation and argument (login attempts per username), not per HTTP request. Disable field suggestions in prod (server-specific; verify the option). Add a timeout of about 10 s. Persisted queries or an operation allowlist for first-party clients is the strongest control. Mutations accept POST with `application/json` only (keep the server's CSRF prevention on). Authorize subscriptions when the client subscribes and again before each event is sent. Subgraphs accept traffic only from the router and still authorize inside `__resolveReference`. Java: `MaxQueryDepthInstrumentation`, `MaxQueryComplexityInstrumentation`, `NO_INTROSPECTION_FIELD_VISIBILITY`.

## 12. gRPC

**Exploit.** Server reflection left on in prod maps the API. Auth is applied in a unary interceptor but not the stream interceptor. Internal services are reachable without mTLS. Per-method role checks are missing, so any authenticated caller can invoke admin RPCs.
- **Metadata trust.** The handler reads `x-user-id`, `x-tenant` or `x-role` from incoming metadata. Metadata is just request headers: any client can set it. Identity must come from a verified token or the mTLS peer certificate, placed in the context by the interceptor.
- **REST transcoding mismatches (grpc-gateway, Envoy JSON transcoder, ASP.NET JSON transcoding).** Auth is on the HTTP side only while the gRPC port is also reachable, or the other way round. grpc-gateway forwards HTTP headers that start with `Grpc-Metadata-` as plain metadata, so an outside caller can set the very metadata key the service trusts. A field bound both from the URL path and from the JSON body (`/v1/users/{user_id}` with `body: "*"`) may be checked in one place and used from the other (which one wins is tool-specific; verify).
- **Field masks and unknown fields.** `UpdateUser(user, update_mask)` applies whatever paths the client lists, including `role`. This is mass assignment (§4) in protobuf form.
- **Plaintext channels.** `insecure` credentials or `usePlaintext()` between services on a shared network: any workload that can reach the port can call and read.
- **No limits.** No deadline enforced by the server, a raised or unlimited message size, unbounded streams and concurrent calls.
- **Debug services.** Reflection, channelz and admin services registered in production.
- **Streams skip the check.** Open each interceptor and ask: what does it do when `request_streaming` or `response_streaming` is true? An early `return handler` is a bypass for every streaming method, also when the unary path is perfect. The same question for each interceptor that maps errors, limits calls or writes the audit log. When the skipped methods return other tenants' sensitive records, the finding is critical (methodology, "Fixed anchors").
- **Method roles and ownership.** The interceptor says who is calling, not what they may do. Give each `rpc` line a row in the §1a table with its role check and its ownership check; `Cancel…(id)` and `Get…(id)` need both inside the method.
- **Error paths.** `context.abort(INTERNAL, traceback.format_exc())` or `str(e)` sends file paths, queries and data to the caller. Send a fixed text plus a correlation ID and log the rest.
- **Open streams use up the server.** Python's synchronous server holds one worker thread for as long as a stream is open. Compare `max_workers` with the number of streams one caller may open: 10 workers and no limit per caller means 10 open streams stop the service. Fix: a limit per caller, a maximum stream age, or the asyncio server.

**Indicators.** `reflection.Register(` / `ProtoReflectionService` / `AddGrpcReflection` not gated on env. `grpc.Insecure()`/`insecure.NewCredentials()` on non-loopback. `UnaryInterceptor` without a matching `StreamInterceptor`. No per-method authz map. `metadata.FromIncomingContext` / `invocation_metadata()` / `Metadata.Key` used for identity. `MaxRecvMsgSize`, `max_receive_message_length` or `maxInboundMessageSize` set very high or to "unlimited". A public allowlist of methods matched by prefix or regex instead of the exact `/package.Service/Method` string. Health-check or public methods skipped by `if strings.Contains(info.FullMethod, …)`.
```
rg -n -e 'reflection\.Register|ProtoReflectionService|MapGrpcReflectionService|add_insecure_port|insecure\.NewCredentials|grpc\.WithInsecure|usePlaintext\(|FromIncomingContext|invocation_metadata|update_mask|FieldMask|Grpc-Metadata-|WithIncomingHeaderMatcher' .
```

**Fix.** Deny-by-default interceptors (unary + stream) that map `info.FullMethod` to required permissions and fail closed for unknown methods. Object-level checks inside handlers, as for REST. mTLS between services. Message size limits (`MaxRecvMsgSize`) and deadlines. Reflection only in dev. Behind a transcoding gateway: strip or refuse client-sent metadata headers at the gateway (grpc-gateway: an incoming header matcher that does not pass identity keys; verify the option), keep the gRPC port unreachable from outside, and run the same interceptors for both entry paths. Allowlist field-mask paths per method. Test: for every method in the `.proto`, call it with no credentials and with a low-privilege user; an unlisted method must be refused. (Option names differ per gRPC library; verify framework specifics.) Go: `grpc-go` 1.79.3 or later; older versions route a path without the leading slash (`pkg.Service/Method`), which deny rules do not match (CVE-2026-33186).

One wrapper for all four handler shapes (Python; `scope` sets the caller or aborts the call). Tried against a small stand-in for `grpc`, **not run with the real library**: run your tests with it before you call a fix done. Steps and tests: playbook §60.
```python
def wrap(handler, scope):
    """Run a handler of any of the four shapes inside scope(context), a context manager that sets the caller or aborts."""
    asks = "stream" if handler.request_streaming else "unary"
    answers = "stream" if handler.response_streaming else "unary"
    inner = getattr(handler, f"{asks}_{answers}")

    def one_answer(request, context):
        with scope(context):
            return inner(request, context)

    def many_answers(request, context):          # enter the scope again for every message: the library may
        with scope(context):                     # read one stream from different threads
            messages = iter(inner(request, context))
        try:
            while True:
                with scope(context):
                    try:
                        message = next(messages)
                    except StopIteration:
                        return
                yield message
        finally:
            getattr(messages, "close", lambda: None)()

    make = getattr(grpc, f"{asks}_{answers}_rpc_method_handler")
    return make(many_answers if handler.response_streaming else one_answer,
                request_deserializer=handler.request_deserializer, response_serializer=handler.response_serializer)
```

## 13. WebSockets

**Exploit.** Cross-site WebSocket hijacking (CSWSH): the handshake is cookie-authenticated with no `Origin` check, so `evil.com` opens a socket as the victim and reads or sends messages. Another pattern: a socket authenticated once, after which every message is trusted (subscribe to `room:other-tenant`, send `{"action":"deleteUser","id":5}`). Messages are injected into HTML.
- **Token in the URL.** `wss://host/ws?token=<JWT>` (browsers cannot set headers on a WebSocket or `EventSource`) puts a long-lived credential in access logs, proxy logs and browser history.
- **Handshake-only auth.** The session is checked at connect; the socket then lives for days, past logout, password change, role change and token expiry.
- **Old subprotocol, missing first message.** GraphQL servers often support two protocols (`graphql-transport-ws` and the older `graphql-ws`), and one of them skips the login message (strawberry-graphql before 0.312.3, CVE-2026-35523). Switch the old one off, and close sockets that have not logged in within a few seconds.
- **No limits.** No maximum message size (some libraries default to very large frames; verify), no per-connection message rate, no cap on connections per user, compression enabled without a decompressed-size cap.
- **Server-Sent Events (SSE).** An SSE stream is an ordinary GET, so the browser's cross-origin rules and CORS apply to it (unlike WebSockets, which the same-origin policy does not protect). What goes wrong: token in the query string, a stream authorized once and never again, one stream that carries every tenant's events and is filtered in the client, no cap on open streams per user, a permissive CORS policy with credentials on the stream route.

**Indicators.** `new WebSocketServer({` without `verifyClient`. Socket.IO `cors: { origin: "*" }` or `origin: true` with credentials. `CheckOrigin: func(r *http.Request) bool { return true }` (gorilla). `setAllowedOrigins("*")` (Spring). Message handlers that switch on `msg.type` with no permission check. Channel names built from client input.

**Fix.**
```go
upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool {
    return allowedOrigins[r.Header.Get("Origin")]   // exact match
}}
```
Authenticate the handshake (session cookie + Origin check, or a short-lived single-use ticket). Authorize **every message** and every subscription against the principal. Validate message schemas. Rate-limit messages per connection. Cap message size. Re-check authorization or drop connections on logout or role change. Instead of a token in the URL use a single-use ticket that lives for seconds and is fetched over an authenticated HTTP call, or send the token in the first message; redact the query string in logs either way. SSE: same per-event authorization and per-user stream cap, `Cache-Control: no-store` on the stream.

## 14. API gateways and service-to-service trust (CWE-306/290/436)

A gateway, load balancer or mesh in front of the services does not appear in the application code, so most findings here are `likely` with a question for the developer ("can anything reach this service without passing the gateway?").

**Exploits.**
1. **Auth only at the gateway.** The service has no authentication of its own and is reachable another way: a public load balancer or NodePort, a second hostname, another pod in the cluster, a VPN user, or an SSRF (§8) in any neighbour. The caller then needs no token at all.
2. **Trusted identity headers.** The gateway validates the token and adds `X-User-Id`, `X-Tenant-Id`, `X-Roles` or `X-Consumer-Username`; the service believes them. If the gateway does not delete the client's own copy on **every** route, or the service is reachable directly, the attacker simply types the header. Variants: `X_User_Id` with underscores (some stacks map `-` and `_` to the same variable), a duplicate header where the gateway checks the first and the service reads the last, and hop-by-hop abuse: `Connection: close, X-Forwarded-For` asks a proxy to *remove* the named header, so the service sees no client address and falls back to "internal caller".
3. **Path normalisation mismatch.** The gateway decides on the raw path ("`/admin/*` needs the admin role", "`/public/*` needs nothing"); the service decodes and normalises before routing. Requests to try: `/public/..;/admin/users` (Tomcat and Spring drop the `;…` part), `/public/%2e%2e/admin/users`, `/admin%2fusers`, `//admin/users`, `/ADMIN/users` (case-insensitive routers), `/admin/users/` (trailing slash), `/admin/users.json` (suffix matching), `/admin;x=1/users`, a backslash on Windows hosts. The gateway rule does not match; the service routes to the admin handler. Related: `X-Original-URL` / `X-Rewrite-URL` honoured by some frameworks and rewrite modules replace the path after the gateway matched it.
4. **Internal and admin APIs on the public listener.** `/internal/*`, `/admin/*`, `/metrics`, `/debug` live in the same app and are "hidden" only because the gateway has no route for them. One catch-all or prefix route exposes them.
5. **Gateway configuration gaps.** A method or route with no authorizer; a default or stage URL that bypasses the custom domain and its WAF; a `dev` stage wired to production (fix-playbooks-platform.md §20).
6. **Token not re-checked.** The gateway verifies the signature and the service uses the claims without checking the audience, so a token minted for service A works on service B. Or the gateway forwards tokens unverified on routes marked "public".
7. **Request smuggling** past the gateway's checks (web-frontend-and-middleware.md §11), and plain HTTP between gateway and services on a shared network.

**Header comparison (do this every time).** List every identity header the upstream services read, with any prefix (`X-Acme-User`, `X-Acme-Scopes`), and compare the list with the one the gateway strips. Each header that is read but not stripped is a finding. Check also that the gateway strips when it has *no* value of its own to set: "overwrite if the token has scopes" lets the client's copy through when it has none. With two or more services, record the result in the service contract table (methodology file).

**Indicators.** A service with no auth middleware and a comment such as "auth handled upstream". Handlers that read identity from headers (grep in "Grep first"). Kubernetes `Service` of type `LoadBalancer`/`NodePort` or an Ingress for a service meant to be internal; no NetworkPolicy. Gateway rules written as path prefixes or regexes. Settings that change how paths are read: nginx `proxy_pass` with or without a URI part, `merge_slashes off`, Envoy `normalize_path` / `merge_slashes` / `path_with_escaped_slashes_action`, Apache `AllowEncodedSlashes`, Spring `setAllowSemicolon(true)` or `setRemoveSemicolonContent(false)`, trailing-slash and case options in the router. Proxy settings that are findings by themselves (`$uri` in `proxy_pass`, forwarded `Upgrade`, `alias` without a slash, open proxy): web-frontend-and-middleware.md §11a.

**Fix.** Every service authenticates its caller itself: it verifies the user's token (signature, issuer, audience) or the calling service's mTLS identity, and does its own authorization. Identity headers, if used at all, are stripped and rewritten at the edge for all routes and accepted only over an authenticated channel from the gateway. The network allows traffic to a service only from the gateway (security group, NetworkPolicy, mesh policy). Reject ambiguous paths at the edge with 400 (`..`, `;`, encoded slash or backslash, `%00`, encoded line breaks `%0a`/`%0d`, double slash) and make authorization decisions on the route the framework matched, not on a string comparison of the path. Internal and admin APIs listen on a separate port that the gateway cannot reach. Gateway routes are an allowlist.

**Prove it.** Call the service address directly without the gateway → 401. Send a forged `X-User-Id` through the gateway → ignored. Run each path variant above against one protected route → same answer as the plain path.

## 15. Request parsing: method override, content types, duplicate parameters, typed input (CWE-436/235/20)

Two components that read the same request differently is the common root. The gateway, WAF, validator or CSRF check approves one reading; the handler acts on another.

**Method override.** `X-HTTP-Method-Override: DELETE`, `X-HTTP-Method`, `X-Method-Override`, or a `_method=PUT` form or query field, honoured by middleware (Express `method-override`, `Rack::MethodOverride`, Laravel and Symfony `_method`, Spring `HiddenHttpMethodFilter`, ASP.NET `UseHttpMethodOverride`). The gateway, the CORS preflight logic and any method-keyed guard see a POST (or a GET, if the override is honoured there); the application runs a DELETE. Remove the override where no HTML form needs it; otherwise honour it on POST only, and run every method-based check after it.

**Content-type confusion.** An endpoint written for JSON that also accepts:
- `application/x-www-form-urlencoded`, `multipart/form-data` or `text/plain`: a cross-site HTML form can send these without a preflight, so a cookie-authenticated JSON API becomes CSRF-able (web-frontend-and-middleware.md §3). Typical causes: `request.get_json(force=True)`, `bodyParser.json({ type: '*/*' })`, a handler that calls `JSON.parse` on a text body, a framework that binds form fields and JSON to the same DTO.
- XML: content negotiation switches on by itself when an XML library is present (Spring with `jackson-dataformat-xml` or JAXB, ASP.NET `AddXmlSerializerFormatters`, JAX-RS providers). The XML path may allow external entities (XXE, playbook §6) and skips validation written for JSON.
- A body whose declared type differs from its content, or an unusual charset, so a WAF inspects it as one thing and the app parses another.
- A validator that skips a type it does not recognise (`multipart/form-data; charset=x`) and returns an empty result, while the handler reads the body again and finds the fields. The handler uses **only the value the validator returned**, never the raw body; no validated value means 400. Test: the same invalid body with an added `charset` parameter → still 400.
Each endpoint declares the exact types it consumes and answers 415 to the rest. Responses always set `Content-Type` and `X-Content-Type-Options: nosniff`.

**Duplicate parameters and JSON keys.** Query-string cases are in web-frontend-and-middleware.md §14a. API-specific ones: `{"role":"user","role":"admin"}` (one parser keeps the first, another the last); the same field in path, query and body with layers reading different copies (`/users/5?id=6` plus `{"id":7}`; merged bags such as Rails `params`, Laravel `$request->input()`, PHP `$_REQUEST`); numbers above 2^53 that JavaScript rounds, so `9007199254740993` is authorized as one ID and stored as another; keys that differ only in case (Go's `encoding/json` matches case-insensitively). Use one parser, strict mode where it exists (duplicate-key rejection is an opt-in in most libraries; verify), one source per parameter, and string IDs.

**Type juggling and operator injection.** JSON lets the client choose the type of every value:
- `{"password": {"$ne": null}}` or `?user[$gt]=` reaching a MongoDB filter (playbook §2). The same idea with ORM filter objects: a request object passed as a Prisma/Sequelize/Mongoose `where`, an Elasticsearch query body, a Django `filter(**request.data)`.
- `{"code": true}` or `{"code": 0}` against a loose comparison (PHP `==`, JavaScript `==`), `{"otp": ["0000","0001", …]}` where one string was expected, `{"id": [1,2,3]}` turning an ORM lookup into an `IN` query, `null` slipping past `if (a !== expected)`, `"1e3"` or `-1` as a quantity.
Validate against a schema with exact types before the value is used anywhere; reject instead of coercing.
```
rg -n -e '\.(where|filter|findMany|findFirst|findAll|find)\(\s*(req\.(body|query)|request\.(data|json|GET|POST)|\*\*request\.)' -e 'filter\(\*\*' .   # request object used as an ORM filter
```

**Schema validation, request and response.** With no schema each handler checks what its author thought of. Request side: types, lengths, ranges, enums, unknown fields rejected, array length and nesting depth capped. Response side: validate responses against the response schema in tests, so a new column on the entity cannot leak (§4). A spec enforced at the gateway helps only if it is generated from the code or tested against it (§9).

## 16. Webhooks: receiving and sending (CWE-345/294/918)

**Receiving (inbound).** The endpoint is public by design, so the signature is the only authentication. What goes wrong:
- no signature check, or a check that is skipped when the header is missing, when the secret is not configured, or in a "test mode" that production can reach (fail open);
- the HMAC is computed over re-serialized JSON instead of the raw bytes, so it never matches and gets disabled; a body parser registered before the route has already consumed the raw body;
- `==` instead of a constant-time compare;
- no timestamp check and no event-ID de-duplication, so a captured event can be replayed (a second `payment.succeeded`);
- a secret in the URL path or query as the only protection; a source-IP allowlist read from `X-Forwarded-For`;
- one secret for all tenants or connected accounts: tenant A's validly signed event is replayed to the URL that belongs to tenant B. Bind the secret, the endpoint and the account ID in the payload together;
- acting on the payload instead of re-fetching the object from the provider for anything that moves money.
Fix and tests: playbook §34, recipe 16.

**Sending (outbound, to customer-supplied URLs).** This is SSRF (§8) with extra parts:
- the URL is validated when it is saved but not at delivery time (DNS rebinding: the name resolved to a public address then, to `169.254.169.254` now); redirects are followed to internal hosts;
- the delivery log shows the response body, status or timing to the tenant, which turns a blind SSRF into a readable one and a port scanner;
- a "send test event" button with no rate limit is a request cannon against third parties;
- signing secret chosen by the customer, shared across endpoints, shown again after creation, stored in plaintext, or impossible to rotate. Generate it server-side with a CSPRNG, show it once, store it encrypted (it must be readable to sign, so it cannot be hashed), allow two active secrets during rotation;
- unsigned payloads, or signed without a timestamp, so receivers cannot detect forgery or replay;
- internal headers, cookies or service tokens attached to the outbound call; tenant-configured custom headers that may set `Host` or authorization for an internal target;
- events fanned out without a tenant check, or an endpoint URL that can be changed by a low-privilege user and without an audit entry;
- unbounded retries, or one slow receiver blocking the queue for every tenant.
Fix and tests: playbook §12, recipe 15.

## 17. Replay, idempotency keys and signed requests (CWE-294/345)

**Idempotency keys** (`Idempotency-Key` on payment, order and transfer calls) stop double execution when done right. What goes wrong:
- the key is not bound to the caller: user B sends user A's key and receives A's stored response;
- the key is not bound to the request: the same key with a different body returns the old response, or runs with the new amount;
- check-then-insert: two parallel requests with the same key both find nothing and both execute. Insert the key under a unique constraint first, then do the work;
- the key is optional, so the attacker leaves it out; stored responses never expire.

**HMAC request signing** (partner and server-to-server APIs; AWS SigV4 is the well-known example). What goes wrong:
- the signature covers only the body, so it can be moved to another path, method or host;
- parts joined without delimiters (`a=1&b=23` signs the same as `a=12&b=3`), or `hash(secret + message)` instead of a real HMAC;
- canonicalisation differs from parsing: the signature is checked over the raw query string while the app uses the last duplicate parameter, or over parsed-and-re-serialized JSON;
- no timestamp, a window of hours, or no nonce store inside the window, so a captured request can be replayed;
- `==` comparison; the algorithm taken from a request header; the same key for every tenant; the signing secret also sent in the request.
Sign method, host, path, sorted query, the signed header names and values, a body hash and a timestamp, with clear separators. Verify over the raw bytes before parsing. Accept a few minutes of clock skew and remember each (key ID, nonce or signature) inside that window. Compare in constant time. Fix and tests: playbook §62, recipe 33.
```
rg -n -i -e 'idempotency[-_]?key' -e 'createHmac|hmac\.new\(|Hmac(SHA|Sha)(1|256|512)|hash_hmac|OpenSSL::HMAC|hmac\.New\(' -e '(signature|sig|digest|hmac)\w*\s*(===?|!==?)\s' .   # keys and signatures: bound to caller and request? compared in constant time?
```

## 18. SOAP and XML APIs (CWE-611/347)

- **XXE and entity expansion** in the SOAP envelope or any XML body (fix: the parser settings in the `lang-*.md` file, playbook §6).
- **WSDL exposed** (`?wsdl`, `?singleWsdl`): it lists every operation, including admin ones. Add each operation to the §1a table.
- **SOAPAction spoofing:** the gateway or filter authorizes by the `SOAPAction` HTTP header while the service dispatches on the first element of the body. The header says `getStatus`, the body says `deleteUser`.
- **WS-Security signature wrapping:** the signature is valid for the element it references by ID, but the application reads a different element that the attacker added (the same flaw exists in SAML). Use a maintained WS-Security stack with strict settings, process only the element the signature check returned, reject duplicate IDs, validate against the schema, require the signature to cover Body and Timestamp, and keep a replay cache for timestamps and nonces.
- **Plaintext `UsernameToken`** without TLS; **WS-Addressing** `ReplyTo`/`FaultTo` pointing the server at an internal URL (SSRF, §8); XPath built from input; external `schemaLocation` or XInclude fetched by the parser.

**Check these four things in every service that receives or builds signed XML:**
1. **The verified element is the processed element.** The code goes on with the same object that the signature check returned. A second lookup by name or path (`find("Body")`) after the check can return another element that the attacker added: that is signature wrapping.
2. **The timestamp is signed and used once.** `Timestamp` is inside a signed reference (an expiry the attacker can edit protects nothing), and used signatures or message IDs are remembered until they expire.
3. **Every parser is strict, and the check comes first.** Look at all parsers in the service, not only the main one: imports, catalogues and price lists often have a second, more tolerant parser. Each refuses DTDs and external entities, and the signature or sender is verified before the content is interpreted. Reading local files this way without login is critical when it reaches secrets.
4. **Hand-built XML escapes its text.** In CDATA sections the text `]]>` ends the section, and what follows becomes markup. Escape the text normally, or split every `]]>` into `]]]]><![CDATA[>`. Better: build the document with the XML library.

Structure check for a signed message (Python; the namespace constants look like `"{uri}"`; run here with moved, doubled and id-less bodies). `check_signature` is your WS-Security or XML-signature library and must return the elements it verified, not just "valid". The replay store and the steps around it: playbook §72; building XML: §73.
```python
def verified_message(envelope, check_signature):
    """Return (body, message_id), both covered by the signature; the caller reads nothing else of the envelope."""
    def only(parent, name):                      # exactly one direct child: never find(".//Body"), never a lookup by id
        found = parent.findall(name)
        if len(found) != 1:
            raise NotAuthentic(f"expected exactly one {name}")
        return found[0]
    if envelope.tag != SOAP + "Envelope":
        raise NotAuthentic("not an envelope")
    ids = [e.get(WSU + "Id") for e in envelope.iter() if e.get(WSU + "Id") is not None]
    if len(ids) != len(set(ids)):
        raise NotAuthentic("an id is used twice")
    header, body = only(envelope, SOAP + "Header"), only(envelope, SOAP + "Body")
    security, message_id = only(header, WSSE + "Security"), only(header, WSA + "MessageID")
    timestamp = only(security, WSU + "Timestamp")
    signed = check_signature(security)           # your library: checks signature and digests, returns the ELEMENTS it verified
    if len(signed) != 3 or {id(e) for e in signed} != {id(body), id(timestamp), id(message_id)}:
        raise NotAuthentic("body, timestamp and message id must be the signed parts")
    check_age(timestamp)                         # a few minutes, also refuses dates in the future
    return body, (message_id.text or "").strip()
```

SOAP guidance here is brief; verify framework specifics before giving exact settings.

## 19. LLM and agent endpoints as APIs

An endpoint that calls a model is the most expensive route in the table, and one that lets a model call tools is an API client you do not fully control. Detail is in llm-and-ai-apps.md (§4 tools, §8 cost, §10 MCP); the API-side checks are:
- **Cost-based denial of service ("denial of wallet").** A request-count limit is not enough: one request can carry a huge prompt, ask for the maximum output, or start a tool loop. Check for input size caps, `max_tokens`, a per-user and per-tenant token or spend budget checked before each model call, a cap on concurrent streams, and step limits on agent loops (playbook §50).
- **Pass-through parameters.** `model`, `system`, `tools`, `max_tokens` or `temperature` taken from the request body and forwarded to the provider: the caller picks the most expensive model or replaces the system prompt. Allowlist them server-side.
- **Tool-call APIs.** Every tool or MCP method a model can call gets a row in the §1a table. It authenticates the *end user* (not just the agent's service identity) and does its own object-level and role checks on arguments the model supplied (playbooks §41, §49).
- **Agent-to-agent task endpoints** (`/a2a/tasks`, an agent card at `/.well-known/agent.json`) are routes like any other: a row each in §1a. The caller must be authenticated by its own credential; a name in the request body is not an identity (llm-and-ai-apps.md §12, playbook §63).
- **Provider key in the client.** A model-provider API key in a browser bundle or mobile app: move the call behind your own endpoint.
- **Streaming responses** follow §13 (SSE limits and re-authorization).

## 20. XPath injection (CWE-643)

**Exploit.** XPath is a search language for XML documents, as SQL is for tables. `"//user[name='" + name + "' and pass='" + pass + "']"` with the name `' or '1'='1` finds the first user and logs the attacker in. There are no rights inside a document: whoever can change the search can read all of it, one character at a time if necessary. The same happens with XQuery.

**Indicators.** The XPath line in "Grep first", with text joined into the expression.

**Fix.** Pass the value as a **variable**: Python lxml `tree.xpath("//user[name=$n]", n=name)`; Java `XPath.setXPathVariableResolver(...)`; .NET a custom `XsltContext`, or LINQ to XML with a comparison in code; Ruby Nokogiri `doc.xpath("//user[name=$n]", nil, n: name)`; Node `xpath.parse(expr).select({ node, variables })`. PHP's `DOMXPath` has no variables: allow only values that match a strict format (`/^[A-Za-z0-9_-]{1,64}$/`), or fetch the elements and compare in code. Never keep logins in XML files. **Test:** a name with `'`, `"` and `' or '1'='1` → no match and no error. Playbook: fix-playbooks-code.md §78.

## 21. Time, holds and reaction to misuse (CWE-841, CWE-837, CWE-799, CWE-778)

Three checks of working features that no scanner makes. Detail on flows: §7; races: web-frontend-and-middleware.md §14.

**Time.** A price, quote, exchange rate or discount is shown, and the user pays hours later at the old value. An offer is extended with the **client's** clock or time zone. A cancelled order still earns points because the points are booked first. A step can be left open for ever. **Check:** does each stored offer have an expiry set by the server, and is it compared **again at the last step**? Is everything reversed when an order is cancelled? A clear difference in answer time also tells something ("this code exists", authn-sessions-tokens.md §4).

**Holds (denial of inventory).** Seats, appointments or stock are reserved before payment, and the reservation costs nothing. With few requests one person blocks everything: adds all seats to the basket, lets the hold run out and starts again. **Check:** who may hold (anonymous?), how many at once per account, device and payment method **across all baskets**, for how long, does renewing extend it for ever, and does stock come back after expiry, cancellation, refused payment **and a crash**? **Fix:** a short hold with an end time written by the server, a limit per account counted in the same transaction, no extension by repeating, a waiting time or deposit for scarce goods, and the availability query ignores expired holds, so that it does not depend on a clean-up job. **Test:** the N+1th hold → refused; after the end time another account can book; hold, cancel, hold again does not go around the limit.

**Reaction to misuse.** A person who tries other people's IDs, skips steps and sends broken values for an hour should be noticed. **Check:** are refused access, refused steps, invalid signatures and limit hits logged with the account (web-frontend-and-middleware.md §16), does somebody get an alarm at a threshold, and does the app react (slow down, ask for the login again, lock the function)? Missing alarms are a finding of their own (fix-playbooks-platform.md §23). **Test:** on a local copy, cause the events of one test account up to the threshold and assert that an alarm record exists.

**Indicators.** The holds line in "Grep first". Playbook: fix-playbooks-code.md §54 (flows), §32 (atomic limits).

## 22. Access rules in the database or platform: Postgres and Supabase RLS, Firebase rules (CWE-863, CWE-862, CWE-1220)

With Supabase, Firebase and similar services the browser or mobile app talks to the database **directly**. The key in the app is public by design, so these rules are the only permission check: a missing rule is a missing login, not a second layer. Make a table like §1a: *table or path → read, create, update, delete → who, by which rule*.

**Postgres / Supabase: what goes wrong.**
- **No RLS** on a table in an exposed schema: anyone with the public key reads and writes it. Tables made in later migrations are the usual gap.
- **Views** run with the rights of their owner and go around the policies, unless `security_invoker = true` (Postgres 15 or later).
- **`security definer` functions** also run as their owner. In an exposed schema they are a public endpoint; without a fixed `search_path` the caller can slip in objects of their own.
- **Policies that let too many in:** `using (true)`; an `or auth.uid() is null` branch (true for every visitor without a login); no `to` role (then it applies to everyone); several policies for one table (they are joined with **or**, so the loosest wins).
- **Updates.** Without `with check` Postgres uses the `using` rule for the new row as well, so the row keeps its owner. The gaps are a `with check` that is **weaker** than `using` (the row can be given to another tenant), and rules that do not limit **which columns** change: a user who may edit their own profile row also edits `role` or `plan`.
- **Role read from `user_metadata`** (`raw_user_meta_data`): the user can change it. `app_metadata` cannot be changed by the user, but the value in the JWT stays old until the token is renewed.
- **Secret or `service_role` key** in the app, or used by a server route for ordinary user requests: it goes around all policies.

```sql
alter table public.invoices enable row level security;
revoke all on public.invoices from anon;
create policy inv_read on public.invoices for select to authenticated
  using (tenant_id = (select (auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid));
revoke update on public.invoices from authenticated;             -- first take the right for all columns away,
grant  update (note, due_date) on public.invoices to authenticated;   -- then give it for the harmless ones
create policy inv_edit on public.invoices for update to authenticated
  using      (tenant_id = (select (auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid))
  with check (tenant_id = (select (auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid));
create view public.invoice_list with (security_invoker = true) as select id, note, due_date from public.invoices;
```
The SQL and the Firebase rules below follow the vendors' documentation and were not run here: test them in the local emulator. Definer functions: in a schema that is not exposed, `set search_path = ''`, full names inside, `execute` taken away from `public`, and their own check of the caller. Own Postgres without Supabase: §3 (`FORCE`, no owner role, transaction-local setting).

**Firebase (Firestore, Storage, Realtime Database): what goes wrong.**
- `if true`, or only `request.auth != null`: every registered person reads everything, and anyone can register.
- `allow write` covers create, update **and** delete; one rule rarely fits all three.
- An update rule that looks only at the **incoming** data (`request.resource.data.owner == request.auth.uid`): the attacker sends their own ID as owner and takes over a foreign document. Compare the stored **and** the new value.
- No limit on fields: the user adds `role` or `credits` to their own document.
- Realtime Database: a right given on a parent cannot be taken back further down; `".read": false` on the child does nothing.
- Admin SDK code (Cloud Functions, servers) goes around the rules and needs its own checks (§1).
```
match /notes/{id} {
  allow read, delete: if request.auth != null && resource.data.owner == request.auth.uid;
  allow create: if request.auth != null && request.resource.data.owner == request.auth.uid
                && request.resource.data.keys().hasOnly(['owner', 'text']);
  allow update: if request.auth != null && resource.data.owner == request.auth.uid
                && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['text']);
}
```
**Indicators.** The §22 lines in "Grep first". No `*.sql` or `*.rules` file although the app uses such a service: the rules live in the web console. Ask for an export; do not write "checked and fine".

**Test** (local Supabase or Firebase emulator, never the live project): for each table and path read, create, update and delete **without login**, as A, and as B on A's record; change the owner, tenant and role field of your own record; read through each view and function → refused. Keep these tests in CI.

---

## Checklist

- [ ] Route inventory built from code (REST, GraphQL incl. `node`, gRPC, WS, webhooks, server actions, jobs)
- [ ] API inventory table (§1a) filled: one row per operation with auth, role check, ownership check, body fields, rate limit and version; no row = not reviewed; table compared with the spec and gateway config (shadow, zombie, drift)
- [ ] Every route has authentication **and** an explicit authorization policy; deny by default; CI guard for routes without a policy
- [ ] Principal comes only from the verified session or token, never from body, query or header
- [ ] Every object access by ID carries an owner/tenant predicate or a policy check, on every HTTP method, nested resource and bulk/export/search path
- [ ] Tenant is derived from the session; RLS or ORM global scope as backstop; cache and search keys include the tenant
- [ ] Background jobs, queue consumers, exports and cron re-check tenant/ownership from a server-set principal; tenant context reset per job; workers don't run as an RLS-bypassing role
- [ ] Pre-signed/SAS URLs issued only after authorization, keys derived server-side, short expiry, least permission, upload conditions fixed; home-made signed links sign every value the server acts on, expiry included
- [ ] Request DTOs allowlist writable fields (unknown fields rejected); response DTOs allowlist readable fields
- [ ] Admin/internal functions are server-side role-guarded; middleware is not the sole layer
- [ ] Pagination caps, body/upload limits, timeouts, rate limits on account + IP, quotas and spend caps on paid providers
- [ ] Sensitive business flows have anti-automation and server-side state machines
- [ ] Any server-side fetch: allowlist, or resolve once + validate every A/AAAA (mapped IPv6 unwrapped) + connect to the validated IP with SNI/Host preserved; redirects off or re-validated per hop; http/https only; size and time caps; IMDSv2 required
- [ ] Old API versions, staging hosts and debug endpoints inventoried and closed or protected
- [ ] Third-party responses schema-validated; TLS verification on; webhook signatures verified with constant-time compare + timestamp
- [ ] GraphQL: depth/cost/amount limits, batching limits (off for auth), introspection/GraphiQL/suggestions off in prod, authz in the business layer incl. `node`/`nodes`, sensitive fields and nested edges; per-request DataLoaders
- [ ] gRPC: unary + stream interceptors deny by default (each interceptor opened and its streaming branch read), no error text from exceptions, open streams per caller limited, reflection off in prod, mTLS, size limits and deadlines
- [ ] WebSockets: exact Origin check, authenticated handshake, per-message and per-subscription authorization, size and rate limits
- [ ] REST shapes checked for every resource: nested IDs, bulk/batch, include/expand/fields/sort/filter, second lookup paths; every verb incl. HEAD and unlisted methods; method-override headers off or POST-only
- [ ] Rate limits survive a spoofed `X-Forwarded-For`, path variants, aliases/batches/arrays, many instances and a limiter-store outage; server, request and DB time limits set
- [ ] Business flows: prices and state computed server-side, steps cannot be skipped, coupons unique per use, no exists/does-not-exist oracle, list endpoints capped per account
- [ ] Services authenticate callers themselves; identity headers stripped at the edge; services unreachable around the gateway; ambiguous paths (`..;/`, encoded slash, double slash) rejected and tested
- [ ] Each endpoint accepts only its declared content types (415 otherwise); one parser, exact types, unknown fields rejected; responses validated against the response schema in tests
- [ ] GraphQL extras: no GET/form mutations with cookie auth, subscriptions authorized at subscribe and per event, subgraphs (`_entities`, `_service`) reachable only from the router, upload limits, automatic persisted queries not treated as an allowlist
- [ ] gRPC extras: identity never from client metadata, transcoding gateway cannot inject metadata, field-mask paths allowlisted, plaintext only on loopback
- [ ] WebSocket/SSE extras: no long-lived token in the URL, sessions re-checked on long connections, per-user connection caps
- [ ] Webhooks in: raw-body signature, constant-time compare, timestamp, event-ID de-duplication, fail closed when the secret is missing, secret bound to tenant. Webhooks out: SSRF guard at delivery time, no redirects, response not shown raw, per-endpoint secret shown once, bounded retries
- [ ] Idempotency keys bound to caller and request hash under a unique constraint; signed requests cover method, path, query, body hash and timestamp, with a replay window
- [ ] SOAP/XML: XXE off in every parser, timestamp signed and replay refused, hand-built XML escaped, WSDL operations in the inventory, dispatch and authorization use the same operation name, signature wrapping tested
- [ ] LLM endpoints: token/spend budgets per user and tenant, pass-through parameters allowlisted, every tool call authorized as an API call
- [ ] Two or more services: service contract table filled (methodology file); identity headers read by services compared with those the gateway strips
- [ ] Multi-tenant features (groups, branches) backed by a membership lookup in code, or reported
- [ ] Two-user / two-tenant regression tests written for each fixed finding
- [ ] XPath and XQuery values passed as variables, never joined into the expression
- [ ] Offers and holds end by the server's clock, are checked again at the last step, are limited per account across baskets and return to stock in every case; repeated refusals raise an alarm
- [ ] Rules in the database or platform (§22): RLS on every exposed table, views with `security_invoker`, definer functions out of reach, no role from `user_metadata`; Firebase updates compare stored and new owner and limit the fields; tested without login, as A and as B
- [ ] Patch documents go through the input DTO (`op`, `path`, `from`); filters allow pairs of field and operator; handlers use only validated output
- [ ] Values in internal API paths have a checked format (§8a); policy engine denies on error and missing attribute; rate limits count IPv6 per /64 and normalise the account
- [ ] Rewards and trials only after settlement and once per person; plan changes credit only the unused part
