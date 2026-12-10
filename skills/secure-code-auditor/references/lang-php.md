# PHP (Laravel, Symfony, WordPress-style plain PHP)

Load when the repo has `composer.json`, `*.php`, `*.blade.php`, `*.twig`, `php.ini`, or `.env` with `APP_KEY`/`APP_SECRET`.

## Grep first

```bash
# Code exec, shell, deserialization, includes
rg -n -g '*.php' -e '\b(eval|assert|create_function)\s*\(' -e 'preg_replace\s*\(\s*["\x27][^"\x27]*/[a-z]*e[a-z]*["\x27]' \
  -e '\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(' -e '`[^`]*\$' \
  -e '\bunserialize\s*\(' -e 'phar://' -e '\b(include|require)(_once)?\s*\(?\s*[^\x27";]*\$' \
  -e '\bextract\s*\(\s*\$_' -e '\$\$\w+' -e 'call_user_func(_array)?\s*\(\s*\$_' -e 'new \$\w+\(' \
  -e 'file_get_contents\s*\(\s*\$|fopen\s*\(\s*\$|curl_setopt\([^)]*CURLOPT_URL\s*,\s*\$' \
  -e 'move_uploaded_file|getClientOriginalName\(\)|->store(As)?\(' .

# SQL, comparison, crypto
rg -n -g '*.php' -e 'mysqli?_query\s*\(.*\$' -e '->query\s*\(\s*["\x27].*\$' -e '->exec\s*\(\s*["\x27].*\$' \
  -e 'DB::(raw|select|statement|unprepared)\s*\(\s*["\x27].*\$' -e '(where|having|orderBy|groupBy|select)Raw\s*\(\s*["\x27].*\$' \
  -e 'orderBy\(\s*\$request' -e '->createQuery\(\s*["\x27].*\$|->executeQuery\(\s*["\x27].*\$' \
  -e '(?i)\$\w*(token|hash|secret|sig|signature|otp|code|pass)\w*\s*!?==?[^=]|!?==?\s*\$\w*(token|hash|secret|sig|otp)\w*\b[^=]' \
  -e '\b(in_array|array_search)\s*\(' -e 'strcmp\s*\(' -e 'header\s*\(\s*["\x27]Location:.*\$|redirect\(\)->(to|away)\(\s*\$request|->redirect\(\s*\$' \
  -e '\bmail\s*\([^)]*,[^)]*,[^)]*,[^)]*,' -e 'Storage::(get|download|path)\(\s*\$request' \
  -e '\b(md5|sha1)\s*\(\s*\$\w*pass' -e '\b(rand|mt_rand|uniqid)\s*\(' -e 'LIBXML_NOENT|LIBXML_DTDLOAD|simplexml_load|loadXML' .

# Framework opt-outs and config
rg -n --hidden -g '!.git' -g '*.php' -g '*.blade.php' -g '*.twig' -g '*.yaml' -g '*.ini' -g '.env*' \
  -e '\{!!' -e '\|\s*raw\b' -e 'autoescape\s*(:|=)?\s*false' -e '\$guarded\s*=\s*\[\s*\]' -e 'Model::unguard|forceFill|forceCreate' \
  -e '->all\(\)\s*\)' -e 'validateCsrfTokens\(\s*except|protected \$except' -e "csrf_protection['\"]?\s*(=>|:)\s*false" \
  -e 'APP_DEBUG\s*=\s*true|APP_ENV\s*=\s*local' -e 'display_errors\s*=\s*On|allow_url_include\s*=\s*On|allow_url_fopen' \
  -e 'disable_functions' -e '_fragment|web_profiler|ignition' .
rg -n -t php -e 'ldap_(search|list|read)\([^;]*\$' -e 'createTemplate\(|->render\(\s*\$|Twig\\Loader\\ArrayLoader|template_from_string' -e "ini_set\(\s*['\"]session\." -e 'session_id\(\s*\$_(GET|REQUEST|COOKIE)' -e 'session_regenerate_id' -e '(mt_)?rand\(|uniqid\(|lcg_value\(' .   # LDAP injection, SSTI, session fixation, weak tokens
rg -n -t php -e 'header\(\s*["\x27]Location:\s*["\x27]?\s*\.\s*\$|header\(\s*"Location:\s*\$' -e '\$_(POST|GET|REQUEST)\[[^]]*(amount|qty|quantity|price|credit|total)' .   # redirects, client-controlled money
```

## Sink table

| Sink / pattern | Vulnerability (CWE) | How an attacker exploits it | Safe replacement |
|---|---|---|---|
| `unserialize($input)` | Object injection (CWE-502) | POP chain via `__wakeup`/`__destruct` (phpggc for Laravel, Symfony, Monolog, Guzzle) gives RCE / file write | `json_decode($s, true, 512, JSON_THROW_ON_ERROR)`; if unavoidable `unserialize($s, ['allowed_classes' => false])` plus HMAC |
| `phar://` reaching `file_exists/fopen/getimagesize` | Phar deserialization (CWE-502) | Upload polyglot JPEG/phar; `file_exists('phar://uploads/x.jpg')` deserializes metadata (PHP <8.0 automatic) | PHP 8+; block stream wrappers in user paths (`stream_wrapper_unregister('phar')` if unused); never pass user paths to FS functions |
| `include/require $_GET['page']` | LFI/RFI (CWE-98/22) | `../../../../proc/self/environ`, `php://filter/convert.base64-encode/resource=config.php`, log poisoning, `data://` or `http://` with `allow_url_include=On` | Allowlist map `['home'=>'home.php']`; `allow_url_include=Off` |
| `eval`, `assert($str)` (<8), `preg_replace /e` (<7), `create_function` (<8) | Code injection (CWE-94/95) | `phpinfo();system('id');` | Remove; `preg_replace_callback` |
| `system/exec/shell_exec/passthru/popen/proc_open`, backticks | Command injection (CWE-78) | `; id` | `proc_open([...array argv...])` (PHP 7.4+ array form bypasses shell); Symfony `new Process(['cmd', $arg])`; `escapeshellarg` per arg only as a last resort (it does not stop option injection, CWE-88) |
| `mysqli_query("...$x")`, `DB::raw/whereRaw/orderByRaw("...$x")`, Doctrine DQL concat | SQL injection (CWE-89) | `' OR 1=1-- -`, `UNION SELECT` | PDO prepared statements (`PDO::ATTR_EMULATE_PREPARES=false`); `whereRaw('a = ?', [$x])`; QueryBuilder `setParameter` |
| `orderBy($request->sort)` | SQL injection via identifiers (CWE-89) | Laravel quotes columns, but raw/JSON path columns and some drivers had bypasses | Allowlist column/direction |
| `==` on hashes/tokens, `in_array` non-strict, `switch` | Type juggling (CWE-1024/697) | `"0e123" == "0e456"` is true (magic hashes); JSON `true == "anything"`; numeric-string compare | `hash_equals()`, `===`, `in_array($x, $a, true)`, `password_verify` |
| `strcmp($_GET['p'], $secret) == 0` | Auth bypass (CWE-697) | `p[]=` makes strcmp return null (warning, <8) / TypeError (8+) | `hash_equals` with typed string input |
| `extract($_REQUEST)`, `$$name`, `parse_str($s)` without 2nd arg (<8) | Variable overwrite (CWE-621/473) | `?is_admin=1` overwrites local var | Access array keys explicitly |
| `$guarded = []`, `Model::unguard()`, `create($request->all())`, `forceFill` | Mass assignment (CWE-915) | POST `is_admin=1` / `role=admin` | `$fillable` allowlist; `$request->validated()` / `->only([...])` |
| Blade `{!! $x !!}`, Twig `\|raw`, `autoescape false` | XSS (CWE-79) | Stored script | `{{ $x }}`; HTMLPurifier / Symfony HtmlSanitizer for rich text |
| `file_get_contents($url)`, cURL with user URL | SSRF (CWE-918) | `http://169.254.169.254`, `gopher://127.0.0.1:6379/` (cURL supports gopher, dict, file) | Allowlist; `CURLOPT_PROTOCOLS_STR => 'https'`; resolve-then-block private IPs; `CURLOPT_FOLLOWLOCATION=false` |
| `simplexml_load_string($x, ..., LIBXML_NOENT)`, `DOMDocument::loadXML(..., LIBXML_DTDLOAD)` | XXE (CWE-611) | Read `/etc/passwd`, SSRF | Never pass `LIBXML_NOENT/DTDLOAD/DTDVALID`; `libxml_set_external_entity_loader(fn() => null)` |
| `header("Location: ".$_GET['u'])`, `redirect()->away($request->url)` | Open redirect (CWE-601); header injection blocked since PHP 5.1.2 | `u=//evil.com` | Laravel `redirect()->intended()`/`to()` with path allowlist; reject values not starting with a single `/` |
| `mail($to, $s, $m, $h, "-f".$from)` | Argument injection into sendmail (CWE-88) | `from=a@b -X/var/www/shell.php` logs a webshell | Never pass user data in the 5th param (or `escapeshellarg` + email validation); use Symfony Mailer |
| `Storage::download($request->path)`, `file_get_contents($dir.$name)` | Path traversal (CWE-22) | `../../.env` | `basename()` + allowlist, or ID-to-path lookup; `realpath()` then `str_starts_with($real, $base . DIRECTORY_SEPARATOR)` |
| Livewire public properties holding IDs/roles | Tampering / IDOR (CWE-639/915) | Client edits component state in the payload | `#[Locked]` (Livewire 3), re-authorize in every action |
| `move_uploaded_file` to webroot with client name | Unrestricted upload (CWE-434) | Upload `shell.php` or `.phtml`/`.htaccess` | Random name, store outside webroot, validate MIME via `finfo`, deny PHP execution in upload dir |
| `rand/mt_rand/uniqid` for tokens | Weak PRNG (CWE-338) | Seed recovery predicts reset tokens | `random_bytes(32)`, `bin2hex`, `Str::random()` |
| `md5/sha1($password)` | Weak password hash (CWE-916) | Offline cracking | `password_hash($p, PASSWORD_ARGON2ID)` or `PASSWORD_DEFAULT` |
| `APP_DEBUG=true` in prod; leaked `APP_KEY`/`APP_SECRET` | Info leak / RCE (CWE-215/321) | Ignition CVE-2021-3129; forged encrypted cookies deserialize (Laravel); Symfony `/_fragment` signed with `APP_SECRET` gives RCE | `APP_DEBUG=false`; rotate keys; never commit `.env` |

## Key classes: vulnerable vs fixed

**unserialize**: cookie `O:40:"Illuminate\Broadcasting\PendingBroadcast":...` (phpggc chain) runs a command.
```php
// Vulnerable
$prefs = unserialize(base64_decode($_COOKIE['prefs']));
// Fixed
$prefs = json_decode($_COOKIE['prefs'] ?? '{}', true, 16, JSON_THROW_ON_ERROR);
$prefs = array_intersect_key($prefs, array_flip(['theme', 'lang']));
```

**LFI / RFI**: `?page=php://filter/convert.base64-encode/resource=../.env` dumps secrets.
```php
// Vulnerable
include $_GET['page'] . '.php';
// Fixed
$pages = ['home' => 'home.php', 'about' => 'about.php'];
include __DIR__ . '/pages/' . ($pages[$_GET['page'] ?? 'home'] ?? 'home.php');
```

**Type juggling**: reset token check `if ($token == $_GET['t'])` with stored `0e462097431906509019562988736854` and input `0`/`0e1` (or JSON `true` on PHP 7).
```php
// Vulnerable
if (md5($input) == $storedHash) { login(); }
if ($resetToken == $_GET['t']) { reset(); }
if (in_array($role, ['admin', 'editor'])) { ... }
// Fixed
if (password_verify((string)$input, $storedHash)) { login(); }          // passwords: password_hash/verify
if (is_string($_GET['t'] ?? null) && hash_equals($resetToken, $_GET['t'])) { reset(); }  // store a hash of the token in DB in practice
if (in_array($role, ['admin', 'editor'], true)) { ... }
```

**Laravel raw queries**: `?sort=(select password from users limit 1)`.
```php
// Vulnerable
DB::select("SELECT * FROM orders WHERE user_id = $id");
Order::whereRaw("status = '$status'")->orderByRaw($request->sort)->get();
// Fixed
DB::select('SELECT * FROM orders WHERE user_id = ?', [$id]);
$sort = in_array($request->sort, ['created_at', 'total'], true) ? $request->sort : 'created_at';
Order::where('status', $status)->orderBy($sort)->get();
```

**Mass assignment**: `POST /profile is_admin=1` promotes the attacker.
```php
// Vulnerable
class User extends Model { protected $guarded = []; }
$user->update($request->all());
// Fixed
class User extends Model { protected $fillable = ['name', 'email']; }
$user->update($request->validate(['name' => 'required|string|max:80', 'email' => 'required|email']));
```

**Blade XSS**: bio `<script>...</script>` executes.
```blade
{{-- Vulnerable --}}  <div>{!! $user->bio !!}</div>
{{-- Fixed --}}       <div>{{ $user->bio }}</div>
{{-- Rich text --}}   <div>{!! clean($user->bio) !!}</div>  {{-- mews/purifier / HTMLPurifier --}}
```

**Command injection**: `file=a.png;id`.
```php
// Vulnerable
shell_exec("convert $file out.png");
// Fixed (Symfony Process or proc_open array form; no shell; server-generated path, never the client filename)
$src = storage_path('app/uploads/' . $upload->id . '.png');
(new Symfony\Component\Process\Process(['convert', $src, 'out.png']))->setTimeout(10)->mustRun();
```

**XXE**: uploaded XML reads `/etc/passwd`.
```php
// Vulnerable
$doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT | LIBXML_DTDLOAD);
// Fixed
// PHP 8 + libxml2 >= 2.9 do not load external entities unless LIBXML_NOENT/DTDLOAD is passed
libxml_set_external_entity_loader(static fn() => null);   // belt and braces
$doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NONET);
```

## Framework secure defaults and how they get disabled

| Area | Default | Disabled by |
|---|---|---|
| Laravel Blade | `{{ }}` escapes via `htmlspecialchars` | `{!! !!}`, `@php echo`, `Blade::withoutDoubleEncoding` misuse, `new HtmlString($x)` |
| Laravel CSRF | `VerifyCsrfToken`/`ValidateCsrfToken` on `web` group | `$except` arrays (<=10), `->validateCsrfTokens(except: [...])` in `bootstrap/app.php` (11+), routes moved to `api` with cookie auth |
| Laravel mass assignment | Guarded unless `$fillable`/`$guarded` set | `$guarded = []`, `Model::unguard()`, `forceFill/forceCreate` with request data |
| Laravel authz | None automatic | Missing `$this->authorize()` / policies / `can:` middleware; `Gate::before` returning true too broadly |
| Laravel debug | `APP_DEBUG` from `.env` | `APP_DEBUG=true` in prod (stack traces, env), Ignition/Telescope/Horizon exposed |
| Symfony Twig | Autoescape `html` | `\|raw`, `{% autoescape false %}`, `autoescape: false` in config |
| Symfony forms CSRF | On | `'csrf_protection' => false` in form options/config |
| Symfony security | Firewalls deny nothing by default | `access_control` gaps, `PUBLIC_ACCESS` too broad, profiler (`web_profiler`) enabled in prod, leaked `APP_SECRET` (`/_fragment` RCE) |
| PHP runtime | `allow_url_include=Off` (default) | `allow_url_include=On`, `display_errors=On`, `expose_php=On`, no `disable_functions`, `open_basedir` unset |
| PDO | Emulated prepares on (MySQL) | Keep prepares; set `PDO::ATTR_EMULATE_PREPARES => false` and `ERRMODE_EXCEPTION` |
| Method spoofing | Laravel honours a `_method` field on POST (PUT/PATCH/DELETE); Symfony has `framework.http_method_override` (off by default in recent versions, verify) | Gateway or WAF rules keyed on the HTTP method; Symfony override enabled behind a caching proxy |
| Laravel API routes | `routes/api.php` has no authentication unless a middleware group adds it; throttling depends on the version (verify) | Routes outside an `auth:sanctum` (or equivalent) group; route-model binding with no policy (`can:` middleware or `$this->authorize`): any ID resolves (IDOR); `return $model` or `->toArray()` instead of an API Resource with listed fields; `$request->all()` into `create()`/`update()`; `Route::apiResource` exposing verbs nobody needs |
| Trusted proxies | Laravel trusts no proxy by default | `$proxies = '*'` / `trustProxies(at: '*')`: `$request->ip()` becomes client-controlled, which breaks throttles and IP allowlists |
| Merged input | `$request->input()` merges query string and body; `$_REQUEST` merges GET, POST (and cookies, by `request_order`) | A validator reading one source and the handler another; a parameter expected in the body supplied in the URL (logged, cache key) |
| Lighthouse / webonyx GraphQL | Introspection on; depth and complexity limits off (`security` section of `config/lighthouse.php`; verify keys) | Fields and mutations without `@guard` / `@can`; limits left disabled; debug flags that add traces to errors in production |

Recommended `php.ini` hardening (OWASP): `disable_functions = system,exec,shell_exec,passthru,popen,proc_open,pcntl_exec,phpinfo,show_source,highlight_file,putenv` (trim to what the app truly does not need; Composer/queue workers may need `proc_open`), `allow_url_fopen=Off`, `allow_url_include=Off`, `display_errors=Off`, `expose_php=Off`, `session.use_strict_mode=1`, `session.cookie_secure=1`, `session.cookie_httponly=1`, `session.cookie_samesite=Lax` (Strict if no cross-site entry flows), `open_basedir=/var/www/app`. `disable_functions` is defense in depth only; bypasses via FFI, LD_PRELOAD+`mail()`, or `imap_open` have existed.

## Tools

```bash
composer audit                                   # Packagist advisories (FriendsOfPHP DB)
vendor/bin/psalm --taint-analysis                # source-to-sink taint for SQLi, XSS, shell, include, unserialize
vendor/bin/phpstan analyse --level=max           # + phpstan-strict-rules
semgrep --config p/php --config p/laravel --config p/symfony .   # verify ruleset names in registry
progpilot src/                                   # PHP SAST
osv-scanner -r .
php artisan route:list --columns=uri,middleware  # find routes missing auth/can middleware
phpggc -l                                        # list known gadget chains for installed libs (authorized testing only)
```

## Fix verification

- unserialize: send a phpggc payload for an installed library in a test environment; assert 400 and no side effect (marker file absent). Static check: no `unserialize(` without `allowed_classes => false`.
- LFI: requests `../../etc/passwd`, `php://filter/...`, `data://text/plain;base64,...`, `%00` each fall back to default page.
- Type juggling: PHPUnit cases `"0"`, `"0e1"`, `true`, `[]`, `null` against token/hash checks; all fail.
- SQLi: Laravel feature test with `' OR 1=1-- -` and sort payload returns 422 or default ordering; enable query log and assert bindings used.
- Mass assignment: POST `is_admin=1` then assert DB value unchanged; `Model::preventSilentlyDiscardingAttributes()` in tests to surface unexpected keys.
- XSS: Blade render test asserts `&lt;script&gt;` present.
- CSRF: POST without `_token` gives 419 (Laravel) / form invalid (Symfony).
- Redirect/traversal: `u=//evil.com` falls back to home; `Storage` path `../../.env` returns 404.
- Config: CI check that `.env.production` has `APP_DEBUG=false` and `php -i` shows intended `disable_functions`, `allow_url_include=Off`.
