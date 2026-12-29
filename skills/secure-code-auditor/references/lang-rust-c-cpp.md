# Rust, C and C++ (systems code, FFI, parsers, native extensions)

Load when the repo has `Cargo.toml`, `*.rs`, `*.c/*.h/*.cc/*.cpp/*.hpp`, `CMakeLists.txt`, `Makefile`, `meson.build`, or native extensions inside another language's package.

## Grep first

```bash
# Rust: unsafe surface, panics on input, casts, shell, SQL
rg -n -t rust -e 'unsafe\s*(\{|fn|impl|extern|trait)' -e 'transmute|from_raw_parts(_mut)?|get_unchecked(_mut)?|set_len\(|assume_init|mem::uninitialized|mem::zeroed|from_utf8_unchecked|unwrap_unchecked|unreachable_unchecked' \
  -e 'Box::from_raw|CString::from_raw|ptr::(read|write|copy)|as \*(const|mut)' -e 'extern\s+"C"|#\[no_mangle\]|#\[unsafe\(no_mangle\)\]' \
  -e 'unsafe impl (Send|Sync)' -e '\.unwrap\(\)|\.expect\(' -e '\bas (u8|u16|u32|i8|i16|i32|usize|isize)\b' \
  -e 'Command::new\("(sh|bash|cmd(\.exe)?)"\)|Command::new\([^)]*\.(bat|cmd)"' -e 'format!\(\s*"(?i)(select|insert|update|delete)' -e 'sql_query\(\s*format!|query\(\s*&?format!' \
  -e 'Path::new\(.*\)\.join\(|\.join\(\s*&?(req|input|name|path)' -e 'danger_accept_invalid_certs\(true\)|dangerous\(\)' .
rg -n -t rust -e 'CorsLayer::(very_)?permissive\(\)|Cors::permissive\(\)|allow_origin\(\s*(tower_http::cors::)?Any\)|allow_any_origin\(\)|mirror_request\(\)' -e 'insecure_disable_signature_validation|insecure_decode|validate_(exp|aud|nbf)\s*=\s*false|decode_header\(' \
  -e 'danger_accept_invalid_hostnames\(true\)|redirect::Policy|reqwest::get\(|\.(get|post|put|request)\(\s*&?\w*(url|uri|target|endpoint|callback|webhook)\w*\s*[,)]' -e 'DefaultBodyLimit::(disable|max)|PayloadConfig|JsonConfig|cookie_secure\(false\)|with_secure\(false\)|Key::(generate|from|derive_from)\(' \
  -e 'QueryBuilder|\.push\(\s*&?format!|Statement::from_string|dsl::sql\(|query(_as|_scalar)?(::<[^(]*>)?\(\s*&\w' -e '(amount|price|total|balance|cents|qty|quantity)[^;]*\bas\s+[iuf](8|16|32|64|128|size)\b' .   # Rust web (§Rust web services): open CORS, JWT validation off, SSRF/TLS, raised limits, cookie keys, dynamic SQL, lossy casts on money
rg -n -g '*.rs' -g '**/templates/**' -e '\.route\(|\.nest\(|\.merge\(|\.layer\(|\.route_layer\(|web::(scope|resource)\(|\.wrap\(|#\[(get|post|put|patch|delete)\(' -e 'derive\([^)]*Deserialize[^)]*(FromRow|AsChangeset|Insertable)|derive\([^)]*(FromRow|AsChangeset|Insertable)[^)]*Deserialize|deny_unknown_fields' \
  -e '\|\s*safe\b|autoescape false|PreEscaped\(|Html\(\s*format!|autoescape_on\(|one_off\(|render_str\(' .   # route and layer inventory (find routes outside the auth layer), request structs that are also DB structs, template escape opt-outs
rg -n -g 'Cargo.toml' -e 'overflow-checks\s*=\s*false' -e 'panic\s*=' -e '\[profile\.release\]' -e 'git\s*=' .

# C/C++: SDL banned and risky APIs, format strings, exec, memory
rg -n -g '*.{c,h,cc,cpp,cxx,hpp,hh}' -e '\b(gets|strcpy|strcat|sprintf|vsprintf|strncpy|strncat|wcscpy|wcscat|lstrcpy\w*|StrCpy\w*|_mbscpy|lstrcat\w*)\s*\(' \
  -e '\bscanf\s*\(\s*"[^"]*%s' -e '\b(sscanf|fscanf)\s*\([^,]+,\s*"[^"]*%s' -e '\b(strtok|alloca|atoi|atol|atof|tmpnam|tempnam|mktemp|rand|srand)\s*\(' -e '\baccess\s*\(|\bstat\s*\(' \
  -e '(\w+)\s*=\s*realloc\s*\(' -e '\+=\s*s?n?printf\s*\(|\bmemset\s*\([^)]*(key|pass|secret)' \
  -e '\b(printf|fprintf|sprintf|snprintf|syslog|err|warn)\s*\(\s*(\w+,\s*)?[a-z_]\w*\s*[,)]' \
  -e '\b(system|popen|execl|execlp|execvp|ShellExecute\w*|WinExec)\s*\(' \
  -e '\b(malloc|realloc|alloca)\s*\([^)]*\*' -e '\bmemcpy\s*\(|memmove\s*\(' -e '\bfree\s*\(' -e 'reinterpret_cast|const_cast|\(char\s*\*\)' \
  -e 'XML_PARSE_NOENT|XML_PARSE_DTDLOAD|SSL_VERIFY_NONE|CURLOPT_SSL_VERIFY(PEER|HOST),\s*0' .
rg -n -g 'CMakeLists.txt' -g 'Makefile*' -g '*.cmake' -g 'meson.build' -g '*.mk' \
  -e 'FORTIFY_SOURCE|stack-protector|fstack-clash|fcf-protection|branch-protection|-z,?relro|-z,?now|noexecstack|-fPIE|-pie|-fsanitize|-Wformat|-fno-stack-protector|-z,?execstack' .
# C/C++: type confusion, uninitialised data sent out, threads, signal handlers, shared memory, unchecked results
rg -n -g '*.{c,h,cc,cpp,cxx,hpp,hh,mm}' -e 'static_cast<\s*(const\s+)?\w[\w:]*\s*[*&]|\bunion\s+\w*\s*\{' -e '\b(send|sendto|write|fwrite|copy_to_user)\s*\([^;]*sizeof' -e 'pthread_create|std::(thread|async|jthread)|\brefcount|ref_?count\w*\s*(\+\+|--)' \
  -e '\b(signal|sigaction)\s*\(' -e '\bshm_open\s*\(|MAP_SHARED|CreateFileMapping|copy_from_user\s*\(|\bget_user\s*\(' -e '=\s*(\([^)]*\)\s*)?(malloc|calloc|fopen|getenv|strdup|strchr|strstr)\s*\(' .
# Native code called from safe languages: the calling side
rg -n -g '!node_modules' -g '!vendor' -e 'import "C"|C\.(CString|GoBytes|malloc)|unsafe\.(Pointer|Slice)' -e 'ctypes\.|\bcffi\b|ffi\.cdef|FFI::' -e 'System\.loadLibrary|external fun |\bnative\s+[\w\[\]]+\s+\w+\(' -e 'DllImport|LibraryImport|Marshal\.(Copy|PtrTo)' -e 'node-addon-api|napi_|\bkoffi\b|ffi-napi|dart:ffi|bun:ffi|Deno\.dlopen|attach_function' .
```

## Sink table

| Sink / pattern | Vulnerability (CWE) | How an attacker exploits it | Safe replacement |
|---|---|---|---|
| Rust `unsafe` with unchecked invariants (`get_unchecked`, `from_raw_parts`, `set_len`, `transmute`) | Memory corruption (CWE-787/125/119) | Attacker-controlled index/length reaches unchecked access: OOB read/write | Safe APIs (`get`, slices, `Vec::with_capacity` + `push`); `// SAFETY:` justification per block; Miri tests |
| `unsafe impl Send/Sync` on non-thread-safe types | Data race (CWE-362) | Concurrent access corrupts state, UAF | Remove impl; use `Arc<Mutex<_>>` |
| FFI: `CStr::from_ptr` on non-NUL pointer, ownership mismatch (`Box::from_raw` on C pointer), callbacks unwinding across FFI | UAF / double free / UB (CWE-416/415/758) | Malformed input from C side triggers UB | Wrap FFI in a minimal safe module; `catch_unwind` at boundary or `extern "C-unwind"`; validate lengths; bindgen + tests |
| `.unwrap()`/`.expect()`/indexing `v[i]`/`/` on untrusted input | DoS via panic (CWE-248/754/369) | Malformed packet crashes the service (or aborts with `panic=abort`) | `?` and typed errors; `get()`; `checked_div`; clippy `unwrap_used`, `indexing_slicing` |
| `str::from_utf8_unchecked`, `String::from_utf8_unchecked` on external bytes | UB / memory safety (CWE-758) | Invalid UTF-8 breaks `str` invariants that later safe code relies on | `str::from_utf8(b)?` or `String::from_utf8_lossy` |
| `mem::transmute` between types with different layout/validity (e.g. int to `bool`/enum/reference) | UB (CWE-843/758) | Attacker-chosen discriminant creates invalid enum/bool, wild reference | `TryFrom`, `from_le_bytes`, `bytemuck`/`zerocopy` checked casts |
| `std::process::Command` running `.bat`/`.cmd` on Windows with user args | Argument injection (CWE-88) | cmd.exe re-parses args ("BatBadBut", fixed in Rust 1.77.2; verify) | Recent toolchain; avoid batch files; validate args |
| Unbounded `Vec::with_capacity(len_from_input)`, recursion on nested input, `serde` without size limits | DoS (CWE-400/674/789) | Huge declared length aborts on OOM; deep nesting overflows the stack | Cap lengths before allocating; recursion limits (`serde_json` has one by default; check others); body size limits |
| Integer arithmetic in release (`overflow-checks` off by default) | Integer overflow (CWE-190) | `len + header` wraps, later bounds check passes | `checked_*`/`saturating_*`; `overflow-checks = true` in release profile for parsers |
| `x as u32` / `as usize` truncation | Numeric truncation (CWE-681/197) | 2^32+1 becomes 1 | `u32::try_from(x)?`; clippy `cast_possible_truncation` |
| `Command::new("sh").arg("-c").arg(s)` | Command injection (CWE-78) | `; id` | `Command::new("tool").arg("--").arg(user)` |
| `format!` into SQL | SQL injection (CWE-89) | `' OR 1=1--` | `sqlx::query!("... $1", x)` / `.bind(x)`; Diesel DSL |
| `base.join(user)` | Path traversal (CWE-22) | Absolute `user` replaces base; `../` | Reject absolute/`..` components (`Path::components`), canonicalize + `starts_with`; `cap-std` |
| `danger_accept_invalid_certs(true)` | Cert validation (CWE-295) | MITM | Remove; add roots |
| C `gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf` | Stack/heap overflow (CWE-120/121/122/787) | Long input overwrites return address / heap metadata | `fgets`; `snprintf(dst, sizeof dst, "%s", src)` with return checked; `strlcpy`/`strlcat` (BSD, glibc >= 2.38); C++ `std::string` |
| `strncpy`, `strncat` (SDL-banned "n" variants) | Missing NUL / off-by-one (CWE-170/193) | Unterminated buffer leaks memory in later `strlen`/`printf` | Same as above; do NOT "fix" `strcpy` with `strncpy` |
| `scanf("%s")`, `sscanf` without width | Overflow (CWE-120) | Long token | `"%63s"` with buffer size 64, or `fgets` + parse |
| `printf(user)`, `syslog(LOG_ERR, user)` | Format string (CWE-134) | `%x%x%n` leaks stack / writes memory | `printf("%s", user)`; `-Wformat -Wformat-security -Werror=format-security` |
| `malloc(n * size)` | Integer overflow to undersized alloc (CWE-190/680) | `n` large wraps product, later write overflows heap | `calloc(n, size)`; `reallocarray`; `__builtin_mul_overflow`; `ckd_mul` (C23) |
| `free(p)` then use / double `free` | UAF / double free (CWE-416/415) | Heap grooming then reuse gives control flow hijack | Set `p = NULL` after free; single ownership; C++ `std::unique_ptr` |
| `memcpy(dst, src, len_from_packet)` | OOB write/read (CWE-787/125) | Heartbleed-style length field | Validate `len <= sizeof dst` and `len <= remaining_input` |
| Signed/unsigned compare, `int len` from `size_t` | Integer sign errors (CWE-195/196) | Negative length passes `len < max`, becomes huge in `memcpy` | Use `size_t`; `-Wsign-compare -Wconversion` |
| `p = realloc(p, n)` | Leak / NULL deref (CWE-401/476); size overflow (CWE-190) | On failure `p` is overwritten with NULL; `n = count * size` wraps | `tmp = realloc(p, n); if (!tmp) { /* p still valid */ }`; `reallocarray` |
| `if (access(path, W_OK) == 0) open(path, ...)`, `stat` then `open` | TOCTOU race (CWE-367) | Swap the file for a symlink between check and use (classic setuid bug) | Open first, then `fstat` the fd; `O_NOFOLLOW`, `openat` relative to a trusted dir fd; drop privileges instead of `access()` |
| `off += snprintf(buf + off, sizeof buf - off, ...)` | OOB write (CWE-787) | `snprintf` returns the would-be length; `off` passes `sizeof buf`, next size arg underflows to huge | Check `n < 0 \|\| (size_t)n >= remaining` before adding |
| `memset(key, 0, len)` before `free` | Secret left in memory (CWE-14) | Compiler removes the dead store | `explicit_bzero`, `memset_s` (C11 Annex K where available), `SecureZeroMemory`, `OPENSSL_cleanse` |
| C++ `v[i]`, iterators kept across `push_back`/`erase`, `string_view`/`span` to temporaries | OOB / UAF (CWE-125/416) | Index from input; reallocation invalidates iterators/views | `.at()` or explicit bounds checks; `_GLIBCXX_ASSERTIONS`/hardened libc++; don't hold views past owner lifetime |
| `static_cast`/`reinterpret_cast`/C cast or `union` member chosen by a tag or message field | Type confusion (CWE-843) | The object is really another type: numbers the attacker controls are used as pointers or function tables | Check the tag right before the cast; `std::variant`, or `dynamic_cast` with a null check. Test with `-fsanitize=vptr,undefined`; Clang CFI in release where possible |
| Struct or buffer partly filled, then `send`/`write`/`fwrite(&s, sizeof s)` | Uninitialised memory sent out (CWE-908/457) | Leftover bytes, padding between fields included, reveal keys or addresses that defeat ASLR | `memset` or `calloc` first, write field by field, send the filled length only. Tests under MemorySanitizer |
| Object reachable from two threads without a named lock; plain `refcount++`; callback that outlives its owner | Data race leading to UAF (CWE-362/416) | One thread frees or resizes while the other still uses the old pointer | Name the lock for every shared object (no name = finding); `std::atomic`; `shared_ptr`/`weak_ptr` for callbacks; tests under `-fsanitize=thread` |
| Signal handler that calls `malloc`, `free`, `printf`, `syslog`, or takes a lock | Unsafe work in a handler (CWE-364/479) | The signal arrives in the middle of a heap operation and the handler corrupts the heap. This was OpenSSH's CVE-2024-6387: code execution without login | Only set a `volatile sig_atomic_t` flag, write one byte to a pipe, or `_exit`; do the work in the main loop |
| Length read twice from shared memory (`MAP_SHARED`, `shm_open`, user memory in a driver) | Double fetch (CWE-367) | The other side changes the value between the check and the use | Copy the whole message once into private memory, check the copy, use only the copy |
| Result of `malloc`, `fopen`, `getenv`, `strchr` or a lookup used without a check | NULL dereference (CWE-476) | Input that makes the call fail crashes the process. Rate as denial of service, unless the attacker also controls an offset added to it | Check before use, return early |
| `system`, `popen` with input | Command injection (CWE-78) | `; id` | `execve`/`posix_spawn` with argv array and absolute path |
| `atoi` | No error detection (CWE-20/190) | Overflow is UB | `strtol` with `errno` and endptr checks |
| `tmpnam`, `mktemp` | Temp file race (CWE-367) | Symlink race | `mkstemp`, `O_EXCL` |
| `rand()` for keys/tokens | Weak PRNG (CWE-338) | Predictable | `getrandom()`, `arc4random_buf`, `BCryptGenRandom` |
| libxml2 `XML_PARSE_NOENT/DTDLOAD`, `SSL_VERIFY_NONE` | XXE / cert validation (CWE-611/295) | File read / MITM | Default flags; `SSL_VERIFY_PEER` + hostname check |

## Key classes: vulnerable vs fixed

**Rust unchecked indexing in unsafe**: packet with `idx = 0xFFFF` reads past the buffer.
```rust
// Vulnerable
let b = unsafe { *buf.get_unchecked(hdr.idx as usize) };
// Fixed
let b = *buf.get(usize::from(hdr.idx)).ok_or(Error::BadIndex)?;
```

**Rust panic DoS + overflow**: `len = u32::MAX` wraps in release and `unwrap` on a short slice panics the worker.
```rust
// Vulnerable
let total = hdr.len + 4;                         // wraps in release
let body = &input[4..total as usize];            // panics if short
let v: Msg = serde_json::from_slice(body).unwrap();
// Fixed
let total = hdr.len.checked_add(4).ok_or(Error::Overflow)?;
let total = usize::try_from(total).map_err(|_| Error::Overflow)?;
let body = input.get(4..total).ok_or(Error::Truncated)?;
let v: Msg = serde_json::from_slice(body)?;
```
```toml
[profile.release]
overflow-checks = true      # for parsing/security-sensitive crates
```

**Rust FFI ownership**: freeing a C-allocated string with Rust's allocator is UB (heap corruption).
```rust
// Vulnerable
let s = unsafe { CString::from_raw(c_lib_get_name()) };   // pointer from C malloc
// Fixed
let p = unsafe { c_lib_get_name() };
if p.is_null() { return Err(Error::Ffi); }
// SAFETY: lib documents p as a valid NUL-terminated string until c_lib_free_name
let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
unsafe { c_lib_free_name(p) };                           // free with the allocator that allocated it
```

**C strcpy / strncpy**: 300-byte username overwrites the saved return address.
```c
/* Vulnerable */
char name[64]; strcpy(name, req->user);
char id[16];  strncpy(id, req->id, sizeof id);          /* no NUL if len >= 16 */
/* Fixed */
int n = snprintf(name, sizeof name, "%s", req->user);
if (n < 0 || (size_t)n >= sizeof name) return ERR_TOO_LONG;   /* reject, don't silently truncate security data */
```

**Format string**: input `%p%p%p%n` leaks stack and writes memory.
```c
/* Vulnerable */  syslog(LOG_INFO, msg);  printf(user_input);
/* Fixed */       syslog(LOG_INFO, "%s", msg);  fputs(user_input, stdout);
```

**Allocation size overflow**: `count = 0x40000001` with 4-byte elements wraps to a 4-byte buffer, then the loop writes 4 GB.
```c
/* Vulnerable */
uint32_t *a = malloc(count * sizeof *a);
/* Fixed */
if (count > MAX_ITEMS) return ERR;
uint32_t *a = calloc(count, sizeof *a);           /* calloc checks the multiplication */
/* or: size_t bytes; if (__builtin_mul_overflow(count, sizeof *a, &bytes)) return ERR; */
```

**Use-after-free**: an error path frees `sess` while a callback still holds it; attacker reallocates the chunk with controlled data.
```cpp
// Vulnerable
Session* s = new Session(); register_cb(s); if (bad) delete s;  /* cb later uses s */
// Fixed
auto s = std::make_shared<Session>(); register_cb(std::weak_ptr<Session>(s));
/* callback: if (auto p = w.lock()) { ... } */
```

**Command execution**: `host="x; rm -rf /"`.
```c
/* Vulnerable */
char cmd[256]; snprintf(cmd, sizeof cmd, "ping -c1 %s", host); system(cmd);
/* Fixed */
if (!is_valid_hostname(host)) return ERR_BAD_HOST;      /* also rejects a leading '-' */
char *argv[] = {"/bin/ping", "-c1", "--", (char *)host, NULL};
pid_t pid; int rc = posix_spawn(&pid, argv[0], NULL, NULL, argv, environ);
if (rc != 0) return ERR_SPAWN;   /* then waitpid(pid, &status, 0) */
```

## Toolchain secure defaults and how they get disabled

| Area | Default | Disabled by |
|---|---|---|
| Rust memory safety | Safe Rust has no UB | `unsafe` blocks, FFI, `unsafe impl Send/Sync`; edition 2024 requires `unsafe extern` and `#[unsafe(no_mangle)]`, warns `unsafe_op_in_unsafe_fn` |
| Rust overflow | Panics in debug, wraps in release | `overflow-checks = false` (default in release); use checked ops or enable checks |
| Rust crate policy | Unsafe allowed | Add `#![forbid(unsafe_code)]` to crates that need none |
| C/C++ compilers | Distro GCC/Clang often enable PIE, SSP, FORTIFY by default (varies; verify per toolchain) | `-fno-stack-protector`, `-z execstack`, `-U_FORTIFY_SOURCE`, `-O0` (FORTIFY needs optimization), custom toolchains/embedded |
| MSVC | `/GS`, `/DYNAMICBASE`, `/NXCOMPAT` on by default | `/GS-`, `/DYNAMICBASE:NO`; add `/guard:cf`, `/CETCOMPAT`, `/sdl`, `/W4` |

Recommended hardening flags (OpenSSF Compiler Options Hardening Guide; check compiler version support):
```bash
CFLAGS="-O2 -Wall -Wextra -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough \
  -Werror=format-security -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS \
  -fstrict-flex-arrays=3 -fstack-clash-protection -fstack-protector-strong -ftrivial-auto-var-init=zero \
  -fcf-protection=full -fPIE"   # x86_64; on aarch64 replace -fcf-protection=full with -mbranch-protection=standard
LDFLAGS="-pie -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,-z,nodlopen -Wl,--as-needed -Wl,--no-copy-dt-needed-entries"
```
Also from the current guide: `-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST` for libc++ 18.1+ (the twin of `_GLIBCXX_ASSERTIONS`); for C `-Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion`; in production builds `-fno-delete-null-pointer-checks -fno-strict-overflow -fno-strict-aliasing`; GCC 15+ `-fzero-init-padding-bits=all`; GCC `-Wtrampolines`.

Verify a binary: `checksec --file=./app` (RELRO, canary, NX, PIE, FORTIFY) or `readelf -lW app | rg GNU_STACK`.

## Native code called from safe languages (CWE-787, CWE-125, CWE-416)

**Exploit.** A Go, Java, Python, .NET, Node, Ruby or PHP service passes a length, pointer or raw bytes to C. The C side trusts the length, or the caller frees or moves the buffer while C still holds it, and a "memory-safe" service has memory corruption that a request can reach.

For each hit of the calling-side search answer four questions: who owns the memory, who frees it, who checks the length, how long is the pointer kept?

| Caller | Typical mistake |
|---|---|
| Go (cgo) | `C.CString` never freed; Go pointer kept by C after the call; `C.GoBytes(p, n)` or `unsafe.Slice(p, n)` with `n` from the message; `int` cut to `C.int` |
| Java/Kotlin (JNI) | `GetByteArrayElements` without checking `GetArrayLength`; signed `jint` as a size; missing `ReleaseXxx`; no check for a pending exception |
| Python (`ctypes`, `cffi`) | `argtypes`/`restype` not set, so 64-bit pointers are cut; buffer freed by Python while C keeps it |
| .NET (`DllImport`) | `StringBuilder` too small; `Marshal.Copy` with an outside length; delegate collected while C still calls it |
| Node, Deno, Bun, Ruby, PHP, Dart | Wrong declared types; buffer length not passed on; callback after the object is gone |

**Fix.** Check the length on both sides; copy at the border; free on the side that allocated; keep the wrapper small and typed. **Test:** fuzz through the binding with the native part built under ASan: empty input, a length larger than the data, a negative length, 2^31 and 2^32+1.

## Rust web services (axum, actix-web, rocket)
Memory safety does not cover the web layer: authz, injection, SSRF, config and panics are the usual findings.

| Area | What goes wrong | Fix |
|---|---|---|
| Auth as extractor/guard | axum handlers without the `AuthUser`-style extractor argument (a `FromRequestParts` impl) are public; `Option<AuthUser>` makes auth optional; an extractor that parses claims but never verifies the signature. actix-web `FromRequest`, rocket request guards: same pattern | One extractor that verifies and returns a typed principal; handlers take it by value; object-level checks use `principal.id` in the query (access-control-and-apis.md) |
| Auth as layer | axum `.layer()`/`.route_layer()` wrap only routes added **before** the call, so routes added after it, or routers `merge`d/`nest`ed outside it, are unprotected; actix `.wrap()` on one `web::scope` while a sibling scope or `App::service` route has none | List every `.route`/`.nest`/`.service` and mark which layer covers it; apply auth last on the protected router and keep public routes in a separate router |
| sqlx | `sqlx::query(&format!(...))`, `query_as(&sql)` with concatenated input, `QueryBuilder::push(user)` (CWE-89). `query!`/`query_as!` macros take a literal and bind arguments | `query!("... WHERE id = $1", id)`, `.bind(x)`, `QueryBuilder::push_bind`; allowlist identifiers (`ORDER BY`, table names), which cannot be bound |
| diesel / sea-orm | `diesel::sql_query(format!(...))`, `diesel::dsl::sql(&user)`; sea-orm `Statement::from_string` with formatting | Diesel DSL or `sql_query("... $1").bind::<Text, _>(x)`; `Statement::from_sql_and_values` |
| reqwest SSRF | `client.get(user_url)` (CWE-918); redirects are followed by default (up to 10; verify against current docs), so an allowed host can bounce to `169.254.169.254`; hostname checked, then resolved again at connect time (DNS rebinding); no total timeout by default | Parse with `url::Url`, allow `https` and allowlisted hosts; resolve, reject loopback/private/link-local/unique-local/mapped addresses, and pin the checked address (`ClientBuilder::resolve` or a custom resolver); `redirect(Policy::none())` or re-validate each hop; `.timeout()`, response size cap |
| TLS | `danger_accept_invalid_certs(true)`, `danger_accept_invalid_hostnames(true)`, rustls `dangerous()` custom verifier (CWE-295), often behind a config flag that defaults on | Remove; `add_root_certificate` for private CAs; test-only code under `#[cfg(test)]` |
| serde and mass assignment | serde ignores unknown fields by default; one struct deriving both `Deserialize` and `FromRow`/`Insertable`/`AsChangeset` lets the client set `role`, `is_admin`, `tenant_id`, `balance` (CWE-915); `Serialize` on the DB struct returns `password_hash` (CWE-213) | Separate request, DB and response structs; `#[serde(deny_unknown_fields)]` on request types (not compatible with `flatten`); `#[serde(skip_serializing)]` at minimum |
| Panics as DoS | `unwrap`/`expect`, `v[i]`, `&s[..n]` on a non-char boundary, `/` or `%` by zero, `RefCell` double borrow on request data. In tokio servers a panic usually kills one request, but with `panic = "abort"` it kills the process, and a panic while holding a `std::sync::Mutex` poisons it so every later `.lock().unwrap()` panics (CWE-248) | `?` with typed errors mapped to 4xx; `get()`, `checked_*`; `tower_http::catch_panic::CatchPanicLayer`; handle poisoning or use `parking_lot`/`tokio::sync::Mutex` |
| Arithmetic and casts | Release builds wrap on overflow; `as` never fails: `u64 as u32` truncates, `-1i64 as u64` becomes huge, `f64 as i64` saturates. On money or quantities (`amount as i32`, `qty * price`) that is a logic bug (CWE-190/681/197) | `checked_mul`/`checked_add` returning an error; `TryFrom`; integer minor units or `rust_decimal`, never `f64` for money; `overflow-checks = true` |
| Limits and timeouts | axum has a default body limit (about 2 MB via `DefaultBodyLimit`; verify against current docs) but `DefaultBodyLimit::disable()`/large `max` removes it; no request timeout, concurrency limit or rate limit unless added; actix `PayloadConfig`/`JsonConfig` limits raised; multipart streamed to disk without caps (CWE-400/770) | `tower_http` `RequestBodyLimitLayer`, `TimeoutLayer`; `tower::limit::ConcurrencyLimitLayer`; rate limit (`tower_governor`, `actix-governor`) on login and expensive routes; cap pagination and JSON collection sizes |
| CORS | `CorsLayer::permissive()` / `allow_origin(Any)` on an API with cookies or internal data; `CorsLayer::very_permissive()` and `AllowOrigin::mirror_request()` with `allow_credentials(true)` reflect any origin with credentials; actix-cors `Cors::permissive()`, `allow_any_origin()` + `supports_credentials()` | Explicit origin list; credentials only with that list |
| Cookies and sessions | `cookie` crate builders set no `Secure`/`HttpOnly`/`SameSite` unless asked; `tower-sessions`/`actix-session` with `with_secure(false)`/`cookie_secure(false)`; signing `Key` hardcoded, derived from a short string, or `Key::generate()` at startup in a multi-instance deploy; no session ID rotation at login; cookie auth without CSRF defence | Set all three attributes; key (64+ random bytes) from the secret store; cycle the session ID on login; SameSite + Origin check or CSRF token |
| JWT (`jsonwebtoken`) | `insecure_disable_signature_validation()`, `dangerous_insecure_decode`/`dangerous::insecure_decode`, `validate_exp = false`; algorithm taken from `decode_header(token)`; `Validation::new(alg)` without `set_issuer`/`set_audience` (issuer is not checked unless set; `exp` is checked with 60 s leeway by default; audience handling differs by version, verify against current docs); HS256 secret in source | `Validation::new(Algorithm::RS256)` fixed in code, `set_issuer`, `set_audience`, `set_required_spec_claims`; small leeway; keys from JWKS/secret store |
| Templates and HTML | askama/Tera/minijinja escape by default for HTML templates; `\|safe`, `{% autoescape false %}`, askama `escape = "none"`, Tera `autoescape_on(vec![])`, templates with non-HTML extensions, maud `PreEscaped(user)`, `Html(format!("<p>{name}</p>"))` are XSS (CWE-79); `Tera::one_off`/`render_str` on user-supplied templates is SSTI | Keep autoescape; build HTML only in templates; sanitize rich text with `ammonia` |
| Paths | `base.join(user)`: an absolute `user` replaces `base`, and `..` is not resolved (CWE-22); `NamedFile::open(user_path)`, `tokio::fs::read(base.join(name))` | Accept only `Component::Normal` segments, or `canonicalize()` then `starts_with(base)`; `tower_http::services::ServeDir` / `actix_files::Files` for static trees |
| Commands | `Command::new("sh").arg("-c").arg(format!(...))` (CWE-78); without a shell, a user value starting with `-` is still an option for the child (CWE-88) | `Command::new(bin).arg("--").arg(value)`; validate against an allowlist; no shell |
| GraphQL and gRPC | async-graphql: introspection on and no depth or complexity limit unless set. tonic: no authentication unless an interceptor or layer adds it, plaintext unless TLS is configured, reflection if `tonic-reflection` is registered | `Schema::build(..).limit_depth(n).limit_complexity(n)` and `.disable_introspection()` for private APIs; guards on sensitive fields; a tonic interceptor or tower layer that denies unlisted methods; `max_decoding_message_size`; TLS config; reflection only in development (verify names against current docs) |
| WebSocket upgrade | axum and actix WebSocket handlers do no `Origin` check; the auth extractor runs on the upgrade request only and every later message is trusted | Compare `Origin` with an allowlist in the upgrade handler when cookies authenticate; authorize each message and subscription; set maximum message and frame sizes; close on logout or token expiry |

```rust
// Vulnerable: /admin added after the auth layer, dynamic SQL, DB struct as request body, lossy cast, open CORS
let app = Router::new().route("/orders", post(create)).route_layer(from_fn(require_auth))
    .route("/admin/users", get(list_users)).layer(CorsLayer::very_permissive());
#[derive(Deserialize, sqlx::FromRow)] struct User { name: String, is_admin: bool }
sqlx::query(&format!("SELECT * FROM orders WHERE status = '{status}' ORDER BY {sort}")).fetch_all(&db).await?;
let cents = (body.amount * 100.0) as i32;
// Fixed
let protected = Router::new().route("/orders", post(create)).route("/admin/users", get(list_users))
    .route_layer(from_fn(require_auth));                      // added last: covers every route above it
let app = Router::new().route("/health", get(health)).merge(protected)
    .layer(CorsLayer::new().allow_origin(["https://app.example.com".parse::<HeaderValue>()?]));
#[derive(Deserialize)] #[serde(deny_unknown_fields)] struct UpdateUser { name: String }
let sort = match q.sort.as_str() { "created" => "created_at", "total" => "total_cents", _ => return Err(bad_request()) };
sqlx::query(&format!("SELECT * FROM orders WHERE status = $1 ORDER BY {sort}")).bind(&status).fetch_all(&db).await?;
let cents: i64 = body.amount_cents.try_into().map_err(|_| bad_request())?;   // integer minor units, checked
```

Tests (`tower::ServiceExt::oneshot`, `actix_web::test`, rocket local client): every route in the router returns 401 without credentials (iterate a route list so new routes are covered); user A requesting B's object gets 403/404; `{"role":"admin"}` in an update body is rejected (422) or ignored; `amount` of `u64::MAX`, negative, and fractional values return 4xx and never panic; an oversized body returns 413; `Origin: https://evil.tld` receives no CORS allow header; SSRF targets `http://127.0.0.1`, `http://[::1]`, `http://169.254.169.254`, and a redirect to them are refused.

## Tools

```bash
# Rust
cargo audit                                 # RustSec advisories
cargo deny check advisories bans licenses sources
cargo clippy --all-targets -- -D warnings -W clippy::unwrap_used -W clippy::expect_used -W clippy::indexing_slicing \
  -W clippy::arithmetic_side_effects -W clippy::cast_possible_truncation -W clippy::undocumented_unsafe_blocks -W clippy::multiple_unsafe_ops_per_block
cargo geiger                                # unsafe usage across deps
cargo +nightly miri test                    # UB detection in unsafe code
cargo fuzz run parse_target                 # libFuzzer harness
# C/C++
clang-tidy -checks='-*,bugprone-*,cert-*,clang-analyzer-security.*,cppcoreguidelines-*,bugprone-unsafe-functions' src/*.c -- $CFLAGS
scan-build make                              # Clang Static Analyzer
cppcheck --enable=warning,portability --inconclusive --std=c11 src/
flawfinder --minlevel=2 src/
semgrep --config p/c .                       # verify ruleset name
codeql database create db --language=c-cpp --command=make && codeql database analyze db codeql/cpp-queries:codeql-suites/cpp-security-extended.qls --format=sarif-latest -o cpp.sarif
# Sanitizers (tests/fuzzing only, not production)
CFLAGS="-g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer" make test
clang -g -O1 -fsanitize=fuzzer,address fuzz_parse.c parse.c -o fuzz && ./fuzz -max_total_time=300
# MSan: -fsanitize=memory (clang, all deps instrumented); TSan: -fsanitize=thread for races
# MSVC: /analyze, warning C28719 for banned APIs; include banned.h
osv-scanner -r .                             # vendored/conan/vcpkg deps where lockfiles exist
```

## Fix verification

- Write a regression test with the exact crashing input (oversized length, `u32::MAX`, `%n`, 10 KB string) and run it under ASan/UBSan (C/C++) or Miri (Rust unsafe). The test must fail on the old code and pass on the new.
- Add or extend a fuzz target (cargo-fuzz / libFuzzer / AFL++) for the parser touched; run a time-boxed campaign in CI and commit the crash corpus as regression seeds.
- Rust: assert error variants for overflow/truncation (`Err(Error::Overflow)`) rather than panics; `#[should_panic]` tests are a smell for input-handling code. Run clippy with the lints above as `-D`.
- C: unit test that `snprintf` truncation path returns an error; compile with `-Werror=format-security` and `-D_FORTIFY_SOURCE=3` in CI so regressions fail the build.
- Banned APIs: CI grep (the C block above) or `#include <banned.h>` / clang-tidy `bugprone-unsafe-functions` as error; zero new hits.
- TOCTOU/realloc: code review plus a test that runs the privileged path with a symlinked target and asserts refusal; fault-injection test (malloc failure) shows no leak/NULL deref under ASan/LSan.
- Hardening: CI step runs `checksec` on release artifacts and fails if PIE, full RELRO, canary, or NX is missing.
