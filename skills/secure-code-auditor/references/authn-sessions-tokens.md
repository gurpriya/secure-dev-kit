# Authentication, sessions and tokens

**Load when:** the code handles login, signup, password storage or reset, MFA/passkeys, session cookies, JWTs, API keys, OAuth 2.0 / OIDC (as client, resource server or authorization server), "remember me", logout, company login domains or SCIM directory sync.

## Grep first (run from the repo root; confirm each hit in the section named)
```bash
rg -n -i "md5\(|sha1\(|hashlib\.(md5|sha1|sha256)\(|createHash\(['\"](md5|sha1|sha256)|gensalt\( *(rounds *= *)?[4-9]\b|pbkdf2.*iterations?[ =:]+[0-9]{1,5}\b" .   # §1 weak hashing
rg -n -i '(\b|_)pass\w*\s*[!=]==?' .                                             # §1 non-constant-time / plaintext compare (the word boundary keeps `testsPassed ===` out)
rg -n -i "(secret|key|token|password)\w*\s*=\s*(process\.env|os\.environ\.get|os\.getenv)[^\n]*(\|\||,|\?\?)\s*['\"][^'\"]+['\"]" .   # §6 fallback secrets
rg -n -i "(jwt|token)_?secret *[:=] *['\"][^'\"]{0,31}['\"]" .                  # §6 short/hard-coded HMAC secret
rg -n 'jwt\.decode\(\s*\w+\s*\)|verify_signature.?: *False|algorithms *= *\[.*none|ignoreExpiration|parseUnverified|decodeUnverified|\bjku\b|\bx5u\b' .
rg -n 'jwt\.verify\(\s*[^,()]+,\s*[^,()]+\)' .                                    # §6 no options: alg/aud/iss not pinned
rg -n -i "(local|session)Storage\.setItem\(['\"][^'\"]*(token|jwt|access|refresh|session)" .   # §6 tokens in web storage
rg -n 'response_type=token|grant_type=password|code_challenge_method=plain|redirect_uri.*(startsWith|startswith|includes|contains)' .   # §7
rg -n -g '!*.md' -g '!*lock*' -e '/authorize\b|/oauth2?/|redirect_uris?\b|code_challenge|registration_endpoint|\bclient_id\b' .   # §7 locator: does the repo ACT AS an OAuth authorization server (its own /authorize, /token, client registration)? Then check by reading: exact redirect_uri match against the registered list, PKCE required, a consent step per client, who may register clients. A missing check has no pattern
rg -n -i 'httpOnly *[:=] *false|secure *[:=] *false|SESSION_COOKIE_(SECURE|HTTPONLY) *= *False|sessionFixation\(\)\.none|jsessionid' .   # §8
rg -n '\.cookie\(|set_cookie\(|setcookie\(|new Cookie\(|Cookies\.Append\(' . | rg -v -i 'httponly'   # §8 single-line cookies without HttpOnly
rg -n -i -e '(secure|httponly)["\x27]?\s*[=:]\s*[^,\n]*(env|debug|prod|config|settings)' -e '(secure|httponly)\s*["\x27]?\s*(if|\?|&&)\s' -e '\b(if|unless)\b[^\n]{0,80}(env|debug|prod)[^\n]{0,80}(secure|httponly)' -e 'secure\w*\s*\?' .   # §8 cookie flag that depends on an environment, debug or config value (`config.secureCookies ? … : …`): what is the default when the value is missing?
rg -n -i -e 'setHeader\(\s*["\x27]set-cookie|["\x27]set-cookie["\x27]\s*[,:\]]|samesite=none' .   # §8 cookies written by hand as a header string (Node core http, WSGI, Go net/http): read the string for HttpOnly, Secure, SameSite; SameSite=None makes it a cross-site cookie (CSRF, CORS)
rg -n 'req\.headers\.host|request\.get_host\(\)|HTTP_HOST|X-Forwarded-Host' .      # §5 links built from Host
rg -n 'Math\.random|random\.random|uuid1|\brand\(' .                                # §5/§8 predictable tokens
rg -n -i 'create_session|login\(user|req\.login\(|session\[.?user_?id|signIn\(' .   # §3 every login path must enforce MFA
rg -n -i -e 'use_trans_sid|use_only_cookies|use_strict_mode|session_regenerate_id|session_id\(' -e 'changeSessionId|sessionFixation|migrateSession|request\.session\.cycle_key|reset_session|session\.regenerate' .   # §8 session fixation: every login path must rotate the session id
rg -n -i -e 'reset[_-]?(token|code)' -e 'otp|verification[_-]?code' .   # check entropy (CSPRNG >= 128 bits or rate-limited short codes), expiry, single use, not logged/in URL
rg -n -i -e '[?&](access_?token|id_?token|refresh_?token|jwt|api_?key|apikey|client_secret)=' -e '(query|args|GET|searchParams|getParameter)\W{1,8}(access_?token|id_?token|jwt|api_?key|apikey)\b' .   # §6, §9 tokens and keys carried in URLs (logs, history, Referer)
rg -n -e '\bjwk\b|\bx5c\b|getKey\(header|header\.(kid|alg|jwk|jku)|header\[["\x27](kid|alg|jwk|jku|x5u)' .   # §6 key or algorithm chosen from the token header
rg -n -i -e 'device_code|device_authorization|grant-type:device_code|grant_type=refresh_token|refresh_?token|offline_access|client_secret|registration_endpoint' -g '!*.md' -g '!*lock*' .   # §7 device flow, refresh-token handling, client secrets (a client_secret in browser or mobile code is a finding)
rg -n -i -e 'scopes?\W{1,6}(includes|contains|indexOf|startsWith|match)\b' -e 'hasAuthority\(|hasScope|RequireScope|RequiredScope|required_scopes|SecurityScopes|TokenHasScope|RequireClaim\(["\x27]scope' .   # §7 scope checks: on every endpoint? exact match, not substring?
rg -n -i -e '(api_?key|apikey|x-api-key|access_?key)\w*["\x27\])]*\s*(===?|!==?)\s' -e '(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_\w*(SECRET|TOKEN|PRIVATE|PASSWORD)' .   # §9 key compared with == (store a hash, compare in constant time); secrets in env names that ship to the browser
rg -n -i -e 'VerifyClientCertIfGiven|RequestClientCert|ClientAuth\w*\s*[:=]|ssl_verify_client|client-auth|requestCert|x-forwarded-client-cert|x-ssl-client|x-client-(cert|dn|verify)|ssl_client_(s_dn|verify)' .   # §9a mTLS: is the client certificate required and the caller identity checked, or is a header trusted?
rg -n -i -e 'cookies?\W{1,8}\w*(access_?token|jwt|bearer)' -e '(access_?token|jwt)\w*\W{1,4}(req|request)\.cookies' .   # §9c a token read from a cookie is cookie authentication: CSRF rules apply
rg -n -i -e 'SAMLResponse|RelayState|passport-saml|node-saml|samlify|saml2-js|python3?-saml|pysaml2|ruby-saml|omniauth-saml|Sustainsys|ITfoxtec|opensaml|spring-security-saml|crewjam/saml' -e '(want\w*Signed|validateInResponseTo|skip_(conditions|audience|recipient_check|subject_confirmation)|allow_?unsolicited)\b' -g '!*lock*' .   # §10 SAML: signature required? audience, recipient, request ID and replay checked?
rg -n -i -e '\bsession(\.|\[\s*["\x27:]|\.(set|put|setAttribute)\(\s*["\x27])\w*(user|uid|email|reset|verif|step|pending|otp|mfa|role|admin)\w*["\x27]?\]?\s*(=[^=]|,)' -e 'remember_?(me|token|user|cookie)|persistent_?login' -g '!*.md' -g '!*test*' .   # §11 session fields: which flow writes each, who trusts it? "remember me" tokens
rg -n -i -e '\b(invite|invitation|provision|deprovision|deactivate|suspend|disable)_?\w*\s*\(' -e '\b(is_?active|disabled_?at|suspended_?at|deleted_?at|is_?disabled)\b' -e 'endsWith\(\s*["\x27`]@|split\(\s*["\x27]@["\x27]\s*\)' -g '!*.md' -g '!*test*' .   # §12 who may create whom; is "active" checked on every request? access by mail domain
rg -n -e 'verify(Registration|Authentication)(Response)?\(|expected(Origin|RPID|Challenge)|expected_(origin|rp_id|challenge)|[rR]equire_?[uU]ser_?[vV]erification|userVerification' -e 'acr_values|\bmax_age=|auth_time|\bamr\b' -g '!*.md' -g '!*lock*' .   # §13 passkey checks on the server; requested MFA or fresh login verified in the ID token?
rg -n -i -e 'microsoftonline\.com/(common|organizations|consumers)|ValidateIssuer\s*=\s*false|issuerValidator' -e '(jwks|key)s?_?(cache|store|map)\w*(\[|\.get\()\s*[\w.]*kid' -g '!*.md' .   # §7 login open to every company of a provider: is the issuer compared with your customer list? key cache without the issuer
rg -n -i -e '(decode|parse|verify|atob|find\w*|get|unseal)\w*\(.{0,40}(query|args|params|GET)\W{0,4}state\b' -g '!*.md' .   # §7 callback that finds the user from `state`: is it compared with the user of this session?
rg -n -i -e 'compactDecrypt|jwtDecrypt|EncryptedJWT|JWEDecrypter|jwe\.decrypt|RSA1_5' -e 'PBES2|\bp2c\b' -e 'dpop|cnf\b.{0,10}jkt' -g '!*.md' -g '!*lock*' .   # §6 encrypted tokens: is the inner signature required? §7 DPoP: every field checked?
rg -n -i -e '(send|create)_?push|push_?(challenge|approval|login)|approve_?(login|sign_?in)|number_?match' -g '!*.md' -g '!*lock*' .   # §3 push approval: number to type, limit on prompts?
rg -n -i -e 'xmlseclibs|php-saml|xml-crypto|canonicali[sz]e' -g '!*.md' .   # §10 XML signature libraries (compare the version, lockfiles included) and home-made canonicalisation
rg -n -i -e '/scim|scim2?[-_.]|\bexternal_?id\b|urn:ietf:params:scim' -g '!*.md' -g '!*lock*' .   # §14 accounts created by a customer's directory (SCIM)
rg -n -i -e '(verified|claimed|sso|email|allowed)_?domains?\b' -e 'domain\s*[:=]\s*(req|request|body|input|params|dto)\b' -e '(HasSuffix\([^)\n]*,|end_with\?\()\s*["\x27]@' -g '!*.md' -g '!*lock*' .   # §14 mail domains that decide who may log in or join: who proved that they own them?
rg -n -i -g '!*.md' -g '!*lock*' -e 'where\s+(\w+\.)?(lower\()?email\)?\s*=' -e '(findOne|findUnique|findFirst|find_by|filter_by|get)\(\s*\{?\s*(where:\s*\{\s*)?email\b' .   # account looked up by e-mail alone: in SSO, SCIM and invitation code the tenant must be part of the condition (§7, §14)
```

Labels: A07:2025 Authentication Failures (A07:2021 Identification and Authentication Failures); A04:2025 for weak hashing; API2:2023; CWE-287/306/307/384/521/522/798/916/345/347/640/1463/1464; ASVS `v5.0.0`: V6 (Authentication), V7 (Session), V9 (Self-contained tokens), V10 (OAuth/OIDC), V11 (Crypto). Normative sources: NIST SP 800-63B-4, RFC 8725 (JWT BCP), RFC 9700 (OAuth 2.0 Security BCP, Jan 2025). OAuth 2.1 is still an Internet-Draft as far as this skill knows (verify current status); do not cite it as a standard.

---

## 1. Password storage

**Exploit.** After a DB leak (SQLi, backup, log), fast hashes (MD5, SHA-1/256, unsalted or single-iteration) crack at billions of guesses per second on GPUs. Reversible "encryption" of passwords is equivalent to plaintext once the key leaks.

**Indicators.**
```
rg -n -i "md5\(|sha1\(|sha256\(|hashlib\.(md5|sha1|sha256)\(.*pass|createHash\(['\"](md5|sha1|sha256)|MessageDigest\.getInstance|gensalt\( *(rounds *= *)?[4-9]\b|bcrypt\.hash(Sync)?\([^,]+, *[4-9]\)|BCryptPasswordEncoder\( *[4-9]\)|pbkdf2.*iterations?[ =:]+[0-9]{1,5}\b|encrypt\(.*password|base64.*password" .
rg -n -i 'pass\w*\s*[!=]==?|\.equals\(.*pass|strcmp\(.*pass' . # non-constant-time compare of secrets
```
**Parameters (OWASP Password Storage CS).**
| Algorithm | Minimum | Notes |
|---|---|---|
| **argon2id** (preferred) | m=19456 KiB (19 MiB), t=2, p=1 | Equivalents: 47104/1/1, 12288/3/1, 9216/4/1, 7168/5/1 |
| scrypt | N=2^17, r=8, p=1 | Equivalents: 2^16/8/2, 2^15/8/3, 2^14/8/5, 2^13/8/10 |
| bcrypt (legacy) | cost >= 10 | 72-byte input cap: reject longer input, or pre-hash with HMAC-SHA-384 (pepper as key) and base64 the result. Never pre-hash with a raw binary digest (NUL bytes truncate) or a plain unkeyed hash (password shucking) |
| PBKDF2 (FIPS-140) | HMAC-SHA256 600,000; HMAC-SHA512 220,000; HMAC-SHA1 1,400,000 (legacy) | Only when FIPS is required |

Pepper (optional, defence in depth): keep it in a vault or HSM separate from the DB. Apply it as an HMAC pre-hash or over the stored hash. Rotating it forces password resets.
```python
# FIXED (argon2-cffi): library defaults exceed the OWASP minimum; rehash on login to upgrade
ph = PasswordHasher()                     # or PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
h = ph.hash(pw)
ph.verify(h, pw)                          # raises on mismatch
if ph.check_needs_rehash(h): store(ph.hash(pw))
```
No packages allowed (Python standard library only): `hashlib.scrypt` with `n=2**17, r=8, p=1` and `maxmem=2**28` (the default memory limit makes it raise `ValueError`); tested storage format and verify function in lang-python.md, "Standard library only".

Migration from a weak hash: wrap it (`argon2id(old_md5)`) for all rows now, mark the row as wrapped, then replace it with a clean hash of the password on the next login. Constant-time comparisons are `hmac.compare_digest`, `crypto.timingSafeEqual`, `MessageDigest.isEqual`, `hash_equals`.

## 2. Password and authenticator policy (NIST SP 800-63B-4)

Note: the final publication date was not confirmed in research (page timestamp Aug 2025). Verify before citing a date.
- Minimum **15** characters when the password is the only factor, **8** when it is used only as part of MFA. Allow at least **64**. Verify the full string with no truncation (watch bcrypt's 72 bytes and DB column lengths).
- **No** composition rules (must contain a digit or symbol) and **no** forced periodic rotation. Force a change only on evidence of compromise.
- Check new passwords against breached and common lists (e.g. the k-anonymity Pwned Passwords range API) and tell the user why one was rejected.
- Allow paste and password managers. No hints, no knowledge-based security questions.
- At most **100** consecutive failed attempts before lockout or other throttling.
- SMS/PSTN out-of-band is "restricted". **Email is not allowed** as an out-of-band authenticator. At AAL2 a phishing-resistant option must be offered; at AAL3 it is required.
- Reauthentication: AAL1 ≤30 days overall; AAL2 ≤24 h overall and ≤1 h inactivity; AAL3 ≤12 h overall and ≤15 min inactivity.

**Indicators of policy bugs:** `maxlength` < 64 on password fields; regexes that require character classes; `password_expires_days`; `onpaste="return false"`; a `security_question` column; truncating with `substr(pw,0,N)`.

## 3. MFA and passkeys

**Exploits.** MFA is enforced in the UI but the API issues a full session after step 1 (the attacker skips `/mfa/verify`). OTPs are brute-forced with no attempt limit, or with GraphQL alias batching. OTPs are reused within their window. Backup codes are stored in plaintext. "Remember this device" cookies never expire or are not bound to the user. Real-time phishing proxies (AiTM) relay TOTP/SMS codes. MFA is reset over email or support with weak checks.

**Indicators.** Session created with `authenticated=True` before the second factor. No per-user counter on the OTP verify endpoint. `pyotp.TOTP(...).verify(code)` without `valid_window` limits or replay tracking. TOTP secrets stored unencrypted. MFA disable/change endpoints without reauthentication.

**MFA bypass via side doors (attacker steps).** 1) Log in with a stolen password; MFA prompt appears. 2) Instead of the TOTP, pick "try another way": SMS to a number the attacker SIM-swapped, an emailed code (the attacker already owns the mailbox), a "lost my device" flow that disables MFA after email confirmation, or support chat. 3) Or skip the UI: the mobile/legacy API, `/api/v1/login`, basic-auth/app-password endpoints, the SSO/social-login callback, the "magic link" flow or the password-reset flow all issue a full session without checking that the account has MFA enrolled. Indicators: more than one code path that calls `create_session`/`login(user)`; reset or magic-link handlers that log the user in; MFA enforced in a frontend route guard only.

**Fix.** Issue a *partial* session state (`mfa_pending`) that only the MFA endpoints accept, then rotate the session ID when MFA completes. Limit attempts per user and per challenge. Reject reused codes. Hash backup codes and make them single-use. Require reauthentication plus a notification for MFA changes. Route **every** login path (password, SSO, magic link, reset, remember-me, API) through one function that enforces the account's MFA requirement; recovery factors are at least as strong as the primary (an emailed code must not disable TOTP or a passkey), and MFA removal via support follows a documented identity-proofing process with a cooling-off delay and notifications to all factors. Prefer phishing-resistant **WebAuthn/passkeys**: verify the challenge (random, single-use, server-stored), the origin and RP ID, the signature against the registered credential, and the user-verification flag when required. Track the sign counter and flag clones where authenticators support it (synced passkeys often report 0). Use a maintained library (`@simplewebauthn/server`, `py_webauthn`, `webauthn4j`, `go-webauthn`) rather than hand parsing. Passkey deployment specifics were not researched in depth, so verify library APIs.

**Push approval and "MFA fatigue".** The attacker has the password and sends login prompts to the victim's phone until the victim taps "Approve" to make it stop. Approve/deny without a number is a finding: NIST SP 800-63B-4 no longer accepts it, a secret has to pass between the two devices. Fix: the login page shows a number that the user types into the app; the prompt shows place, device and application; a limit on prompts per account and hour; after a few refusals stop, alert, and ask for a new password. Test: one prompt above the limit is not sent; an approval without the number → refused.

**Falling back to a weaker method.** A phishing page reports a browser "without passkey support", the server offers password and SMS code, and the attacker relays both. Look for: the methods on offer chosen from the user agent or a request field; no account setting "passkey only"; no message when a weaker method is used. Fix: the server decides per account which methods count; with a passkey enrolled the weaker way needs an extra step and sends a notice; admins can forbid it for their company. Test: login for a passkey-only account with an old user agent, and a direct call of the SMS endpoint → refused.

## 4. Account enumeration and brute force

**Exploit.** Different messages ("no such user" vs "wrong password"), status codes, response times (hash computed only when the user exists), or signup/reset responses ("email already registered") reveal valid accounts. Then credential stuffing at scale, or password spraying across many accounts below per-account lockouts.

**Indicators.** Branches that return early when the user is not found. Distinct error strings. No rate limit on `/login`, `/reset`, `/signup`, `/mfa`. Lockout keyed only on IP. Lockout that lets anyone DoS a victim's account.

**Fix.**
```python
user = User.find_by_email(email)
try:   # verify against a dummy hash on the miss path so timing is equal
    ph.verify(user.pw_hash if user else DUMMY_HASH, pw)
    ok = user is not None
except VerifyMismatchError:
    ok = False
if not ok:
    return generic_error("Invalid email or password")   # same text, same status for both cases
```
Use a single generic message. For reset and signup: "If an account exists, we've sent an email." Throttle on account + IP/device with exponential backoff, cap at ≤100 failures (NIST), and add bot/anomaly detection and breached-password checks. Log failures and alert on spraying patterns. MFA and passkeys are the real defence against stuffing.

## 5. Password reset and account recovery

**Exploits.**
- **Host-header poisoning:** the reset link is built from `Host` / `X-Forwarded-Host`, so the victim's link points to `attacker.com/reset?token=...`.
- Predictable tokens (timestamp, user ID, `Math.random`, MD5(email+time)). Tokens that never expire, are reusable, are stored in plaintext (DB leak means account takeover), or are not bound to the user (a token for A resets B when the user ID is in the form).
- Token leaked via Referer to third-party scripts on the reset page.
- Email change without reauthentication, then a reset sent to the new address. Or the email change takes effect before the new address is verified, so the attacker sets the victim's address to one they control (or claims an address they don't own).
- Security questions, SMS-only recovery, or support agents who reset accounts on knowledge of public facts.

**Indicators.**
```
rg -n "req\.headers\.host|request\.get_host\(\)|HTTP_HOST|X-Forwarded-Host|url_for\(.*_external=True|request\.host_url" . # in mail/reset code
rg -n -i "reset.*(token|code).*(random\(|uuid1|time\(|Date\.now|md5)" .
```
**Fix.** Build links from configured `APP_BASE_URL`. Generate 128+ bits from a CSPRNG (`secrets.token_urlsafe(32)`, `crypto.randomBytes(32)`). Store only the token's hash. Make it single-use and short-lived (about 15–60 min), and bound to the user server-side. Set `Referrer-Policy: no-referrer` on the reset page. After reset: invalidate all sessions and refresh tokens, notify the user, and do not auto-login (or require MFA). Email change: reauthenticate, verify the *new* address before switching, notify the *old* address with a revert link, and treat it as a security event (sessions rotated). Django: set `ALLOWED_HOSTS` and do not trust `X-Forwarded-Host` unless `USE_X_FORWARDED_HOST` is configured behind a trusted proxy.

## 5a. Magic links and email OTP login

**Exploit.** 1) The link token is long-lived and reusable, so a forwarded email, a mailbox compromise or an old link in history logs the attacker in. 2) The link is built from `Host` (see §5) or the `redirect` parameter in it is an open redirect that leaks the token. 3) Email security scanners and link previewers pre-fetch the URL; if a GET consumes the token and creates a session, the session lands in the scanner, or a token race lets an attacker who triggered the email use it first. 4) A 6-digit email code with no attempt limit is brute-forced (10^6 tries). 5) The magic-link flow bypasses MFA (above).

**Fix.** 128+ bit CSPRNG token, stored hashed, single-use, ≤15 min, bound to the requesting browser where possible (a cookie or a code shown on the requesting device that must match); the GET shows a "Continue" page and a POST consumes the token; attempt limits on codes; `Referrer-Policy: no-referrer`; enforce MFA after the link for accounts that have it.

## 5b. Account linking and pre-account takeover

**Exploit (classic pre-ATO).** 1) The attacker signs up with password at `victim@corp.com` (email not verified, or verification not required to use the account). 2) Later the victim clicks "Sign in with Google"; the app finds an existing account by email and links the IdP identity to it. 3) The attacker still knows the password and now shares the victim's account. Variants: the reverse order (attacker links an IdP that does not verify email, or a tenant-configurable IdP like a custom Entra/Okta tenant, to sign in as `victim@corp.com`); unverified email change used to claim an address; "login with X" where the `email` claim is mutable or unverified.

**Fix.** Key identities on `(iss, sub)`, never on email alone. Auto-link only when the IdP is trusted to assert email *and* `email_verified=true`, and the existing local account has a verified email; otherwise require the user to log in to the existing account first (proving ownership) and then link. On linking an external identity to an account with an unverified email, invalidate existing passwords and sessions. Block use of unverified accounts for anything beyond verification.

---

## 6. JWT (RFC 8725)

**Exploits.**
- `alg: none` accepted (§3.2).
- **RS256→HS256 confusion:** the library verifies HMAC using the RSA *public* key as the secret, so the attacker signs with the public key (§3.1). The same issue applies to ECDSA/EdDSA keys used in `HS*`.
- `jwt.decode` without verification. Signature checked but `exp`/`nbf`/`aud`/`iss` not checked. Tokens from another service (same issuer, different audience) accepted.
- `kid` injection: `kid` concatenated into SQL (`' UNION SELECT 'key`), or into file paths (`../../dev/null` gives an empty HMAC key) (§3.10).
- `jku`/`x5u`/embedded `jwk` headers trusted, so the attacker hosts their own key (and SSRF follows).
- Weak or default HMAC secrets (`secret`, `changeme`) cracked offline with hashcat. Human-memorable passwords MUST NOT be HMAC keys (§3.5).
- Cross-JWT confusion: an ID token or email-verification JWT accepted as an access token. Fix with `typ` (§3.11–3.12).
- No revocation: stolen long-lived JWTs stay valid. Sensitive data in the (merely base64) payload.
- **Token in a URL** (`?token=`, `?access_token=`, `?jwt=`, a download or WebSocket link): it is written to access logs, proxy logs, browser history and the `Referer` header of the next request. Tokens travel in the `Authorization` header or an HttpOnly cookie. Where a URL is unavoidable (file download, WebSocket handshake) use a separate single-use value that lives for seconds.

**Indicators.**
```
rg -n "jwt\.decode\([^)]*(verify *= *False|verify_signature['\"]?: *False)|options=\{['\"]verify|algorithms *= *(None|\[.*none)|ignoreExpiration|ignoreNotBefore|parseUnverified|decodeUnverified|getUnverified|\.decode\(token\)|alg.*header|kid.*(query|execute|open|readFile|path)|jku|x5u|setSigningKeyResolver" .
rg -n -i "(jwt|token)_?secret *[:=] *['\"][^'\"]{0,31}['\"]" . # short or hardcoded HMAC secrets
rg -n 'jwt\.verify\(\s*[^,()]+,\s*[^,()]+\)' .                                          # no options object: alg/aud/iss not pinned
rg -n -i "(secret|key|token|password)\w*\s*=\s*(process\.env|os\.environ\.get|os\.getenv)[^\n]*(\|\||,|\?\?)\s*['\"][^'\"]+['\"]" .   # env var with hard-coded fallback
```
**Fix.** Pass an explicit algorithm allowlist (one algorithm per key), require and validate `exp`, `iss`, `aud` (and `nbf`/`iat`), check `typ`, and resolve keys from a pinned JWKS URL or from configuration, keyed by a `kid` that is looked up, never used as a path or query.
```js
// VULNERABLE
const claims = jwt.decode(token);                         // no verification
jwt.verify(token, publicKeyOrSecret);                     // alg comes from the header (old libs)
// FIXED (jose)
const JWKS = createRemoteJWKSet(new URL('https://idp.example.com/.well-known/jwks.json'));
const { payload } = await jwtVerify(token, JWKS, {
  algorithms: ['ES256'], issuer: ISS, audience: AUD, typ: 'at+jwt', maxTokenAge: '15m',
});
```
```python
jwt.decode(t, key, algorithms=["RS256"], audience=AUD, issuer=ISS,
           options={"require": ["exp", "iat", "aud", "iss"]})
```
**Fallback secrets.** `const secret = process.env.JWT_SECRET || 'changeme'` (or `os.environ.get("KEY", "dev-key")`) means a deployment that misses the variable silently signs tokens with a public string: the attacker forges any token offline. Exception to "test values are fine": a placeholder used as a runtime fallback in production code (`env || 'changeme'`) is a fail-open finding (CWE-1188/CWE-798), not a fixture. Fix: read the variable without a default and fail at startup if it is missing or too short.

Ignore `jku`/`x5u`/`jwk` headers unless matched against an allowlist. HMAC keys: ≥256-bit random, from a secret store. Access tokens short-lived (5–15 min) with refresh rotation. Keep a revocation path (deny-list `jti`, or a session version claim checked server-side) for logout, password change and compromise. Do not put PII or secrets in claims. Use JWE if confidentiality is needed, and don't compress before encrypting (§3.6).

**Encrypted is not signed.** A JWE is encrypted with your **public** key, so anyone can make one. Code that believes the claims because decryption worked accepts a token the attacker wrote ("admin"). Fix: after decrypting, require a **signed** token inside and verify it as above; an unsigned inner token is an error. pac4j-jwt had this flaw: 4.5.9, 5.7.9, 6.3.3 or later (CVE-2026-29000). Test: a token encrypted with the public key around an `alg: none` token → 401.

**Tokens that cost too much to check.** The token header sets the work: a huge PBES2 `p2c` (hash rounds) or a small compressed JWE that unpacks to gigabytes keeps the server busy without a login. Fix: allow only the algorithms you use (no `PBES2-*`), cap `p2c`, token length and unpacked size, accept the compact form only (three or five parts, no JSON form), and fetch keys for an unknown `kid` at most once in a while.

**Storage.** Do not keep JWTs, refresh tokens or session IDs in `localStorage`/`sessionStorage`, because any XSS steals them. Prefer HttpOnly cookies or a **Backend-for-Frontend** (BFF) that holds tokens server-side and gives the SPA a session cookie. Indicators: `rg -n -i "(local|session)Storage\.setItem\(['\"][^'\"]*(token|jwt|access|refresh|session)" .` (catches `authToken`, `accessToken`), and `Authorization: Bearer ${localStorage...}`.

## 7. OAuth 2.0 (RFC 9700) and OpenID Connect

**Exploits.**
- **Redirect URI manipulation:** prefix, wildcard or substring matching lets `https://app.example.com.evil.com/cb` or `https://app.example.com/cb/../open-redirect?u=evil` receive the code or token. Open redirectors on the client chain into token theft.
- **Missing `state`:** login CSRF (the victim gets logged into the attacker's account) or account-linking CSRF.
- **Missing or plain PKCE:** an intercepted code (via a malicious app, logs or Referer) is redeemed. **PKCE downgrade:** the AS accepts a `code_verifier` when no challenge was sent.
- **Implicit grant / tokens in URL fragments:** tokens leak via history, Referer and logs.
- **ROPC (password grant):** the client handles user passwords, which bypasses MFA and phishing resistance.
- **Mix-up attack:** a client using several AS is tricked into sending a code to the wrong AS.
- **ID token misuse:** `nonce`, `aud`, `iss` or signature not validated. Accepting an ID token as API auth. Trusting an unverified `email` claim to link accounts (account takeover via an IdP that doesn't verify email).
- Long-lived bearer refresh tokens in public clients with no rotation, so a stolen token gives indefinite access.
- **Refresh without reuse detection:** rotation exists, but presenting an already-used refresh token is not treated as theft (the whole token family should be revoked). Refresh tokens not bound to the client that received them, or still valid after logout and password change.
- **Scope escalation:** the authorization server grants whatever `scope` the request names without checking what this client may ask for and what the user approved; a refresh request may ask for more than the original grant; the resource server checks that the token is valid but not that it carries the scope this endpoint needs; scopes matched by substring (`scope.includes("admin")` also matches `read:nonadmin`).
- **Code or token leaked through `Referer`, history or logs:** the callback page keeps `?code=…` in the address bar while it loads third-party scripts or links out. Codes must be single-use and short-lived, the callback should redirect straight away, and callback pages send `Referrer-Policy: no-referrer`.
- **Client secret in a public client:** a `client_secret` inside a single-page app bundle, a mobile binary or a desktop app can be extracted. Such clients are public: PKCE, no secret.
- **Device-code phishing (RFC 8628):** the attacker starts a device flow, sends the victim the real verification link and user code ("enter this code to join the call"), the victim approves on the genuine sign-in page, and the attacker's polling request receives tokens for the victim's account. No code bug is needed on the victim's side.
- **Authorization-server gaps (when you issue tokens yourself):** a code not bound to the client, redirect URI and PKCE challenge it was issued for; a code accepted twice; `redirect_uri` not compared again at the token endpoint; open dynamic client registration that accepts any redirect URI or fetches `jwks_uri`/`logo_uri` from the caller (SSRF).

- **Login finished by another person:** "Connect your account" links from chat, mobile or a partner app where the callback finds the user from `state` alone. The attacker starts the flow for their own account and sends the link; the victim approves, and the victim's tokens land in the attacker's account. PKCE does not help.
- **Mix-up between connectors:** one client, many connectors or tenants. A hostile connector sends the victim on to the honest provider with the same `state`, and the client then delivers the honest code to the hostile token address. Comparing `iss` is not enough when several connectors share an issuer or the provider sends none.
- **Any company may log in:** a multi-tenant provider address (Entra `/common`, `/organizations`) with the issuer check off. A genuinely signed token from the **attacker's** company is accepted. The same happens when signing keys are cached under `kid` alone and two issuers use the same `kid`.
- **Shared consent at a broker:** your server uses **one** client registration upstream for many downstream apps. The provider remembers the consent given for app 1 and hands app 2 a code without asking.
- **Client assertion used elsewhere:** the client signs `private_key_jwt` with `aud` = the token address it read from a hostile server's metadata, and that server replays it at the honest one.
- **DPoP checked by half:** the proof's signature is verified but not what it was made for, so a captured proof works for another address, token or time.

**Indicators.**
```
rg -n "response_type=token|response_type: *['\"]token|grant_type=password|implicit|redirect_uri.*(startsWith|startswith|includes|contains|match\(|\*)|code_challenge_method=plain|state *= *['\"]|nonce *= *None|verify_(at_hash|nonce)|email_verified" .
```
Look for callbacks that never compare `state` with the value stored in the session, and for `access_token` placed in query strings.

**Requirements (RFC 9700).**
- Authorization code + **PKCE S256** for all clients (MUST for public clients). The AS MUST reject a `code_verifier` if no challenge was sent.
- AS: **exact string matching** of `redirect_uri` (the only exception is the localhost port for native apps). No `http` except loopback. No open redirectors on client or AS.
- Do **not** use implicit (SHOULD NOT) or ROPC (MUST NOT).
- `state`: one-time and bound to the user agent (PKCE may replace it for CSRF only once AS PKCE support is confirmed). OIDC: validate `nonce`, plus ID token signature, `iss`, `aud` (and `azp` where present), and `exp`.
- Multiple AS: validate the `iss` response parameter (RFC 9207) against the issuer stored per request.
- Refresh tokens for public clients: **sender-constrained (DPoP RFC 9449 / mTLS RFC 8705) or rotated** with reuse detection, which revokes the family on replay. Access tokens audience-restricted; resource servers reject tokens not meant for them. Never put access tokens in URLs.
- DPoP: one header, `typ` `dpop+jwt`, an asymmetric algorithm from your list, **no private key** in `jwk`; `htm` and `htu` equal to this request, `iat` recent, `jti` not seen before (kept at least as long as the time window), `ath` equal to the hash of the access token, and the key equal to the token's `cnf.jkt` (RFC 9449 section 4.3).
- Account-linking callbacks: the person who finishes must be the person who started. Require the session of the initiating user (or a fresh login) and compare the user IDs before the code is exchanged. **Test:** A starts, B opens the link → refused, nothing stored.
- Several connectors: store connector, provider and tenant in the session at the start, use a redirect address of its own for each connection, compare both on return, and take the token address from the **stored** record.
- Multi-tenant login: `iss` and the tenant (`tid` for Entra) belong to a customer you have set up; the account key is `(iss, sub)` or `(tid, oid)`; signing keys are cached per issuer **and** `kid`. **Test:** a valid token from an unknown tenant → 401.
- Broker: your own consent page for each downstream client before you send the user on, remembered per client (llm-and-ai-apps.md §10 for MCP proxies).
- Client assertions: `aud` is the issuer of the authorization server, one value and not a list; a separate key for each server.
- Client authentication: prefer `private_key_jwt` or mTLS over shared secrets. Keep client secrets out of SPAs and mobile apps.
- Only link accounts on `email_verified=true` from a trusted IdP, keyed on `(iss, sub)`, not on email.
- Scopes: the authorization server issues at most the intersection of requested, client-allowed and user-approved scopes, and never widens on refresh. Every resource-server endpoint names the scope it needs and compares whole scope tokens (split on spaces), not substrings.
- Device flow: offer it only to clients that need it. The approval page shows which application, from where, and for which scopes, and asks for an explicit confirmation. Short code lifetime, rate-limited user-code entry, polling bound to the device code. If your app does not use the device flow, ask whether it is disabled at the identity provider.
```python
# FIXED callback sketch
if not hmac.compare_digest(request.args["state"], session.pop("oauth_state", "")): abort(400)
if request.args.get("iss") and request.args["iss"] != session.pop("oauth_iss"): abort(400)
tokens = client.exchange(code=request.args["code"], code_verifier=session.pop("pkce_verifier"))
claims = verify_id_token(tokens["id_token"], issuer=ISS, audience=CLIENT_ID, nonce=session.pop("nonce"))
user = link_by(iss=claims["iss"], sub=claims["sub"])
session.regenerate()
```

## 8. Sessions and cookies

**Exploits.** Session fixation: the attacker plants a session ID (from a URL or a sibling subdomain cookie) and the victim logs in on it, because the ID is not rotated. Theft via XSS (no HttpOnly), network (no Secure, no HSTS), or URL leakage (`;jsessionid=`). Logout that only deletes the cookie, so a stolen ID still works. Sessions that never expire. Predictable IDs.

**Indicators.**
```
rg -n "session_regenerate_id|regenerate\(|cycle_key|changeSessionId|reset_session|sessionFixation\(\)\.none" . # absence after login = finding
rg -n -i "httpOnly *[:=] *false|secure *[:=] *false|SameSite *= *None|samesite.*none|SESSION_COOKIE_(SECURE|HTTPONLY) *= *False|jsessionid|use_trans_sid|tracking-mode.*URL" .
rg -n "\.cookie\(|set_cookie\(|setcookie\(|new Cookie\(|Cookies\.Append\(" . | rg -v -i "httponly"   # single-line calls without HttpOnly (multi-line options need a manual look)
rg -n "Math\.random|random\.random|uuid1|rand\(" . # in session or token generation
rg -n -i -e '(secure|httponly)["\x27]?\s*[=:]\s*[^,\n]*(env|debug|prod|config|settings)' -e '(secure|httponly)\s*["\x27]?\s*(if|\?|&&)\s' -e '\b(if|unless)\b[^\n]{0,80}(env|debug|prod)[^\n]{0,80}(secure|httponly)' .   # flag depends on environment/debug/config
```
**Cookie flags that depend on an environment or debug setting are a finding unless the default is secure.** `secure = (ENV == "production")`, `secure: !DEBUG`, `"; Secure" if settings.is_prod else ""` all ship the session cookie without the flag when the value is missing, misspelt (`prod`, `Production`) or the deployment forgot to set it. Do not judge the cookie safe because the flag appears in the code: read what happens with the variable unset. Safe shape: the flag is on unless one explicit switch disables it for local development (`COOKIE_INSECURE_FOR_LOCAL_DEV=1`), and the app refuses that switch or warns loudly when it is not on localhost. The same goes for `HttpOnly` and `SameSite`. Severity: as a session cookie missing the flag (medium). **Fix verification:** a test that builds the login response with the environment variable unset and with an unexpected value and asserts `Secure; HttpOnly; SameSite` on `Set-Cookie`; only the explicit local-development switch removes `Secure`.
**Requirements (OWASP Session CS).**
- IDs: ≥64 bits of entropy from a CSPRNG (≥128 bits if self-generated). Opaque, with data kept server-side. Reject IDs the server didn't issue. Never accept IDs in URLs.
- **Rotate** the ID on login, privilege or role change, MFA completion and password change, and invalidate the old one.
- Logout: server-side invalidation (including rotated IDs in a grace period), `Clear-Site-Data: "cache","cookies","storage"`, and `Cache-Control: no-store` on authenticated pages.
- Timeouts enforced server-side: idle 2–5 min (high value) to 15–30 min (low risk); absolute 4–8 h for a workday app. Align with the NIST AAL reauthentication limits above.
- Password change or reset: invalidate all other sessions and refresh tokens. Offer a "log out other devices" option.
- Reference cookie:
```
Set-Cookie: __Host-SessionID=<opaque>; Secure; HttpOnly; SameSite=Strict; Path=/
```
`__Host-` requires Secure, `Path=/` and **no Domain**, which blocks subdomain cookie injection and fixation. Use `SameSite=Lax` if top-level cross-site navigation needs the session (e.g. links from email). Never `SameSite=None` without Secure, and don't rely on browser defaults. For a refresh-token cookie with a narrow path, use `__Secure-` with `Path=/auth/refresh` (`__Host-` forbids a non-root path).

**Limits of the prefix.** The browser enforces `__Host-`, but some servers read cookie names more loosely (spaces or special characters around the name, old `$Version` syntax), so a sibling subdomain can still plant a cookie that the server takes for the real one. Refuse a request that carries the session cookie twice; sign CSRF cookies and bind them to the session; put user content and customer sites on **another registrable domain**, not on a subdomain.
```js
// Express - FIXED
app.use(session({ name: '__Host-sid', secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: { secure: true, httpOnly: true, sameSite: 'strict', path: '/', maxAge: 30*60*1000 }, rolling: true }));
app.post('/login', async (req, res, next) => { /* verify -> user */
  req.session.regenerate(err => { if (err) return next(err); req.session.uid = user.id; req.session.createdAt = Date.now(); res.sendStatus(204); });
});
// rolling maxAge gives an idle timeout only: enforce an absolute timeout by checking createdAt on each request
```
Django: `SESSION_COOKIE_SECURE=True`, `SESSION_COOKIE_HTTPONLY=True`, `SESSION_COOKIE_SAMESITE='Lax'`, and `login()` already cycles the key (verify that custom auth calls `login()`). Spring Security: session fixation protection is on by default (`changeSessionId`); `sessionFixation().none()` is a finding.

## 9. API keys and service credentials

Hardcoded keys (`api_key = "sk_live_..."`) belong to the secrets workflow in secrets-management.md: rotate first, never echo the value. Store API keys hashed (SHA-256 is fine for high-entropy keys) with a visible prefix for lookup. Scope them to least privilege, make them expiring and revocable, and compare in constant time. Never accept keys in query strings (they get logged).

**Exploits and what to look for.**
- **Key in the query string** (`?api_key=`): logged by every proxy, CDN and analytics tool on the path, kept in browser history, sent in `Referer`.
- **Stored unhashed:** a database leak, a backup or a support tool then hands out every customer's working key. A dashboard that can show a key again is storing it in a readable form.
- **Compared with `==`** against a stored plaintext value: a timing side channel, and a sign that the key is not hashed. Looking up the SHA-256 of the presented key avoids both.
- **No scope:** one key does everything the account can, so a key made for a read-only integration can delete data. **No expiry and no rotation path:** only one key can be active, so replacing it means downtime and nobody does it.
- **Leaked:** in request logs (headers or URLs dumped), error messages, analytics events, front-end bundles (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_` variables are shipped to the browser), mobile binaries, example files and public repos.
- **Key outlives the person:** created by a user who was later removed or demoted, still valid with the old rights. Key auth that skips checks the session path has (disabled account, tenant suspension, IP restrictions).
- **Key as identity for the wrong thing:** a key that identifies an application is accepted as proof of which *user* is calling, with the user ID taken from the request.
Fix: playbook §52, recipe 9.

## 9a. Service-to-service trust and mTLS

**Exploits.** "It is on the internal network" used as authentication: anything that gets a foothold there (a compromised pod, an SSRF, a VPN user) can call every internal API. One static secret shared by all services. mTLS that does not do what the team thinks:
- the server asks for a client certificate but does not require one (`tls.VerifyClientCertIfGiven`, `tls.RequestClientCert`, nginx `ssl_verify_client optional`, Java `clientAuth=want`);
- the chain is verified but not the identity: any certificate from the internal CA may call any API. The server must check *which* service the certificate names (SAN / SPIFFE ID) against an allowlist per endpoint;
- TLS ends at a proxy or sidecar and the application trusts `X-Forwarded-Client-Cert`, `X-SSL-Client-DN` or similar from whoever sends it;
- the calling side turns verification off (`InsecureSkipVerify`, `verify=False`), so it will talk to an impostor.
Service tokens (OAuth client credentials) accepted without an audience check, so a token for service A works on service B. Long-lived service tokens in config. **Lost user context (confused deputy):** service B receives a call from trusted service A and performs it with its own full rights, with no idea which end user asked; object-level checks vanish in between. Pass the verified end-user identity along (the user's token, or a token exchange per RFC 8693) and check it again in B.

**Fix.** One credential per calling service, short-lived where the platform allows (workload identity, mesh-issued certificates, client-credentials tokens with `aud`). Require and verify the client certificate, then authorize by its identity. Accept forwarded-certificate headers only from the proxy, over a channel nobody else can use. Gateway-level detail: access-control-and-apis.md §14.

## 9b. Signed requests (HMAC)

Partner and server-to-server APIs often sign each request with a shared secret instead of sending the secret. The usual mistakes (signature covers only the body, ambiguous concatenation, canonical form different from what the app parses, no timestamp or nonce so requests can be replayed, `==` comparison) and the fix are in access-control-and-apis.md §17 and playbook §62.

## 9c. Session vs token confusion

An API that accepts both a session cookie and a bearer token has two front doors, and they rarely have the same locks.
- **CSRF skipped for "API" routes** because "the API uses tokens", while the session cookie still authenticates there. Any route a cookie can authenticate needs CSRF protection (web-frontend-and-middleware.md §3). A JWT kept in a cookie is cookie authentication.
- **Different checks per path:** MFA, "account disabled", tenant suspension or fresh role lookup enforced for sessions but not for tokens or API keys (or the reverse).
- **Wrong token type accepted:** an ID token, a refresh token, or an email-verification or password-reset JWT signed with the same key is accepted as an access token (§6: check `typ`, `aud`, and use a separate key or audience per purpose).
- **Logout and password change** end the session but not the tokens and API keys issued from it.
**Fix.** One authentication function that returns one principal object and records how the caller authenticated. Each route group declares which credential types it accepts. CSRF checks run whenever the principal came from a cookie. Revocation covers every credential type.

## 10. SAML single sign-on (CWE-347, CWE-294, CWE-287)

**How it works.** The company login (identity provider, IdP) sends the browser back to your app with a signed XML document, the *assertion*: "this is anna@corp.example". Your app (service provider, SP) must prove that the document is genuine, fresh and meant for you.

**Exploits.**
- **Signature not required:** the code checks a signature when there is one and accepts a document without any.
- **Signature wrapping:** the signed element is moved aside and a forged assertion is read instead (access-control-and-apis.md §18).
- **Wrong recipient:** a genuine assertion for another app of the same company is accepted because `Audience`, `Recipient` and `Destination` are not compared.
- **Replay and unasked logins:** the same document works twice, or a login that nobody started is accepted (`InResponseTo` not compared with a stored request), which logs a victim into the attacker's account.
- **Parser tricks:** a comment inside the name (`admin@corp.example<!-- -->.evil.example`) is read differently by two parsers; DTDs lead to XXE.
- **Failed preparation counts as success:** the step that brings the XML into its standard form (canonicalisation) fails and returns nothing; the check then compares the digest of an empty text, which the attacker can supply. Any XML the IdP ever signed (metadata, an error answer) can serve as the source of the signature.
- **Wrong company:** with several customers, customer A's IdP confirms an address that belongs to customer B.
- **`RelayState`** used as a redirect target without a check (open redirect).

**Indicators.** The SAML line in "Grep first". Read the library settings: are signed assertions required, is the audience set, is the request ID compared? Any option that skips a check (`strict: false`, `audience: false`, `skip_conditions`, `skip_audience`, `validateInResponseTo` set to never; names differ per library and version, verify) is a candidate. Hand-written XML checks are a finding by themselves. Compare library versions with the advisories: ruby-saml 1.18.0 or later (CVE-2025-25291, CVE-2025-66567, CVE-2025-66568), xmlseclibs 3.1.4 or later (CVE-2025-66578). In code that calls such a library: is an error or an empty result of the canonicalisation treated as "refused", and do signature check and data reading use the **same** parsed document?

**Fix.** A maintained SAML library in strict mode: signed assertion **required**, the algorithm and the IdP certificate from your configuration and never from the message; `Issuer`, `Audience`, `Recipient`, `Destination`, `NotBefore` and `NotOnOrAfter` checked with a few minutes of tolerance; `InResponseTo` equal to a request stored in this browser's session and used once; assertion ID remembered until it expires. Each customer has its own IdP configuration, and an IdP may only name accounts of its own customer. `RelayState` goes through the redirect check. New session ID after login (§8). **Test:** start from a genuine response made by a test IdP: without a signature, with a changed name, for another audience, expired, sent twice, and from customer A's IdP for customer B's user → no session each time. Playbook: fix-playbooks-code.md §77.

## 11. Session content: puzzling, parallel sessions, "remember me" (CWE-841, CWE-1463, CWE-1464, CWE-522)

**Session puzzling (variable overloading).** Two flows use the same session field with different meanings. Example: "forgot password" stores `session.user = <typed address>` to remember who asked; the account page treats `session.user` as "logged in". The tester starts a reset for the victim and then simply opens the account page. The same happens with `session.verified`, `session.step` or `session.role`. **How to check:** use the session line in "Grep first", make a table *field → who writes it, in which flow → who trusts it*, and look for a field that is written before login and believed after it. **Fix:** one login function is the only writer of the login fields; each flow keeps its state under its own name (`session.reset = {...}`), with an expiry, and deletes it at the end; new session at login. **Test:** start reset, sign-up or MFA for B without finishing it, then call a protected address → 401.

**Parallel sessions.** Decide and write down how many sessions an account may have. Not limiting them is acceptable for most apps if the user can see active sessions and end them, gets a message about a new device, and a password change ends the others. Admin and payment apps may need a limit. The limit is counted on the server at login. **Test:** log in with two browsers; "log out other devices" in one → the next request of the other gets 401.

**"Remember me".** The cookie must hold neither password nor user ID, nor a value that can be computed from them. Use a random token (128 bits or more) stored as a hash, bound to the account, with its own expiry, replaced on every use, and revoked on logout and password change. It creates a normal session but does not count as a fresh login: sensitive actions ask for the password again, and MFA still applies (§3). **Test:** the old token after one use, after logout and after a password change → refused.

## 12. Accounts over their lifetime: create, invite, verify, remove (CWE-286, CWE-269, CWE-284)

Ask for each role: **whom can it create, invite, change and remove, and with which role?**
- **Creating upwards.** A team admin invites someone with `role: owner`, or into another company (the role or tenant comes from the request). The server must allow only roles up to the caller's own, in the caller's own tenant.
- **Invitations** that work twice, never expire, are not bound to the invited address, or stay valid after the inviter has left.
- **Access by mail domain.** "Everyone with `@corp.example` may join" is safe only after the address is **verified**, and only if your app and your mail server read the address in the same way. Testers try quoted names, several `@`, comments, encoded words and accented domain names (`"a@corp.example"@evil.example`). Accept a plain format (one `@`, no quotes, brackets, spaces or control characters), take the domain from the parsed and converted value, and compare the whole domain.
- **Verification of a new address** tied to address **and** account: changing the address again after the mail was sent must not verify the second one.
- **Removal.** A removed or suspended person keeps working sessions, refresh tokens, API keys, webhooks, share links and scheduled jobs. Ending an account ends all of them. A connected integration that was switched off stops accepting events.
- **Name reuse.** A freed user name or address is given to a new person who inherits old invitations, shares or links. Refer to accounts by an ID that is never reused.

**Indicators.** The account line in "Grep first"; the list of places that check "is this account active": login only, or every request? **Test:** per role, invite with a higher role → 403; use an invitation with another address → refused; suspend a user, then use their old session, refresh token and API key → 401. Playbooks: fix-playbooks-code.md §14, §15, §17. Recipes 3 and 10.

## 13. Passkeys and "log in again" requests: server checks (CWE-287, CWE-294, CWE-306)

**Passkeys (WebAuthn).** In addition to §3, check in the code that calls the library: the challenge is made on the server, stored in the session and deleted after one use; the expected origin and RP ID are fixed settings, not taken from the request; for a login without a password, user verification is **required** on the server, not only asked for in the browser; the account is found by the credential ID and compared with the account that is logging in; adding or removing a passkey needs a recent login and sends a message. A weaker way around it (SMS, mailed link) sets the real strength of the login.

**Asking the identity provider for MFA or a fresh login (OIDC).** Sending `acr_values` or `max_age=0` is only a wish: the browser carries the request, and the user can remove the parameter. After the callback the server must check the `acr` or `amr` value and `auth_time` **in the ID token**, and refuse when they are missing.

**Indicators.** The passkey line in "Grep first": `expectedOrigin` built from a header, `requireUserVerification: false`, `acr_values` or `max_age` in the request without `acr` or `auth_time` in the callback. **Test:** the same signed answer twice; an answer for another origin; B's credential for A's login; an ID token without the requested `acr` or with an old `auth_time` → refused. Playbooks: fix-playbooks-code.md §17, §51.

## 14. Company logins: domains and directory sync (SCIM) (CWE-290, CWE-862, CWE-639, CWE-266)

**A customer claims a domain that is not theirs.** An admin of customer A enters `corp-b.example` as their login domain and connects an identity provider they control. That provider then confirms `ceo@corp-b.example`, and the app opens the existing account. Also look for: the domain is edited **after** it was verified and the "verified" mark stays; verify and edit at the same moment; two customers with the same domain; public mail domains (`gmail.com`); "everyone with this domain joins automatically".

**Fix.** Proof by a DNS TXT record with a random value, stored together with the **exact** domain text; one owner per domain (unique index); any change resets the proof, and check and update happen in one statement; public mail domains blocked; proof repeated from time to time. An identity provider may name only addresses in the proven domains of its own customer. An existing account is linked only after such proof or after a login to that account (§5b). **Test:** claim without the TXT record, change the domain after verification, claim a domain another customer has → refused; A's provider names a user of B → no session.

**Directory sync (SCIM).** The customer's directory creates, changes and removes users through your `/scim` API with a long-lived token. What goes wrong:
- `externalId` or `userName` from the request is used as your **own** user ID or matched against existing accounts: the value `1`, or a foreign address, takes over that account.
- The customer comes from the path (`/scim/{tenant}/Users`) and not from the token: A's token edits B's users.
- A group name from the directory gives admin or owner rights.
- `active: false` or `DELETE` only sets a mark: sessions, refresh tokens, API keys and share links keep working (§12). `PATCH` with `op`/`path` goes around the field list (access-control-and-apis.md §4).

**Fix.** One token per connection, stored hashed, replaceable, and it alone decides the customer. Keep `(connection, externalId)` in a table of its own. Never take over an existing user by address unless the domain is proven. Privileged roles only through a mapping that an owner of the customer confirmed. Removal ends every credential in the same step. **Test:** A's token on B's path → 403 or 404; `externalId` equal to an existing user's ID → a new, separate user; `active: false` → the old session and API key answer 401. **Indicators.** The two §14 lines in "Grep first".

---

## Checklist

- [ ] Passwords hashed with argon2id (≥19 MiB, t=2, p=1) / scrypt / bcrypt ≥10 / PBKDF2 ≥600k; rehash-on-login migration; constant-time compares
- [ ] NIST 800-63B-4 policy: min 15 (8 within MFA), max ≥64, no composition or rotation rules, breached-password check, paste allowed, ≤100 failed attempts
- [ ] MFA cannot be skipped by calling post-MFA APIs or by any alternate login path (SSO, magic link, reset, legacy/mobile API, remember-me); fallback/recovery factors no weaker than the primary; OTP attempt-limited and single-use; MFA changes need reauthentication; passkeys verified with a maintained library
- [ ] Login, reset and signup responses and timing identical for existing and non-existing accounts; rate limits on account + IP
- [ ] Reset links built from config (not Host); CSPRNG tokens stored hashed, single-use, ≤60 min; sessions revoked after reset; email change reauthenticated, new address verified first, old address notified
- [ ] Magic links/email codes: single-use, short-lived, hashed, consumed by POST not GET, attempt-limited, MFA still enforced
- [ ] Account linking keyed on `(iss, sub)`; auto-link only on trusted `email_verified`; pre-account-takeover (unverified local account + later SSO) not possible
- [ ] JWT: algorithm allowlist, no `none`, keys not chosen by token headers, `exp`/`iss`/`aud`/`typ` validated, `kid` looked up not interpolated, strong secrets, revocation path, short lifetime
- [ ] No tokens or session IDs in localStorage/sessionStorage or URLs; BFF or HttpOnly cookies
- [ ] OAuth: code + PKCE S256, exact redirect_uri, no implicit/ROPC, `state` and `nonce` validated, `iss` checked (mix-up), refresh tokens rotated or sender-constrained, audience-restricted access tokens, account linking on `(iss, sub)`
- [ ] Session ID rotated on login, privilege change, MFA and password change; all other sessions and refresh tokens revoked on password change/reset; server-side logout; idle + absolute timeouts
- [ ] Cookies: `__Host-` prefix, Secure, HttpOnly, SameSite=Strict/Lax, Path=/, no Domain; flags on by default, never switched on only by an environment/debug value
- [ ] OAuth scopes: issued as requested ∩ client-allowed ∩ user-approved, never widened on refresh, checked per endpoint by exact match; refresh-token reuse revokes the family; device flow off unless needed, approval page names the client; no client secret in SPA or mobile code
- [ ] API keys: header only, stored hashed, scoped, expiring, rotatable with overlap, revoked with their owner, absent from logs and client bundles
- [ ] Service-to-service: per-service credentials, client certificate required and its identity authorized, forwarded-cert headers trusted only from the proxy, audience checked, end-user identity carried through
- [ ] Mixed cookie and token auth: CSRF on every cookie-authenticated route, same account checks on both paths, token types not interchangeable, revocation covers sessions, tokens and keys
- [ ] Auth failures, lockouts, MFA changes and password resets logged (without secrets) and alerted on
- [ ] SAML: signed assertion required, audience, recipient, time and `InResponseTo` checked, each response usable once, each customer's identity provider limited to its own accounts
- [ ] No session field is written before login and trusted after it; users can see and end their sessions; "remember me" uses a random, hashed, rotating token
- [ ] Nobody creates or invites above their own role or outside their tenant; suspending an account ends sessions, tokens, keys and integrations; access by mail domain only after verification with a strict address format
- [ ] Passkey origin, RP ID, challenge and user verification checked on the server; requested `acr`/`max_age` confirmed in the ID token
- [ ] Push approval needs a number and has a prompt limit; weaker fallbacks are decided by the server per account and announced
- [ ] Encrypted tokens hold a verified signed token; algorithms, `p2c` and unpacked size limited; DPoP checks every field
- [ ] The person who finishes an OAuth flow is the one who started it; connector, issuer and tenant compared with the stored start; only known tenants accepted; keys cached per issuer and `kid`
- [ ] SSO domains proven by DNS, one owner each, proof reset on change; SCIM token bound to one customer, `externalId` kept apart from own IDs, removal ends sessions and keys
