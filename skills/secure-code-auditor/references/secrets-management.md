# Secrets Management

**Load when:** scanning any repository (always run a secrets pass), or when you see `.env*`, `config/*.yml|json`, `settings.py`, `appsettings*.json`, `application*.properties`, Dockerfiles, CI files, Terraform state/vars, notebooks, mobile app config, frontend build config, or the user mentions keys, tokens, credentials, leaks, rotation, or vaults.

## Grep first (fallback when gitleaks/trufflehog are absent; hidden files matter, so `--hidden`)
Note: `rg` prints the matching line, so values land in your context: read them, but report only type, location and a masked fingerprint (§0).
```bash
rg -n --hidden -g '!.git' -e '\b(AKIA|ASIA)[A-Z0-9]{16}\b' -e '\bgh[pousr]_[A-Za-z0-9]{36}\b' -e 'github_pat_[A-Za-z0-9_]{82}' -e '\b(sk|rk)_live_[0-9A-Za-z]{24,}' -e '\bnpm_[A-Za-z0-9]{36}\b' -e 'xox[baprs]-[0-9A-Za-z-]{10,}' -e 'AIza[0-9A-Za-z_-]{35}' -e '-----BEGIN [A-Z ]*PRIVATE KEY-----' .
rg -n --hidden -g '!.git' -i '(postgres(ql)?|mysql|mongodb(\+srv)?|redis|amqps?|mssql)://[^:\s/]+:[^@\s]+@' .   # creds in URLs
rg -n --hidden -g '!.git' -i "(api[_-]?key|secret|token|passw(or)?d)\w*\s*[:=]\s*['\"][^'\"\s]{12,}['\"]" . | rg -v '[:=]\s*["\x27][A-Z][A-Z0-9]*(_[A-Z0-9]+)+["\x27]\s*[,;)}\]]*\s*$'   # generic assignments; the filter drops values that are the NAME of a variable (`secret: "DEPLOY_TOKEN"`), which is not a secret
rg -n --hidden -g '!.git' -i '(key|token|secret|passw(or)?d)\w*\s*:\s*[\w.\[\]| ]+=\s*["\x27][^"\x27\s$]{8,}["\x27]' .   # typed defaults: `api_key: str = "..."`, dataclass and pydantic fields, TypeScript `secret: string = "..."`
rg -n --hidden -g '!.git' -g '*.json' -g '*.json5' -g '*.toml' -i '"?\w*(key|token|secret|passw(or)?d|credential)\w*"?\s*[:=]\s*"[^"$\s]{12,}"' .   # JSON/TOML config keys (`"billing_gateway_key": "..."`); lockfile integrity hashes are noise
rg -n -i "(secret|key|token|password)\w*\s*=\s*(process\.env|os\.environ\.get|os\.getenv)[^\n]*(\|\||,|\?\?)\s*['\"][^'\"]+['\"]" .   # env-with-fallback (§2)
rg -n --hidden -g '!.git' '(NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|EXPO_PUBLIC)_\w*(SECRET|PRIVATE|SERVICE_ROLE|_KEY|TOKEN|PASSWORD)' .   # shipped to browsers
rg -n -i -g '*Dockerfile*' '^(ARG|ENV) .*(KEY|TOKEN|SECRET|PASS)' .
rg -n -i -g '*Dockerfile*' '^\s+\w*(KEY|TOKEN|SECRET|PASS)\w*=\S' .   # NAME=value on a continuation line of a multi-line ENV/ARG (the line above ends in a backslash)
rg -n -i '\.get\(\s*["\x27]\w*(SECRET|KEY|TOKEN|PASSWORD|PASSWD)\w*["\x27]\s*,\s*["\x27][^"\x27]+' .   # env-with-fallback through an alias (env = os.environ; env.get("X_SECRET", "literal")) (§2)
rg -n --hidden -g '!.git' '_authToken=|ClearTextPassword|^kind: *Secret' .
rg -n --hidden -g '.github/workflows/*' -g '.gitlab-ci.yml' 'set -x|printenv|ACTIONS_STEP_DEBUG|echo .*secrets\.' .
rg -n -i '\b(console|logger|log)\.(log|info|debug|warn|error)\(.*(password|secret|token|authorization)' .   # secrets into logs
{ git ls-files 2>/dev/null || rg --files --hidden -g '!.git' .; } | rg '(^|/)\.env($|\.)|\.tfstate|\.tfvars$|\.pem$|\.p12$|\.pfx$|id_rsa|\.jks$' | rg -v '\.example$'   # tracked secret files
for d in dist build .next out; do [ -d "$d" ] && rg -uu -n -g '*.js' -g '*.map' 'sk_live_|AKIA[A-Z0-9]{16}|SERVICE_ROLE|PRIVATE KEY' "$d"; done   # built bundles (git-ignored)
rg -n --hidden -g '!.git' -g '*.y*ml' -g '*.env' -g '*.properties' -g '*.ini' -g '*.conf' -i '^\s*-?\s*\w*(passw(or)?d|secret|token|api_?key|private_?key|service_?key|bind_?pw)\w*\s*[:=]\s*[^\s$"\x27{<#][^\s#]{7,}' .   # unquoted values (compose, Helm values, .properties)
rg -n -i '\$\{\w*(PASS|SECRET|TOKEN|KEY)\w*:[^}]+\}|getenv\(\s*["\x27]\w*(PASS|SECRET|TOKEN|KEY|PW)\w*["\x27]\s*\)\s*\?:\s*["\x27]|ENV\.fetch\([^)]*,\s*["\x27]|os\.Getenv\([^)]*\)\s*(\|\||==\s*""\s*\{)' .   # Spring ${X:literal}, PHP ?:, Ruby fetch default, Go empty-env fallback
rg -n -i '(key|iv|salt)\w*\s*=\s*["\x27][^"\x27]{16,}["\x27]|SecretKeySpec\(\s*["\x27]|\.getBytes\([^)]*\)\s*,\s*"AES' .   # hard-coded crypto keys/IVs
```

Labels: CWE-798 (hard-coded credentials), CWE-321 (hard-coded crypto key), CWE-312/CWE-532 (cleartext storage / secrets in logs), CWE-200; OWASP Top 10:2025 **A07 Authentication Failures** for hard-coded credentials (as in standards-map.md; add A04 Cryptographic Failures for hard-coded crypto keys, A02 Security Misconfiguration for secrets in config/IaC); ASVS `v5.0.0` V13 Configuration (secrets); CICD-SEC-6.

## 0. Hard rule for audit output: redact

**Never print a discovered secret value** in the report, chat, commit messages, PR comments, test fixtures, or logs. Report: file path, line, commit SHA (if historical), secret *type*, a fingerprint, and verification status.

```
Finding: AWS access key in config/prod.yml:14 (commit a1b2c3d, 2024-03-02)
Value: AKIA…Z (20 characters)   (masked by the SKILL.md rule: at most 4 leading + 4 trailing characters, never more than a quarter of the value in total, a vendor prefix counts towards the leading 4, under 16 characters type and length only; or a sha256 prefix)
Status: unverified (default) | verified-live (only if the user authorized live verification) | revoked
```
- Do not paste secrets into external services (online decoders, JWT.io, paste sites) to "check" them.
- Do not use a found credential to explore what it can access. **Live verification is off by default**: TruffleHog's verification (and similar "check if valid" features) sends the credential to the provider's API, which is itself a use of the credential and a disclosure to a third party. Run scanners with `--no-verification`; use verified mode only when the user explicitly authorizes it for this repo, otherwise leave validity checks to the owner.
- Redact TruffleHog/Gitleaks output before quoting it (`gitleaks ... --redact`).
- Tests and `fix.check` commands must not contain the secret or a recognisable part of it. To prove a committed value is gone or refused, compare SHA-256 hashes (`hashlib.sha256(value).hexdigest() in KNOWN_LEAKED_HASHES`) or match the vendor's format (`sk_live_[0-9A-Za-z]{24,}`).

## 1. Detection tooling

Raw scanner output goes to `.security-tool-output/` (git-ignored) or a scratch dir outside the repo, never the repo root or `security-audit/` (that folder is committed and may be published). In CI, read the files the workflow already left there instead of re-running scanners (tooling.md).
```bash
mkdir -p .security-tool-output
# Gitleaks v8.19+ (`git`/`dir` subcommands; `detect`/`protect` are the deprecated pre-8.19 forms)
gitleaks git --redact --report-format sarif --report-path .security-tool-output/gitleaks.sarif .   # full history
gitleaks dir --redact --report-format json --report-path .security-tool-output/gitleaks-dir.json path/   # working tree
gitleaks git --pre-commit --staged --redact      # pre-commit hook use (flags: verify for your version)

# TruffleHog v3: default to NO live verification (it sends found credentials to provider APIs)
trufflehog git file://. --no-verification --json > .security-tool-output/trufflehog.json
trufflehog git file://. --since-commit main --branch HEAD --no-verification --fail   # CI diff mode; exit 183 on results
trufflehog filesystem ./dist ./build --no-verification --json                      # built bundles
trufflehog docker --image ghcr.io/org/app:tag --no-verification                     # image layers
# Only if the user explicitly authorizes live verification: replace --no-verification with --results=verified,unknown

# Others
trivy fs --scanners secret --format json -o .security-tool-output/trivy-secret.json .
trivy image --scanners secret ghcr.io/org/app@sha256:<digest>
detect-secrets scan > .secrets.baseline     # the baseline is meant to be committed; it stores hashes, not values
```
Config: `.gitleaks.toml` with `[extend] useDefault = true` plus a narrow `[allowlist]` (paths for test fixtures, specific regexes). Inline `gitleaks:allow` only for known-fake values. Review every allow-list entry as part of the audit: a broad `paths = ['''.*''']` disables scanning.

CI pinning caveat: TruffleHog and Gitleaks README examples use `@main`/`@vN`. Pin the actions to full SHAs (see supply-chain-and-cicd.md) and use `fetch-depth: 0` so history is scanned.

History caveat: `gitleaks git` reads only commits your clone can reach. Commits removed by a force-push can still be opened on GitHub by their hash, in forks and in pull requests. Ask whether history was ever rewritten; for public repos Truffle Security's `force-push-scanner` lists such commits from public push-event data. Its `--scan` option verifies secrets live, so leave that off and scan the listed commits with `--no-verification`.

## 2. Regex families (detection anchors only; confirm exact lengths against current gitleaks default rules: verify)

In this table and in §3, `\|` is a markdown escape: write a plain `|` in the real regex or `grep -E` command.

| Family | Pattern (anchor) | Notes |
|---|---|---|
| AWS access key ID | `\b(AKIA\|ASIA\|ABIA\|ACCA)[A-Z0-9]{16}\b` | `ASIA` = temporary (STS) key; look for paired secret key nearby |
| AWS secret key | `(?i)aws.{0,20}(secret\|sk).{0,20}['"][A-Za-z0-9/+=]{40}['"]` | context-dependent; high false positives without the keyword |
| GCP API key | `\bAIza[0-9A-Za-z_-]{35}\b` | also Firebase keys; restriction status matters |
| GCP service account | `"type":\s*"service_account"` + `"private_key":\s*"-----BEGIN` | whole JSON key file |
| Azure storage conn string | `DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{80,}` | also `SharedAccessSignature=`, `sig=` in SAS URLs |
| Azure AD client secret | `(?i)(client_?secret\|AZURE_CLIENT_SECRET).{0,5}[:=]\s*['"]?[A-Za-z0-9_~.\-]{34,40}` | verify format: newer secrets contain `Q~` |
| GitHub tokens | `\bgh[pousr]_[A-Za-z0-9]{36}\b`, `\bgithub_pat_[A-Za-z0-9_]{82}\b` | `ghs_` = Actions/app installation token (short-lived) |
| GitLab PAT | `\bglpat-[A-Za-z0-9_-]{20,}\b` | verify length |
| Slack | `\bxox[baprs]-[0-9A-Za-z-]{10,}\b`, `https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+` | webhooks allow posting as the app |
| Stripe | `\b(sk\|rk)_live_[0-9A-Za-z]{24,}\b` | `pk_live_` is publishable (fine in frontend); `sk_test_` low severity |
| npm / PyPI | `\bnpm_[A-Za-z0-9]{36}\b`, `\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}` | publish tokens: supply-chain critical |
| Private keys | `-----BEGIN ((RSA\|EC\|DSA\|OPENSSH\|PGP\|ENCRYPTED) )?PRIVATE KEY( BLOCK)?-----` | also `.pem`, `.key`, `.p12`, `.pfx`, `id_rsa`, `*.jks` files |
| JWT | `\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b` | decode header/payload *locally* to see `exp`/scope; long-lived = finding |
| DB / broker URLs | `(?i)\b(postgres(ql)?\|mysql\|mongodb(\+srv)?\|redis\|amqps?\|mssql)://[^:\s/]+:[^@\s]+@` | password in userinfo |
| Env with hard-coded fallback | `(?i)(secret\|key\|token\|password)\w*\s*=\s*(process\.env\|os\.environ\.get\|os\.getenv)[^\n]*(\|\|\|,\|\?\?)\s*['"][^'"]+['"]` | **Exception:** a placeholder used as a runtime fallback in production code (`env \|\| 'changeme'`) is a fail-open finding (CWE-1188/CWE-798), not a fixture: if the variable is missing, prod runs on a public value |
| Generic | `(?i)(api[_-]?key\|secret\|token\|passw(or)?d\|auth)[_-]?\w*\s*[:=]\s*['"][^'"\s]{12,}['"]` | entropy filter; exclude `${VAR}`, `<placeholder>`, `changeme` |

## 3. Where secrets hide (grep each)

| Location | Attacker exploitation | Grep / check |
|---|---|---|
| Git history | Deleting the file in a later commit leaves it in every clone/fork; attackers mine public history at scale within minutes of a push | `gitleaks git`; `git log -p -S 'AKIA'`; `git log --all --diff-filter=D --name-only` |
| `.env`, `config/*.local.*` | Committed by accident or `.gitignore` added too late | `git ls-files \| grep -E '(^\|/)\.env($\|\.)'` (excluding `.env.example`) |
| Dockerfiles / image layers | `ARG`/`ENV` persist in image history; `COPY . .` copies `.env`, `.git`, `.npmrc`; deleting in a later `RUN` leaves it in a lower layer | `grep -nE '^(ARG\|ENV) .*(KEY\|TOKEN\|SECRET\|PASS)'`; check `.dockerignore`; `docker history --no-trunc`; `trufflehog docker` |
| CI config and logs | Secrets echoed (`set -x`, `env`, `printenv`, debug flags); structured JSON secrets not masked; `secrets: inherit` and `toJSON(secrets)` hand out all of them (supply-chain-and-cicd.md §7.11); tj-actions dumped secrets to public logs | `grep -nE 'set -x\|printenv\|env \|ACTIONS_STEP_DEBUG\|echo .*secrets\.'` in workflows; secrets hard-coded in `env:` blocks |
| Frontend env vars and bundles | `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `NUXT_PUBLIC_*`, `EXPO_PUBLIC_*`, `PUBLIC_*` (SvelteKit/Astro) are **inlined into the JS bundle** and public by design. Also: server-only modules imported into client components, webpack `DefinePlugin`/`process.env` spread into the bundle, published source maps. Attacker: open DevTools → Sources, or `curl` the chunk and grep | `grep -rnE '(NEXT_PUBLIC\|VITE\|REACT_APP\|NUXT_PUBLIC\|EXPO_PUBLIC)_[A-Z_]*(SECRET\|PRIVATE\|SERVICE_ROLE\|_KEY\|TOKEN\|PASSWORD)'`; scan `dist/`, `.next/static`, `build/`, `*.map` |
| Mobile apps | APK/IPA are trivially unpacked (`apktool`, `jadx`, `strings`); obfuscation, NDK `.so` storage or "encrypted" strings only slow this down, and runtime hooking (Frida) reads keys from memory | check `android/app/src/main/res/values/*.xml`, `BuildConfig`, `ios/**/Info.plist`, `*.xcconfig`, `gradle.properties`, `google-services.json`, RN/Flutter bundles. **Any** secret shipped in an app is public: move privileged calls to a backend, issue per-user short-lived tokens, and use App Attest / Play Integrity only as abuse friction |
| IaC | Terraform `default =` on secret variables; `terraform.tfstate` committed (stores secrets in cleartext); `*.tfvars` | `git ls-files \| grep -E 'tfstate\|\.tfvars$'`; Lambda env (CKV_AWS_45) |
| Kubernetes / Helm | `kind: Secret` with base64 `data:` committed (base64 is not encryption); `values.yaml` passwords | `grep -rn 'kind: Secret'`; prefer Sealed Secrets/SOPS/External Secrets |
| Notebooks, tests, fixtures, docs | Real keys pasted "temporarily"; cell outputs | scan `*.ipynb` including outputs, `.ipynb_checkpoints/` and IPython `history.sqlite`; `tests/fixtures/`. Fix: rotate anything printed, clear outputs (`jupyter nbconvert --clear-output`, or an `nbstripout` hook), ignore the checkpoint folder |
| Package publish config | `.npmrc` with `_authToken=`, `.pypirc`, `~/.m2/settings.xml`, `nuget.config` with `ClearTextPassword` | `grep -rn '_authToken\|password =\|ClearTextPassword'` |
| Logs, errors, telemetry | App logs request headers, connection strings or full env on crash; tokens in URLs end up in access logs, proxies and Referer; error trackers/APM (Sentry, Datadog) capture request bodies and env; CI logs. Attacker with log or dashboard access (often far wider than prod access) harvests them | `logger.*(headers\|authorization\|password\|token)`; handlers dumping `process.env`/`os.environ`; tracker `sendDefaultPii`/`send_default_pii`, `beforeSend` without scrubbing; secrets in query strings. Logging rules: web-frontend-and-middleware.md §16 |

Severity cues: a live-looking production credential (real format, not a documented example or test key; treat as live unless the owner confirms it is revoked) + broad scope (cloud admin, publish token, payment secret key) = Critical. Test-mode keys, revoked keys, or `pk_` publishable keys = Low/Info, but still report test keys in public repos.

## 4. Vulnerable vs fixed patterns

```python
# VULNERABLE
STRIPE_KEY = "sk_live_..."                     # hard-coded
db = connect("postgresql://app:Pa55@db.internal/prod")
# FIXED: runtime injection; fail closed if missing
STRIPE_KEY = os.environ["STRIPE_KEY"]          # injected by secret manager / platform
db = connect(os.environ["DATABASE_URL"])
```
```js
// VULNERABLE (Next.js): service-role key shipped to every browser
const supabase = createClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY)
// FIXED: only anon/publishable key client-side; privileged calls in server route
// app/api/admin/route.ts (server only)
const admin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY) // no NEXT_PUBLIC_ prefix
```
```dockerfile
# VULNERABLE
ARG NPM_TOKEN
RUN echo "//registry.npmjs.org/:_authToken=${NPM_TOKEN}" > .npmrc && npm ci && rm .npmrc
# FIXED: BuildKit secret mount, never written to a layer
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci --omit=dev
# docker build --secret id=npmrc,src=$HOME/.npmrc .
```
```yaml
# VULNERABLE (GitHub Actions)
- run: |
    set -x
    curl -H "Authorization: Bearer ${{ secrets.API_TOKEN }}" https://api.example.com/deploy
# FIXED: pass via env, no tracing, environment-scoped secret, one secret per value
- env: { API_TOKEN: "${{ secrets.API_TOKEN }}" }
  run: |
    curl -fsS -H "Authorization: Bearer $API_TOKEN" https://api.example.com/deploy
```

## 5. Leak response runbook (order matters)

1. **Revoke / rotate first.** Rewriting history does not un-leak: forks, clones, CI caches, PR refs, search indexes, and mirrors keep copies; public pushes are scraped within minutes. Issue a new credential, deploy it, then revoke the old one (or revoke immediately if actively abused).
2. **Check provider access logs** for use of the leaked credential between first-commit time and revocation: AWS CloudTrail (filter by access key ID), GCP Cloud Audit Logs, Azure Activity/Sign-in logs, GitHub audit log / token usage, Stripe dashboard logs, DB connection logs. Escalate to incident response if used.
3. **Scrub history** (coordinate with the team; it rewrites SHAs):
```bash
git clone --mirror git@host:org/repo.git && cd repo.git
printf 'literal:<OLD_SECRET>==>REDACTED\n' > ../replacements.txt   # file kept outside repo, deleted after
git filter-repo --replace-text ../replacements.txt                # or: --invert-paths --path config/prod.env
git push --force --mirror
```
   BFG (`bfg --replace-text`) is an alternative. Then ask the host to purge cached views and PR refs (GitHub Support), and have collaborators re-clone. Invalidate CI caches and delete logs that printed the secret.
4. **Prevent recurrence:** push protection (GitHub secret scanning push protection / GitLab secret push protection), pre-commit hook, CI scan gate, `.gitignore`, move secret to a manager.
5. **Record evidence:** rotation timestamp, log review outcome, scrub commit, ticket ID (SOC 2 / PCI 3.6, 8.6.2 evidence).

## 6. Secure storage and delivery

| Option | Use for | Audit points |
|---|---|---|
| HashiCorp Vault / OpenBao | dynamic DB creds, PKI, transit encryption | short TTLs; auth via k8s/OIDC/cloud IAM, not static tokens; policies least-privilege |
| AWS Secrets Manager / SSM Parameter Store (SecureString) | app secrets on AWS | rotation enabled; KMS CMK; resource policy; IAM scoped to specific ARNs, not `secretsmanager:*` on `*` |
| GCP Secret Manager | GCP workloads | per-secret IAM (`secretAccessor`), not project-wide; no SA key files |
| Azure Key Vault | Azure workloads | RBAC mode, purge protection + soft delete, private endpoint, managed identity access |
| KMS (envelope encryption) | encrypt data keys, not store app secrets | key rotation; separate key admin vs key user |
| Workload identity (IRSA/EKS Pod Identity, GKE Workload Identity, Azure Workload Identity, GitHub/GitLab OIDC) | eliminating long-lived keys entirely | trust conditions pin namespace/SA or repo+environment; no wildcard subjects |
| Kubernetes | External Secrets Operator, Secrets Store CSI, Sealed Secrets, SOPS | etcd encryption at rest; mount as files not env; RBAC on `secrets` |

Prefer: no secret (workload identity) > short-lived dynamic secret > managed secret with rotation > static secret in env.

## 7. Prevention in the repo

```gitignore
.env
.env.*
!.env.example
*.pem
*.key
*.p12
*.tfstate
*.tfstate.*
*.tfvars
!example.tfvars
.npmrc
.ipynb_checkpoints/
```
```yaml
# .pre-commit-config.yaml (pin rev to a tag+SHA you have verified)
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.x.y   # verify current release
    hooks: [ { id: gitleaks } ]
  - repo: https://github.com/trufflesecurity/trufflehog
    rev: v3.x.y   # verify current release
    hooks: [ { id: trufflehog } ]   # check the hook's default entry; keep it unverified (--no-verification) unless authorized
```
Commit `.env.example` with placeholders only. Add `.dockerignore` excluding `.env*`, `.git`, `.npmrc`, `*.pem`. Note: `.gitignore` does not untrack already-committed files (`git rm --cached`), and does not remove history.

## 8. Auditor checklist
- [ ] Full-history scan run (`gitleaks git --redact` and/or `trufflehog git --no-verification`), output in `.security-tool-output/`; live verification only with explicit user authorization; results triaged (live-looking / test / false positive).
- [ ] Asked whether history was ever rewritten; commits left behind on the host checked. Notebook outputs cleared.
- [ ] Working tree, built artifacts (`dist/`, `.next/`, `build/`), and container images scanned.
- [ ] No secrets in frontend-public env prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_`), client bundles, source maps or mobile apps (privileged calls go through a backend).
- [ ] No `ARG`/`ENV` secrets in Dockerfiles; BuildKit secret mounts used; `.dockerignore` excludes secret files.
- [ ] No `tfstate`/`tfvars`/`kind: Secret` with real data committed; Lambda/pod env free of literal secrets.
- [ ] CI: no static cloud keys (OIDC instead), secrets env-scoped with reviewers, one secret per value, no `set -x`/`printenv`, scanner actions SHA-pinned.
- [ ] Logging, error trackers and APM do not capture headers, tokens, passwords, connection strings or full env; no secrets in URLs.
- [ ] `.gitignore`, pre-commit hook, push protection, and CI gate in place; allow-lists narrow.
- [ ] Secrets sourced from a vault/secret manager or workload identity; rotation configured.
- [ ] For every live leak: rotated first, access logs reviewed, history scrubbed, host cache purge requested, evidence recorded.
- [ ] **Report contains no secret values**: only type, location, masked fingerprint, status.
