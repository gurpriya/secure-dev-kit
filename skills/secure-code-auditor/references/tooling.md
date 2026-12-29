# Tooling: SAST, SCA, secrets, IaC, CI, DAST, SBOM

Scanners are **optional accelerators**. The audit does not depend on them. Two things scanners are bad at are exactly where this skill adds value: authorization/business logic and fail-open error handling. Every scanner hit is a candidate that must pass the reachability and attacker-control checks in audit-methodology-and-reporting.md before it becomes a finding.

## Ground rules (read before running anything)

0. **In CI (unattended), don't run or install scanners.** The workflow runs them before Claude starts and leaves the output in `.security-tool-output/` (e.g. `gitleaks.json`, `osv.json`, `semgrep.json`, `trivy-config.json`). Read and triage those files; if one is missing or empty, note it under Limitations and continue with manual review. Claude has no network or install permission there by design.
1. **Check what is installed first**: `for t in semgrep codeql bandit gosec govulncheck brakeman osv-scanner pip-audit bundle-audit cargo-audit trivy grype syft cdxgen gitleaks trufflehog checkov kics hadolint kube-linter kubescape zizmor actionlint zap.sh nuclei; do command -v $t >/dev/null && echo "have $t" || echo "missing $t"; done`
2. **If tools are missing, proceed with manual review.** Say which tools were unavailable in the report's Scope/Limitations section. Do not block the audit on tooling.
3. **Never install a tool without asking.** Installing is a download: ask the user first, naming the tool, the source (official release page, Homebrew, pipx, or a digest-pinned container image) and roughly how large it is. Install tools **outside the audited repo** (pipx, a scratch venv, or containers), never into its `node_modules`, venv or `vendor`.
4. **Never execute the audited project's code or install hooks.** This is how the 2025–2026 npm worms spread.
   - npm/pnpm/yarn: `--ignore-scripts` on every install; prefer tools that read lockfiles without installing.
   - pip: do not `pip install` the project or its sdists (setup.py runs). Use `--no-deps --disable-pip` modes or lockfile-only scanners.
   - composer: `--no-scripts --no-plugins`. bundler: avoid `bundle install` (gemspecs and extensions run code).
   - **Build-based tools execute project code**: Maven/Gradle plugins, `build.rs` and proc macros (`cargo clippy`/`cargo build`), MSBuild targets, CodeQL traced builds for compiled languages, `go generate`. Run them only if the user agrees, and preferably in a disposable container with no secrets and no network.
   - **Parse-only checks are always allowed** (they read one file and run nothing): the ones named in SKILL.md `fix` step 3, and for Swift `swiftc -frontend -parse File.swift`, which finds syntax errors only, **no type errors**. First try it on a small correct file and on a broken one: some installations print an error about a duplicate `SwiftBridging` module for every file and always exit 1; then read the messages for your file and ignore the exit code. Kotlin has no such check without its compiler: say that the code was not even syntax-checked. Neither counts as proof (findings-lifecycle.md, "Which run counts as proof").
5. **Offline-safe by default**: disable telemetry (`--metrics=off`), use pre-downloaded rule and vulnerability databases where possible, and never send repo contents to third-party SaaS without the user's approval.
6. **Secrets**: run secret scanners with **redaction on** and **live verification off** unless the user explicitly authorizes verification. Verification sends the found credential to the provider's API. Never print secret values in chat or reports.
7. **DAST only against targets the user owns and names**, preferably local or staging. Never scan third-party or production hosts on your own initiative.
8. Write raw outputs to `.security-tool-output/` (git-ignored; never commit it) or a scratch dir outside the repo. Do **not** put them under `security-audit/`: that folder is committed and, in CI, published to the `security-findings` branch. Record each exact command line and `--version` in the report appendix for evidence. In the command examples below, `raw/` stands for that output folder.

---

## SAST

| Tool | Ecosystem | Command | Notes |
|---|---|---|---|
| **Semgrep** | multi | `semgrep scan --config p/default --config p/owasp-top-ten --config p/secrets --metrics=off --sarif -o raw/semgrep.sarif .` | Registry packs need network to fetch rules. For offline use, point `--config` at a local rules dir. Add language packs: `p/python`, `p/django`, `p/flask`, `p/javascript`, `p/typescript`, `p/react`, `p/nodejsscan`, `p/expressjs`, `p/java`, `p/golang`, `p/csharp`, `p/php`, `p/laravel`, `p/ruby`, `p/rails`, `p/terraform`, `p/dockerfile`, `p/github-actions` (verify pack names on the registry) |
| **CodeQL** | multi | `codeql database create raw/cqldb --language=python --source-root .` then `codeql database analyze raw/cqldb codeql/python-queries:codeql-suites/python-security-extended.qls --download --format=sarif-latest --output=raw/codeql.sarif` | Interpreted langs (python, javascript-typescript, ruby) need no build. Java/C# support `--build-mode=none` in recent versions (verify for your CLI version). C/C++/Go/Swift traced builds **run the build**. Check the licence: free for OSS and research, otherwise needs GHAS |
| **Bandit** | Python | `bandit -r . -x ./tests,./.venv,./node_modules -f json -o raw/bandit.json` (add `-ll -ii` for medium+ severity/confidence) | Key IDs: B602/B605 shell, B301/B403 pickle, B506 yaml.load, B501 `verify=False`, B608 SQL strings, B614 `torch.load`, B615 unsafe HF downloads. Ruff's `S` rules are a fast Bandit port: `ruff check --select S .` |
| **gosec** | Go | `gosec -fmt=sarif -out=raw/gosec.sarif ./...` | Loads packages, so modules must be resolvable (`go mod download` fetches but does not execute code). The G7xx family adds taint rules (SQLi, cmd, path, SSRF, XSS, SSTI, deserialization, redirect). Also: `staticcheck ./...` |
| **Brakeman** | Rails | `brakeman -q --no-pager -o raw/brakeman.json` (`-o raw/brakeman.sarif` for SARIF; verify) | Static, no app boot. Warning types include Mass Assignment, SQL, Command Injection, Unscoped Find, Cross-Site Scripting, Dangerous Send |
| **SpotBugs + FindSecBugs** | JVM | Maven: `mvn -DskipTests com.github.spotbugs:spotbugs-maven-plugin:4.8.6.0:check` with the `findsecbugs-plugin` dependency configured (verify versions); or standalone `spotbugs -textui -pluginList findsecbugs-plugin.jar -sarif=raw/spotbugs.sarif target/classes` | **Needs compiled classes; building runs the pom's plugins.** Bug patterns: `SQL_INJECTION_JDBC`, `COMMAND_INJECTION`, `OBJECT_DESERIALIZATION`, `XXE_DOCUMENT`, `SPRING_CSRF_PROTECTION_DISABLED`, `SPEL_INJECTION` |
| **eslint-plugin-security** | JS/TS | In a scratch dir: `npm i --ignore-scripts eslint eslint-plugin-security`; flat config `import security from "eslint-plugin-security"; export default [security.configs.recommended];`; run `npx eslint -c <scratch>/eslint.config.mjs -f json -o raw/eslint.json <repo>` | Noisy (`detect-object-injection`). A linter, not taint analysis: OWASP notes linters don't replace SAST that tracks flows. Pair with Semgrep or CodeQL |
| **Psalm** (taint) | PHP | `composer install --no-scripts --no-plugins` (if vendor is needed), then `vendor/bin/psalm --taint-analysis --report=raw/psalm.sarif` | Also: PHPStan, `composer audit`. CodeQL lacks first-class PHP |
| **Roslyn analyzers / Security Code Scan** | .NET | `dotnet build -warnaserror-` with `Microsoft.CodeAnalysis.NetAnalyzers` at `AnalysisMode=All` | **Build runs MSBuild targets.** Rules: CA2300–CA2330 deserializers, CA3001 SQLi, CA3075/CA3077 DTD, CA5350/CA5351 weak crypto, CA5391 antiforgery (verify IDs) |
| **cargo clippy** | Rust | `cargo clippy --all-targets -- -W clippy::all -W clippy::pedantic` | **Compiles; `build.rs` and proc macros execute.** Sandbox only. For `unsafe` review: `cargo geiger` (verify maintenance status) or `rg -n "unsafe"` |
| **clang-tidy / cppcheck / flawfinder** | C/C++ | `clang-tidy -checks='bugprone-*,cert-*,clang-analyzer-security*' -p build/ src/*.c`; `cppcheck --enable=warning,portability --xml src 2> raw/cppcheck.xml`; `flawfinder --sarif src > raw/flawfinder.sarif` | flawfinder is pattern-only and needs no build. clang-tidy needs `compile_commands.json` |

## SCA (known-vulnerable dependencies)

| Ecosystem | Command (lockfile-based where possible) | Notes |
|---|---|---|
| any (lockfiles, SBOMs) | `osv-scanner scan source -r --format json --output raw/osv.json .` | OSV-Scanner v2 syntax (v1: `osv-scanner -r .`). Offline: `--offline-vulnerabilities --download-offline-databases` once, then `--offline-vulnerabilities` (verify flags for your version). Reports `MAL-` malicious-package IDs |
| any (fs, images) | `trivy fs --scanners vuln --format json -o raw/trivy-vuln.json .` | Offline after first DB download: `--skip-db-update --offline-scan`. Images: `trivy image --format json <image@digest>` |
| any | `syft dir:. -o cyclonedx-json=raw/sbom.cdx.json && grype sbom:raw/sbom.cdx.json -o json > raw/grype.json` | Grype DB updates need network; `GRYPE_DB_AUTO_UPDATE=false` for offline |
| npm | `npm audit --package-lock-only --omit=dev --json > raw/npm-audit.json` | `--package-lock-only` avoids needing `node_modules`. Contacts the registry. `npm audit signatures` needs an installed tree (use `npm ci --ignore-scripts` in a sandbox) |
| pnpm / yarn | `pnpm audit --json`; `yarn npm audit --json` (Berry) / `yarn audit --json` (v1) | Lockfile-based |
| Python | `pip-audit -r requirements.txt --no-deps --disable-pip -f json -o raw/pip-audit.json` | `--disable-pip` requires fully pinned (ideally hashed) requirements. **Without it, pip-audit builds a venv and may run sdist builds.** For Poetry/uv lockfiles prefer osv-scanner |
| Go | `govulncheck ./...` (`-format json`; `-format sarif` on recent versions, verify) | **Reachability-aware**: reports whether vulnerable symbols are called. Use it to set confidence |
| Rust | `cargo audit --json > raw/cargo-audit.json` | Reads `Cargo.lock`; fetches the RustSec DB (`--no-fetch` with a cached DB). Does not compile |
| .NET | `dotnet list package --vulnerable --include-transitive --format json` | Needs a restore (`obj/project.assets.json`), which evaluates project files. `--format json` requires a recent SDK (verify) |
| Ruby | `bundle-audit check --update` (gem `bundler-audit`) | Reads `Gemfile.lock`; `--update` fetches ruby-advisory-db |
| PHP | `composer audit --locked --format=json` | Reads `composer.lock`; also flags abandoned packages |
| Java | `osv-scanner` on `pom.xml`/`gradle.lockfile`; or OWASP Dependency-Check `dependency-check --scan . --format JSON --out raw/` | Dependency-Check needs an NVD API key for timely updates (verify) |

**Reading SCA output**: for each CVE record package, installed version, fixed version, direct vs transitive, dev vs runtime, and **reachability**: is the vulnerable function or feature used? Grep the call sites, or use govulncheck. Severity follows the methodology rubric, not the advisory's CVSS alone. An unreachable critical CVE is `low` with "upgrade anyway" advice (methodology: "Code nobody calls"). For each finding, note PCI 6.3.3-style patch age if relevant. CVE scanners do **not** catch zero-day malicious versions, so also check install scripts, cooldown policy and lockfile hygiene (supply-chain-and-cicd.md).

## Secrets

| Tool | Command | Notes |
|---|---|---|
| **Gitleaks** | `gitleaks git --redact --report-format json --report-path raw/gitleaks.json .` (history); `gitleaks dir --redact ...` (working tree) | v8.19+ subcommands; older versions use `gitleaks detect --source . --redact`. Config `.gitleaks.toml` with `[extend] useDefault = true`; inline `gitleaks:allow` |
| **TruffleHog** | `trufflehog git file://. --no-verification --json > raw/trufflehog.json`; `trufflehog filesystem . --no-verification --json` | With user approval only: `--results=verified,unknown` or `--only-verified` (live verification calls provider APIs with the credential). 800+ detectors |
| fallback grep | `rg -n --hidden -g '!.git' -e 'AKIA[0-9A-Z]{16}' -e 'ASIA[0-9A-Z]{16}' -e 'gh[pousr]_[A-Za-z0-9]{36}' -e 'github_pat_' -e 'sk_live_' -e 'npm_[A-Za-z0-9]{36}' -e 'xox[baprs]-' -e '-----BEGIN [A-Z ]*PRIVATE KEY-----'` | Representative anchors; confirm lengths against current gitleaks rules |

**Reading output**: when you report a secret, show only file:line, the detector type and a masked value (the SKILL.md rule: at most 4 leading and 4 trailing characters, never more than a quarter of the value in total (both ends together), a vendor prefix such as `ghp_` or `sk_live_` counts towards the leading 4, and values under 16 characters get type and length only; e.g. `ghp_…x7Qz` for a 40-character token). Classify each hit as live-looking, test/example (e.g., `AKIAIOSFODNN7EXAMPLE`), or false positive (hashes, UUIDs). Any real credential found in history counts as exposed even if it was later deleted. The remediation order is revoke/rotate (user) → check provider audit logs → move to a secret manager → optional history scrub (secrets-management.md).

## IaC, containers, CI

| Tool | Scope | Command |
|---|---|---|
| **Checkov** | Terraform, CFN, K8s, Helm, Dockerfile, ARM/Bicep, GH Actions | `checkov -d . --compact -o sarif --output-file-path raw/` (`--framework terraform` to narrow; `--skip-download` for offline, verify flag) |
| **Trivy config** | Terraform, CFN, ARM, Helm, K8s, Dockerfile | `trivy config --format json -o raw/trivy-config.json .` (misconfig is **off by default** in `trivy fs`; enable with `--scanners misconfig`). tfsec users should move to Trivy |
| **KICS** | broad IaC incl. Pulumi, CDK, Bicep (verify) | `kics scan -p . -o raw/ --report-formats json,sarif` (container: `docker run --rm -v "$PWD":/path checkmarx/kics scan -p /path -o /path/raw`, pin by digest) |
| **Hadolint** | Dockerfiles | `hadolint -f json Dockerfile > raw/hadolint.json` (runs ShellCheck on `RUN`). Key: DL3002 root user, DL3007 `latest`, DL3020 `ADD` vs `COPY`, DL4006 pipefail (verify IDs) |
| **kube-linter** | K8s YAML, Helm | `helm template ./chart > /tmp/rendered.yaml && kube-linter lint /tmp/rendered.yaml --format json` |
| **Kubescape** | K8s frameworks (NSA, MITRE, CIS) | `kubescape scan framework nsa ./manifests --format json --output raw/kubescape.json` (verify CLI syntax) |
| **zizmor** | GitHub Actions | `zizmor --format sarif .github/workflows/ > raw/zizmor.sarif` (offline by default; `--online` audits need a token) |
| **actionlint** | GitHub Actions | `actionlint -format '{{json .}}' > raw/actionlint.json` (catches script injection via `${{ }}` in `run:`) |
| **OpenSSF Scorecard** | repo posture | `scorecard --repo=github.com/<org>/<repo> --format json` (needs `GITHUB_AUTH_TOKEN` and network; review Dangerous-Workflow, Token-Permissions, Pinned-Dependencies, Branch-Protection) |

Note that `readOnlyRootFilesystem` and resource limits are **not** part of Kubernetes PSS Restricted, so check them separately. Static IaC scanning cannot see drift in deployed state (Prowler or Security Hub cover that, with user cloud credentials and consent).

## DAST (authorized targets only)

Run only when the user explicitly names a target they own or are authorized to test, ideally `localhost` or a staging host. Never use production unless the user insists in writing, and then use passive modes only.

| Tool | Command | Notes |
|---|---|---|
| **ZAP baseline** (passive) | `docker run --rm -v "$PWD/raw":/zap/wrk -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://localhost:8080 -J zap-baseline.json -r zap-baseline.html` | Spider + passive rules, no attacks. `zap-full-scan.py` is active (attacks) and needs explicit approval. `zap-api-scan.py -f openapi` for APIs |
| **Nuclei** | `nuclei -u http://localhost:8080 -severity medium,high,critical -exclude-tags dos,intrusive,fuzz -rl 10 -jsonl -o raw/nuclei.jsonl` | Templates update over the network. Keep a rate limit. Templates can be intrusive, so review tags (verify tag names) |

DAST results confirm reachability (raising confidence) but do not replace code review for authorization flaws.

## SBOM

| Tool | Command | Notes |
|---|---|---|
| **Syft** | `syft dir:. -o cyclonedx-json=raw/sbom.cdx.json -o spdx-json=raw/sbom.spdx.json` | Static catalogers; no install. Preferred for safety |
| **cdxgen** | `cdxgen -o raw/sbom.cdx.json .` (`-t <type>` to select ecosystem) | May invoke package managers or builds to resolve dependencies. Disable installs (`--no-install-deps` or env equivalent, verify) or run in a sandbox |
| **Trivy** | `trivy fs --format cyclonedx -o raw/sbom.cdx.json .` | Alternative |

Record tool name and version inside the SBOM metadata and tie the SBOM to the audited commit SHA (file name or `metadata.component.version`). Formats: CycloneDX (OWASP, ECMA-424) or SPDX (ISO/IEC 5962). Either satisfies PCI 6.3.2 inventory and CRA Annex I Part II(1) as an artifact (compliance-map.md).

---

## Reading and triaging output (all tools)

1. **Normalize**: collect SARIF/JSON and dedupe. Several tools often flag the same sink; merge on CWE + file + sink symbol (the findings.json fingerprint key), since line numbers differ between tools. One root cause = one finding.
2. **Triage each hit**: open the code, then trace source→sink and check reachability and attacker control. Mark it TP (becomes a finding with `confidence` `confirmed` or `likely`), FP (record as `false_positive` with the reason, e.g. "parameterized via ORM", "test-only", so later runs don't re-raise it), or `possible` (needs verification).
3. **Don't trust tool severity blindly**: re-rate with likelihood × impact. Tool "HIGH" on a test file is not High.
4. **Coverage gaps**: note what tools cannot see: authZ/IDOR, business logic, multi-step races, fail-open catches, LLM tool permissions. Review these manually regardless of tool results.
5. **Suppressions**: if recommending a suppression (`# nosec`, `nosemgrep`, `.gitleaksignore`, Checkov `skip`), require a justification comment and never use one to make a gate pass on a real finding.
6. **Evidence**: keep raw outputs and command lines in the appendix, with secrets redacted. Record `tool --version` for each.

## Minimal manual fallback (no tools available)
```bash
# Escape hatches and dangerous sinks (adapt per language; see lang-*.md)
rg -n -e 'shell=True' -e 'os\.system' -e 'child_process\.(exec|execSync)\(' -e 'Runtime\.getRuntime\(\)\.exec' \
      -e 'eval\(' -e 'new Function\(' -e 'pickle\.loads?' -e 'yaml\.load\(' -e 'ObjectInputStream' -e 'BinaryFormatter' \
      -e 'unserialize\(' -e 'dangerouslySetInnerHTML' -e 'innerHTML\s*=' -e 'v-html' -e '\|\s*safe' -e 'mark_safe' \
      -e 'Html\.Raw' -e 'bypassSecurityTrust' -e 'verify\s*=\s*False' -e 'rejectUnauthorized:\s*false' \
      -e 'InsecureSkipVerify:\s*true' -e 'csrf_exempt' -e 'csrf\(\s*\w*\s*->\s*\w*\.disable' -e 'permit!' -e '\$guarded\s*=\s*\[\]' \
      -e 'except\s*:\s*pass' -e 'catch\s*\([^)]*\)\s*\{\s*\}' -e 'md5\(' -e 'sha1\(' -e 'AES/ECB' -e 'Math\.random\(\)' .
# CI risk triggers
rg -n -e 'pull_request_target' -e 'workflow_run' -e '\$\{\{\s*github\.event\.' -e 'uses:\s*[^@]+@(main|master|v?\d+)\s*$' .github/
# Lockfiles present?
ls package-lock.json pnpm-lock.yaml yarn.lock poetry.lock uv.lock Pipfile.lock go.sum Cargo.lock Gemfile.lock composer.lock 2>/dev/null
```
Grep hits are candidates only. Every one needs the taint-tracing, missing-control and verification checks (SKILL phases 6–8, detailed in audit-methodology-and-reporting.md).
