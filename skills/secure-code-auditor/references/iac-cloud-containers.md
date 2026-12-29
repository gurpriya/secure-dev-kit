# IaC, Cloud and Container Security

**Load when:** the repo contains `Dockerfile*`, `docker-compose*.yml`, Kubernetes manifests (`kind: Deployment|Pod|Role|...`), Helm charts (`Chart.yaml`, `values.yaml`), Kustomize, `*.tf`/`*.tfvars`, CloudFormation/SAM/CDK output (`AWSTemplateFormatVersion`, `Transform: AWS::Serverless`), ARM/Bicep (`*.bicep`, `azuredeploy.json`), Pulumi (`Pulumi.yaml`), serverless config (`serverless.yml`), or GitOps, mesh and policy objects (Argo CD, Flux, Istio, Kyverno). For databases, brokers, backups, mail records, CDN and preview addresses also load data-stores-and-edge.md.

## Grep first (run from the repo root)
```bash
rg --files -g '*Dockerfile*' . | while IFS= read -r f; do grep -qi '^USER' "$f" || echo "no USER: $f"; done   # runs as root
rg -n -i -g '*Dockerfile*' -e '^FROM [^@]+$' -e '^FROM .*:latest' -e '^USER +(root|0)\b' -e '^RUN .*npm install\b' -e '^ADD https?://' -e 'curl [^|]*\| *(ba)?sh' -e '^(ARG|ENV) .*(KEY|TOKEN|SECRET|PASS)' .
rg -n -i -g '*Dockerfile*' '^\s+\w*(KEY|TOKEN|SECRET|PASS)\w*=\S' .   # secret-like NAME=value on a continuation line of a multi-line ENV/ARG
rg -n -i -g '*compose*.y*ml' -e '^\s*-?\s*\w*(DEBUG|KEY|TOKEN|SECRET|PASS)\w*\s*[:=]\s*\S' .   # compose environment: literal secrets and debug flags (a literal here is a finding even if it looks fake: low at most when the file is for development and the code refuses the value elsewhere, otherwise rate by what the value opens)
rg -n -g '*compose*.y*ml' 'privileged: *true|network_mode: *host|pid: *host|docker\.sock|SYS_ADMIN' .
rg -n -g '*.y*ml' 'privileged: *true|host(Network|PID|IPC): *true|hostPath:|docker\.sock|containerd\.sock|SYS_ADMIN|NET_RAW|allowPrivilegeEscalation: *true|runAsUser: *0\b|Unconfined|image: .*:latest' .   # §3.1
rg -n -g '*.y*ml' -g '*.tf' -e '^\s*-\s*["\x27]?\*["\x27]?\s*(#.*)?$' -e '\b(verbs|resources|apiGroups|api_groups)\s*[:=]\s*\[[^\]]*["\x27]\*["\x27]' -e 'name\s*[:=]\s*["\x27]?cluster-admin|system:(anonymous|unauthenticated|authenticated|masters)\b' .   # §3.3 wildcards. A `- "*"` on its own line is the usual YAML form: open the file and see which key it belongs to (it also hits lists that are not RBAC)
rg -n -g '*.y*ml' -g '*.tf' -e 'nodes/(proxy|\*)|pods/(exec|attach|portforward|ephemeralcontainers|\*)|serviceaccounts/token|(mutating|validating)webhookconfigurations|certificatesigningrequests' -e '^\s*-\s*["\x27]?(escalate|bind|impersonate|approve|secrets|persistentvolumes)["\x27]?\s*$' -e '\b(verbs|resources)\s*[:=]\s*\[[^\]]*\b(escalate|bind|impersonate|approve|secrets|persistentvolumes)\b' .   # §3.3 rights that lead to more rights
rg -n -g '*.y*ml' '^kind: *(Secret|Ingress|NetworkPolicy)\b|configuration-snippet|server-snippet|allow-snippet-annotations|ssl-redirect: *"false"' .   # §3.4-3.6: each Ingress needs tls:
rg -n -g '*.y*ml' -g '*.tf' -e 'registry\.k8s\.io/ingress-nginx|kubernetes\.github\.io/ingress-nginx|(ingressClassName|ingress_class_name)\s*[:=]\s*["\x27]?nginx\b|kubernetes\.io/ingress\.class["\x27]?\s*[:=]\s*["\x27]?nginx\b|nginx\.ingress\.kubernetes\.io/' .   # §3.6 retired controller
rg -n -g '*.tf' -e '0\.0\.0\.0/0|::/0' -e 'publicly_accessible\s*=\s*true|encrypted\s*=\s*false|http_tokens\s*=\s*"optional"|acl\s*=\s*"public-read|enable_key_rotation\s*=\s*false' -e '(block_public_(acls|policy)|ignore_public_acls|restrict_public_buckets)\s*=\s*false' -e '(from_port|to_port|port)\s*=\s*"?(22|3389|3306|5432|6379|27017|9200)\b' .   # §4: pair each open CIDR with its port
rg -n -g '*.tf' -g '*.json' -g '*.y*ml' -e '(actions|Action|resources|Resource)"?\s*[=:]\s*\[?\s*"\*"' -e 'iam:PassRole|iam:\*|iam:(Put|Attach)\w*Policy|iam:CreatePolicyVersion|iam:CreateAccessKey|iam:UpdateAssumeRolePolicy' -e 'Principal"?\s*[=:]\s*"\*"' .   # §4.1
rg -n -g '*.tf' 'group\s*=\s*"all"|aws_snapshot_create_volume_permission|authorization_type\s*=\s*"NONE"|principal\s*=\s*"\*"|allUsers|allAuthenticatedUsers|google_service_account_key' .   # public AMI/snapshot, Lambda URL, GCP
rg -n -g '*.bicep' -g '*.json' "allowBlobPublicAccess\"?: *true|minimumTlsVersion\"?: *'?\"?TLS1_[01]|sourceAddressPrefix\"?: *['\"](\*|Internet)" .   # §5
rg -n -g '*.y*ml' -g '*.tf' -g '*.json' -e 'type"?\s*[:=]\s*["\x27]?(LoadBalancer|NodePort)\b' -e 'externalIPs:|load_balancer_type|internal\s*=\s*false' .   # §3.6 services reachable from outside: is each one meant to be public, and does it check its callers itself?
rg -n -g '*.tf' -g '*.json' -g '*.y*ml' -e 'StringLike|token\.actions\.githubusercontent|repo:[^"\s]*\*|project_path:[^"\s]*\*|AssumeRoleWithWebIdentity|workload_identity_pool|attribute_condition|federatedIdentityCredentials' .   # §4.1 cloud roles that CI can assume: read the whole condition, and look for a missing slash before the `*`
{ git ls-files 2>/dev/null || rg --files --hidden -g '!.git' .; } | rg '\.tfstate|\.tfvars$'                                               # state/vars committed
rg -n -g '*.tf' -e 'roles/(owner|editor)|roles/iam\.(serviceAccountTokenCreator|serviceAccountUser)|"Owner"|"Contributor"' -e 'require_ssl\s*=\s*false|ssl_mode\s*=\s*"ALLOW_UNENCRYPTED|ipv4_enabled\s*=\s*true|authorized_networks' -e 'uniform_bucket_level_access\s*=\s*false|public_network_access_enabled\s*=\s*true|min_tls_version\s*=\s*"TLS1_[01]"' .   # GCP/Azure: broad roles, public DBs, plaintext DB connections
rg -n -g '*.y*ml' -e 'automountServiceAccountToken:\s*true|kind:\s*ClusterRoleBinding' .   # pair with any cluster-admin binding above
rg -n -g '*.y*ml' -g '*.json' -g '*.tf' -i -e '^\s*url:\s*(true\s*)?$|authorizer:\s*none|AuthType["\x27]?\s*[:=]\s*["\x27]?NONE|authorization_type\s*=\s*"NONE"|FunctionUrlConfig' -e 'Action:\s*["\x27]?\*["\x27]?\s*$|Resource:\s*["\x27]?\*' .   # Lambda function URLs; wildcard IAM in serverless/SAM. A bare `url:` line is only a finding when the lines under it do not set `authorizer: aws_iam` (read them: this pattern also matches the fixed form)
rg -n -g '*.bicep' -g '*.json' -e "publicAccess\"?:\s*['\"]?(Container|Blob)" -e "defaultAction\"?:\s*['\"]?Allow" .   # Azure containers readable anonymously (Container = listable)
rg -n -g '*.y*ml' -e 'namespaceSelector:\s*\{\}|podSelector:\s*\{\}' .   # NetworkPolicy that allows everything
rg -n -g '*.y*ml' -g '*.tf' -e 'kind: *(AppProject|Application(Set)?|GitRepository|Kustomization|HelmRelease|ClusterSecretStore)\b|sourceRepos: *\[ *["\x27]?\*|project: *["\x27]?default\b|no-cross-namespace-refs|no-remote-bases|default-service-account' -e '(users\.anonymous\.enabled|exec\.enabled): *["\x27]?true|policy\.default: *["\x27]?role:admin' .   # §3.8 GitOps and operators
rg -n -g '*.y*ml' -e 'failurePolicy: *["\x27]?Ignore|validation(FailureAction|Actions): *\[? *["\x27]?(Audit|audit|Warn)|failureAction: *["\x27]?Audit|enforcementAction: *(dryrun|warn)|kind: *PolicyException' -e 'verifyImages|ImageValidatingPolicy|ClusterImagePolicy' -e 'mode: *(PERMISSIVE|DISABLE)\b|kind: *(PeerAuthentication|AuthorizationPolicy|EnvoyFilter)\b|not(Paths|Values|Principals|Methods):' .   # §3.9 admission, signatures, mesh
rg -n -U -e 'anonymous:\s*\n\s*enabled:\s*true' -e 'anonymous-auth=true|read-only-port=[1-9]|readOnlyPort:\s*[1-9]|mode:\s*AlwaysAllow|authorization-mode=AlwaysAllow' -e 'endpoint_public_access\s*=\s*true|endpointPublicAccess"?\s*:\s*true|enable_private_endpoint\s*=\s*false' -e 'system:serviceaccount:[^"\s]*\*|aws_eks_access_policy_association|AmazonEKSClusterAdminPolicy' -g '*.y*ml' -g '*.tf' -g '*.json' -g '*.service' -g '*.sh' .   # §3.7 cluster doors, cluster to cloud
rg -n --hidden -g '!.git' -e 'tcp://(0\.0\.0\.0|\[::\]|\*)?:?:?2375\b|DOCKER_HOST["\x27]?\s*[:=]\s*["\x27]?tcp://' .   # §2 Docker API without login
rg -n -g '*.tf' -g '*.json' -g '*.y*ml' -e '(lambda|codebuild|glue|kms|ecs):\*|lambda:Update\w*|codebuild:(StartBuild|UpdateProject)|glue:Update\w*|ecs:ExecuteCommand|ssm:(SendCommand|StartSession)|sagemaker:CreatePresigned\w*' -e 'kms:(PutKeyPolicy|ScheduleKeyDeletion|CreateGrant|DeleteImportedKeyMaterial)' -e 's3:(PutLifecycleConfiguration|PutEncryptionConfiguration|PutBucketVersioning|DeleteObjectVersion)' .   # §4.1, §4.3 rights that run code under a stronger role or destroy data
rg -n -g '*.tf' -g '*.json' -g '*.y*ml' -e 'arn:aws[\w-]*:iam::\d{12}:(root|role|user)' -e '"?(Service|identifiers)"?\s*[:=]\s*\[?\s*["\x27]?[\w.-]+\.amazonaws\.com' -e 'aws_(sns_topic|sqs_queue|ecr_repository|secretsmanager_secret|kms_key|cloudwatch_event_bus)_policy\b' -e 'sts:ExternalId|aws:(SourceArn|SourceAccount|SourceOrgID|PrincipalOrgID)' .   # §4.2 who may call: read the whole statement
rg -n -g '*.tf' -g '*.json' -g '*.y*ml' -e 'blocked_encryption_types\s*=\s*\[\s*"NONE"|skip_final_snapshot\s*=\s*true|deletion_protection\s*=\s*false|DeletionProtection"?\s*:\s*false|backup_retention_period\s*=\s*0|force_destroy\s*=\s*true|deletion_window_in_days\s*=\s*7\b' .   # §4.3 can data be brought back
rg -n -g '*.tf' -g '*.json' -g '*.y*ml' -g '*.ts' -e 'allow_unauthenticated_identities\s*=\s*true|AllowUnauthenticatedIdentities"?\s*:\s*true|allow_admin_create_user_only\s*=\s*false|AllowAdminCreateUserOnly"?\s*:\s*false|selfSignUpEnabled:\s*true' -e 'aws_cognito_\w+|AWS::Cognito::\w+|"custom:\w+"' .   # §4.4
rg -n -g '*.tf' -g '*.bicep' -g '*.json' -g '*.y*ml' -e 'most_recent\s*=\s*true' -e '\b(user_data|user_data_base64|UserData|custom_data|customData|metadata_startup_script|container_definitions|ContainerDefinitions|NoEcho)\b' -e '(start|end)_ip_address\s*=\s*"0\.0\.0\.0"|(start|end)IpAddress"?:\s*["\x27]0\.0\.0\.0["\x27]' -e 'AzureADMultipleOrgs|AzureADandPersonalMicrosoftAccount' -e 'Managed Identity (Operator|Contributor)|azurerm_federated_identity_credential|identity_ids|userAssignedIdentities' -e 'google_apikeys_key\b' .   # §4 images and boot scripts, §5, §6
rg -n -g '*.tf' -e 'data\s+"external"|(local|remote)-exec|terraform_remote_state' -e 'source\s*=\s*"(git::|git@|github\.com|bitbucket\.org|https?://)[^"]*"|source\s*=\s*"[\w-]+/[\w-]+/[\w-]+(//[^"]*)?"' .   # §11 code that a plan runs, and modules: which have no fixed commit or version?
rg -n -i -g '*.tf' -g '*.y*ml' -g '*.json' -g '*.bicep' -g '*.zone' -g 'CNAME' -g '*dns*' -e '\btype["\x27]?\s*[=:]\s*["\x27]?(CNAME|NS|MX)\b|\sIN\s+(CNAME|NS|MX)\s' -e '\.(s3[.-][\w.-]*amazonaws\.com|s3-website[\w.-]*|cloudfront\.net|elasticbeanstalk\.com|azurewebsites\.net|cloudapp\.(net|azure\.com)|trafficmanager\.net|azureedge\.net|blob\.core\.windows\.net|github\.io|herokuapp\.com|herokudns\.com|netlify\.app|vercel\.app|pages\.dev|fly\.dev|myshopify\.com|zendesk\.com)\b' .   # §9 DNS records and hosting addresses written as text: does the target still exist, and who owns it?
rg -n -i -e 'chmod\s+(-\w+\s+)*(0?777|0?666|[ao]+\+\w*w)\b|chmod\(\s*[^,\n]+,\s*(0o?)?(777|666)\b|\b0o?(777|666)\b|umask\s*\(?\s*0+\b|defaultMode:\s*0?(777|666|511)\b' -e '^(COPY|ADD)\s+[^\n]*--chmod=0?777' -g '!*.md' -g '!*lock*' .   # §10 files everyone may write
rg -n -g '*.y*ml' -e '^\s*-?\s*(pullRequest|scmProvider)\s*:|\{\{\s*\.?(head_sha|branch|head_short_sha)\s*\}\}|kind:\s*ApplicationSet' .   # Argo CD that deploys pull requests: from forks too? into which project and cluster?
```

Labels: OWASP Top 10:2025 **A02 Security Misconfiguration** (2021: A05), A01 for public exposure/IAM; CWE-250 (unnecessary privileges), CWE-732, CWE-284, CWE-311, CWE-798. Baselines: Kubernetes **Pod Security Standards** (PSS), **CIS AWS Foundations v5.0.0** (as automated in Security Hub CSPM), NSA/CISA Kubernetes Hardening Guidance v1.2, **OWASP Kubernetes Top 10** (check the current edition).

Five classes cover almost everything: (1) excessive privilege, (2) public exposure, (3) secrets in the wrong place, (4) missing encryption / rotation / audit logging, (5) credential-theft paths (IMDSv1, auto-mounted tokens). A search finds what is written, not what is **missing**, and many of these holes are a missing line: always do the list in §12. Static IaC review cannot see console drift: say so and recommend runtime CSPM (Prowler / Security Hub).

## 1. Tooling

```bash
hadolint Dockerfile                                   # DL rules + ShellCheck on RUN
trivy config .                                        # Terraform, CFN, ARM, Helm, K8s, Dockerfile (tfsec is folding into Trivy)
checkov -d . --compact                                # CKV_AWS_*, CKV2_*, CKV_AZURE_*, CKV_GCP_*, CKV_K8S_*, CKV_DOCKER_*
helm template ./chart -f values.yaml > rendered.yaml && kube-linter lint rendered.yaml
az bicep build -f main.bicep && trivy config main.json      # Bicep via ARM JSON
terraform plan -out p && terraform show -json p > plan.json && checkov -f plan.json   # ASK FIRST: plan runs providers, needs creds, and data "external" executes repo-chosen programs
# also: kics, kubescape, Pulumi CrossGuard; prowler for deployed state (read-only creds; flags: verify)
```
Checkov/Trivy IDs below marked (v) were verified on the Checkov Terraform index; others: verify.

## 2. Dockerfile

| Issue | Attacker exploitation | Grep | Hadolint / Checkov |
|---|---|---|---|
| Runs as root | App RCE = root in container; with a runtime/kernel bug or a mounted socket, root on node | no `USER`, or last `USER root`/`0` | DL3002 |
| Mutable base tag | Upstream retag or registry compromise swaps base silently; non-reproducible builds | `FROM .*:latest`, `FROM` without `@sha256:` | DL3006, DL3007 |
| Secrets in `ARG`/`ENV` | `docker history --no-trunc` / layer tar extraction reveals them to anyone who pulls the image | `^(ARG\|ENV) .*(TOKEN\|KEY\|SECRET\|PASS)` | see secrets-management.md |
| `ADD <url>` no checksum | MITM or compromised host swaps payload | `^ADD https?://` without `--checksum` | manual (DL3020 is about `ADD` for local files) |
| `curl \| sh` | Same, plus arbitrary script execution at build | `curl .*\|\s*(ba)?sh`, `wget -O- .*\| sh` | ShellCheck |
| `sudo`, unpinned packages, fat base | Larger attack surface, more CVEs, privilege tooling in prod | `sudo`, `apt-get install` without `=ver`, `FROM ubuntu`/`node:22` full | DL3004, DL3008 |
| Untrusted registry | Pulls from typo'd or attacker registry | `FROM` host not in allow-list | DL3026 (`--trusted-registry`) |
| `COPY . .` without `.dockerignore` | `.env`, `.git`, `.npmrc`, keys end up in image | missing `.dockerignore` | manual |

```dockerfile
# FIXED (each line answers a table row: digest-pinned slim base, secret mount, no install scripts, checksum, non-root distroless)
FROM node:22-bookworm-slim@sha256:<digest> AS build
WORKDIR /app
COPY package*.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci --omit=dev --ignore-scripts
COPY . .

FROM gcr.io/distroless/nodejs22-debian12:nonroot@sha256:<digest>
ADD --checksum=sha256:<hash> https://example.com/tool.tgz /opt/   # only if a remote fetch is unavoidable
COPY --from=build --chown=65532:65532 /app /app
USER 65532:65532
CMD ["/app/server.js"]
# docker build --secret id=npmrc,src=$HOME/.npmrc .
```
Bump digests with Dependabot `package-ecosystem: docker` or Renovate; rebuild regularly. `HEALTHCHECK` (CKV_DOCKER_2, verify) is ignored by Kubernetes; use probes there.

docker-compose red flags: `privileged: true`, `network_mode: host`, `pid: host`, `/var/run/docker.sock` volume, `cap_add: [SYS_ADMIN]`, databases or brokers under `ports:` (**`"6379:6379"` publishes on every interface**, although no `0.0.0.0` is written: data-stores-and-edge.md §1), literal secrets in `environment:`.

**Fix for a mounted `/var/run/docker.sock`** (compose or `docker run -v`): whoever controls that container controls the host (it can start a privileged container that mounts `/`), so read-only mounting (`:ro`) does not help. Remove the mount. If the service really has to manage containers, put a socket proxy in between that allows only the API calls needed (for example `tecnativa/docker-socket-proxy` with `CONTAINERS=1` and `POST=0`; *verify* the image and options), on a network only that service can reach; or move the job to the orchestrator or CI. Static test: no service in the compose file has a volume containing `docker.sock`. The developer's follow-up: `docker inspect <container>` shows no such mount after redeploy.

**Docker API on a network port (CWE-306).** `dockerd -H tcp://0.0.0.0:2375`, `"hosts"` in `daemon.json`, or a Docker-in-Docker service: whoever reaches the port starts a privileged container that mounts the host, so it is root for everyone, and worms scan for it. **Fix:** remove the TCP listener and use a Docker context over SSH; if TCP is needed, port 2376 with `--tlsverify` and client certificates; Docker-in-Docker only on an internal network of its own. **Check:** from another machine, `curl http://<host>:2375/version` gets no answer.

## 3. Kubernetes

### 3.1 Pod Security Standards (field-level)
**Baseline** (blocks known escalations):
- `hostNetwork`, `hostPID`, `hostIPC`: unset/false. `privileged`: unset/false. `hostPath` volumes: forbidden. `hostPort`: unset/0.
- `capabilities.add` only from: AUDIT_WRITE, CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, MKNOD, NET_BIND_SERVICE, SETFCAP, SETGID, SETPCAP, SETUID, SYS_CHROOT.
- AppArmor: RuntimeDefault/Localhost. SELinux type: container_t / container_init_t / container_kvm_t / container_engine_t; user/role empty. `procMount: Default`. seccomp not `Unconfined`. Windows `hostProcess` false. Sysctls only from the safe allow-list. Newer releases also restrict probe/lifecycle `host` fields (verify the version).

**Restricted** (adds):
- Volumes only: configMap, csi, downwardAPI, emptyDir, ephemeral, persistentVolumeClaim, projected, secret.
- `allowPrivilegeEscalation: false`; `runAsNonRoot: true`; `runAsUser` != 0; `seccompProfile.type: RuntimeDefault|Localhost` (unset prohibited); `capabilities.drop` includes `ALL`; `capabilities.add` only `NET_BIND_SERVICE`.

**Not covered by PSS (check separately):** `readOnlyRootFilesystem: true`, CPU/memory requests and limits, `automountServiceAccountToken`, image digest pinning, NetworkPolicies, RBAC. A PSS-only check misses all of them.

Enforce per namespace: `pod-security.kubernetes.io/enforce: restricted` (+ `audit`, `warn`, optional `-version`). Flag namespaces labelled `privileged` or with no label on clusters lacking a default.

- **Attack:** `privileged`, `hostPath: /`, or `/var/run/docker.sock` mount = node takeover and access to every pod's secrets; `hostNetwork` reaches node IMDS and localhost-only services; `SYS_ADMIN`/`NET_RAW` enable escapes and ARP/DNS spoofing.

```yaml
# FIXED (was: hostNetwork/hostPID, privileged + SYS_ADMIN, :latest, secret in env, docker.sock hostPath)
# PSS Restricted + extras PSS does not require
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    runAsGroup: 10001
    fsGroup: 10001
    seccompProfile: { type: RuntimeDefault }
  containers:
  - name: app
    image: myrepo/app@sha256:<digest>
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities: { drop: ["ALL"] }
    resources:
      requests: { cpu: 100m, memory: 128Mi }
      limits:   { memory: 256Mi }            # CPU limit optional/debated
    volumeMounts:
    - { name: tmp, mountPath: /tmp }
    - { name: db, mountPath: /etc/secrets/db, readOnly: true }   # file, not env
  volumes:
  - { name: tmp, emptyDir: {} }
  - { name: db, secret: { secretName: db } }
```

**Escapes through the kernel or runtime.** Root in the container is also root for the kernel, so one kernel or runtime bug gives the attacker the node. Two manifest settings blunt many of them: `hostUsers: false` (container root becomes an ordinary user on the node; GA in Kubernetes 1.36, opt-in, needs containerd 2.0 or a recent CRI-O) and seccomp `RuntimeDefault`. Neither replaces patches: runc before 1.2.8 / 1.3.3 (CVE-2025-31133) and the Linux kernel bug CVE-2026-31431 (listed by CISA as exploited) are closed only by updated nodes. `[You]` list kernel, runc and containerd versions per node pool and how often node images are replaced. Code you do not trust (customer jobs, plugins, AI-written code): gVisor, Kata or separate nodes.

### 3.2 NetworkPolicy default deny
- **Attack:** with no policy, any compromised pod reaches every service, the API server, and cloud metadata. Lateral movement is free.
- **Grep:** namespaces with workloads but no `kind: NetworkPolicy`; policies with `podSelector: {}` + `ingress: [{}]` (allow-all). Note: the CNI must enforce policies (e.g., Calico/Cilium); verify.
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: default-deny-all, namespace: app }
spec: { podSelector: {}, policyTypes: ["Ingress","Egress"] }
# then add explicit allows (incl. DNS egress to kube-dns on 53/UDP+TCP); block 169.254.169.254 egress
```

### 3.3 RBAC
- **Attack:** a workload SA bound to `cluster-admin`, or with `*` verbs/resources, turns any app RCE into cluster takeover. `secrets` get/list/watch cluster-wide reads every credential. `create pods`, `pods/exec`, `escalate`, `bind`, `impersonate`, and `nodes/proxy` are privilege-escalation verbs even without wildcards.
- **`nodes/proxy` with only `get` is not read-only:** it runs commands in any container on a reachable node, past admission and audit. Monitoring charts often ask for it. Replace it with `nodes/metrics`, `nodes/stats`, `nodes/pods` (fine-grained kubelet rights, GA in Kubernetes 1.36).
- **Also escalation:** `create` on `serviceaccounts/token` (mint another account's token), on `persistentvolumes` (`hostPath` volume), or on any workload in a namespace with a strong service account; approving certificate requests; writing webhook configurations (read or change every object); changing namespace labels (switches off Pod Security or matches a NetworkPolicy); any binding for `system:authenticated` or `system:masters`.
- **Reading the hits:** the wildcard is usually written over two lines (`verbs:` then `- "*"`), so open each file. Then list every Role and ClusterRole with its bindings and write in one sentence what a stolen pod of that account can do.
```yaml
# VULNERABLE (both forms mean the same)
kind: ClusterRole
rules: [{ apiGroups: ["*"], resources: ["*"], verbs: ["*"] }]
---
kind: ClusterRole
rules:
- apiGroups:
  - "*"
  resources:
  - "*"
  verbs:
  - "*"
---
# FIXED: namespaced Role, explicit resources and verbs
kind: Role
metadata: { namespace: app, name: app-config-reader }
rules: [{ apiGroups: [""], resources: ["configmaps"], resourceNames: ["app-config"], verbs: ["get"] }]
```

### 3.4 Service account tokens and secrets
- `automountServiceAccountToken: false` on pods/SAs that do not call the API (otherwise RCE yields a token at `/var/run/secrets/kubernetes.io/serviceaccount/token`).
- Secrets in manifests: committed `kind: Secret` is base64, not encryption (where they should live instead: secrets-management.md §6). Mount as files (env leaks to child processes, crash dumps, `/proc/*/environ`, debug endpoints).
- **Encryption at rest (etcd).** Attacker steps: get an etcd backup, a control-plane disk snapshot or direct etcd access, then read every Secret in plaintext (base64). Self-managed: kube-apiserver `--encryption-provider-config` with an `EncryptionConfiguration` whose first provider for `secrets` is `kms` (v2) or at least `aescbc`/`secretbox`, not `identity`; re-write existing secrets after enabling. Managed clusters (Terraform):
```hcl
resource "aws_eks_cluster" "c" {               # EKS may now encrypt by default; envelope with your CMK is still auditable (verify)
  encryption_config {
    resources = ["secrets"]
    provider { key_arn = aws_kms_key.k.arn }
  }
}
resource "google_container_cluster" "c" {
  database_encryption {
    state    = "ENCRYPTED"
    key_name = google_kms_crypto_key.k.id
  }
}
```
  AKS: KMS etcd encryption with a Key Vault key (`key_management_service` block in azurerm; verify). Other required arguments omitted in these fragments.

### 3.5 Helm
Render then scan (`helm template` -> trivy/kube-linter/checkov). Check `values.yaml` defaults ship a hardened `securityContext`; flag toggles such as `privileged`, `hostNetwork`, `rbac.create` that emit wildcard rules; flag passwords in `values.yaml`; check `--set` usage in CI that puts secrets in logs; pin chart versions and dependency digests (`Chart.lock`).

### 3.6 Ingress and load balancer TLS
- **Attack:** an Ingress or listener serves HTTP only (or both, without redirect): credentials and session cookies cross networks in cleartext and HSTS can never be set.
- **`ingress-nginx` is retired (CWE-1104, CWE-94).** The Kubernetes community controller got its last maintenance in March 2026: no more releases and **no security fixes**. Finding it is an end-of-life finding, high when it faces the internet or when several teams may create Ingress objects. *Exploit:* it writes Ingress fields into nginx config, so someone who may create an Ingress injects config, runs code in the controller and reads its Secrets (by default those of the whole cluster). Snippet annotations (`configuration-snippet`, `server-snippet`) are the direct way, but switching them off is **not enough**: CVE-2026-24512 came through the ordinary `path` field, and CVE-2025-1974 (IngressNightmare) through the admission webhook, without a login, from the pod network.
  - *Which product?* Image `registry.k8s.io/ingress-nginx/...` or chart `kubernetes.github.io/ingress-nginx` is the retired one. The class name `nginx` alone proves nothing: F5's "NGINX Ingress Controller" is a different product and uses the same word. `[You]` `kubectl get pods -A --selector app.kubernetes.io/name=ingress-nginx`.
  - *Fix:* move to Gateway API or a maintained controller. None is a drop-in replacement: test redirects, body limits, regex paths, auth annotations and client-IP handling before switching. *Until then:* last release or a maintained fork, snippets off, webhook unreachable from pods, only platform admins create Ingress objects, controller Secret access limited to the namespaces it serves.
- nginx, Apache and Envoy config mistakes, and identity headers with other spellings: web-frontend-and-middleware.md and access-control-and-apis.md.
- **Exposure:** a `Service` of `type: LoadBalancer` or `NodePort` is an entrance of its own, next to the gateway. If the service behind it believes identity headers or expects that the gateway has checked the login, anyone can call it and type the header (access-control-and-apis.md §14): usually critical. Fix: `ClusterIP` plus a NetworkPolicy that admits only the gateway. Add a row to the service contract table.
- **Grep** (plus the block at the top): Ingress without `tls:`; `aws_lb_listener` with `protocol = "HTTP"` and no `redirect`; `ssl_policy` set to an old TLS 1.0/1.1 policy.
```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
  annotations: { cert-manager.io/cluster-issuer: letsencrypt }   # HTTP to HTTPS redirect: set it the way your controller documents
spec:
  ingressClassName: <maintained-controller>   # not the retired community ingress-nginx
  tls: [{ hosts: [app.example.com], secretName: app-tls }]
  rules:
  - host: app.example.com
    http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: app, port: { number: 8080 } } } }] }
```
  AWS ALB: HTTPS listener with a current TLS 1.2+/1.3 `ssl_policy` (pick from the AWS-documented list; verify names) and an HTTP listener whose `default_action` is `redirect` to `HTTPS` with `status_code = "HTTP_301"`. Internal service-to-service TLS (mesh mTLS): §3.9.

### 3.7 Doors into the cluster, and from the cluster to the cloud
- **API server (CWE-668).** A public endpoint lets a leaked token or a new API-server bug be used from anywhere. EKS is public **by default**: `endpoint_public_access` absent means true and `public_access_cidrs` absent means everyone. Fix: `endpoint_private_access = true`, public off or limited to named addresses. GKE: private endpoint or `master_authorized_networks_config`; AKS: private cluster or authorised IP ranges.
- **Kubelet and etcd, self-managed (CWE-306).** The kubelet's own defaults allow anonymous callers and authorise everything; port 10250 then runs commands in every pod, unseen by admission and audit. Fix: `authentication.anonymous.enabled: false`, `authorization.mode: Webhook`, `readOnlyPort: 0`, 10250 open only to the API server and monitoring. etcd (2379) only for the API server and backup: any trusted client certificate is cluster admin.
- **Cluster to cloud (CWE-269).** One stolen pod token opens a cloud role when the role's trust says `system:serviceaccount:*:*`. The trust names one namespace **and** one service account, plus the audience. Node roles hold only what a node needs, because every pod that reaches the metadata service gets them (hop limit, §4). `aws_eks_access_policy_association` and `system:masters` mappings: few, named principals.

### 3.8 GitOps controllers and operators (Argo CD, Flux, External Secrets)
These controllers can write to the whole cluster. Whoever controls the source repository, a project definition or an internal port controls the cluster (CWE-269, CWE-441).
- **Argo CD:** the built-in `default` project allows every repository, cluster and kind. No application uses it; empty its lists; each AppProject names exact repos, namespaces and kinds. No anonymous access, `policy.default` empty or read-only, web terminal (`exec.enabled`) off. NetworkPolicies so that only Argo CD parts reach the repo-server and Redis: **render the chart and look**, defaults changed between versions. Read-only users could see Secret values in diffs before 3.2.12 / 3.3.10 / 3.4.2 (CVE-2026-42880, CVE-2026-45737); check the current advisories.
- **Flux with several teams:** `--no-cross-namespace-refs=true`, `--no-remote-bases=true`, `--default-service-account=<account without rights>`.
- **External Secrets:** a `ClusterSecretStore` without `conditions` lets every namespace read whatever its cloud identity can read. Prefer one `SecretStore` per namespace with its own identity, or list the namespaces; switch off cluster stores if unused (`processClusterStore: false`). It ships no NetworkPolicies.
- **Every operator:** compare its ClusterRole with its job, and patch it like an internet-facing component. Branch protection on the GitOps repository is a cluster control.

### 3.9 Admission policies, image signatures and service mesh
- **Policies that do not block (CWE-636).** The attacker deploys what the policy forbids because it only reports (audit, warn, dryrun), lets everything through while its webhook is down (`failurePolicy: Ignore`), or skips a namespace the attacker may create or label. Fix: enforce mode, `Fail`, few named exclusions, limited rights on namespaces and `PolicyException`. The policy engine has wide rights itself: keep it patched, limit who writes policies, no HTTP calls built from request data.
- **Signatures (CWE-345).** Signing protects nothing until the cluster refuses unsigned images. One enforcing rule (Kyverno, Sigstore policy-controller or the cloud's own) with exact identity and issuer for production namespaces; at least a registry allow-list. Signing: supply-chain-and-cicd.md §5. **Check:** an unsigned test image is refused.
- **Mesh (CWE-319, CWE-863).** Istio accepts plaintext until a `PeerAuthentication` says `STRICT`; no such object means permissive. mTLS proves who calls, not that they may: add a default-deny `AuthorizationPolicy`, then ALLOW rules with exact callers. Use positive matches in ALLOW and "not" matches only in DENY, so that a mistake refuses instead of opening. Set path normalisation to what the backend does (`//`, `%2F`). `REGISTRY_ONLY` egress is not a boundary; keep NetworkPolicy. `EnvoyFilter` for mesh admins only.

## 4. AWS (Terraform / CloudFormation / CDK)

| Issue | Exploitation | Field | Checkov | Security Hub / CIS v5.0.0 |
|---|---|---|---|---|
| Public S3 | Bucket enumeration -> data dump or content tampering | all four `aws_s3_bucket_public_access_block` flags true | CKV_AWS_53/54/55/56 (v) | S3.1/S3.8 / 2.1.4 |
| S3 no TLS enforcement | Plain-HTTP access | bucket policy `aws:SecureTransport=false` deny | verify | S3.5 / 2.1.1 |
| SG 0.0.0.0/0 to admin ports | Internet brute force / exploit SSH, RDP, DB | `cidr_blocks`/`ipv6_cidr_blocks` on 22/3389/3306/5432/1433/6379/27017 | CKV_AWS_24 (SSH), RDP CKV_AWS_25 (verify) | EC2.53 / 5.3, EC2.54 / 5.4, EC2.21 / 5.2 |
| Default SG permissive | Accidental exposure | `aws_default_security_group` with no rules | verify | EC2.2 / 5.5 |
| RDS public | DB reachable from internet | `publicly_accessible = false` | CKV_AWS_17 (v) | RDS.2 / 2.2.3 |
| RDS unencrypted | Snapshot/disk exposure | `storage_encrypted = true` | CKV_AWS_16 (v) | RDS.3 / 2.2.1 |
| IAM admin wildcard | Any compromise of the principal = account takeover | no `Action "*"` + `Resource "*"`; no `iam:PassRole` on `*` (see 4.1) | CKV_AWS_1/62/63 (v) | IAM.1: **not automated in CIS v3/v5** |
| Public AMI / snapshot | Anyone lists public images/snapshots by account ID and mounts them: baked-in keys, DB dumps, `.env` files | `aws_ami_launch_permission { group = "all" }`, `aws_snapshot_create_volume_permission` to unknown accounts; enable `aws_ebs_snapshot_block_public_access` / `aws_ec2_image_block_public_access` (resource names and states: verify) | verify | EC2.1 (EBS snapshots not public): verify |
| CloudTrail gaps | Attacker activity unrecorded or log tampering | `is_multi_region_trail`, `enable_log_file_validation`, `kms_key_id` | CKV_AWS_67/36/35 (v) | CloudTrail.1/4/2 / 3.1, 3.2, 3.5 |
| KMS rotation off | Long-lived key material | `enable_key_rotation = true` | CKV_AWS_7 (v) | KMS.4 / 3.6 |
| IMDSv1 | SSRF -> `169.254.169.254` -> instance role creds | `http_tokens = "required"` | CKV_AWS_79 (v) | EC2.8 / 5.7 |
| EBS unencrypted | Snapshot sharing leaks data | `encrypted = true`, `aws_ebs_encryption_by_default` | CKV_AWS_8 (v) | EC2.7 / 5.1.1 |
| No VPC flow logs / Config | No forensic trail | `aws_flow_log`, `aws_config_configuration_recorder` | verify | EC2.6 / 3.7, Config.1 / 3.3 |
| AMI chosen by name (CWE-345) | Anyone publishes a newer image with a matching name; your next deploy boots it with your role | `data "aws_ami"` with `most_recent = true` needs `owners = ["<account id>"]`; better a pinned ID. `[You]` account setting "Allowed AMIs" | verify | - |
| Secrets in boot scripts and templates (CWE-312) | `user_data` is readable from the metadata service and through describe calls; so are ECS `environment` and stack outputs | fetch at start with the role; ECS `secrets` + `valueFrom`; CloudFormation dynamic references (`NoEcho` only hides the display, not Outputs or Metadata) | verify | - |


```hcl
# FIXED (vulnerable values per the table: cidr 0.0.0.0/0, publicly_accessible = true, http_tokens = "optional", actions/resources "*")
# SSH/RDP/DB ingress: no 0.0.0.0/0 or ::/0; better, no SSH at all (SSM Session Manager)
resource "aws_s3_bucket_public_access_block" "b" {
  bucket                  = aws_s3_bucket.b.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_db_instance" "db" {
  publicly_accessible        = false
  storage_encrypted          = true
  kms_key_id                 = aws_kms_key.k.arn
  auto_minor_version_upgrade = true            # RDS.13 / CIS 2.2.2
}
resource "aws_instance" "web" {
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1   # AWS recommends 2 for container hosts; 1 stops pods reaching node IMDS. Decide deliberately.
  }
  root_block_device { encrypted = true }
}
resource "aws_ebs_encryption_by_default" "on" { enabled = true }
resource "aws_kms_key" "k" { enable_key_rotation = true }
# aws_cloudtrail: is_multi_region_trail, enable_log_file_validation, kms_key_id all set
```
Account-wide IMDSv2: `aws ec2 modify-instance-metadata-defaults --http-tokens required` (per Region; newer CLI versions also offer an enforcement flag, verify) or Organizations declarative policies; does not change running instances. RDS snapshots can also be made public (`restore` attribute = `all`): check outside Terraform too.

### 4.1 IAM privilege-escalation paths
- **Attack:** the principal is not admin, but holds a permission that *grants* admin. Attacker steps with a compromised CI role or app role: 1) `iam:PassRole` on `*` + `lambda:CreateFunction` + `lambda:InvokeFunction` (or `ec2:RunInstances`, `glue:CreateDevEndpoint`, `cloudformation:CreateStack`, `ecs:RunTask`): launch compute with an admin role attached and run code as it; 2) `iam:CreatePolicyVersion`/`iam:SetDefaultPolicyVersion`, `iam:Put*Policy`/`iam:Attach*Policy` on itself: rewrite its own permissions; 3) `iam:CreateAccessKey`/`iam:CreateLoginProfile`/`iam:UpdateLoginProfile` on other users: become them; 4) `iam:UpdateAssumeRolePolicy` or `sts:AssumeRole` on `*`: trust itself into a stronger role; 5) `ssm:SendCommand`/`ssm:StartSession` on `*`: run commands on instances with stronger instance roles. 6) **no PassRole needed:** `lambda:UpdateFunctionCode`, `lambda:UpdateFunctionConfiguration` (layers), `codebuild:StartBuild`/`UpdateProject`, `glue:UpdateJob`, `ecs:ExecuteCommand`, a notebook login URL: run code inside a resource that **already** has a stronger role. A review that looks only for PassRole misses this: compare the roles of everything this principal may change with its own, and fix with exact resource ARNs and separate deploy roles. Catalogue of paths: pathfinding.cloud.
- **Look for** (Grep-first block finds candidates): `iam:PassRole` with `resources = ["*"]` or no `iam:PassedToService` condition; `iam:*`, `iam:Put`, `iam:Attach`, `iam:CreatePolicyVersion`, `iam:CreateAccessKey`, `iam:UpdateAssumeRolePolicy` granted to app/CI roles; trust policies with `"AWS": "*"` or whole-account principals without conditions.
- **OIDC trust (CI assumes a cloud role without a key):** the allowed subject must contain the full `org/repo:` followed by a branch, tag or environment, for example `repo:acme/shop:environment:production`. `repo:acme/*` lets every repository of the organisation in. `repo:acme*` **without a slash is worse**: it also matches other organisations whose name starts the same way (`acme-evil/x`), and anyone can register such a name. Whoever matches gets the deploy role, so rate it like leaked deploy credentials (critical). Details and the fixed form: supply-chain-and-cicd.md §7.6.
```hcl
statement {                       # FIXED: PassRole only for one role, only to one service
  actions   = ["iam:PassRole"]
  resources = [aws_iam_role.lambda_exec.arn]
  condition {
    test     = "StringEquals"
    variable = "iam:PassedToService"
    values   = ["lambda.amazonaws.com"]
  }
}
```
  Also: permission boundaries on roles that developers or CI can create; SCPs denying IAM writes outside a platform role. Tools: PMapper, Cloudsplaining (verify maintenance). GCP equivalents: `iam.serviceAccounts.actAs` / `roles/iam.serviceAccountUser` or `serviceAccountTokenCreator` at project level, `setIamPolicy` on projects. Azure: `Microsoft.Authorization/roleAssignments/write` (Owner, User Access Administrator), Contributor on resources with high-privilege managed identities (more in §5).

CloudFormation equivalents (verify against the CFN schema): `PublicAccessBlockConfiguration` (all four true), `BucketEncryption`, launch template `MetadataOptions: {HttpTokens: required}`, RDS `StorageEncrypted: true` / `PubliclyAccessible: false`. CDK: run `cdk synth` and scan `cdk.out/*.template.json` with checkov/trivy; cdk-nag as an in-code alternative.

### 4.2 Resource policies and trust: who may call, and for whom (CWE-441, CWE-732)
Read each policy as one sentence: who, may do what, on which condition.
- **Foreign account in a trust policy.** Whose is it? Another customer of the same vendor gives the vendor *your* role ARN, and the vendor then works in your account for them. Fix: condition `sts:ExternalId`, unique per customer and **issued by the vendor**. No owner known: remove it.
- **AWS service as principal** (`sns.amazonaws.com`, `cloudtrail.amazonaws.com`). A stranger points their own topic or trail at your resource and the service delivers for them. Fix: `aws:SourceArn` with the exact ARN, or `aws:SourceAccount` / `aws:SourceOrgID`. Some services do not send these keys (often with KMS): check the service page first, or you break it. A role trusted by EC2 or Lambda in the same account is the normal case, not a finding.
- **`Principal: "*"`** on SNS, SQS, ECR, Secrets Manager, EventBridge, KMS: every AWS account may read messages, pull images or decrypt. Fine only with a strict condition (`aws:PrincipalOrgID`, `aws:SourceArn`); read it before you report.

### 4.3 Can the data be brought back? (ransom and deletion)
- **Exploit.** With a stolen key someone rewrites every object under an encryption key only they hold (S3 SSE-C, or a KMS key in their account), or deletes data and snapshots, then asks for money.
- **Fix.** Versioning on buckets that matter; backups in a **separate account** with Object Lock or a locked vault; app and CI roles cannot change lifecycle, encryption or versioning, nor delete versions; `deletion_protection = true` and backups on production databases (Terraform defaults: protection off, `backup_retention_period` 0). Block SSE-C: `blocked_encryption_types = ["SSE-C"]`. S3 does this for new buckets since April 2026, but **changed nothing in accounts that already held SSE-C objects**. `[You]` restore one backup and note how long it took.
- **KMS keys (CWE-320).** Deleting a key destroys all data under it after 7 to 30 days; imported key material can be removed without that wait (it comes back only if you kept a copy). Separate who manages a key from who uses it: no `kms:*`, `PutKeyPolicy`, `ScheduleKeyDeletion` or `DeleteImportedKeyMaterial` on app and CI roles; alarm on scheduled deletion. The account-root statement in a key policy is the AWS default, not a finding.
- **Bucket names (CWE-345).** A name that can be guessed (`<company>-logs-<region>`) or that belonged to a deleted bucket can be registered by someone else, who then receives your data or serves your files. Pass `ExpectedBucketOwner`, limit roles with `aws:ResourceAccount`, keep retired names reserved, use account regional namespaces for new buckets (since March 2026).
- **Severity:** usually medium alone; high when one app or CI role can delete both the data and its backups.

### 4.4 Cognito (CWE-269, CWE-1188)
1. **Open sign-up:** hiding the button changes nothing. With `allow_admin_create_user_only` false **or absent**, anyone with the client ID (it is in the page) registers through the API.
2. **Self-chosen role:** a user can change attributes such as `custom:role` or `custom:tenant_id` unless the app client's `write_attributes` leaves them out.
3. **Identity pool:** it gives AWS credentials to guests, or to everyone who registered. Read both roles.

**Fix:** admin-only creation for internal apps; role and tenant from groups or your database; `allow_unauthenticated_identities = false`; trust policy with the pool ID (`aud`) and `amr` = authenticated; rights limited per identity. **Test:** call `SignUp` with the public client ID of your own test pool: refused.

## 5. Azure (Bicep / ARM / Terraform azurerm)

- **Public blob access:** `allowBlobPublicAccess: false` on the storage account overrides every container setting (enforce with Azure Policy deny). Flag explicit `true` or container `publicAccess: 'Blob'|'Container'`. `$web` static-site container is always public. Contributor / Storage Account Contributor include `listKeys`, i.e. full data access via account keys.
- **NSGs:** no inbound rule with `sourceAddressPrefix: '*'|'Internet'|'0.0.0.0/0'` to 22/3389/1433/3306/5432; use Azure Bastion or JIT.
- **TLS / auth:** `minimumTlsVersion: 'TLS1_2'`, `supportsHttpsTrafficOnly: true`, `allowSharedKeyAccess: false` where feasible (Entra ID auth). (Not covered by the fetched Microsoft page: verify.)
- **"Allow Azure services" (CWE-284):** a database firewall rule from `0.0.0.0` to `0.0.0.0` looks closed but admits all of Azure, **including other customers' subscriptions**; a search for `0.0.0.0/0` misses it. Use a private endpoint or VNet rule.
- **App registration open to every tenant (CWE-863):** with `AzureADMultipleOrgs` a user from the attacker's own tenant gets a valid token. App Service login alone does not stop them. Use `AzureADMyOrg`, or check `tid` against a list and require assignment.
- **Managed identities (CWE-269):** *Managed Identity Operator* lets the holder attach an identity to compute they control and take its token; *Managed Identity Contributor* may add a federated credential, so an outside issuer signs in as it. Grant both on the single identity, never on a resource group or subscription. For each attached identity compare its rights with what the workload needs.
- **Key Vault:** `enableRbacAuthorization: true`, `enablePurgeProtection: true`, soft delete on, `publicNetworkAccess: 'Disabled'` + private endpoint, managed identity access, no secrets in app settings.
- Checkov `CKV_AZURE_*` and CIS Azure control IDs: not verified here; cite scanner output rather than memory.

```bicep
// Fragments: name, location, sku, kind, tenantId and other required properties omitted (single-line objects need Bicep >= 0.27, verify)
// VULNERABLE
resource sa 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  properties: { allowBlobPublicAccess: true, minimumTlsVersion: 'TLS1_0' }
}
resource nsgRule 'Microsoft.Network/networkSecurityGroups/securityRules@2023-04-01' = {
  properties: { direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: '*', destinationPortRange: '3389' }
}
// FIXED
resource sa 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  properties: { allowBlobPublicAccess: false, minimumTlsVersion: 'TLS1_2', supportsHttpsTrafficOnly: true, allowSharedKeyAccess: false }
}
resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  properties: { enableRbacAuthorization: true, enablePurgeProtection: true, enableSoftDelete: true, publicNetworkAccess: 'Disabled' }
}
```

## 6. GCP (Terraform google)

- **Public buckets:** `allUsers`/`allAuthenticatedUsers` members; fix with `public_access_prevention = "enforced"` and `uniform_bucket_level_access = true` (disables object ACLs), or org constraint `storage.publicAccessPrevention`.
- **Firewall:** `source_ranges = ["0.0.0.0/0"]` to 22/3389/DB ports; restrict to IAP TCP forwarding range `35.235.240.0/20` (verify current range).
- **Service accounts:** `google_service_account_key` resources create long-lived JSON keys (exfiltratable, often committed): use workload identity / impersonation; flag default compute SA with `cloud-platform` scope and `roles/editor`/`roles/owner` bindings; org constraint `iam.disableServiceAccountKeyCreation`. A service, function or VM with **no** `service_account` runs as the default one: name one each time.
- Audit logs: Data Access logs via `google_project_iam_audit_config` (verify per service).
- **API keys (CWE-522):** a browser key is not secret, but an unrestricted one works for every API someone enables in the project later, at your cost. Restrict it **twice**: which APIs (`api_targets`), and which site, app or address. Public keys live in a project without paid or sensitive APIs. Test: call another enabled API with the key: refused.
- Checkov `CKV_GCP_*` and CIS GCP IDs: not verified; cite scanner output.

```hcl
# VULNERABLE (required arguments such as name/location/network omitted)
resource "google_storage_bucket_iam_member" "pub" {
  bucket = "b"
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}
resource "google_compute_firewall" "ssh" {
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22", "3389"]
  }
}
resource "google_service_account_key" "k" { service_account_id = google_service_account.app.name }
# FIXED
resource "google_storage_bucket" "b" {
  public_access_prevention    = "enforced"
  uniform_bucket_level_access = true
}
resource "google_compute_firewall" "ssh" {
  source_ranges = ["35.235.240.0/20"]      # IAP only
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
# no SA key: grant roles/iam.workloadIdentityUser to the workload's identity instead
```

## 7. Serverless (Lambda and friends)

| Issue | Exploitation | Fix | Check |
|---|---|---|---|
| Secrets in function env | Anyone with `lambda:GetFunctionConfiguration` (or a console viewer, or a leaked IaC file) reads them | fetch at runtime from Secrets Manager/SSM with KMS-scoped role | CKV_AWS_45 (v) |
| Over-broad execution role | Function RCE or injected event -> role actions on `*` | one least-privilege role per function, explicit ARNs | CKV_AWS_1/62/63 |
| Public invocation | Function URL `AuthType: NONE` or `aws_lambda_permission` with `principal = "*"` and no `source_arn`/`source_account` | IAM auth / authorizer; condition the permission | verify |
| Event injection | Untrusted fields in S3 keys, SQS/SNS bodies, API GW params, DynamoDB streams flow into shell, SQL, `eval`, path joins | treat every event field as untrusted input; validate schema | SAST |
| No concurrency limit / DLQ | Cost DoS, silent failure | reserved concurrency, DLQ | CKV_AWS_115, CKV_AWS_116 (v) |
| Not in VPC (when it reaches private data) | Egress uncontrolled | VPC config where required | CKV_AWS_117 (v) |

```hcl
# FIXED (was: DB_PASSWORD = "<literal>", role = admin, authorization_type = "NONE"; runtime/handler/filename omitted)
resource "aws_lambda_function" "f" {
  environment { variables = { DB_SECRET_ARN = aws_secretsmanager_secret.db.arn } }
  role = aws_iam_role.f_least_priv.arn
  reserved_concurrent_executions = 50
}
resource "aws_lambda_function_url" "u" {
  function_name      = aws_lambda_function.f.function_name
  authorization_type = "AWS_IAM"
}
```
```python
# VULNERABLE event injection
key = event["Records"][0]["s3"]["object"]["key"]
subprocess.run(f"convert /tmp/{key} out.png", shell=True)
# FIXED
key = urllib.parse.unquote_plus(event["Records"][0]["s3"]["object"]["key"])
if not re.fullmatch(r"[A-Za-z0-9_\-/]{1,200}\.(png|jpg)", key): raise ValueError("bad key")
subprocess.run(["convert", os.path.join("/tmp", os.path.basename(key)), "out.png"], check=True)
```

## 8. Auditor checklist

**Containers**
- [ ] Non-root numeric `USER`, no `sudo`; base images minimal, multi-stage, pinned by digest (no `latest`).
- [ ] No secrets in `ARG`/`ENV`/layers (BuildKit secret mounts); `.dockerignore` present; `ADD` only with `--checksum`; no `curl | sh`; registries allow-listed.
- [ ] Compose: no `privileged`, host namespaces, docker.sock, or literal secrets (severity rule: comment in the "Grep first" block).
- [ ] No database or broker published on all interfaces (`"6379:6379"`); no Docker API on TCP without client certificates.

**Kubernetes / Helm**
- [ ] Namespaces enforce PSS `restricted` (or `baseline` with documented exceptions); every container `allowPrivilegeEscalation: false`, `runAsNonRoot`, non-zero UID, `drop: [ALL]`, seccomp `RuntimeDefault`.
- [ ] Beyond PSS: `readOnlyRootFilesystem`, memory requests/limits, digest-pinned images; no `privileged`, host namespaces, `hostPath`, `hostPort`, runtime sockets.
- [ ] Default-deny NetworkPolicy (ingress + egress) with explicit allows; metadata IP blocked.
- [ ] RBAC: no wildcards, no workload `cluster-admin`, no cluster-wide `secrets` read, escalation rights reviewed (`nodes/proxy` even with `get`, `serviceaccounts/token`, webhooks, namespace labels); wildcards searched in block form too; `automountServiceAccountToken: false` unless needed.
- [ ] No committed `kind: Secret`; secrets as files from an external store; etcd/Secrets encryption at rest with KMS (EKS `encryption_config`, GKE `database_encryption`, AKS KMS).
- [ ] No `LoadBalancer`/`NodePort` service that relies on the gateway for its login check.
- [ ] Every Ingress/LB listener serves TLS 1.2+ with HTTP→HTTPS redirect; no snippet annotations; the ingress controller is a maintained product (community `ingress-nginx` is retired) and patched.
- [ ] Helm rendered and scanned; hardened defaults in `values.yaml`.
- [ ] API server not open to everyone; kubelet without anonymous access; `hostUsers: false` where possible; node patch rhythm known.
- [ ] Argo CD/Flux projects limited to exact repos, namespaces and kinds; `ClusterSecretStore` limited; operators' rights compared with their job.
- [ ] Admission policies enforce and fail closed; unsigned images refused; mesh `STRICT` plus default-deny authorisation.
- [ ] Cloud roles for pods trust one namespace and one service account.

**AWS**
- [ ] S3 BPA all four flags (bucket and account); TLS-only bucket policy; no public AMIs, EBS/RDS snapshots (block-public-access settings on).
- [ ] No SG/NACL `0.0.0.0/0` or `::/0` on admin/DB ports; default SG closed.
- [ ] RDS/EBS/EFS encrypted; RDS not public; auto minor upgrade.
- [ ] No IAM `*:*`; `iam:PassRole` scoped to role ARNs with `iam:PassedToService`; no self-modifying IAM permissions (policy versions, attach/put policy, access keys, trust policy edits) on app/CI roles; permission boundaries/SCPs.
- [ ] CI roles (OIDC): subject pinned to `org/repo:` plus branch, tag or environment; no `*` before the slash; audience checked.
- [ ] Multi-Region CloudTrail with validation + KMS; Config and flow logs on; KMS rotation on; IMDSv2 required with a deliberate hop limit.
- [ ] Vendor roles have `sts:ExternalId`; service principals have `aws:SourceArn`/`SourceAccount`; no open SNS, SQS, ECR, secret, bus or key policy.
- [ ] App and CI roles cannot change code of functions or builds with stronger roles, nor delete keys, versions or backups; backups in another account; one restore done.
- [ ] Cognito: sign-up, writable attributes and guest role checked. AMI lookups name `owners`; no secrets in `user_data` or task definitions.

**Azure / GCP**
- [ ] `allowBlobPublicAccess: false`; TLS 1.2 minimum; HTTPS only; NSGs closed to Internet admin ports; Key Vault RBAC + purge protection; no broad `roleAssignments/write`; no `0.0.0.0` database rule; multi-tenant apps check `tid`; Managed Identity roles only on single identities.
- [ ] GCS `public_access_prevention = "enforced"` + uniform access; no `allUsers` bindings; firewall closed; no SA key resources; no primitive Owner/Editor or project-level `serviceAccountUser`/`TokenCreator` for workloads; API keys restricted by API and by caller.

**Serverless**
- [ ] No literal secrets in function env (CKV_AWS_45); one least-privilege role per function; no unauthenticated function URLs / `principal = "*"` without conditions.
- [ ] Event fields validated before reaching shell/SQL/path/eval sinks; concurrency limit and DLQ set.

**Process**
- [ ] hadolint, `trivy config`, checkov (or kics) run, kube-linter/kubescape on rendered manifests; Checkov / Security Hub / CIS IDs cited only where verified; runtime CSPM (Prowler / Security Hub) recommended for drift IaC review cannot see.

## 9. DNS records that point to nothing: subdomain takeover (CWE-350, CWE-284)

**Exploit.** `shop.example.com` is a CNAME for a hosting address (`example-shop.<provider>`). The hosting is cancelled, the DNS record stays. Anyone can now register the same name at the provider and answer under **your** subdomain, with a valid certificate: phishing, reading cookies set for `.example.com`, passing CORS and CSP rules or OAuth redirect lists that trust `*.example.com`. The same applies to
- **NS records** for a sub-zone that was deleted at the DNS provider (worst case: the attacker controls all names below it);
- **A/AAAA records** for a cloud address you gave back (no Elastic IP reserved any more);
- **MX and SPF `include:`** for a cancelled mail service (mail in your name);
- **names in code**: a script, download, bucket, package or redirect address on a domain or bucket that no longer exists.

**Indicators.** The DNS line in "Grep first". For each record in the repo ask: is the **target** created in the same repo or still in use, and by whom? A `CNAME` written as plain text (`"myapp.azurewebsites.net"`) instead of a reference to the resource is the usual cause: deleting the app leaves the record. List the names the app trusts with a wildcard (cookies with `Domain=`, CORS, CSP, OAuth redirect URIs).

Code shows only the records kept in the repo. The full answer needs the zone export of the DNS provider: list it as a human action and set confidence `possible` until it is there.

**Fix.** Delete the record **before** the hosting. In Terraform let the record refer to the resource (`records = [aws_cloudfront_distribution.site.domain_name]`), so both go together. Use the provider's proof of ownership (a TXT verification record, `asuid` on Azure App Service, domain verification on GitHub Pages). Remove wildcard records and wildcard trust: cookies without `Domain` (`__Host-`), exact lists for CORS and redirects. Compare the DNS zone with the running resources every month.
```hcl
# VULNERABLE: the name outlives the bucket or app
resource "aws_route53_record" "promo" {
  zone_id = var.zone_id
  name    = "promo"
  type    = "CNAME"
  ttl     = 300
  records = ["example-promo.s3-website-us-east-1.amazonaws.com"]
}
# FIXED: tied to the resource; removing the site removes the record
resource "aws_route53_record" "promo" {
  zone_id = var.zone_id
  name    = "promo"
  type    = "A"
  alias {
    name                   = aws_cloudfront_distribution.promo.domain_name
    zone_id                = aws_cloudfront_distribution.promo.hosted_zone_id
    evaluate_target_health = false
  }
}
```
**Test.** A policy test fails on a CNAME whose value is a plain text address of a hosting provider. Live, for your own names only: `dig +short CNAME promo.example.com`, then open the address: "no such app / bucket / site" from the provider means the name can be claimed. Do not claim it to prove the point; delete the record. Playbook: fix-playbooks-platform.md §25.

## 10. File permissions on servers, images and volumes (CWE-732, CWE-276)

**Exploit.** A second process, a neighbouring container or a web shell with few rights reads a key file that everyone may read, or changes a script that root runs later. A web process that may write to its own code folder turns a file-write bug into code execution.

**Indicators.** The permission line in "Grep first": `chmod 777` or `666`, `chmod -R` on the app folder, `umask 0`, Kubernetes `defaultMode: 0777`, secret volumes without a `defaultMode` (the default `0644` lets every user in the container read them), `COPY --chown=app` for the whole code folder, keys written by code without a mode (`open(path, "w")`).

**Fix.** Code belongs to root and is read-only for the app user (`readOnlyRootFilesystem: true`, §3.1), writing only to one data folder without execute rights. Secret files `0400`, or `0440` with `fsGroup`. Create sensitive files with the mode at once (`os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)`, Node `fs.writeFile(path, data, { mode: 0o600 })`), not with `chmod` afterwards. **Test:** in a local container of the image, as the app user: `find / -xdev -type f -perm -0002 -not -path "/proc/*"` lists nothing, and `touch` in the code folder fails.

**Checklist for §9 and §10**
- [ ] Every DNS record in the repo refers to a resource or has a named owner; zone export compared with running resources; no wildcard trust in subdomains
- [ ] No world-writable files, code not writable by the app user, secret files readable by their user only

## 11. Terraform as a way to run code (CWE-829, CWE-494, CWE-345)

- **Whoever can write the state can run code.** They add an entry that names their own provider; the next `init` downloads it and `plan` starts it with the pipeline's cloud rights. Write access for the pipeline role only, versioning and access logs on the bucket, one state per environment, `terraform_remote_state` only where needed (it reads the **whole** state, secrets included).
- **`plan` is not a harmless read.** Providers and `data "external"` run programs, so a plan on a pull request from a stranger is code execution with your credentials. Plan untrusted changes without credentials or only after approval, with a read-only role, and list every `external`, `local-exec` and `remote-exec` with its reason.
- **Modules are not in the lock file.** `.terraform.lock.hcl` pins providers only; a module without a fixed version is whatever its owner publishes next. Git sources: `?ref=<full commit>`; registry modules: exact `version`. The lock file is committed.
```hcl
module "vpc" { source = "git::https://github.com/acme/tf-vpc.git" }                          # VULNERABLE: newest commit
module "vpc" { source = "git::https://github.com/acme/tf-vpc.git?ref=<40-character commit>" } # FIXED
```

## 12. What a search cannot find: list and tick

These holes are a line that is **not** there. List the resources, then answer the question for **each one** and put the table in the report. An empty cell is a finding candidate, not a pass. A setting may also sit in a module, a Helm default or the console: write `possible` until someone has looked.
```bash
rg -n -g '*.tf' '^\s*(data|resource)\s+"(aws_ami|aws_iam_role|aws_eks_cluster|aws_cognito_\w+|aws_s3_bucket|aws_db_instance|aws_rds_cluster|aws_(sns_topic|sqs_queue|kms_key)(_policy)?|google_(container_cluster|cloud_run\w*|cloudfunctions\w*|compute_instance|apikeys_key)|azuread_application\w*|azurerm_\w*(server|account|cluster))"|^\s*module\s+"' .
rg -n -g '*.y*ml' '^\s*-?\s*kind: *(Namespace|Deployment|StatefulSet|DaemonSet|CronJob|Ingress|ClusterSecretStore|AppProject|Application|ClusterPolicy|ValidatingWebhookConfiguration|MutatingWebhookConfiguration)\b' .
rg --files --hidden -g '.terraform.lock.hcl' .
```

| For each | Is this there? | If not |
|---|---|---|
| `data "aws_ami"` | `owners` | image name confusion, §4 |
| role trusting another account | `sts:ExternalId` (vendor) or a named role | §4.2 |
| policy with a service principal | `aws:SourceArn` or `aws:SourceAccount` | §4.2 |
| `aws_eks_cluster` | `endpoint_public_access`, `public_access_cidrs` | public to everyone, §3.7 |
| `aws_cognito_user_pool`, app client | `allow_admin_create_user_only`, `write_attributes` | open sign-up, self-set role, §4.4 |
| important bucket, production database | versioning, public access block; `deletion_protection`, backup days | §4, §4.3 |
| GCP service, function, VM; API key | `service_account`; `restrictions` | default account; open key, §6 |
| namespace | NetworkPolicy, Pod Security label | §3.1, §3.2 |
| workload | the hardened `securityContext`, `automountServiceAccountToken: false` | §3.1, §3.4 |
| Ingress | `tls:`, and a controller you can name | §3.6 |
| mesh namespace | `PeerAuthentication` STRICT, deny-all `AuthorizationPolicy` | plaintext accepted, §3.9 |
| Argo CD or Flux install; `ClusterSecretStore` | NetworkPolicies, own project; `conditions` | §3.8 |
| module block | `version` or `?ref=<commit>` | §11 |
| public Lambda, Cloud Run, bucket site | a front (CDN, gateway) **and** a closed direct address | data-stores-and-edge.md §7 |

**Checklist for §11 and §12**
- [ ] State writable by the pipeline only; no plan of untrusted changes with real credentials; modules pinned; lock file committed
- [ ] The table above filled in for every listed resource, `[You]` items named for what only the console shows
