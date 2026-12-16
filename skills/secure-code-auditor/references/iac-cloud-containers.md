# IaC, Cloud and Container Security

**Load when:** the repo contains `Dockerfile*`, `docker-compose*.yml`, Kubernetes manifests (`kind: Deployment|Pod|Role|...`), Helm charts (`Chart.yaml`, `values.yaml`), Kustomize, `*.tf`/`*.tfvars`, CloudFormation/SAM/CDK output (`AWSTemplateFormatVersion`, `Transform: AWS::Serverless`), ARM/Bicep (`*.bicep`, `azuredeploy.json`), Pulumi (`Pulumi.yaml`), or serverless config (`serverless.yml`).

## Grep first (run from the repo root)
```bash
rg --files -g '*Dockerfile*' . | while IFS= read -r f; do grep -qi '^USER' "$f" || echo "no USER: $f"; done   # runs as root
rg -n -i -g '*Dockerfile*' -e '^FROM [^@]+$' -e '^FROM .*:latest' -e '^USER +(root|0)\b' -e '^RUN .*npm install\b' -e '^ADD https?://' -e 'curl [^|]*\| *(ba)?sh' -e '^(ARG|ENV) .*(KEY|TOKEN|SECRET|PASS)' .
rg -n -i -g '*Dockerfile*' '^\s+\w*(KEY|TOKEN|SECRET|PASS)\w*=\S' .   # secret-like NAME=value on a continuation line of a multi-line ENV/ARG
rg -n -i -g '*compose*.y*ml' -e '^\s*-?\s*\w*(DEBUG|KEY|TOKEN|SECRET|PASS)\w*\s*[:=]\s*\S' .   # compose environment: literal secrets and debug flags (a literal here is a finding even if it looks fake: low at most when the file is for development and the code refuses the value elsewhere, otherwise rate by what the value opens)
rg -n -g '*compose*.y*ml' 'privileged: *true|network_mode: *host|pid: *host|docker\.sock|SYS_ADMIN' .
rg -n -g '*.y*ml' 'privileged: *true|host(Network|PID|IPC): *true|hostPath:|docker\.sock|containerd\.sock|SYS_ADMIN|NET_RAW|allowPrivilegeEscalation: *true|runAsUser: *0\b|Unconfined|image: .*:latest' .   # §3.1
rg -n -g '*.y*ml' 'verbs: *\[ *"\*"|resources: *\[ *"\*"|apiGroups: *\[ *"\*"|name: *cluster-admin|system:(anonymous|unauthenticated)' .   # §3.3
rg -n -g '*.y*ml' '^kind: *(Secret|Ingress|NetworkPolicy)\b|configuration-snippet|server-snippet|allow-snippet-annotations|ssl-redirect: *"false"' .   # §3.4-3.6: each Ingress needs tls:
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
rg -n -i -g '*.tf' -g '*.y*ml' -g '*.json' -g '*.bicep' -g '*.zone' -g 'CNAME' -g '*dns*' -e '\btype["\x27]?\s*[=:]\s*["\x27]?(CNAME|NS|MX)\b|\sIN\s+(CNAME|NS|MX)\s' -e '\.(s3[.-][\w.-]*amazonaws\.com|s3-website[\w.-]*|cloudfront\.net|elasticbeanstalk\.com|azurewebsites\.net|cloudapp\.(net|azure\.com)|trafficmanager\.net|azureedge\.net|blob\.core\.windows\.net|github\.io|herokuapp\.com|herokudns\.com|netlify\.app|vercel\.app|pages\.dev|fly\.dev|myshopify\.com|zendesk\.com)\b' .   # §9 DNS records and hosting addresses written as text: does the target still exist, and who owns it?
rg -n -i -e 'chmod\s+(-\w+\s+)*(0?777|0?666|[ao]+\+\w*w)\b|chmod\(\s*[^,\n]+,\s*(0o?)?(777|666)\b|\b0o?(777|666)\b|umask\s*\(?\s*0+\b|defaultMode:\s*0?(777|666|511)\b' -e '^(COPY|ADD)\s+[^\n]*--chmod=0?777' -g '!*.md' -g '!*lock*' .   # §10 files everyone may write
```

Labels: OWASP Top 10:2025 **A02 Security Misconfiguration** (2021: A05), A01 for public exposure/IAM; CWE-250 (unnecessary privileges), CWE-732, CWE-284, CWE-311, CWE-798. Baselines: Kubernetes **Pod Security Standards** (PSS), **CIS AWS Foundations v5.0.0** (as automated in Security Hub CSPM), NSA/CISA Kubernetes Hardening Guidance v1.2.

Five classes cover almost everything: (1) excessive privilege, (2) public exposure, (3) secrets in the wrong place, (4) missing encryption / rotation / audit logging, (5) credential-theft paths (IMDSv1, auto-mounted tokens). Static IaC review cannot see console drift: say so and recommend runtime CSPM (Prowler / Security Hub).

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

docker-compose red flags: `privileged: true`, `network_mode: host`, `pid: host`, `/var/run/docker.sock` volume, `cap_add: [SYS_ADMIN]`, ports bound to `0.0.0.0` for databases, literal secrets in `environment:`.

**Fix for a mounted `/var/run/docker.sock`** (compose or `docker run -v`): whoever controls that container controls the host (it can start a privileged container that mounts `/`), so read-only mounting (`:ro`) does not help. Remove the mount. If the service really has to manage containers, put a socket proxy in between that allows only the API calls needed (for example `tecnativa/docker-socket-proxy` with `CONTAINERS=1` and `POST=0`; *verify* the image and options), on a network only that service can reach; or move the job to the orchestrator or CI. Static test: no service in the compose file has a volume containing `docker.sock`. The developer's follow-up: `docker inspect <container>` shows no such mount after redeploy.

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
```yaml
# VULNERABLE
kind: ClusterRole
rules: [{ apiGroups: ["*"], resources: ["*"], verbs: ["*"] }]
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
- **Attack:** an Ingress or listener serves HTTP only (or both, without redirect): credentials and session cookies cross networks in cleartext and HSTS can never be set. Ingress-nginx snippet annotations (`configuration-snippet`, `server-snippet`) let anyone who can create an Ingress inject nginx config and read the controller's service-account token; exposed admission webhooks in vulnerable ingress-nginx versions allowed RCE (IngressNightmare, 2025; check the controller version against advisories).
- **Exposure:** a `Service` of `type: LoadBalancer` or `NodePort` is an entrance of its own, next to the gateway. If the service behind it believes identity headers or expects that the gateway has checked the login, anyone can call it and type the header (access-control-and-apis.md §14): usually critical. Fix: `ClusterIP` plus a NetworkPolicy that admits only the gateway. Add a row to the service contract table.
- **Grep** (plus the block at the top): Ingress without `tls:`; `aws_lb_listener` with `protocol = "HTTP"` and no `redirect`; `ssl_policy` set to an old TLS 1.0/1.1 policy.
```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
  annotations: { cert-manager.io/cluster-issuer: letsencrypt, nginx.ingress.kubernetes.io/ssl-redirect: "true" }
spec:
  ingressClassName: nginx
  tls: [{ hosts: [app.example.com], secretName: app-tls }]
  rules:
  - host: app.example.com
    http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: app, port: { number: 8080 } } } }] }
```
  AWS ALB: HTTPS listener with a current TLS 1.2+/1.3 `ssl_policy` (pick from the AWS-documented list; verify names) and an HTTP listener whose `default_action` is `redirect` to `HTTPS` with `status_code = "HTTP_301"`. Internal service-to-service TLS (mesh mTLS) is a separate check.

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
- **Attack:** the principal is not admin, but holds a permission that *grants* admin. Attacker steps with a compromised CI role or app role: 1) `iam:PassRole` on `*` + `lambda:CreateFunction` + `lambda:InvokeFunction` (or `ec2:RunInstances`, `glue:CreateDevEndpoint`, `cloudformation:CreateStack`, `ecs:RunTask`): launch compute with an admin role attached and run code as it; 2) `iam:CreatePolicyVersion`/`iam:SetDefaultPolicyVersion`, `iam:Put*Policy`/`iam:Attach*Policy` on itself: rewrite its own permissions; 3) `iam:CreateAccessKey`/`iam:CreateLoginProfile`/`iam:UpdateLoginProfile` on other users: become them; 4) `iam:UpdateAssumeRolePolicy` or `sts:AssumeRole` on `*`: trust itself into a stronger role; 5) `ssm:SendCommand`/`ssm:StartSession` on `*`: run commands on instances with stronger instance roles.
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
  Also: permission boundaries on roles that developers or CI can create; SCPs denying IAM writes outside a platform role. Tools: PMapper, Cloudsplaining (verify maintenance). GCP equivalents: `iam.serviceAccounts.actAs` / `roles/iam.serviceAccountUser` or `serviceAccountTokenCreator` at project level, `setIamPolicy` on projects. Azure: `Microsoft.Authorization/roleAssignments/write` (Owner, User Access Administrator), Contributor on resources with high-privilege managed identities.

CloudFormation equivalents (verify against the CFN schema): `PublicAccessBlockConfiguration` (all four true), `BucketEncryption`, launch template `MetadataOptions: {HttpTokens: required}`, RDS `StorageEncrypted: true` / `PubliclyAccessible: false`. CDK: run `cdk synth` and scan `cdk.out/*.template.json` with checkov/trivy; cdk-nag as an in-code alternative.

## 5. Azure (Bicep / ARM / Terraform azurerm)

- **Public blob access:** `allowBlobPublicAccess: false` on the storage account overrides every container setting (enforce with Azure Policy deny). Flag explicit `true` or container `publicAccess: 'Blob'|'Container'`. `$web` static-site container is always public. Contributor / Storage Account Contributor include `listKeys`, i.e. full data access via account keys.
- **NSGs:** no inbound rule with `sourceAddressPrefix: '*'|'Internet'|'0.0.0.0/0'` to 22/3389/1433/3306/5432; use Azure Bastion or JIT.
- **TLS / auth:** `minimumTlsVersion: 'TLS1_2'`, `supportsHttpsTrafficOnly: true`, `allowSharedKeyAccess: false` where feasible (Entra ID auth). (Not covered by the fetched Microsoft page: verify.)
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
- **Service accounts:** `google_service_account_key` resources create long-lived JSON keys (exfiltratable, often committed): use workload identity / impersonation; flag default compute SA with `cloud-platform` scope and `roles/editor`/`roles/owner` bindings; org constraint `iam.disableServiceAccountKeyCreation`.
- Audit logs: Data Access logs via `google_project_iam_audit_config` (verify per service).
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

**Kubernetes / Helm**
- [ ] Namespaces enforce PSS `restricted` (or `baseline` with documented exceptions); every container `allowPrivilegeEscalation: false`, `runAsNonRoot`, non-zero UID, `drop: [ALL]`, seccomp `RuntimeDefault`.
- [ ] Beyond PSS: `readOnlyRootFilesystem`, memory requests/limits, digest-pinned images; no `privileged`, host namespaces, `hostPath`, `hostPort`, runtime sockets.
- [ ] Default-deny NetworkPolicy (ingress + egress) with explicit allows; metadata IP blocked.
- [ ] RBAC: no wildcards, no workload `cluster-admin`, no cluster-wide `secrets` read, escalation verbs reviewed; `automountServiceAccountToken: false` unless needed.
- [ ] No committed `kind: Secret`; secrets as files from an external store; etcd/Secrets encryption at rest with KMS (EKS `encryption_config`, GKE `database_encryption`, AKS KMS).
- [ ] No `LoadBalancer`/`NodePort` service that relies on the gateway for its login check.
- [ ] Every Ingress/LB listener serves TLS 1.2+ with HTTP→HTTPS redirect; no snippet annotations; ingress controller patched.
- [ ] Helm rendered and scanned; hardened defaults in `values.yaml`.

**AWS**
- [ ] S3 BPA all four flags (bucket and account); TLS-only bucket policy; no public AMIs, EBS/RDS snapshots (block-public-access settings on).
- [ ] No SG/NACL `0.0.0.0/0` or `::/0` on admin/DB ports; default SG closed.
- [ ] RDS/EBS/EFS encrypted; RDS not public; auto minor upgrade.
- [ ] No IAM `*:*`; `iam:PassRole` scoped to role ARNs with `iam:PassedToService`; no self-modifying IAM permissions (policy versions, attach/put policy, access keys, trust policy edits) on app/CI roles; permission boundaries/SCPs.
- [ ] CI roles (OIDC): subject pinned to `org/repo:` plus branch, tag or environment; no `*` before the slash; audience checked.
- [ ] Multi-Region CloudTrail with validation + KMS; Config and flow logs on; KMS rotation on; IMDSv2 required with a deliberate hop limit.

**Azure / GCP**
- [ ] `allowBlobPublicAccess: false`; TLS 1.2 minimum; HTTPS only; NSGs closed to Internet admin ports; Key Vault RBAC + purge protection; no broad `roleAssignments/write`.
- [ ] GCS `public_access_prevention = "enforced"` + uniform access; no `allUsers` bindings; firewall closed; no SA key resources; no primitive Owner/Editor or project-level `serviceAccountUser`/`TokenCreator` for workloads.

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
