# Data Stores, Mail Domain, DNS and Edge

**Load when:** the repo configures or starts a database, cache, search engine or message broker (compose services, `redis.conf`, `mongod.conf`, `pg_hba.conf`, `elasticsearch.yml`, `rabbitmq.conf`, managed databases in Terraform), holds DNS or mail records, sits behind a CDN or WAF, runs a proxy with an admin interface (Envoy, Traefik, Caddy, nginx, Apache), or deploys to Vercel, Netlify, Cloudflare Workers/Pages or a similar platform (`vercel.json`, `netlify.toml`, `wrangler.*`).

## Grep first (run from the repo root)
```bash
rg -n -i --hidden -g '!.git' -g '*.y*ml' -g '*.conf' -g '*Dockerfile*' -g '*.env*' -g '*.sh' -g '*.json' -e 'HOST_AUTH_METHOD\W+trust|protected-mode["\x27,\s]+no\b|ALLOW_(EMPTY_PASSWORD|ANONYMOUS_LOGIN)\W+(yes|true|1)|xpack\.security\.enabled\W+false|plugins\.security\.disabled\W+true|DISABLE_SECURITY_PLUGIN\W+true|--noauth\b|authorization:\s*["\x27]?disabled|allow_anonymous\s+true|loopback_users\W+none|MYSQL_ALLOW_EMPTY_PASSWORD' .   # §1 login switched off
rg -n -e '^\s*host(ssl|nossl)?\s+\S+\s+\S+\s+\S+\s+(trust|password|md5)\b' -g '*pg_hba*' .   # §1 Postgres: no login, or weak login
rg -n -g '*compose*.y*ml' -e '^\s*-\s*["\x27]?((0\.0\.0\.0|\[::\]):)?(\d{2,5}:)?(6379|5432|3306|27017|9200|5601|11211|5672|15672|9092|61616|8161|1433|2375|2379|8123|9000)(/tcp)?["\x27]?\s*(#.*)?$' -e 'published:\s*["\x27]?(6379|5432|3306|27017|9200|5601|11211|5672|15672|9092|61616|8161|1433)\b' .   # §1 published on every interface (a 127.0.0.1: prefix does not match)
rg -n -g '*.y*ml' -g '*.tf' -g '*Dockerfile*' -e '\b(redis|valkey|mongo|postgres|mysql|mariadb|elasticsearch|opensearch|rabbitmq|activemq[\w-]*|kafka|memcached|clickhouse-server)(:[\w.-]+|@sha256)' -e '\bengine_version\s*=' .   # §2 versions to compare with the vendor's list
rg -n -i -g '*.y*ml' -g '*.conf' -g '*.env*' -g '*.properties' --hidden -g '!.git' -e '(RABBITMQ_DEFAULT_(USER|PASS)|default_(user|pass)|ACTIVEMQ_ADMIN_\w+)\W+(guest|admin|password)\b|amqps?://guest:guest@' .   # §3 brokers with a well-known login
rg -n -i -g '*.sh' -g '*.y*ml' -g '*.py' -g '*Dockerfile*' -g '*cron*' -e '\b(pg_dump(all)?|mysqldump|mongodump|redis-cli\s+[^\n]*--rdb)\b|aws_(backup_vault\w*|s3_bucket_object_lock\w*)' .   # §4 where dumps go
rg -n -i -g '*.tf' -g '*.zone' -g '*dns*' -g '*.y*ml' -g '*.json' -e 'v=spf1[^"]*|v=DMARC1[^"]*|_domainkey|_dmarc' .   # §5 mail records
rg -n -i -g '*.tf' -g '*.zone' -g '*named*' -g '*dns*' -e '\bCAA\b|allow-transfer\s*\{\s*any|dnssec' .   # §6
rg -n -g '*.tf' -g '*.y*ml' -g '*.json' -e 'proxied"?\s*[=:]\s*false|resource\s+"(aws_cloudfront_distribution|cloudflare_\w*origin_pulls\w*|cloudflare_\w*tunnel\w*)"|origin_access_control|custom_header|disable_execute_api_endpoint|INGRESS_TRAFFIC_ALL|run\.googleapis\.com/ingress["\x27]?\s*[:=]\s*["\x27]?all\b' .   # §7 is the origin closed?
rg -n -g '*.y*ml' -g '*.toml' -g '*.conf*' -g '*Caddyfile*' -g '*.json' -e 'api\.insecure|^\s*insecure\s*[:=]\s*true|^\s*admin\s+(0\.0\.0\.0|\[::\])?:\d+|stub_status|server-status|^\s*"?admin"?:\s*\{?\s*$|port_value"?:\s*9901' .   # §8 admin interfaces
rg -n -g 'wrangler.*' -e 'workers_dev"?\s*[=:]\s*true|preview_urls"?\s*[=:]\s*true' .   # §9
rg --files -g 'vercel.json' -g 'netlify.toml' -g 'wrangler.*' -g 'redis*.conf' -g 'mongod.conf' -g 'pg_hba.conf' .   # platform and store files to read whole
```

Labels: OWASP Top 10:2025 **A02 Security Misconfiguration**, A01 for reachability, A07 for missing login; CWE-306 (no authentication), CWE-668 (exposed to the wrong sphere), CWE-1188 (insecure default), CWE-290 (spoofing), CWE-311. Many holes here are a **missing** line: do the list in §10, a search cannot do it for you.

## 1. Stores anyone can reach or open (CWE-306, CWE-668, CWE-1188)

**Exploit.** Bots scan the whole internet for database ports; where no login is asked they copy the data, wipe it and leave a ransom note, or use Redis to write files and run code.

- **Compose ports.** `"6379:6379"` publishes on **every** interface, although no `0.0.0.0` is written (Docker's documented default). Between containers no `ports:` is needed. For tools on the same machine use `"127.0.0.1:6379:6379"`. On a server: high to critical. In a file used only on laptops: low, but still fix it (open Wi-Fi).
- **Login switched off:** the settings in the first search. `POSTGRES_HOST_AUTH_METHOD=trust` lets anyone in even when a password is set. Redis "protected mode" helps only while nobody sets `protected-mode no` or an open user.
- **Login never switched on** (no line to find): MongoDB without `security.authorization: enabled` or root variables, Redis without ACL users or `requirepass`, Memcached, an Elasticsearch or Kafka service with no security settings. Read each service block.

**Fix.** Private network only (no `ports:`, `ClusterIP`, private subnet, firewall to named clients), **and** a login, **and** TLS, also inside the network. The app gets its own user with only the rights it uses, never the superuser. Redis: an ACL user without `CONFIG`, `MODULE`, `EVAL`, `RESTORE`, `FLUSHALL` unless the app needs one.
```yaml
# VULNERABLE: open on all interfaces, no login
redis: { image: "redis:<version>", ports: ["6379:6379"] }
# FIXED: no published port, ACL file from a secret, internal network
redis:
  image: redis@sha256:<digest>
  command: ["redis-server", "--aclfile", "/run/secrets/redis_acl"]
  secrets: [redis_acl]
  networks: [backend]
```
**Test.** Static: no store port in `ports:` without `127.0.0.1:`. Live, own systems only: from outside, the port is closed; from inside without a login, the first command is refused.

## 2. Store versions that make exposure critical (CWE-1104)

Some engine flaws work **without a login**, so a password does not save an exposed store; others turn an ordinary app account into code execution on the server. Compare every image tag and `engine_version` with the vendor's current advisory list; the versions below are the minimum for that one flaw, not "safe today".

| Store | What the attacker gets | Fixed in |
|---|---|---|
| MongoDB CVE-2025-14847 (exploited, CISA list) | reads server memory without a login (compressed messages) | 8.2.3, 8.0.17, 7.0.28, 6.0.27, 5.0.32, 4.4.30; older lines: no fix, upgrade |
| Redis / Valkey CVE-2025-49844 | code execution through a Lua script, any user who may run `EVAL` | Redis 8.2.2, 8.0.4, 7.4.6, 7.2.11, 6.2.20 |
| Redis CVE-2026-25243 | memory corruption, possibly code execution, through `RESTORE` | Redis 8.6.3, 8.4.3, 8.2.6, 7.4.9, 7.2.14, 6.2.22 |
| PostgreSQL `pgcrypto` CVE-2026-2005 | code execution when the server decrypts data the attacker supplies | 18.2, 17.8, 16.12, 15.16, 14.21 |
| ActiveMQ Classic CVE-2026-34197 (exploited, CISA list) | code execution through the web console's management API with a login | 6.2.3, 5.19.4 |

**Fix.** Update, close the network path, and if a store with a memory-read flaw was reachable, rotate the secrets that passed through it. Managed service: check `engine_version` and that minor updates are automatic. A floating tag (`redis:7`) updates only when somebody pulls: rebuild on a schedule.

## 3. Message brokers (CWE-306, CWE-1392, CWE-862)

**Exploit.** Whoever may publish to a queue gives orders to every worker behind it; whoever may read sees all data in transit.

**Look for:** `guest`/`guest` or `admin`/`admin`; RabbitMQ `loopback_users = none` (lets `guest` in from outside); management consoles (15672, 8161) or JMX published; Kafka listeners `PLAINTEXT` on a public address or no ACLs; one shared account for all services; NATS or MQTT with anonymous clients.

**Fix.** One account per service with rights per queue or topic (write **or** read); consoles internal and behind the company login; TLS. The consumer treats each message as untrusted input: check the schema, never deserialise objects of any class, and check the tenant again.

## 4. Backups (CWE-530, CWE-311, CWE-284)

**Exploit.** The attacker with the app's cloud key deletes the database **and** the backups, or downloads last night's dump, which has no login at all.

**Check** each store: where does the dump go, who can read it, who can delete it, is it encrypted, when was it last restored? Typical findings: dumps in the web root, a public or shared bucket or the repo; same account and key as production; no expiry; production dumps loaded into test systems.

**Fix.** Backups in a separate account or project, written by a role that can add but not delete, with a retention lock; encrypted with a key that the app role cannot delete; expiry set. `[You]` restore one backup into an empty system, write down the time and the result, repeat every quarter. Cloud settings (Object Lock, deletion protection, KMS): iac-cloud-containers.md §4.3. **Severity:** high when one stolen credential reaches both data and backups; otherwise medium.

## 5. Can someone send mail as your domain? (CWE-290)

**Exploit.** A fake invoice or password mail carries your exact domain as sender. SPF alone does not stop it, because it checks a hidden address, not the "From" people see; only DMARC ties the two together.

**Check every domain, also those that never send mail:**
- **SPF** ends in `-all` or `~all`, never `+all` or `?all`; one record only; at most 10 DNS lookups; no `include:` for a cancelled service (iac-cloud-containers.md §9).
- **DKIM** for each service that sends for you, keys of 2048 bits.
- **DMARC** at `_dmarc.<domain>` with `p=quarantine` or `p=reject` and a `rua=` address somebody reads. `p=none` only watches.
- **Domain without mail:** `v=spf1 -all`, `v=DMARC1; p=reject`, and a null MX (`0 .`).

**Fix in this order,** or real mail gets lost: `p=none` with reports; repair every legitimate sender; `quarantine`; `reject`. `[You]` Microsoft 365: Direct Send accepts mail without a login for your own users; if nothing needs it, set `RejectDirectSend`.

Records are often outside the repo: then list the lookup as a human action and set confidence `possible` (`dig +short TXT _dmarc.example.com`, `dig +short TXT example.com`). **Severity:** usually medium; high for a domain that sends invoices, logins or payment mail.

## 6. DNS hygiene (low, one line each)

- **CAA record** naming the certificate authorities you use, so no other issues a certificate for you.
- **Zone transfer** only to your own secondaries (`allow-transfer`), otherwise anyone downloads the list of all your hosts.
- **DNSSEC** where the provider manages the keys. `[You]` registrar lock and MFA on the registrar and DNS accounts: whoever holds them holds the domain.
- Records that point to nothing: iac-cloud-containers.md §9.

## 7. Going around the CDN or WAF (CWE-288, CWE-693)

**Exploit.** The attacker finds the real server address (old DNS records, certificate logs, a default hostname) and calls it directly: no WAF, no rate limit, and forged client-IP headers are believed.

**Look for.** For each protected site: does the origin (load balancer, VM, `*.run.app`, `execute-api` or function URL, bucket website) answer by itself? `proxied = false` records that show the same address.

**Fix, best first:**
1. Private origin or an outgoing tunnel: there is no public address.
2. Client certificate (mTLS) that belongs to **your** account, **required** at the origin. Cloudflare's global Authenticated Origin Pulls certificate is shared by all its customers, so it proves only "came through Cloudflare".
3. A long secret header set by the CDN and checked at the origin, rotated, **together with** the CDN's IP ranges.

Allowing only the CDN's IP ranges is **not enough**: the attacker sends traffic through their own account at the same CDN. Default addresses: API Gateway `disable_execute_api_endpoint = true`; Cloud Run ingress `internal-and-cloud-load-balancing`; S3 with origin access control and no public access. **Test:** request the origin address with the right `Host` header: refused.

## 8. Admin interfaces of proxies (CWE-306)

**Exploit.** Whoever reaches the admin port reads routes, certificates' details and internal addresses, and with Envoy or Caddy also stops the server or changes its configuration.

| Proxy | Look at | Safe |
|---|---|---|
| Envoy | `admin:` with address `0.0.0.0` (often port 9901) | `127.0.0.1` or a socket; never a Service or `ports:` |
| Traefik | `api.insecure: true` (dashboard and API without login) | off; dashboard through a router with login and internal access |
| Caddy | `admin :2019` or `0.0.0.0` (the default is localhost only) | default, a unix socket, or `admin off` |
| nginx, Apache | `stub_status`, `server-status`, `server-info` | `allow` internal addresses, `deny all` |

A container that binds the admin port to `0.0.0.0` "because it is only inside" is open to every other container. Add these to the admin-endpoint inventory (fix-playbooks-platform.md §24). Routing mistakes in nginx, Apache and Envoy (paths, rewrites): web-frontend-and-middleware.md. Identity headers and forward auth: access-control-and-apis.md.

## 9. Preview addresses and edge platforms (CWE-668, CWE-1188, CWE-489)

**Exploit.** The platform gives every branch and version its own public address. It runs your code, often with production secrets, but without your WAF or access rules, and an old version keeps the hole you already fixed.

- **Cloudflare Workers:** version URLs are public when enabled. With no `preview_urls` setting they follow `workers_dev`. Set both to `false` in production or put Cloudflare Access in front.
- **Vercel:** Deployment Protection is a project setting, not in the repo: `[You]` check it. Standard Protection covers everything **except** the production domains. The automation bypass secret opens **all** deployments of the project until it is revoked: treat it as a password.
- **Netlify and others:** same questions. Are previews open? Do pull requests from strangers build with secrets?
- **Every platform:** previews use their own database and keys; secrets marked as secret or sensitive, not plain variables; nothing secret under a public prefix (`NEXT_PUBLIC_`, `VITE_`); old deployments deleted after a security fix.
- **Edge code:** a check that lives only in edge middleware is gone when the function behind it has its own address: check again in the function. Storage bindings (KV, R2, D1) use the Worker's full rights: check the user before each read. Never keep a user's data in a global variable, because instances are shared between requests.
- **Firebase and Supabase rules** (the browser talks to the database directly): access-control-and-apis.md.

**Test.** Open a preview address in a private window: login page or refusal. Call the function's default address: refused.

## 10. What a search cannot find: list and tick

List every item, answer each question, put the table in the report. An empty cell is a finding candidate. If the answer lives outside the repo, write it as a `[You]` step with confidence `possible`.

| For each | Tick |
|---|---|
| store or broker (compose, Helm, Terraform, managed) | not published; login on; TLS; own user per app; version compared with the advisories |
| the same store | backup exists, elsewhere, undeletable by the app; last restore date |
| domain and subdomain that can send or receive mail, and parked domains | SPF, DKIM, DMARC enforced; CAA |
| site behind a CDN or WAF | origin address refuses direct calls, and how |
| proxy | admin interface address and login |
| hosting project | previews protected; own secrets; default hostname off |

## Checklist
- [ ] No store or broker port on a public or all-interfaces address; logins on; no default accounts; least-privilege app users; TLS
- [ ] Engine and broker versions compared with the vendor's current list; secrets rotated if an exposed store had a memory-read flaw
- [ ] Backups separate, locked, encrypted, restored once; no dumps in web root, repo or public bucket
- [ ] SPF, DKIM and DMARC (`quarantine` or `reject`) on every domain, parked ones too; CAA; registrar MFA
- [ ] Origins closed by more than an IP list; default hostnames off; proxy admin interfaces local or behind a login
- [ ] Previews protected and without production secrets; bypass secrets treated as passwords
- [ ] The §10 table filled in for every item
