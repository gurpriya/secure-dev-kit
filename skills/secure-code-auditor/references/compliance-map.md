# Compliance map: code-level checks → framework controls → evidence

**Read this first.** A code review, however thorough, **cannot make an organization compliant**. Every framework below mainly requires a *process*: risk assessment, policies, training, an SDLC, change approval, incident response, vendor management, and evidence that these operated over time. This skill can (a) find and fix code-level weaknesses that those controls target and (b) produce well-formed evidence artifacts. Say so plainly in every report that mentions compliance. Never write "the application is PCI/SOC 2/HIPAA compliant". Write "findings relevant to PCI DSS 4.0.1 Req 6.2.4" instead.

**Provenance labels used below**
- **[V]**: confirmed from cited sources during research (Dec 2026).
- **[M]**: from memory / verify against the standard. Exact clause wording and sub-numbers were not re-fetched. Before an auditor relies on them, check the primary text: the PCI DSS v4.0.1 PDF (PCI SSC document library), the AICPA 2017 TSC with 2022 points of focus, ISO/IEC 27002:2022 (paywalled), 45 CFR 164.312, GDPR text, NIST SP 800-218, and Regulation (EU) 2024/2847.

---

## 1. Master table: code check → controls

| Code-level check the skill performs | PCI DSS 4.0.1 | SOC 2 | ISO 27001:2022 Annex A | HIPAA 164.312 | GDPR | NIST SSDF | EU CRA Annex I |
|---|---|---|---|---|---|---|---|
| Tainted data to SQL, command, template or deserializer sinks; XSS; CSRF | 6.2.4 [V] | CC7.1, CC8.1 [M] | 8.28, 8.29 [V] | (c) integrity [V] | Art 32 [M] | PW.5, PW.7 [M] | I.1 no known exploitable vulns; I.2 exploitation mitigation [V] |
| Missing authN/authZ, IDOR, client-only privilege checks | 6.2.4 (access control) [V]; 7, 8 [M] | CC6.1, CC6.3 [M] | 8.28; 5.15/8.3 (access) [M] | (a) access control, (d) authentication [V] | Art 32 [M] | PW.5 [M] | I.2 protection from unauthorized access [V] |
| Hard-coded secrets, keys or connection strings in code, config or IaC | 8.6.2; 3.6/3.7 key mgmt [M] | CC6.1 [M] | 8.24, 8.28 [M] | (a) [M] | Art 32 [M] | PS.1 [M] | I.2 confidentiality [V] |
| Weak crypto, TLS verification disabled, weak password hashing | 3.5, 4.2.1 [M]; 6.2.4 crypto [V] | CC6.1, CC6.7 [M] | 8.24 [V] | (a)(2)(iv) encryption, (e)(2)(ii) [V] | Art 32 "encryption" [M] | PW.5 [M] | I.2 confidentiality at rest and in transit [V] |
| PAN, CVV, PHI or PII stored unencrypted, logged, or sent to analytics | 3.2, 3.3, 3.5 [M] | CC6.1, C1.1 [M] | 8.11, 8.12, 5.34 [M] | (a)(2)(iv), (e) [V] | Art 25, 32 [M] | — | I.2 confidentiality, data minimisation [V] |
| Missing audit events; logs lack who/what/when/outcome; log injection | 10.2.1.x, 10.2.2 [M] | CC7.2 [M] | 8.15, 8.16 [M] | (b) audit controls [V] | Art 32 [M] | PW.9 [M] | I.2 security logging and monitoring [V] |
| Known-vulnerable or unpinned dependencies; no SBOM | 6.3.2 inventory [V]; 6.3.3 patching [M] | CC7.1 [M] | 8.28 (third-party/OSS) [V], 8.8 [M] | — | Art 32 [M] | PW.4, PS.3 [M] | Part II.1 SBOM, II.2 remediate [V] |
| Payment-page scripts without SRI, weak or missing CSP, no script inventory | 6.4.3, 11.6.1 [V] | CC6.8 [M] | 8.28 | — | — | — | — |
| Insecure defaults: debug on, permissive CORS, verbose errors, default creds | 2.2.x [M]; 6.2.4 [V] | CC6.6 [M] | 8.9, 8.27 [M] | — | Art 25 "by default" [M] | PW.9 [M] | I.2 secure by default, limited attack surface [V] |
| Over-collection; no retention or deletion path | 3.2.1 retention [M] | P-series (if in scope) [M] | 8.10, 5.34 [M] | — | Art 25 minimisation [M] | — | I.2 data minimisation, secure deletion [V] |
| No rate limits or resource caps (DoS, cost) | 6.2.4 business logic [V] | A1.1 (if in scope) [M] | 8.6 [M] | — | Art 32 availability [M] | PW.5 [M] | I.2 availability / DoS resilience [V] |
| CI/CD: pwn-request triggers, unpinned actions, broad tokens, unsigned artifacts | 6.5.x, 6.2.3 [M] | CC8.1, CC6.1 [M] | 8.25, 8.31, 8.32 [M] | — | — | PS.1, PS.2, PS.3 [M] | II.7 secure update distribution [V] |
| Repo metadata: branch protection, reviewer ≠ author, required scan checks | 6.2.3 [V], 6.5.1 [M] | CC8.1 [V], CC7.1 [V] | 8.25, 8.32 [M] | — | — | PS.1, PW.7 [M] | II.3 regular testing [V] |
| AI/LLM: prompt injection, excessive agency, model supply chain | 6.2.4 (by analogy) | CC6.1, CC7.1 [M] | 8.28 | (a) if PHI reaches the model | Art 25, 32 | SP 800-218A [V] | I.1, I.2 |

---

## 2. Per framework

### PCI DSS v4.0.1
v4.0.1 is the only valid version (v4.0 retired after Dec 31 2024) [V]. Future-dated requirements, including 6.4.3 and 11.6.1, have been mandatory since Mar 31 2025 [V].

| Req | What it needs (code-relevant) | What the skill checks |
|---|---|---|
| 3 [M] | Stored PAN unreadable (strong crypto, truncation, tokenization, keyed hash); never store sensitive authentication data (track, CVV2, PIN block) after authorization; key management 3.6/3.7 | Columns or fields named `pan`, `card_number`, `cvv`, `cvc`, `track`; PAN regex in logs and fixtures; encryption at the ORM or DB layer; keys outside code |
| 4 [M] | Strong crypto for PAN over open networks, trusted certs (4.2.1) | `http://` endpoints, `verify=False`, TLS < 1.2 settings |
| 6.2.4 [V] | Engineering techniques that prevent: injection; attacks on data structures (buffers, pointers, input, shared data); crypto misuse; business-logic abuse incl. XSS and CSRF; access-control bypass; high-risk vulns from 6.3.1 | The whole audit. Map each finding to one of the six 6.2.4 categories |
| 6.2.3 / 6.2.3.1 [V/M] | Bespoke code reviewed before release against secure-coding guidelines; manual review criteria (exact wording not verified) | Evidence that review happened: PR approvals and this report |
| 6.3.2 [V] | Inventory of bespoke software and its third-party components | Generate an SBOM (CycloneDX/SPDX) |
| 6.3.3 [M] | Critical/high security patches within one month of release | SCA output with fix versions and age |
| 6.4.3 [V] | Every payment-page script: inventoried with written justification, authorized, integrity-assured | List `<script>` tags and dynamic loaders on checkout pages; SRI `integrity=`; CSP `script-src`; flag tag managers |
| 8 [M] | Unique IDs; MFA into the CDE (8.4.2); passwords ≥ 12 chars (8.3.6); **no hard-coded passwords for system/app accounts (8.6.2)** | Secret scan; auth config |
| 10 [M] | Audit logs of access to cardholder data, admin actions, invalid access attempts, auth-mechanism changes (10.2.1.x); fields: user, event type, time, success/failure, origin, affected resource (10.2.2) | Logging calls in auth, admin and card-data paths; field completeness; no PAN in logs |
| 11.6.1 [V] | Change/tamper detection that alerts on unauthorized changes to payment-page scripts and HTTP headers | Code can only show CSP report-to or monitoring hooks. Runtime detection is outside code review |

- **Scope** [V]: 6.4.3 and 11.6.1 apply to SAQ A-EP and SAQ D. SAQ A merchants instead confirm their site is not susceptible to script attacks. The 3DS provider's scripts are exempt. CSP and SRI help but are not sufficient alone, because CSP cannot stop a compromised script from an allowed origin.
- **Auditors (QSAs) ask for**: the secure coding standard; training records; evidence of code review per release; vulnerability ranking process (6.3.1); SBOM/inventory; patch timeliness; payment-page script inventory with justifications; WAF config (6.4.2); log samples.
- **Common failures**: live PAN in test data or fixtures; PAN or CVV in debug logs; no script inventory for tag-manager-injected scripts; review done by the author; SCA findings older than 30 days with no exception; hard-coded DB passwords in config.

### SOC 2 (AICPA TSC 2017, points of focus revised 2022)
- **Criteria [M]**: CC6.1 logical access and encryption; CC6.6 boundary protection; CC6.7 restricting transmission (encryption in transit); CC6.8 preventing malicious software; CC7.1 detecting config changes and new vulnerabilities; CC7.2 monitoring for anomalies; **CC8.1 change management** (authorize, design, develop, configure, document, test, approve, implement).
- **How CC8.1 is tested [V]**: in a Type 2, the auditor samples changes across the period and traces each from ticket → PR → review/approval → tests and scans → deployment.
- **Evidence package per change [V]**: repo, PR number, reviewer identity, approval timestamp, head SHA, merge SHA (plus merge-group SHA if a merge queue is used, since it differs from head), link to the deployment, and dated snapshots of branch-protection settings.
- **Common failures [V]**: developers approving their own PRs; approvals that predate the last commit (unless "dismiss stale approvals" is on); changes without a ticket; emergency changes never reviewed after the fact; missing test evidence; late approvals.
- **Skill output that helps**: the report tied to a SHA (CC7.1 vulnerability identification), fix PRs with an independent reviewer (CC8.1), scan outputs attached to CI runs (CC7.1), and findings on GitHub org settings such as MFA enforcement and admin count (CC6.1). Do not approve PRs yourself. The human reviewer must be someone other than the author.

### ISO/IEC 27001:2022 Annex A (guidance in ISO/IEC 27002:2022, paywalled)
| Control | Topic | Code-level relevance |
|---|---|---|
| 8.24 | Use of cryptography [V] | Crypto policy compliance, algorithms, key management |
| 8.25 | Secure development life cycle [V] | Evidence the SDLC includes security review and testing |
| 8.26 | Application security requirements [V] | Requirements traceable to ASVS level |
| 8.27 | Secure system architecture and engineering principles [V] | Threat model, deny-by-default, defence in depth |
| 8.28 | Secure coding [V], new in 2022; covers third-party and OSS code | The audit itself; no hard-coded passwords, input validation, avoiding unsafe constructs [M] |
| 8.29 | Security testing in development and acceptance [V] | SAST/SCA/DAST outputs, regression tests for fixes |
| 8.31 / 8.32 | Separation of environments; change management [M] | No prod creds in dev config; PR-based change |

- **Auditors ask for**: a documented secure coding standard, evidence it is applied (review records, tool gates), test results, and exceptions with risk acceptance.
- **Common failures**: a secure coding policy exists but there is no evidence of enforcement; OSS components are not covered; no record of how findings were tracked to closure.

### HIPAA Security Rule, 45 CFR 164.312 (technical safeguards) [V]
| Standard | Implementation specs | Code checks |
|---|---|---|
| (a) Access control | Unique user ID (required); emergency access (required); automatic logoff (addressable); encryption/decryption (addressable) | Per-user identity on every PHI access; authZ on PHI endpoints; session timeout; field or DB encryption |
| (b) Audit controls | Standard only | Logs of PHI read, write and export with user and time; no PHI in log bodies |
| (c) Integrity | Mechanism to authenticate ePHI (addressable) | Tamper checks, no mass assignment on clinical records |
| (d) Person or entity authentication | Standard only | Strong auth, MFA where feasible |
| (e) Transmission security | Integrity controls; encryption (both addressable) | TLS everywhere, cert validation on |

- **Status** [V]: the Jan 6 2025 NPRM would make encryption and MFA mandatory (removing "addressable"). As of late 2026 there is **no final rule**; the target slipped to around July 2027. The current rule applies. Still recommend encryption and MFA, because "addressable" means "implement or document why an equivalent is reasonable".
- **Auditors/OCR ask for**: risk analysis, documented decisions on addressable specs, audit log review evidence, and BAAs. Most of that is outside code.
- **Common failures**: PHI in application logs, error trackers or LLM prompts; shared service accounts with no per-user attribution; no audit trail for record views.

### GDPR Art 25 and Art 32 [M]
- **Art 25**, data protection by design and by default: pseudonymisation and minimisation; by default process only the personal data needed for each purpose (amount, extent, storage period, accessibility).
- **Art 32**, security of processing: measures appropriate to the risk, including pseudonymisation and encryption; confidentiality, integrity, availability and resilience; ability to restore; regular testing of effectiveness.
- **Code checks**: request or DB fields collected but never used; no TTL or deletion job; PII in logs, analytics or third-party SDK calls; PII sent to LLM providers without need; public-by-default profile fields; missing encryption for special-category data.
- **Evidence**: this report demonstrates "regular testing" (Art 32(1)(d)). The DPIA and records of processing are outside code.
- **Common failures**: analytics SDKs receiving emails or IDs; indefinite retention; backups never purged.

### NIST SSDF, SP 800-218 v1.1 (+ SP 800-218A for generative AI)
- **Status** [V]: v1.1 (Feb 2022) is final. SP 800-218 Rev 1 (SSDF v1.2) initial public draft was published Dec 17 2025, comments closed Jan 30 2026, and it was still a draft at last check. Cite v1.1 practice IDs. SP 800-218A (Jul 2024) is the community profile for generative AI and dual-use foundation models, used alongside 800-218.
- **Practice groups [M]**: PO prepare the organization; PS protect the software (PS.1 protect code from tampering, PS.3 archive releases and provenance/SBOM); PW produce well-secured software (PW.1 design, PW.4 reuse secure components, PW.5 secure coding, PW.6 compiler/build settings, PW.7 review and analyze code, PW.8 test executables, PW.9 secure defaults); RV respond to vulnerabilities (RV.1 identify, RV.2 assess and remediate, RV.3 root cause).
- **Skill mapping**: the audit = PW.7; fix PRs with tests = RV.2 + PW.8; root-cause grouping of findings = RV.3; SBOM = PS.3; CI hardening findings = PS.1.
- **Attestation context** [M]: US federal software suppliers attest to SSDF via the CISA self-attestation form. Verify current requirements.
- **For AI features**: cite 800-218A alongside the LLM Top 10. Its AI-specific task IDs were not verified, so cite the document, not task numbers.

### EU Cyber Resilience Act, Regulation (EU) 2024/2847
- **Timeline** [V]: Art 14 reporting of **actively exploited vulnerabilities and severe incidents** via ENISA's Single Reporting Platform has applied **since Sep 11 2026**, including for products already on the market. Full obligations (Annex I, conformity assessment) apply from **Dec 11 2027**. Fines for reporting breaches go up to €15M or 2.5% of worldwide turnover.
- **Art 14 deadlines** [M]: early warning within 24 h, notification within 72 h, final report later (14 days after a fix for vulnerabilities; one month for incidents). Verify against the regulation text.
- **Annex I Part I** (product requirements; sources say 13 or 11 items, so verify) [V]: no known exploitable vulnerabilities; secure by default with reset; security updates; protection from unauthorized access; confidentiality; integrity; data minimisation; availability/DoS resilience; no harm to other networks; limited attack surface; exploitation mitigation; security logging with opt-out; secure deletion and data transfer.
- **Annex I Part II** (vulnerability handling) [V]: SBOM of components; remediate without delay; regular testing; publish fixed vulns; CVD policy; contact address; secure update distribution; free, timely updates.
- **Skill impact**: if the audit finds an **actively exploited** vulnerability in a product with digital elements on the EU market, tell the user the Art 14 clock may have started and that they should involve legal/PSIRT. Do not file anything yourself.
- **Common failures**: no SBOM per release; no CVD policy or `SECURITY.md`; update channel unsigned; known-CVE components shipped.

---

## 3. Evidence the skill must produce

Evidence counts only if it is **timestamped, tied to a commit SHA, reproducible and retained**. Produce these:

| Artifact | Contents | Supports |
|---|---|---|
| Audit report (Markdown + optional SARIF) | Date/time (UTC), repo URL, branch, **commit SHA**, scope, methodology, tool versions, findings with IDs, compliance mapping, residual risk | PCI 6.2.3/6.2.4, SOC 2 CC7.1, ISO 8.29, SSDF PW.7, GDPR 32(1)(d) |
| SBOM | CycloneDX or SPDX JSON for the audited SHA, generated by syft or cdxgen; include tool version | PCI 6.3.2, CRA II.1, SSDF PS.3 |
| Raw scan outputs | SAST, SCA, secrets (redacted), IaC JSON/SARIF, with command line and tool version | PCI 6.3.x, SOC 2 CC7.1, ISO 8.29 |
| Fix PRs | One PR per finding or root cause; links finding ID; failing-then-passing test; **independent human reviewer**; head and merge SHA | SOC 2 CC8.1, PCI 6.5.x, SSDF RV.2 |
| Verification record | Re-scan and re-test results on the fix SHA | RV.2, CC8.1 testing step |
| Exceptions log | findings.json entries with `accepted_risk`, `mitigated`, `no_fix_available` or `deferred`: owner, rationale, compensating controls, expiry/review date | ISO 6.1.3/8.x risk treatment [M], PCI 6.3.1 |

File names (same as SKILL.md): `security-audit/SECURITY_AUDIT_<YYYY-MM-DD>.md` (report, stamped with the commit SHA inside), `security-audit/findings.json`, optional `security-audit/findings.sarif` and `security-audit/sbom.cdx.json`. Raw scanner output goes to `.security-tool-output/`, not the committed folder (tooling.md); in CI, retain it as a workflow artifact if the assessor needs it. Never include live secret values in any artifact: type + file:line + at most the first 4 and last 4 characters.

---

## 4. What code review cannot evidence (say this in the report)

- Policies, training, risk assessments, DPIAs, BAAs, vendor management.
- Runtime controls: WAF (PCI 6.4.2), 11.6.1 browser tamper detection, SIEM alerting, IDS.
- Operating effectiveness over a period (SOC 2 Type 2, ISO surveillance), which needs sampled evidence across months.
- Infrastructure as deployed (drift from IaC), network segmentation, physical controls.
- Incident response and CRA Art 14 reporting procedures.
- Pen testing by an independent party where a standard requires it (PCI 11.4 [M]).

Report these as **"Out of scope for code review; organisational evidence required"**.
