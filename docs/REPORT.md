# Secure, Automated, Multi-Account Cloud Platform on AWS
### Capstone (Week 9) — Architecture & Executive Report

**Scenario:** a Nairobi-based fintech, regulated by the Central Bank of Kenya, is moving its core production workloads from local data centres to AWS.
**Author:** Rurigi (Lead DevOps Engineer, capstone)  **Region:** us-east-1  **Accounts:** management `284443068612`, prod-workloads `306451251625`

---

## 1. Executive summary

The platform has seven layers of control. Each one is deployed by a script in this repository and proven with a live test.

1. **Governance.** An AWS Organization separates Security, Production and Development into their own OUs. A service control policy (SCP) on the Production OU makes two actions impossible there, even for administrators: terminating EC2 instances and turning off the audit trail.
2. **Identity.** CI/CD gets no long-lived AWS keys. GitHub Actions trades a signed OIDC token for 15-minute STS credentials, and only one repository's `main` branch is trusted. Human-style roles run under a permission boundary that blocks destructive S3 actions.
3. **Detection and response.** A HIGH-severity GuardDuty finding triggers an automated workflow:
   - the finding is validated and archived (encrypted)
   - the EC2 instance is quarantined
   - the security team is emailed

   This happens within seconds, with no human involved.
4. **Continuous compliance.**
   - AWS Config checks bucket encryption, and a non-compliant bucket is **fixed automatically**.
   - Security Hub collects findings from GuardDuty, Config and Inspector against the AWS Foundational Security Best Practices standard.
   - HIGH/CRITICAL findings page the team.
5. **Edge protection.** The customer-facing app sits behind an Application Load Balancer protected by AWS WAF: OWASP common rules, SQL-injection rules and a 100 requests / 5 min / IP rate limit. WAF logs go to KMS-encrypted CloudWatch Logs.
6. **Data protection.** A single customer-managed KMS key (automatic rotation) encrypts:
   - S3 data (findings and CI artefacts)
   - the organization-wide CloudTrail
   - WAF logs
   - Lambda environment variables
   - application secrets (SSM SecureString)

   TLS is terminated on the ALB with an ACM certificate, and HTTP is permanently redirected to HTTPS.
7. **Validation.** Four attack scenarios were run end to end: misconfigured bucket, malicious network activity, CI/CD abuse, and application attack. The evidence is in `docs/screenshots/` and in the GitHub Actions run logs.

---

## 2. Architecture

```mermaid
flowchart TB
  subgraph ORG[AWS Organization o-3bulq9z9x — all features]
    direction TB
    ROOT[Root] --> SEC[Security OU]
    ROOT --> PROD[Production OU<br/>SCP: ProductionGuardrails<br/>deny ec2:TerminateInstances, cloudtrail:StopLogging/DeleteTrail]
    ROOT --> DEV[Development OU]
    PROD --> PA[prod-workloads<br/>306451251625]
    MGMT[Management account 284443068612<br/>(security tooling + log archive bucket)]
  end

  subgraph ID[Identity — zero trust]
    GH[GitHub Actions<br/>repo RURIGIMK/aws-secure-multi-account-platform<br/>branch main] -- OIDC JWT --> STS[(AWS STS<br/>AssumeRoleWithWebIdentity)]
    STS -- 15-min creds --> DR[GitHubActionsDeployRole<br/>least privilege]
    DR -- CloudFormation --> CI[S3 capstone-ci-artifacts<br/>SSE-KMS]
    DR -- assume --> DE[DevOpsEngineer<br/>PowerUserAccess + Boundary<br/>no destructive S3]
    DR -- assume --> OAAR[OrganizationAccountAccessRole<br/>in prod-workloads]
  end

  subgraph IR[Detection & response]
    GD[GuardDuty] -- "finding severity ≥ 7" --> EB1{{EventBridge}}
    EB1 --> SF[Step Functions<br/>capstone-incident-response]
    SF --> V[Lambda validate<br/>+ archive to S3 SSE-KMS]
    SF --> I[Lambda isolate<br/>quarantine SG + tags]
    SF --> SNS[(SNS capstone-alerts)]
  end

  subgraph CMP[Compliance]
    CFG[AWS Config<br/>s3-bucket-server-side-encryption-enabled<br/>s3-default-encryption-kms] -- NON_COMPLIANT --> REM[SSM Automation<br/>AWS-EnableS3BucketEncryption]
    CFG --> SH[Security Hub<br/>FSBP standard]
    GD --> SH
    INS[Inspector] --> SH
    SH -- HIGH/CRITICAL --> EB2{{EventBridge}} --> SNS
  end

  subgraph EDGE[Edge & data protection]
    U((Internet)) -- "HTTP 80 → 301" --> ALB[ALB capstone-alb<br/>HTTPS 443, ACM cert, TLS1.3 policy]
    WAF[WAF capstone-web-acl<br/>Common + SQLi + rate 100/5min] --- ALB
    ALB --> EC2[EC2 capstone-web<br/>IMDSv2, encrypted EBS<br/>SG: 80 from ALB only]
    WAF -- logs --> CWL[CloudWatch Logs<br/>aws-waf-logs-capstone (KMS)]
  end

  KMS[KMS CMK alias/capstone-platform<br/>auto-rotation 365d] -. encrypts .-> CI & V & CWL & TRAIL
  TRAIL[Org CloudTrail capstone-org-trail<br/>multi-region, log validation] --> LOGB[S3 capstone-org-trail-284443068612]
  PA -. API activity .-> TRAIL
```

### 2.1 Multi-account layout

| OU | Purpose | Accounts in this build |
|---|---|---|
| Security | Log archive and security tooling | *(collapsed into the management account to keep the lab free; see trade-offs)* |
| Production | Regulated workloads | `prod-workloads` (306451251625) |
| Development | Sandboxes | *(empty; ready for dev accounts)* |

The **ProductionGuardrails** SCP is attached to the Production OU. Every account placed in that OU inherits it automatically.

### 2.2 Identity flow

1. The GitHub runner asks GitHub's OIDC provider for a JWT with `aud=sts.amazonaws.com`.
2. It calls `sts:AssumeRoleWithWebIdentity` with that JWT.
3. STS checks the token signature against the IAM OIDC provider `token.actions.githubusercontent.com`, then evaluates the role's trust policy:
   - `aud` must equal `sts.amazonaws.com`
   - `sub` must **exactly** equal `repo:RURIGIMK@122110352/aws-secure-multi-account-platform@1480930648:ref:refs/heads/main`
4. STS returns credentials valid for 15 minutes. Nothing is stored in GitHub secrets.

**Why the ID-based subject matters.** GitHub now embeds the immutable owner ID and repository ID in the `sub` claim. If someone deleted this repository and recreated one with the same name, it would get a new ID and could not assume the role. The common name-only pattern (`repo:owner/name:*`) is open to exactly that attack.

### 2.3 Incident-response pipeline

```
GuardDuty finding (severity ≥ 7)
  → EventBridge rule capstone-guardduty-high  (numeric filter, retries 10x/1h)
  → Step Functions capstone-incident-response
      ValidateFinding  (Lambda: source/type/severity/EC2 target checks; writes the finding JSON to S3 with SSE-KMS)
      IsActionable?    → no  → FindingIgnored (Succeed)
                       → yes → IsolateInstance (Lambda: swap SGs for deny-all capstone-quarantine, tag Quarantine=true,
                                                QuarantineFindingId, PreviousSecurityGroups for rollback/forensics)
      NotifySecurityTeam (SNS)  → Contained
      any error → NotifyFailure (SNS "manual action required") → ResponseFailed
```

GuardDuty *sample* findings point at a fictitious instance (`i-99999999`). For those, the isolate Lambda falls back to the lab instance tagged `IRDemoTarget=true`, and the alert says so (`Mode: demo-target`). Real findings always isolate the instance named in the finding.

### 2.4 Compliance and aggregation

**Config rules:**
- `s3-bucket-server-side-encryption-enabled` (the required rule).
- `s3-default-encryption-kms`, which has automatic remediation through `AWS-EnableS3BucketEncryption` (SSE-KMS).

**Why the second rule exists.** Since January 2023, S3 applies SSE-S3 to *every* new bucket. As a result, `s3-bucket-server-side-encryption-enabled` can no longer go NON_COMPLIANT: an "unencrypted bucket" can't be created any more.

To keep a real, testable control, the platform adds the stricter KMS rule. For a CBK-regulated fintech this is the right bar anyway: customer-managed keys give key-level audit, revocation and separation of duties, which SSE-S3 doesn't.

The KMS rule is scoped by the tag `data-classification=confidential`. That way automatic remediation can only ever change buckets that the data owners have classified, and never someone else's bucket.

**Security Hub:**
- Enabled with the default standards, including AWS Foundational Security Best Practices.
- Imports findings from GuardDuty, Config and Inspector (EC2 scanning).
- The EventBridge rule `capstone-securityhub-high` forwards `HIGH`/`CRITICAL` findings that are `ACTIVE` and `NEW` to SNS. An input transformer turns them into a readable one-line alert.

### 2.5 Edge protection

**Network path:**
- The ALB listens on 80 and 443. Port 80 only issues a `301` redirect to HTTPS.
- The 443 listener uses `ELBSecurityPolicy-TLS13-1-2-2021-06`.
- The EC2 security group only accepts port 80 *from the ALB's security group*, so the instance can't be reached directly.
- IMDSv2 is required and the EBS volume is encrypted.

**Web ACL `capstone-web-acl` (default action Allow):**

| Priority | Rule | Action |
|---|---|---|
| 0 | `RateLimit100Per5MinPerIP`: rate-based, limit 100, 300-second window, keyed on IP | Block |
| 1 | `AWSManagedRulesCommonRuleSet`: OWASP Top-10 style protections, including XSS | Managed |
| 2 | `AWSManagedRulesSQLiRuleSet`: SQL injection | Managed |

The SQLi rule set is added because the Common rule set doesn't inspect for SQL injection.

**Logging:** WAF logs go to `aws-waf-logs-capstone`, KMS-encrypted, with 7-day retention.

**Certificate.** No organisation-owned domain was available for this lab, so the certificate for the ALB's DNS name is created locally and **imported into ACM**. The browser shows it as untrusted (self-signed), but TLS 1.3, the HTTP→HTTPS redirect and the ACM attachment are all real.

In production you'd use `aws acm request-certificate --validation-method DNS` for the fintech's own domain. The listener and redirect wouldn't change at all.

### 2.6 Encryption map

| Data | Control |
|---|---|
| Org CloudTrail log files | SSE-KMS with `alias/capstone-platform`, plus log-file validation (SHA-256 digests) |
| Incident findings archive (`capstone-ir-findings-*`) | Default SSE-KMS (CMK) with a bucket key |
| CI artefacts (`capstone-ci-artifacts-*`) | Default SSE-KMS (CMK), versioning, public access blocked |
| WAF logs | CloudWatch Logs log group encrypted with the CMK |
| Lambda environment variables | Encrypted with the CMK (`--kms-key-arn`) |
| Application secret `/capstone/app/db-password` | SSM SecureString encrypted with the CMK |
| EBS root volume | Encrypted |
| Data in transit | ALB HTTPS (TLS 1.3/1.2 policy). Config and trail buckets deny `aws:SecureTransport=false`. |

**Key policy:**
- The account administers the key.
- CloudTrail may only use it with an encryption context that names one of this account's trails.
- CloudWatch Logs may only use it for this account's log groups.
- Automatic rotation is on, every 365 days.

---

## 3. Why these services (exam reasoning)

| Requirement | Chosen | Rejected alternative and why |
|---|---|---|
| Preventive guardrail that admins can't override | **SCP** on an OU | IAM deny policies can be removed by account admins. SCPs are managed only from the management account. |
| Cap what a delegated role can ever do | **Permission boundary** | An SCP is too coarse (whole account). Inline denies can be detached by the role's own admin. |
| CI/CD credentials | **OIDC federation** | IAM user access keys are long-lived, end up in secrets stores and logs, and need manual rotation. |
| Multi-step remediation | **Step Functions** | A single Lambda has no visual audit trail, a 15-minute limit, and ad-hoc retries. |
| Event routing | **EventBridge** | Polling or SNS fan-out lacks content filtering (numeric severity), schema-aware patterns and built-in retries. |
| Threat detection | **GuardDuty** | Third-party IDS on EC2: agents to run, and no VPC flow / DNS / CloudTrail correlation for free. |
| Configuration compliance | **AWS Config + SSM remediation** | Custom cron scripts aren't continuous, have no compliance history, and auditors can't see them. |
| Findings aggregation | **Security Hub** | Checking each console separately: no normalised format (ASFF), no single severity model. |
| L7 protection | **AWS WAF on the ALB** | Security groups and NACLs work at L3/L4 and can't see SQLi or XSS payloads. |
| Encryption keys | **KMS CMK** | AWS-managed keys can't be scoped, rotated on demand or disabled by the customer, and the key policy can't be audited. |
| Certificates | **ACM** | Certificates on the instances themselves would mean manual renewal and private keys on disk. |

---

## 4. Threat model and controls

STRIDE-style, focused on what a regulator would ask about:

| # | Threat | Example | Preventive control | Detective / responsive control |
|---|---|---|---|---|
| T1 | Insider or compromised admin destroys production | `ec2:TerminateInstances` on core banking hosts | SCP explicit deny in the Production OU | CloudTrail org trail records the denied attempt |
| T2 | Attacker covers their tracks | `cloudtrail:StopLogging` / `DeleteTrail` | SCP denies both. The org trail can't be modified from member accounts. | Log-file validation detects tampering with delivered logs |
| T3 | Leaked CI credentials | Keys committed to a repo or exposed in build logs | No keys exist. OIDC gives 15-minute credentials. | STS `AssumeRoleWithWebIdentity` events in CloudTrail, including the denied attempts |
| T4 | Malicious fork / other repo / feature branch deploys to prod | Pipeline run from an untrusted repo | Trust policy pins the exact `sub`, including repo ID and `main` | Failed web-identity assumptions are logged |
| T5 | Over-privileged engineer deletes data | `s3:DeleteBucket` on the evidence bucket | Permission boundary on DevOpsEngineer | CloudTrail data shows `AccessDenied` |
| T6 | Compromised EC2 talks to C2 or mines crypto | Backdoor:EC2/C&CActivity | IMDSv2, private-only SG | GuardDuty → automatic quarantine within seconds, SNS page, evidence archived |
| T7 | Data stored with weak or unmanaged keys | A team creates a bucket with SSE-S3 only | Tag-scoped Config rule | Automatic SSE-KMS remediation, Security Hub finding raised and then cleared |
| T8 | Web attacks | SQLi, XSS, credential stuffing / scraping | WAF managed rules + rate limit | WAF logs and CloudWatch metrics per rule |
| T9 | Eavesdropping | Plain-HTTP traffic | HTTP→HTTPS 301, TLS 1.3 policy, TLS-only bucket policies | n/a |

**Residual risks (accepted for the lab, fixed in production):**
- The log archive sits in the management account rather than a dedicated Log Archive account in the Security OU.
- The certificate is self-signed.
- Security tooling is not delegated to a security account.
- There is a single region and a single member account.

---

## 5. How automation reduces risk

**Mean time to respond goes from hours to seconds.** For a sample HIGH finding, the time from GuardDuty publishing the event to the instance sitting in the deny-all quarantine group and the team being emailed was under 30 seconds in testing. A manual runbook at 2 a.m. would take an on-call engineer tens of minutes, at best, to triage, find the instance and change its security groups.

**Consistency.** The same Step Functions definition runs for every finding:
- the same checks, in the same order
- the same tags recorded for forensics and rollback (`PreviousSecurityGroups`)
- the same evidence archived to KMS-encrypted S3

Execution history gives auditors a step-by-step record of every response.

**Drift doesn't survive.** A bucket created without KMS encryption is corrected within minutes, and Config keeps the before and after compliance timeline. Without automation, drift stays until the next quarterly audit finds it.

**No secrets to steal.** OIDC removes the most common cloud-breach root cause: long-lived access keys. Nothing needs rotating and nothing can leak.

**Guardrails can't be argued with.** SCPs and permission boundaries are evaluated by AWS on every request. A tired administrator can't skip them.

**Everything is code.** The whole platform is rebuilt by `scripts/platform.sh` and `.github/workflows/deploy.yml`, so it can be reviewed, versioned and reproduced from this repository alone.

---

## 6. Alignment with DevOps and AWS best practices

**Well-Architected Security pillar:**
- strong identity foundation (federation, least privilege, boundaries)
- traceability (org trail, Config history, Step Functions history)
- security at every layer (edge WAF, network SGs, instance IMDSv2, data KMS)
- automated security best practices (auto-remediation, auto-isolation)
- data protected in transit and at rest (TLS 1.3, CMK everywhere)
- prepared for security events (a tested, automated incident-response runbook)

**AWS Security Reference Architecture:** OU-based separation, SCPs at the OU level, centralised logging, aggregation in Security Hub.

**DevOps:**
- Infrastructure as code (CLI scripts, CloudFormation, ASL JSON).
- GitOps-style deploys from `main` only.
- Shift-left security: the pipeline itself proves the guardrails hold on every run (the `governance-proofs` job).
- Small, observable, reversible changes: quarantine tags keep the previous security groups for rollback.

**Regulatory fit.** The CBK Guidance Note on Cybersecurity and its cloud-outsourcing expectations ask for:
- strong access control
- audit trails
- incident response capability
- encryption of customer data with keys the institution controls

The org trail, CMK-based encryption and automated incident response give that evidence directly.

---

## 7. Five exam-style answers

**Q1. How do SCPs and permission boundaries differ?**
Both are *guardrails*: they set the maximum permissions and never grant anything. They work at different scopes and are controlled by different people.

| | SCP | Permission boundary |
|---|---|---|
| Set where | AWS Organizations, on the root, an OU or an account | IAM, on one user or role |
| Applies to | Every principal in the member account, including the account's root user and admins (but not the management account) | Only that one principal |
| Controlled by | The management account. Nobody inside the member account can remove it. | IAM administrators in the same account |

Effective permissions are the **intersection** of the identity policy, the boundary and every SCP above the account, and any explicit deny wins.

In this platform:
- `AdministratorAccess` in prod-workloads still can't terminate an instance (SCP).
- `PowerUserAccess` on DevOpsEngineer still can't delete an S3 object (boundary).

Use SCPs for organisation-wide "never" rules. Use boundaries to delegate role creation safely, for example so developers can create roles without escalating beyond the boundary.

**Q2. Why is OIDC preferred over long-lived credentials?**
An IAM access key is a bearer secret that lasts until someone rotates it. It gets copied into CI secret stores, laptops and logs, and it's the most common way AWS accounts are breached.

With OIDC, the CI system proves its identity with a signed, short-lived JWT, and STS returns credentials that expire in minutes (15 here). There is nothing to store, rotate or leak.

The trust policy also lets you authorise *context*, not just possession of a secret: which repository (by immutable ID), which branch or environment, and which audience. In this build, the same workflow run from another repo or from a feature branch was refused by STS. A copied access key would have worked from anywhere.

**Q3. How does Step Functions ensure consistent incident remediation?**
The response is a declarative state machine (Amazon States Language), versioned in Git. Every finding goes through exactly the same states.

Step Functions provides:
- **Built-in retries** with backoff for transient errors.
- **Catch branches**, so a failure always goes down a defined path (here: "manual action required" alert → Fail state) instead of disappearing.
- **Choice states** for deterministic decisions (severity and target validation).
- **Durable execution history** for every incident: the input, each step's output and timestamps. Auditors can replay it.

Because the orchestration is separate from the Lambda code, each step stays small and testable. The workflow can wait (for example, for an SSM automation) without paying for idle compute. The result is the same response every time, whatever time of day it is.

**Q4. Why attach WAF to the ALB rather than CloudFront?**
Both are valid. The choice depends on the architecture:

**ALB-attached WAF (used here):**
- Regional.
- Protects the origin itself, so traffic that bypasses a CDN (direct-to-ALB) is still inspected.
- Works for internal or private-network clients and for apps where a CDN adds no value, such as authenticated, dynamic fintech APIs that can't be cached.
- Keeps inspection and logs in the same region as the workload, which helps data-residency arguments.
- Is simpler: one fewer service and no edge certificate in us-east-1.

**CloudFront-attached WAF:**
- Blocks attacks at the edge, close to the attacker, before they use regional capacity.
- Better for global audiences, static content and absorbing large volumetric attacks with Shield.

In practice, high-risk public apps often use **both**: WAF on CloudFront at the edge, plus WAF on the ALB, with the ALB only accepting CloudFront traffic, so the origin can't be reached around the edge. For this lab, with one region, a dynamic app and no CDN, the ALB is the right enforcement point.

**Q5. Why is auto-remediation critical for compliance?**
Compliance is a *continuous* state, not a point-in-time audit.

Detection alone leaves a window of exposure that lasts until a human acts, which in practice can be days. Auto-remediation:
- shrinks that window to minutes
- applies the fix the same way every time
- needs no on-call human for known, low-risk fixes

It also produces evidence: Config records the NON_COMPLIANT → COMPLIANT timeline, SSM records the automation run, and Security Hub shows the finding raised and then resolved. Regulators want exactly that evidence. Manual processes don't scale to thousands of resources and often break during incidents.

The guardrail is to limit automation to safe, idempotent fixes and to scope it tightly. Here it only applies to buckets tagged as confidential.

---

## 8. Reproducing the build

```bash
# AWS CloudShell, us-east-1, as an administrator of the management account
git clone https://github.com/RURIGIMK/aws-secure-multi-account-platform && cd aws-secure-multi-account-platform
ALERT_EMAIL=you@example.com ./scripts/platform.sh all   # kms, org, trail, iam, ir, compliance, edge
./scripts/scenarios.sh                                  # runs scenarios 1, 2 and 4; scenario 3 runs in GitHub Actions
./scripts/teardown.sh                                   # removes everything (member account is closed)
```

Before the first GitHub run, put the repository's OIDC `sub` claim (the workflow's first step prints it) in `policies/github-oidc-trust.json`.
