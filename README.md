# Capstone (Week 9): Secure, Automated, Multi-Account Cloud Platform on AWS

A zero-trust, self-healing security foundation for a CBK-regulated Nairobi fintech moving to AWS.

📄 **Full architecture and executive report, including the five exam answers:** [`docs/REPORT.md`](docs/REPORT.md)

| Layer | What's deployed | Proof |
|---|---|---|
| 1. Governance | AWS Organizations (all features): Root → Security / Production / Development OUs. Member account `prod-workloads` in Production. SCP `ProductionGuardrails` denies `ec2:TerminateInstances`, `cloudtrail:StopLogging` and `DeleteTrail`. Organization-wide CloudTrail (multi-region, KMS, log validation) into a central bucket. | [org + SCP](docs/screenshots/01-org-member-account-scp-attached.jpg) · [org trail](docs/screenshots/02-org-cloudtrail-centralized-kms.jpg) · [SCP overrides admin](docs/evidence/gha-main-governance-proofs.log) |
| 2. Identity | GitHub OIDC provider. `GitHubActionsDeployRole` trusts only this repo's `main` branch, pinned by immutable owner and repo ID, with 15-minute credentials and no stored keys. Permission boundary `CapstoneNoDestructiveS3Boundary` on `DevOpsEngineer` (PowerUserAccess). | [trust policy](docs/screenshots/04-oidc-trust-policy.jpg) · [boundary](docs/screenshots/03-devopsengineer-boundary.jpg) · [deploy log](docs/evidence/gha-main-deploy.log) · [blocked delete](docs/evidence/gha-main-governance-proofs.log) |
| 3. Detection & response | GuardDuty → EventBridge (severity ≥ 7) → Step Functions → Lambda validate (archives to S3 with SSE-KMS) → Lambda isolate (quarantine SG + tags) → SNS | [scenario 2](docs/screenshots/10-scenario2-guardduty-isolation-s3-kms.jpg) · [SNS alerts](docs/screenshots/13-sns-alerts-delivered-ir-and-securityhub.jpg) |
| 4. Compliance | Config rules `s3-bucket-server-side-encryption-enabled` and `s3-default-encryption-kms`, with automatic SSM remediation. Security Hub (FSBP + CIS) importing GuardDuty, Config and Inspector. HIGH/CRITICAL findings → EventBridge → SNS. | [S1 detect](docs/screenshots/32-waf-logs-and-scenario1-noncompliant.jpg) · [S1 fixed](docs/screenshots/11-scenario1-auto-remediation-succeeded.jpg) · [Security Hub HIGH](docs/screenshots/12-securityhub-high-findings-sns-published.jpg) · [Config dashboard + Security Hub Config findings](docs/screenshots/14-config-dashboard-and-securityhub-config-findings.jpg) |
| 5. Edge | EC2 app behind an ALB. WAF with AWS Common + SQLi managed rules and a 100 req / 5 min / IP rate limit. WAF logs → CloudWatch (KMS). | [attacks blocked](docs/screenshots/30-scenario4-waf-sqli-xss-rate-blocked.jpg) · [sampled](docs/screenshots/31-waf-sampled-blocked-requests.jpg) · [logs](docs/screenshots/32-waf-logs-and-scenario1-noncompliant.jpg) |
| 6. Encryption | CMK `alias/capstone-platform` with annual rotation. It encrypts S3, CloudTrail, WAF logs, Lambda environment variables and the SSM SecureString secret. ACM certificate on the ALB: TLS 1.3, HTTP → 301 → HTTPS. | [KMS rotation](docs/screenshots/20-kms-cmk-rotation.jpg) · [HTTPS/ACM](docs/screenshots/21-alb-https-acm-tls13-redirect.jpg) · [S3 `aws:kms` metadata](docs/screenshots/10-scenario2-guardduty-isolation-s3-kms.jpg) |

---

## Repository layout

```
scripts/platform.sh            # deploys every layer: kms | org | trail | iam | ir | compliance | edge | all
scripts/scenarios.sh           # attack simulations: s1 | s1-check | s2 | s4 | tls
scripts/waf_logs.py            # summarises BLOCK entries from the WAF log group
scripts/sns_proof.sh / _read.py# SQS capture of SNS notifications (proof of alert content)
scripts/teardown.sh            # removes everything
policies/                      # SCP, permission boundary, OIDC trust, deploy role, KMS key policy, trail bucket policy
incident-response/             # Step Functions ASL + validate/isolate Lambdas
cloudformation/                # stack deployed by GitHub Actions through OIDC
.github/workflows/deploy.yml   # OIDC deploy + governance proofs (boundary + SCP)
app/                           # WAF rules + EC2 user-data
docs/REPORT.md                 # architecture, threat model, exam answers
docs/screenshots/, docs/evidence/
```

## Reproduce

```bash
# AWS CloudShell (us-east-1), as an administrator of the management account
git clone https://github.com/RURIGIMK/aws-secure-multi-account-platform && cd aws-secure-multi-account-platform
ALERT_EMAIL=you@example.com PROD_EMAIL=you+prod@example.com ./scripts/platform.sh all
git commit --allow-empty -m deploy && git push        # runs the OIDC workflow (deploy + governance proofs)
./scripts/scenarios.sh s4 && ./scripts/scenarios.sh s1 && sleep 300 && ./scripts/scenarios.sh s1-check && ./scripts/scenarios.sh s2
./scripts/teardown.sh
```

---

## Section 7: attack simulations

### Scenario 1: misconfigured S3 bucket

**What I did:**
- Created `capstone-scenario1-<acct>`, tagged `data-classification=confidential`, with S3's default SSE-S3 (`AES256`) only.

**What the automation did:**
- Config `s3-default-encryption-kms` → NON_COMPLIANT.
- Automatic remediation ran SSM `AWS-EnableS3BucketEncryption` (state **SUCCEEDED**).
- The bucket now defaults to `aws:kms`.
- The finding reached Security Hub through the Config integration: `s3-default-encryption-kms` **FAILED**, `s3-bucket-server-side-encryption-enabled` **PASSED** ([`14`](docs/screenshots/14-config-dashboard-and-securityhub-config-findings.jpg)).

**Being upfront about the "clear" half.**
- The fix is verified directly: `get-bucket-encryption` returns `aws:kms`, and the remediation execution state is `SUCCEEDED`.
- But in the ~12 minutes before teardown, AWS Config hadn't recorded a new configuration item for the bucket. `get-resource-config-history` still showed only the original `ResourceDiscovered` item with `AES256`. So the rule (and the Security Hub finding) hadn't flipped to COMPLIANT / PASSED yet.
- S3 bucket changes reach Config asynchronously, and the lag can be long. In production you'd see the finding clear once Config records the change, or at the next 24-hour periodic evaluation.

**Note:**
- `s3-bucket-server-side-encryption-enabled` stays **COMPLIANT** the whole time.
- Since January 2023, S3 encrypts every new bucket, so a truly "unencrypted" bucket can't be created any more.
- The KMS rule is the control that still bites. Its rationale is in REPORT §2.4.

**Evidence:** `32-…-scenario1-noncompliant.jpg` (detected), `11-scenario1-auto-remediation-succeeded.jpg` (fixed).

### Scenario 2: malicious network activity

**What I did:**
- `aws guardduty create-sample-findings --finding-types 'Backdoor:EC2/C&CActivity.B!DNS'` (severity 8).

**What the automation did:**
- EventBridge `capstone-guardduty-high` → Step Functions `capstone-incident-response`: ValidateFinding → IsolateInstance → NotifySecurityTeam → Contained, **SUCCEEDED** within about 12 seconds.

**System changes:**
- Instance `i-03e291cd555d20f62` moved from `capstone-web-sg` to `capstone-quarantine` (0 ingress / 0 egress).
- Tagged `Quarantine=true`, `QuarantineReason`, `QuarantineFindingId`, and `PreviousSecurityGroups` for rollback.
- Finding JSON archived to `s3://capstone-ir-findings-…/findings/…` with `SSE=aws:kms`, the platform CMK and a bucket key.
- SNS alert: "[SECURITY] GuardDuty HIGH finding – EC2 instance isolated".

**Note:** sample findings reference the fictitious `i-99999999`, so the Lambda isolates the lab instance tagged `IRDemoTarget=true` and labels the alert `Mode: demo-target`.

**Evidence:** `10-scenario2-…jpg`, `13-sns-alerts-…jpg`.

### Scenario 3: CI/CD abuse attempt

**What I did:**
- (a) Ran the same `configure-aws-credentials` step from a different repository: `RURIGIMK/aws-event-driven-auto-remediation`, branch `oidc-abuse-test`.
- (b) Pushed to a non-main branch of this repo: `feature/unauthorized-branch`.

**What the automation did:**
- STS evaluated the trust policy's exact `sub` match and refused both: `Not authorized to perform sts:AssumeRoleWithWebIdentity`.
- The same workflow on `main` succeeded, deployed the CloudFormation stack and uploaded an SSE-KMS object.

**Evidence:**
- [`gha-unauthorized-repo.log`](docs/evidence/gha-unauthorized-repo.log)
- [`gha-unauthorized-branch.log`](docs/evidence/gha-unauthorized-branch.log)
- [`gha-main-deploy.log`](docs/evidence/gha-main-deploy.log)
- `05-gha-runs-…jpg`, `06-gha-…success.jpg`, `07-scenario3-unauthorized-repo-blocked.jpg`

**A finding from doing this:** GitHub now issues `sub` claims with immutable IDs (`repo:RURIGIMK@122110352/aws-secure-multi-account-platform@1480930648:ref:refs/heads/main`). The common name-only trust condition failed until I updated it. The ID-based pin is stronger: a deleted and recreated repo with the same name can't assume the role.

### Scenario 4: application attack

| Request | Result |
|---|---|
| `http://` | **301** → `https://` |
| legitimate `GET /` | **200** |
| `?id=1' OR '1'='1` | **403** (AWSManagedRulesSQLiRuleSet) |
| `?q=1 UNION SELECT username,password FROM users--` | **403** (SQLi) |
| `?q=<script>alert(document.cookie)</script>` | **403** (AWSManagedRulesCommonRuleSet, XSS) |
| POST body `<img src=x onerror=alert(1)>` | **403** (Common, XSS body) |
| 300-request burst from one IP | requests pass until WAF's rate evaluation catches up (about 30–60 s), then **403** (`RateLimit100Per5MinPerIP`) |

WAF logs show blocks from all three rules ([`31`](docs/screenshots/31-waf-sampled-blocked-requests.jpg), [`32`](docs/screenshots/32-waf-logs-and-scenario1-noncompliant.jpg)).

---

## Section 1: SCP overrides local IAM (from the GitHub Actions governance job)

```
Role in prod-workloads: OrganizationAccountAccessRole  (AdministratorAccess attached)
--- IAM policy simulator (evaluates SCPs)
|  ec2:TerminateInstances |  AllowedByOrganizations=False |  explicitDeny |
|  cloudtrail:StopLogging |  AllowedByOrganizations=False |  explicitDeny |
|  ec2:DescribeInstances  |  AllowedByOrganizations=True  |  allowed      |
aws cloudtrail stop-logging → AccessDeniedException
PASS: SCP explicit deny overrides AdministratorAccess
```

## Section 2: permission boundary blocks destructive S3

```
Arn: arn:aws:sts::284443068612:assumed-role/DevOpsEngineer/boundary-proof     (PowerUserAccess)
s3 ls builds/               → allowed
s3api delete-object         → AccessDenied
s3api delete-bucket         → AccessDenied
PASS: destructive S3 actions blocked by permission boundary
```

---

## Cost and lab trade-offs

**Kept free or near-free:**
- No NAT gateway or CloudFront.
- A single t3.micro.
- Config records only 2 resource types.
- GuardDuty, Security Hub and Inspector on free trials.
- Self-signed certificate imported into ACM (no domain purchase). A production build would use `acm request-certificate --validation-method DNS`.
- The log-archive bucket lives in the management account rather than a dedicated Security-OU account.

Everything was torn down after the evidence was captured. See `scripts/teardown.sh`.
