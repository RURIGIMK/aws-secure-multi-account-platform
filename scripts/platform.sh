#!/usr/bin/env bash
# Week 9 capstone - Secure, Automated, Multi-Account Cloud Platform.
# Every layer is deployed by one sub-command so the build is reproducible from this file:
#   ./scripts/platform.sh kms | org | trail | iam | ir | compliance | edge | all
set -euo pipefail

REGION="${AWS_REGION:-us-east-1}"
export AWS_DEFAULT_REGION="$REGION" AWS_PAGER=""
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
ALERT_EMAIL="${ALERT_EMAIL:-rigzinnit@gmail.com}"
PROD_EMAIL="${PROD_EMAIL:-rigzinnit+cbkprod@gmail.com}"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
TOPIC_ARN="arn:aws:sns:${REGION}:${ACCOUNT_ID}:capstone-alerts"
TRAIL_BUCKET="capstone-org-trail-${ACCOUNT_ID}"
FINDINGS_BUCKET="capstone-ir-findings-${ACCOUNT_ID}"

log() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
render() { sed -e "s/\${REGION}/${REGION}/g" -e "s/\${ACCOUNT_ID}/${ACCOUNT_ID}/g" "$@"; }
key_arn() { aws kms describe-key --key-id alias/capstone-platform --query KeyMetadata.Arn --output text; }
mkrole() { aws iam get-role --role-name "$1" >/dev/null 2>&1 || aws iam create-role --role-name "$1" --assume-role-policy-document "$2" "${@:3}" >/dev/null; }
svc_trust() { printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"%s"},"Action":"sts:AssumeRole"}]}' "$1"; }

ensure_topic() {
  aws sns create-topic --name capstone-alerts >/dev/null
  aws sns set-topic-attributes --topic-arn "$TOPIC_ARN" --attribute-name Policy --attribute-value "$(cat <<EOF
{"Version":"2012-10-17","Statement":[
 {"Sid":"Owner","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::${ACCOUNT_ID}:root"},"Action":["SNS:Publish","SNS:Subscribe","SNS:GetTopicAttributes","SNS:SetTopicAttributes","SNS:ListSubscriptionsByTopic","SNS:DeleteTopic"],"Resource":"${TOPIC_ARN}"},
 {"Sid":"EventSources","Effect":"Allow","Principal":{"Service":["events.amazonaws.com","cloudwatch.amazonaws.com"]},"Action":"SNS:Publish","Resource":"${TOPIC_ARN}","Condition":{"StringEquals":{"AWS:SourceAccount":"${ACCOUNT_ID}"}}}]}
EOF
)"
  aws sns list-subscriptions-by-topic --topic-arn "$TOPIC_ARN" --query "Subscriptions[?Endpoint=='${ALERT_EMAIL}']" --output text | grep -q . || \
    aws sns subscribe --topic-arn "$TOPIC_ARN" --protocol email --notification-endpoint "$ALERT_EMAIL" >/dev/null
}

############################################################################
cmd_kms() {
  log "Data protection: customer managed KMS key with automatic rotation"
  if ! aws kms describe-key --key-id alias/capstone-platform >/dev/null 2>&1; then
    KEY_ID="$(aws kms create-key --description 'Capstone platform CMK (S3, CloudTrail, logs, Lambda env, SSM secrets)' \
      --policy "$(render "$ROOT_DIR/policies/kms-key-policy.json")" --tags TagKey=project,TagValue=capstone-week9 \
      --query KeyMetadata.KeyId --output text)"
    aws kms create-alias --alias-name alias/capstone-platform --target-key-id "$KEY_ID"
  fi
  KEY_ID="$(aws kms describe-key --key-id alias/capstone-platform --query KeyMetadata.KeyId --output text)"
  aws kms put-key-policy --key-id "$KEY_ID" --policy-name default --policy "$(render "$ROOT_DIR/policies/kms-key-policy.json")"
  aws kms enable-key-rotation --key-id "$KEY_ID" --rotation-period-in-days 365
  aws kms get-key-rotation-status --key-id "$KEY_ID" --output table
  log "Application secret stored as SSM SecureString encrypted with the CMK"
  aws ssm put-parameter --name /capstone/app/db-password --type SecureString --key-id alias/capstone-platform \
    --value "demo-$(openssl rand -hex 12)" --overwrite >/dev/null
  aws ssm get-parameter --name /capstone/app/db-password --query 'Parameter.[Name,Type]' --output table
}

############################################################################
cmd_org() {
  log "Governance: AWS Organizations (all features) + OUs + SCP"
  aws organizations describe-organization >/dev/null 2>&1 || aws organizations create-organization --feature-set ALL >/dev/null
  ROOT_ID="$(aws organizations list-roots --query 'Roots[0].Id' --output text)"
  aws organizations enable-policy-type --root-id "$ROOT_ID" --policy-type SERVICE_CONTROL_POLICY >/dev/null 2>&1 || true
  for OU in Security Production Development; do
    aws organizations list-organizational-units-for-parent --parent-id "$ROOT_ID" --query "OrganizationalUnits[?Name=='$OU'].Id" --output text | grep -q . || \
      aws organizations create-organizational-unit --parent-id "$ROOT_ID" --name "$OU" >/dev/null
  done
  PROD_OU="$(aws organizations list-organizational-units-for-parent --parent-id "$ROOT_ID" --query "OrganizationalUnits[?Name=='Production'].Id" --output text)"

  POLICY_ID="$(aws organizations list-policies --filter SERVICE_CONTROL_POLICY --query "Policies[?Name=='ProductionGuardrails'].Id" --output text)"
  if [ -z "$POLICY_ID" ]; then
    POLICY_ID="$(aws organizations create-policy --name ProductionGuardrails --type SERVICE_CONTROL_POLICY \
      --description 'Deny ec2:TerminateInstances and cloudtrail:StopLogging in Production' \
      --content "file://$ROOT_DIR/policies/scp-production-guardrails.json" --query Policy.PolicySummary.Id --output text)"
  fi
  aws organizations attach-policy --policy-id "$POLICY_ID" --target-id "$PROD_OU" 2>/dev/null || true

  log "Member account prod-workloads in Production OU"
  PROD_ID="$(aws organizations list-accounts --query "Accounts[?Name=='prod-workloads' && Status=='ACTIVE'].Id" --output text)"
  if [ -z "$PROD_ID" ]; then
    REQ="$(aws organizations create-account --email "$PROD_EMAIL" --account-name prod-workloads --query CreateAccountStatus.Id --output text)"
    for i in $(seq 1 40); do
      read -r STATE PROD_ID REASON <<<"$(aws organizations describe-create-account-status --create-account-request-id "$REQ" \
        --query 'CreateAccountStatus.[State,AccountId,FailureReason]' --output text)"
      echo "  [$(date +%T)] create-account: $STATE"
      [ "$STATE" != "IN_PROGRESS" ] && break; sleep 15
    done
    [ "$STATE" = "SUCCEEDED" ] || { echo "Account creation failed: $REASON"; exit 1; }
  fi
  CUR_PARENT="$(aws organizations list-parents --child-id "$PROD_ID" --query 'Parents[0].Id' --output text)"
  [ "$CUR_PARENT" != "$PROD_OU" ] && aws organizations move-account --account-id "$PROD_ID" --source-parent-id "$CUR_PARENT" --destination-parent-id "$PROD_OU"
  echo "PROD_ACCOUNT_ID=$PROD_ID"
  aws organizations list-policies-for-target --target-id "$PROD_OU" --filter SERVICE_CONTROL_POLICY --output table
}

############################################################################
cmd_trail() {
  log "Organization-wide CloudTrail -> centralized, KMS-encrypted log bucket"
  ORG_ID="$(aws organizations describe-organization --query Organization.Id --output text)"
  aws organizations enable-aws-service-access --service-principal cloudtrail.amazonaws.com
  aws s3api head-bucket --bucket "$TRAIL_BUCKET" 2>/dev/null || aws s3api create-bucket --bucket "$TRAIL_BUCKET" >/dev/null
  aws s3api put-public-access-block --bucket "$TRAIL_BUCKET" --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  render "$ROOT_DIR/policies/org-trail-bucket-policy.json" | sed -e "s/\${BUCKET}/${TRAIL_BUCKET}/g" -e "s/\${ORG_ID}/${ORG_ID}/g" > "$TMP/trail.json"
  aws s3api put-bucket-policy --bucket "$TRAIL_BUCKET" --policy "file://$TMP/trail.json"
  aws cloudtrail get-trail --name capstone-org-trail >/dev/null 2>&1 || \
    aws cloudtrail create-trail --name capstone-org-trail --s3-bucket-name "$TRAIL_BUCKET" --is-organization-trail \
      --is-multi-region-trail --enable-log-file-validation --kms-key-id alias/capstone-platform >/dev/null
  aws cloudtrail start-logging --name capstone-org-trail
  aws cloudtrail describe-trails --trail-name-list capstone-org-trail \
    --query 'trailList[0].{Name:Name,OrgTrail:IsOrganizationTrail,MultiRegion:IsMultiRegionTrail,Bucket:S3BucketName,KMS:KmsKeyId}' --output table
}

############################################################################
cmd_iam() {
  log "Zero-trust identity: GitHub OIDC provider + deploy role (repo + branch pinned)"
  OIDC_ARN="arn:aws:iam::${ACCOUNT_ID}:oidc-provider/token.actions.githubusercontent.com"
  aws iam get-open-id-connect-provider --open-id-connect-provider-arn "$OIDC_ARN" >/dev/null 2>&1 || \
    aws iam create-open-id-connect-provider --url https://token.actions.githubusercontent.com \
      --client-id-list sts.amazonaws.com --thumbprint-list 6938fd4d98bab03faadb97b34396831e3780aea1 >/dev/null
  mkrole GitHubActionsDeployRole "$(render "$ROOT_DIR/policies/github-oidc-trust.json")" --max-session-duration 3600
  aws iam update-assume-role-policy --role-name GitHubActionsDeployRole --policy-document "$(render "$ROOT_DIR/policies/github-oidc-trust.json")"
  aws iam put-role-policy --role-name GitHubActionsDeployRole --policy-name capstone-ci-deploy \
    --policy-document "$(render "$ROOT_DIR/policies/github-deploy-role-policy.json")"

  log "Permission boundary + DevOpsEngineer role that inherits it"
  BOUNDARY_ARN="arn:aws:iam::${ACCOUNT_ID}:policy/CapstoneNoDestructiveS3Boundary"
  aws iam get-policy --policy-arn "$BOUNDARY_ARN" >/dev/null 2>&1 || \
    aws iam create-policy --policy-name CapstoneNoDestructiveS3Boundary \
      --policy-document "file://$ROOT_DIR/policies/permission-boundary-no-s3-destroy.json" >/dev/null
  sleep 5
  mkrole DevOpsEngineer "$(render "$ROOT_DIR/policies/devops-engineer-trust.json")" --permissions-boundary "$BOUNDARY_ARN"
  aws iam put-role-permissions-boundary --role-name DevOpsEngineer --permissions-boundary "$BOUNDARY_ARN"
  aws iam attach-role-policy --role-name DevOpsEngineer --policy-arn arn:aws:iam::aws:policy/PowerUserAccess
  aws iam get-role --role-name DevOpsEngineer --query 'Role.{Role:RoleName,Boundary:PermissionsBoundary.PermissionsBoundaryArn}' --output table
}

############################################################################
cmd_ir() {
  log "Detection & response: GuardDuty -> EventBridge -> Step Functions -> Lambda -> SNS + S3"
  ensure_topic
  KEY_ARN="$(key_arn)"
  DET="$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)"
  [ "$DET" = "None" ] && DET="$(aws guardduty create-detector --enable --finding-publishing-frequency FIFTEEN_MINUTES --query DetectorId --output text)"
  echo "GuardDuty detector: $DET"

  aws s3api head-bucket --bucket "$FINDINGS_BUCKET" 2>/dev/null || aws s3api create-bucket --bucket "$FINDINGS_BUCKET" >/dev/null
  aws s3api put-public-access-block --bucket "$FINDINGS_BUCKET" --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  aws s3api put-bucket-encryption --bucket "$FINDINGS_BUCKET" --server-side-encryption-configuration \
    "{\"Rules\":[{\"ApplyServerSideEncryptionByDefault\":{\"SSEAlgorithm\":\"aws:kms\",\"KMSMasterKeyID\":\"${KEY_ARN}\"},\"BucketKeyEnabled\":true}]}"

  mkrole capstone-ir-lambda-role "$(svc_trust lambda.amazonaws.com)"
  aws iam attach-role-policy --role-name capstone-ir-lambda-role --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
  aws iam put-role-policy --role-name capstone-ir-lambda-role --policy-name capstone-ir --policy-document "$(cat <<EOF
{"Version":"2012-10-17","Statement":[
 {"Sid":"ArchiveFindings","Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::${FINDINGS_BUCKET}/findings/*"},
 {"Sid":"EncryptWithCmk","Effect":"Allow","Action":["kms:GenerateDataKey","kms:Decrypt"],"Resource":"${KEY_ARN}"},
 {"Sid":"Isolate","Effect":"Allow","Action":["ec2:DescribeInstances","ec2:DescribeSecurityGroups","ec2:CreateSecurityGroup",
   "ec2:RevokeSecurityGroupEgress","ec2:ModifyInstanceAttribute","ec2:CreateTags"],"Resource":"*"}]}
EOF
)"
  mkrole capstone-ir-sfn-role "$(svc_trust states.amazonaws.com)"
  aws iam put-role-policy --role-name capstone-ir-sfn-role --policy-name capstone-ir-sfn --policy-document "$(cat <<EOF
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":"lambda:InvokeFunction","Resource":["arn:aws:lambda:${REGION}:${ACCOUNT_ID}:function:capstone-ir-validate*","arn:aws:lambda:${REGION}:${ACCOUNT_ID}:function:capstone-ir-isolate*"]},
 {"Effect":"Allow","Action":"sns:Publish","Resource":"${TOPIC_ARN}"},
 {"Effect":"Allow","Action":["xray:PutTraceSegments","xray:PutTelemetryRecords","xray:GetSamplingRules","xray:GetSamplingTargets"],"Resource":"*"}]}
EOF
)"
  mkrole capstone-ir-events-role "$(svc_trust events.amazonaws.com)"
  aws iam put-role-policy --role-name capstone-ir-events-role --policy-name start-ir --policy-document \
    "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"states:StartExecution\",\"Resource\":\"arn:aws:states:${REGION}:${ACCOUNT_ID}:stateMachine:capstone-incident-response\"}]}"
  sleep 12

  for FN in validate:validate_finding isolate:isolate_instance; do
    NAME="capstone-ir-${FN%%:*}"; MOD="${FN##*:}"
    ( cd "$ROOT_DIR/incident-response/lambda" && rm -f "$TMP/$NAME.zip" && zip -q "$TMP/$NAME.zip" "$MOD.py" )
    if aws lambda get-function --function-name "$NAME" >/dev/null 2>&1; then
      aws lambda update-function-code --function-name "$NAME" --zip-file "fileb://$TMP/$NAME.zip" >/dev/null
    else
      aws lambda create-function --function-name "$NAME" --runtime python3.12 --handler "$MOD.lambda_handler" \
        --role "arn:aws:iam::${ACCOUNT_ID}:role/capstone-ir-lambda-role" --zip-file "fileb://$TMP/$NAME.zip" \
        --timeout 30 --tracing-config Mode=Active --kms-key-arn "$KEY_ARN" \
        --environment "Variables={FINDINGS_BUCKET=${FINDINGS_BUCKET},KMS_KEY_ID=${KEY_ARN},MIN_SEVERITY=7.0}" >/dev/null
    fi
  done

  SM_ARN="arn:aws:states:${REGION}:${ACCOUNT_ID}:stateMachine:capstone-incident-response"
  render "$ROOT_DIR/incident-response/state-machine.json" > "$TMP/ir.json"
  if aws stepfunctions describe-state-machine --state-machine-arn "$SM_ARN" >/dev/null 2>&1; then
    aws stepfunctions update-state-machine --state-machine-arn "$SM_ARN" --definition "file://$TMP/ir.json" >/dev/null
  else
    aws stepfunctions create-state-machine --name capstone-incident-response --definition "file://$TMP/ir.json" \
      --role-arn "arn:aws:iam::${ACCOUNT_ID}:role/capstone-ir-sfn-role" --tracing-configuration enabled=true >/dev/null
  fi

  aws events put-rule --name capstone-guardduty-high --description "GuardDuty findings with severity >= 7 (HIGH)" \
    --event-pattern '{"source":["aws.guardduty"],"detail-type":["GuardDuty Finding"],"detail":{"severity":[{"numeric":[">=",7]}]}}' >/dev/null
  aws events put-targets --rule capstone-guardduty-high --targets \
    "[{\"Id\":\"ir-workflow\",\"Arn\":\"${SM_ARN}\",\"RoleArn\":\"arn:aws:iam::${ACCOUNT_ID}:role/capstone-ir-events-role\",\"RetryPolicy\":{\"MaximumRetryAttempts\":10,\"MaximumEventAgeInSeconds\":3600}}]" >/dev/null
  echo "Incident-response pipeline ready"
}

############################################################################
cmd_compliance() {
  log "Continuous compliance: Config S3 encryption rules + automatic remediation"
  ensure_topic
  KEY_ARN="$(key_arn)"
  aws configservice describe-configuration-recorder-status --query 'ConfigurationRecordersStatus[0].[name,recording]' --output text
  # Required rule. NB: since Jan 2023 S3 applies SSE-S3 to every new bucket, so this rule can no longer go NON_COMPLIANT.
  aws configservice put-config-rule --config-rule '{"ConfigRuleName":"s3-bucket-server-side-encryption-enabled",
    "Scope":{"ComplianceResourceTypes":["AWS::S3::Bucket"]},
    "Source":{"Owner":"AWS","SourceIdentifier":"S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED"}}'
  # Stricter rule that still has teeth: buckets must default to SSE-KMS. Scoped by tag so it only touches platform buckets.
  aws configservice put-config-rule --config-rule '{"ConfigRuleName":"s3-default-encryption-kms",
    "Scope":{"TagKey":"data-classification","TagValue":"confidential"},
    "Source":{"Owner":"AWS","SourceIdentifier":"S3_DEFAULT_ENCRYPTION_KMS"}}'

  mkrole capstone-config-remediation-role "$(svc_trust ssm.amazonaws.com)"
  aws iam put-role-policy --role-name capstone-config-remediation-role --policy-name enable-sse-kms --policy-document \
    "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"s3:PutEncryptionConfiguration\",\"s3:GetEncryptionConfiguration\"],\"Resource\":\"*\"},{\"Effect\":\"Allow\",\"Action\":[\"kms:GenerateDataKey\",\"kms:DescribeKey\"],\"Resource\":\"${KEY_ARN}\"}]}"
  sleep 8
  aws configservice put-remediation-configurations --remediation-configurations "[{
    \"ConfigRuleName\":\"s3-default-encryption-kms\",\"TargetType\":\"SSM_DOCUMENT\",\"TargetId\":\"AWS-EnableS3BucketEncryption\",
    \"Automatic\":true,\"MaximumAutomaticAttempts\":3,\"RetryAttemptSeconds\":60,
    \"Parameters\":{
      \"BucketName\":{\"ResourceValue\":{\"Value\":\"RESOURCE_ID\"}},
      \"SSEAlgorithm\":{\"StaticValue\":{\"Values\":[\"aws:kms\"]}},
      \"AutomationAssumeRole\":{\"StaticValue\":{\"Values\":[\"arn:aws:iam::${ACCOUNT_ID}:role/capstone-config-remediation-role\"]}}}}]" >/dev/null

  log "Security Hub (Foundational Security Best Practices) + GuardDuty/Config/Inspector integration"
  aws securityhub describe-hub >/dev/null 2>&1 || aws securityhub enable-security-hub --enable-default-standards >/dev/null
  aws securityhub get-enabled-standards --query 'StandardsSubscriptions[].[StandardsArn,StandardsStatus]' --output text
  aws inspector2 enable --resource-types EC2 >/dev/null 2>&1 || true
  for P in guardduty inspector; do
    aws securityhub enable-import-findings-for-product --product-arn "arn:aws:securityhub:${REGION}::product/aws/${P}" >/dev/null 2>&1 || true
  done
  aws securityhub enable-import-findings-for-product --product-arn "arn:aws:securityhub:${REGION}::product/aws/config" >/dev/null 2>&1 || true

  log "HIGH/CRITICAL Security Hub findings -> EventBridge -> SNS"
  aws events put-rule --name capstone-securityhub-high --description "Security Hub HIGH/CRITICAL active findings" --event-pattern \
    '{"source":["aws.securityhub"],"detail-type":["Security Hub Findings - Imported"],"detail":{"findings":{"Severity":{"Label":["HIGH","CRITICAL"]},"RecordState":["ACTIVE"],"Workflow":{"Status":["NEW"]}}}}' >/dev/null
  aws events put-targets --rule capstone-securityhub-high --targets "[{\"Id\":\"sns\",\"Arn\":\"${TOPIC_ARN}\",
    \"InputTransformer\":{\"InputPathsMap\":{\"title\":\"\$.detail.findings[0].Title\",\"sev\":\"\$.detail.findings[0].Severity.Label\",
      \"product\":\"\$.detail.findings[0].ProductName\",\"res\":\"\$.detail.findings[0].Resources[0].Id\",\"acct\":\"\$.detail.findings[0].AwsAccountId\"},
    \"InputTemplate\":\"\\\"[Security Hub] <sev> finding from <product> in account <acct>: <title> (resource: <res>)\\\"\"}}]" >/dev/null
  echo "Compliance layer ready"
}

############################################################################
cmd_edge() {
  log "Edge protection: EC2 web app behind ALB, HTTPS (ACM), WAF"
  KEY_ARN="$(key_arn)"
  VPC_ID="$(aws ec2 describe-vpcs --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text)"
  SUBNETS="$(aws ec2 describe-subnets --filters Name=vpc-id,Values="$VPC_ID" Name=default-for-az,Values=true Name=availability-zone,Values=${REGION}a,${REGION}b --query 'Subnets[0:2].SubnetId' --output text)"
  sg() { local id; id="$(aws ec2 describe-security-groups --filters Name=group-name,Values="$1" Name=vpc-id,Values="$VPC_ID" --query 'SecurityGroups[0].GroupId' --output text)"
         [ "$id" = "None" ] && id="$(aws ec2 create-security-group --group-name "$1" --description "$2" --vpc-id "$VPC_ID" --query GroupId --output text)"; echo "$id"; }
  ALB_SG="$(sg capstone-alb-sg 'Capstone ALB - HTTP/HTTPS from internet')"
  WEB_SG="$(sg capstone-web-sg 'Capstone web - HTTP from ALB only')"
  for P in 80 443; do aws ec2 authorize-security-group-ingress --group-id "$ALB_SG" --protocol tcp --port $P --cidr 0.0.0.0/0 >/dev/null 2>&1 || true; done
  aws ec2 authorize-security-group-ingress --group-id "$WEB_SG" --protocol tcp --port 80 --source-group "$ALB_SG" >/dev/null 2>&1 || true

  INSTANCE_ID="$(aws ec2 describe-instances --filters Name=tag:Name,Values=capstone-web Name=instance-state-name,Values=pending,running \
    --query 'Reservations[0].Instances[0].InstanceId' --output text)"
  if [ "$INSTANCE_ID" = "None" ]; then
    AMI="$(aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value --output text)"
    TYPE="$(aws ec2 describe-instance-types --filters Name=free-tier-eligible,Values=true Name=processor-info.supported-architecture,Values=x86_64 \
      --query 'InstanceTypes[].InstanceType' --output text | tr '\t' '\n' | grep -E '^t3\.micro$|^t2\.micro$' | head -1)"
    INSTANCE_ID="$(aws ec2 run-instances --image-id "$AMI" --instance-type "${TYPE:-t3.micro}" --security-group-ids "$WEB_SG" \
      --subnet-id "$(echo $SUBNETS | cut -d' ' -f1)" --user-data "file://$ROOT_DIR/app/user-data.sh" \
      --metadata-options HttpTokens=required --block-device-mappings 'DeviceName=/dev/xvda,Ebs={VolumeSize=8,Encrypted=true,DeleteOnTermination=true}' \
      --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=capstone-web},{Key=IRDemoTarget,Value=true},{Key=project,Value=capstone-week9}]' \
      --query 'Instances[0].InstanceId' --output text)"
  fi
  echo "Instance: $INSTANCE_ID"

  TG_ARN="$(aws elbv2 describe-target-groups --names capstone-web-tg --query 'TargetGroups[0].TargetGroupArn' --output text 2>/dev/null || \
    aws elbv2 create-target-group --name capstone-web-tg --protocol HTTP --port 80 --vpc-id "$VPC_ID" --health-check-path / \
      --query 'TargetGroups[0].TargetGroupArn' --output text)"
  aws ec2 wait instance-running --instance-ids "$INSTANCE_ID"
  aws elbv2 register-targets --target-group-arn "$TG_ARN" --targets Id="$INSTANCE_ID"
  ALB_ARN="$(aws elbv2 describe-load-balancers --names capstone-alb --query 'LoadBalancers[0].LoadBalancerArn' --output text 2>/dev/null || \
    aws elbv2 create-load-balancer --name capstone-alb --subnets $SUBNETS --security-groups "$ALB_SG" --scheme internet-facing \
      --query 'LoadBalancers[0].LoadBalancerArn' --output text)"
  aws elbv2 wait load-balancer-available --load-balancer-arns "$ALB_ARN"
  ALB_DNS="$(aws elbv2 describe-load-balancers --load-balancer-arns "$ALB_ARN" --query 'LoadBalancers[0].DNSName' --output text)"

  log "TLS certificate imported into ACM (no owned domain -> self-signed for the ALB hostname)"
  CERT_ARN="$(aws acm list-certificates --query "CertificateSummaryList[?DomainName=='${ALB_DNS}'].CertificateArn | [0]" --output text)"
  if [ "$CERT_ARN" = "None" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=${ALB_DNS}/O=Capstone Fintech Lab" \
      -addext "subjectAltName=DNS:${ALB_DNS}" -keyout "$TMP/key.pem" -out "$TMP/cert.pem" 2>/dev/null
    CERT_ARN="$(aws acm import-certificate --certificate "fileb://$TMP/cert.pem" --private-key "fileb://$TMP/key.pem" \
      --tags Key=project,Value=capstone-week9 --query CertificateArn --output text)"
  fi
  if ! aws elbv2 describe-listeners --load-balancer-arn "$ALB_ARN" --query 'Listeners[?Port==`443`]' --output text | grep -q .; then
    aws elbv2 create-listener --load-balancer-arn "$ALB_ARN" --protocol HTTPS --port 443 --certificates CertificateArn="$CERT_ARN" \
      --ssl-policy ELBSecurityPolicy-TLS13-1-2-2021-06 --default-actions Type=forward,TargetGroupArn="$TG_ARN" >/dev/null
  fi
  if ! aws elbv2 describe-listeners --load-balancer-arn "$ALB_ARN" --query 'Listeners[?Port==`80`]' --output text | grep -q .; then
    aws elbv2 create-listener --load-balancer-arn "$ALB_ARN" --protocol HTTP --port 80 \
      --default-actions 'Type=redirect,RedirectConfig={Protocol=HTTPS,Port=443,StatusCode=HTTP_301}' >/dev/null
  fi

  log "WAF web ACL: AWS Common + SQLi managed rules + rate limit 100 req / 5 min / IP"
  WAF_ARN="$(aws wafv2 list-web-acls --scope REGIONAL --query "WebACLs[?Name=='capstone-web-acl'].ARN | [0]" --output text)"
  if [ "$WAF_ARN" = "None" ]; then
    WAF_ARN="$(aws wafv2 create-web-acl --name capstone-web-acl --scope REGIONAL --default-action Allow={} \
      --visibility-config SampledRequestsEnabled=true,CloudWatchMetricsEnabled=true,MetricName=capstone-web-acl \
      --rules "file://$ROOT_DIR/app/waf-rules.json" --query Summary.ARN --output text)"
  fi
  aws logs create-log-group --log-group-name aws-waf-logs-capstone --kms-key-id "$KEY_ARN" 2>/dev/null || true
  aws logs put-retention-policy --log-group-name aws-waf-logs-capstone --retention-in-days 7
  aws wafv2 put-logging-configuration --logging-configuration \
    "ResourceArn=${WAF_ARN},LogDestinationConfigs=arn:aws:logs:${REGION}:${ACCOUNT_ID}:log-group:aws-waf-logs-capstone" >/dev/null
  # A new web ACL can take a few seconds before it is associable - retry until the ALB reports it.
  for i in $(seq 1 12); do
    aws wafv2 associate-web-acl --web-acl-arn "$WAF_ARN" --resource-arn "$ALB_ARN" 2>/dev/null
    [ "$(aws wafv2 get-web-acl-for-resource --resource-arn "$ALB_ARN" --query WebACL.Name --output text)" = "capstone-web-acl" ] && break
    sleep 5
  done
  aws wafv2 get-web-acl-for-resource --resource-arn "$ALB_ARN" --query 'WebACL.{WebACL:Name,Rules:Rules[].Name}' --output table
  echo "ALB_DNS=$ALB_DNS"
  echo "WAF_ARN=$WAF_ARN"
}

case "${1:-}" in
  kms) cmd_kms ;; org) cmd_org ;; trail) cmd_trail ;; iam) cmd_iam ;; ir) cmd_ir ;;
  compliance) cmd_compliance ;; edge) cmd_edge ;;
  all) cmd_kms; cmd_org; cmd_trail; cmd_iam; cmd_ir; cmd_compliance; cmd_edge ;;
  *) echo "usage: $0 kms|org|trail|iam|ir|compliance|edge|all"; exit 1 ;;
esac
