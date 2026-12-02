#!/usr/bin/env bash
# Remove every Week 9 resource. Safe to re-run (errors on already-deleted items are ignored).
set -uo pipefail
export AWS_DEFAULT_REGION="${AWS_REGION:-us-east-1}" AWS_PAGER=""
A="$(aws sts get-caller-identity --query Account --output text)"; R="$AWS_DEFAULT_REGION"
log() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
q() { "$@" >/dev/null 2>&1; }
empty_bucket() { # deletes all objects and versions
  local B="$1"; aws s3api head-bucket --bucket "$B" 2>/dev/null || return 0
  python3 - "$B" <<'EOF'
import sys, boto3
b = boto3.resource("s3").Bucket(sys.argv[1])
b.object_versions.delete(); b.objects.all().delete()
EOF
  aws s3api delete-bucket --bucket "$B" && echo "  deleted bucket $B"
}

log "Edge: WAF, ALB, EC2, certificate, security groups"
WAF="$(aws wafv2 list-web-acls --scope REGIONAL --query "WebACLs[?Name=='capstone-web-acl'] | [0]" --output json)"
ALB="$(aws elbv2 describe-load-balancers --names capstone-alb --query 'LoadBalancers[0].LoadBalancerArn' --output text 2>/dev/null)"
if [ "$WAF" != "null" ]; then
  WAF_ARN="$(echo "$WAF" | python3 -c 'import sys,json;print(json.load(sys.stdin)["ARN"])')"
  [ -n "$ALB" ] && q aws wafv2 disassociate-web-acl --resource-arn "$ALB"
  q aws wafv2 delete-logging-configuration --resource-arn "$WAF_ARN"
  sleep 5
  WID="$(echo "$WAF" | python3 -c 'import sys,json;print(json.load(sys.stdin)["Id"])')"
  LOCK="$(aws wafv2 get-web-acl --name capstone-web-acl --scope REGIONAL --id "$WID" --query LockToken --output text)"
  aws wafv2 delete-web-acl --name capstone-web-acl --scope REGIONAL --id "$WID" --lock-token "$LOCK" && echo "  deleted web ACL"
fi
if [ -n "$ALB" ] && [ "$ALB" != "None" ]; then
  aws elbv2 delete-load-balancer --load-balancer-arn "$ALB" && aws elbv2 wait load-balancers-deleted --load-balancer-arns "$ALB" && echo "  deleted ALB"
fi
TG="$(aws elbv2 describe-target-groups --names capstone-web-tg --query 'TargetGroups[0].TargetGroupArn' --output text 2>/dev/null)"
[ -n "$TG" ] && q aws elbv2 delete-target-group --target-group-arn "$TG"
IIDS="$(aws ec2 describe-instances --filters Name=tag:project,Values=capstone-week9 Name=instance-state-name,Values=pending,running,stopping,stopped --query 'Reservations[].Instances[].InstanceId' --output text)"
if [ -n "$IIDS" ]; then aws ec2 terminate-instances --instance-ids $IIDS >/dev/null && aws ec2 wait instance-terminated --instance-ids $IIDS && echo "  terminated $IIDS"; fi
for C in $(aws acm list-certificates --query "CertificateSummaryList[?contains(DomainName,'capstone-alb')].CertificateArn" --output text); do
  for i in 1 2 3 4 5 6; do aws acm delete-certificate --certificate-arn "$C" 2>/dev/null && { echo "  deleted certificate"; break; }; sleep 10; done
done
for SG in capstone-quarantine capstone-web-sg capstone-alb-sg; do
  ID="$(aws ec2 describe-security-groups --filters Name=group-name,Values=$SG --query 'SecurityGroups[0].GroupId' --output text)"
  [ "$ID" != "None" ] && for i in 1 2 3 4 5 6; do aws ec2 delete-security-group --group-id "$ID" 2>/dev/null && { echo "  deleted $SG"; break; }; sleep 10; done
done
q aws logs delete-log-group --log-group-name aws-waf-logs-capstone

log "Detection & response + compliance routing"
for RULE in capstone-guardduty-high capstone-securityhub-high; do
  IDS="$(aws events list-targets-by-rule --rule $RULE --query 'Targets[].Id' --output text 2>/dev/null)"
  [ -n "$IDS" ] && q aws events remove-targets --rule $RULE --ids $IDS
  q aws events delete-rule --name $RULE
done
q aws stepfunctions delete-state-machine --state-machine-arn "arn:aws:states:$R:$A:stateMachine:capstone-incident-response"
for F in capstone-ir-validate capstone-ir-isolate; do q aws lambda delete-function --function-name $F; q aws logs delete-log-group --log-group-name /aws/lambda/$F; done

log "Config rules + remediation (recorder itself is removed by the Week 8 teardown)"
q aws configservice delete-remediation-configuration --config-rule-name s3-default-encryption-kms
for C in s3-default-encryption-kms s3-bucket-server-side-encryption-enabled; do q aws configservice delete-config-rule --config-rule-name $C; done

log "Security services (stop trials before they bill)"
q aws securityhub disable-security-hub && echo "  Security Hub disabled"
q aws inspector2 disable --resource-types EC2 && echo "  Inspector disabled"
DET="$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)"; [ "$DET" != "None" ] && aws guardduty delete-detector --detector-id "$DET" && echo "  GuardDuty detector deleted"

log "Organization trail"
q aws cloudtrail stop-logging --name capstone-org-trail
q aws cloudtrail delete-trail --name capstone-org-trail && echo "  trail deleted"
q aws organizations disable-aws-service-access --service-principal cloudtrail.amazonaws.com

log "S3 buckets + CI stack"
for B in capstone-ci-artifacts-$A capstone-ir-findings-$A capstone-scenario1-$A capstone-org-trail-$A; do empty_bucket "$B"; done
q aws cloudformation delete-stack --stack-name capstone-ci-artifacts && aws cloudformation wait stack-delete-complete --stack-name capstone-ci-artifacts && echo "  CI stack deleted"

log "IAM: OIDC provider, roles, boundary"
delrole() {
  aws iam get-role --role-name "$1" >/dev/null 2>&1 || return 0
  for P in $(aws iam list-attached-role-policies --role-name "$1" --query 'AttachedPolicies[].PolicyArn' --output text); do aws iam detach-role-policy --role-name "$1" --policy-arn "$P"; done
  for P in $(aws iam list-role-policies --role-name "$1" --query 'PolicyNames' --output text); do aws iam delete-role-policy --role-name "$1" --policy-name "$P"; done
  q aws iam delete-role-permissions-boundary --role-name "$1"
  aws iam delete-role --role-name "$1" && echo "  deleted role $1"
}
for ROLE in GitHubActionsDeployRole DevOpsEngineer capstone-ir-lambda-role capstone-ir-sfn-role capstone-ir-events-role capstone-config-remediation-role; do delrole $ROLE; done
q aws iam delete-policy --policy-arn "arn:aws:iam::$A:policy/CapstoneNoDestructiveS3Boundary" && echo "  deleted boundary policy"
q aws iam delete-open-id-connect-provider --open-id-connect-provider-arn "arn:aws:iam::$A:oidc-provider/token.actions.githubusercontent.com" && echo "  deleted OIDC provider"

log "Secrets, SNS proof queue"
q aws ssm delete-parameter --name /capstone/app/db-password
for S in $(aws sns list-subscriptions-by-topic --topic-arn "arn:aws:sns:$R:$A:capstone-alerts" --query "Subscriptions[?Protocol=='sqs'].SubscriptionArn" --output text 2>/dev/null); do q aws sns unsubscribe --subscription-arn "$S"; done
U="$(aws sqs get-queue-url --queue-name capstone-sns-proof --query QueueUrl --output text 2>/dev/null)"; [ -n "$U" ] && q aws sqs delete-queue --queue-url "$U"

log "KMS key (7-day minimum waiting period; no charge while pending deletion)"
KEY="$(aws kms describe-key --key-id alias/capstone-platform --query KeyMetadata.KeyId --output text 2>/dev/null)"
if [ -n "$KEY" ]; then q aws kms delete-alias --alias-name alias/capstone-platform; aws kms schedule-key-deletion --key-id "$KEY" --pending-window-in-days 7 --query '[KeyId,DeletionDate]' --output text; fi

log "Organization: detach SCP, close member account, remove empty OUs"
ROOT_ID="$(aws organizations list-roots --query 'Roots[0].Id' --output text 2>/dev/null)"
if [ -n "$ROOT_ID" ] && [ "$ROOT_ID" != "None" ]; then
  PID="$(aws organizations list-policies --filter SERVICE_CONTROL_POLICY --query "Policies[?Name=='ProductionGuardrails'].Id" --output text)"
  if [ -n "$PID" ]; then
    for T in $(aws organizations list-targets-for-policy --policy-id "$PID" --query 'Targets[].TargetId' --output text); do aws organizations detach-policy --policy-id "$PID" --target-id "$T"; done
    aws organizations delete-policy --policy-id "$PID" && echo "  deleted SCP"
  fi
  PROD="$(aws organizations list-accounts --query "Accounts[?Name=='prod-workloads' && Status=='ACTIVE'].Id" --output text)"
  [ -n "$PROD" ] && aws organizations close-account --account-id "$PROD" && echo "  closing account $PROD (SUSPENDED for 90 days, no charges)"
  for OU in Security Development; do
    ID="$(aws organizations list-organizational-units-for-parent --parent-id "$ROOT_ID" --query "OrganizationalUnits[?Name=='$OU'].Id" --output text)"
    [ -n "$ID" ] && q aws organizations delete-organizational-unit --organizational-unit-id "$ID" && echo "  deleted OU $OU"
  done
  echo "  Production OU + organization stay until the closed account leaves the org (AWS removes closed accounts after 90 days)."
fi
echo; echo "Week 9 teardown complete"
