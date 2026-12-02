#!/usr/bin/env bash
# Week 9 - Section 7 attack simulations. ./scripts/scenarios.sh s4|s1|s1-check|s2|tls|all
# (Scenario 3 - CI/CD abuse - runs in GitHub Actions; see docs/evidence/gha-unauthorized-*.log)
set -uo pipefail
export AWS_DEFAULT_REGION="${AWS_REGION:-us-east-1}" AWS_PAGER=""
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
ALB_DNS="$(aws elbv2 describe-load-balancers --names capstone-alb --query 'LoadBalancers[0].DNSName' --output text 2>/dev/null)"
log() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
code() { curl -sk -o /dev/null -w '%{http_code}' "$@"; }

s4() {
  log "Scenario 4 - Application attack against https://${ALB_DNS}"
  for i in $(seq 1 24); do [ "$(code "https://${ALB_DNS}/")" = "200" ] && break; echo "  waiting for healthy target..."; sleep 10; done
  printf '%-44s %s\n' "Request" "HTTP status"
  printf '%-44s %s\n' "GET http:// (expect 301 -> https)" "$(curl -s -o /dev/null -w '%{http_code} -> %{redirect_url}' "http://${ALB_DNS}/")"
  printf '%-44s %s\n' "GET / (legit)" "$(code "https://${ALB_DNS}/")"
  printf '%-44s %s\n' "SQLi  ?id=1' OR '1'='1" "$(code "https://${ALB_DNS}/?id=1%27%20OR%20%271%27%3D%271")"
  printf '%-44s %s\n' "SQLi  ?q=1 UNION SELECT username,password" "$(code "https://${ALB_DNS}/?q=1%20UNION%20SELECT%20username,password%20FROM%20users--")"
  printf '%-44s %s\n' "XSS   ?q=<script>alert(document.cookie)" "$(code "https://${ALB_DNS}/?q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E")"
  printf '%-44s %s\n' "XSS   body <img src=x onerror=alert(1)>" "$(code -X POST -d 'comment=<img src=x onerror=alert(1)>' "https://${ALB_DNS}/")"

  log "Rate limit: 300 requests from one IP (limit 100 / 5 min)"
  : > /tmp/rate.txt
  for i in $(seq 1 300); do code "https://${ALB_DNS}/?n=$i" >> /tmp/rate.txt; echo >> /tmp/rate.txt; done
  echo "  status counts for burst 1:"; sort /tmp/rate.txt | uniq -c
  echo "  WAF rate rules evaluate in ~30-60s windows; probing until blocked..."
  for i in $(seq 1 18); do
    C="$(code "https://${ALB_DNS}/?probe=$i")"; echo "  [$(date +%T)] probe -> $C"; [ "$C" = "403" ] && break
    for j in $(seq 1 20); do code "https://${ALB_DNS}/?p=$i$j" >/dev/null; done; sleep 5
  done

  log "WAF sampled requests (blocked) and log entries"
  WAF_ARN="$(aws wafv2 list-web-acls --scope REGIONAL --query "WebACLs[?Name=='capstone-web-acl'].ARN | [0]" --output text)"
  NOW=$(date -u +%s)
  for RULE in AWSManagedRulesSQLiRuleSet AWSManagedRulesCommonRuleSet RateLimit100Per5MinPerIP; do
    aws wafv2 get-sampled-requests --web-acl-arn "$WAF_ARN" --rule-metric-name "$RULE" --scope REGIONAL \
      --time-window StartTime=$((NOW-3000)),EndTime=$NOW --max-items 100 \
      --query "{Rule:'$RULE',Sampled:length(SampledRequests[?Action=='BLOCK']),Example:SampledRequests[?Action=='BLOCK']|[0].Request.URI}" --output table
  done
  aws logs filter-log-events --log-group-name aws-waf-logs-capstone --filter-pattern '{ $.action = "BLOCK" }' \
    --start-time $(( (NOW-3000) * 1000 )) --max-items 4 --query 'events[].message' --output text | tr '\t' '\n' | \
    python3 -c 'import sys,json
for l in sys.stdin:
    l=l.strip()
    if not l.startswith("{"): continue
    e=json.loads(l); r=e["httpRequest"]
    print(f"  WAF LOG  action={e[\"action\"]}  rule={e[\"terminatingRuleId\"]}  ip={r[\"clientIp\"]}  uri={r[\"uri\"]}?{r.get(\"args\",\"\")[:60]}")'
}

s1() {
  log "Scenario 1 - Misconfigured S3 bucket (confidential data without SSE-KMS)"
  B="capstone-scenario1-${ACCOUNT_ID}"
  aws s3api head-bucket --bucket "$B" 2>/dev/null || aws s3api create-bucket --bucket "$B" >/dev/null
  aws s3api put-bucket-tagging --bucket "$B" --tagging 'TagSet=[{Key=data-classification,Value=confidential},{Key=project,Value=capstone-week9}]'
  echo "Bucket $B created with S3 default encryption only:"
  aws s3api get-bucket-encryption --bucket "$B" --query 'ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault' --output table
  aws configservice start-config-rules-evaluation --config-rule-names s3-default-encryption-kms s3-bucket-server-side-encryption-enabled >/dev/null 2>&1 || true
}

s1_check() {
  B="capstone-scenario1-${ACCOUNT_ID}"
  log "Scenario 1 - Config verdicts and auto-remediation for $B"
  for R in s3-bucket-server-side-encryption-enabled s3-default-encryption-kms; do
    printf '  %-42s %s\n' "$R" "$(aws configservice get-compliance-details-by-resource --resource-type AWS::S3::Bucket --resource-id "$B" \
      --query "EvaluationResults[?EvaluationResultIdentifier.EvaluationResultQualifier.ConfigRuleName=='$R'].ComplianceType | [0]" --output text)"
  done
  aws configservice describe-remediation-execution-status --config-rule-name s3-default-encryption-kms \
    --query 'RemediationExecutionStatuses[].[ResourceKey.ResourceId,State,LastUpdatedTime]' --output table
  echo "Current bucket encryption:"
  aws s3api get-bucket-encryption --bucket "$B" --query 'ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault' --output table
}

s2() {
  log "Scenario 2 - Malicious network activity (GuardDuty sample: Backdoor:EC2/C&CActivity.B!DNS, severity 8)"
  DET="$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)"
  SM="arn:aws:states:${AWS_DEFAULT_REGION}:${ACCOUNT_ID}:stateMachine:capstone-incident-response"
  BEFORE="$(aws stepfunctions list-executions --state-machine-arn "$SM" --query 'length(executions)' --output text)"
  IID="$(aws ec2 describe-instances --filters Name=tag:IRDemoTarget,Values=true Name=instance-state-name,Values=running --query 'Reservations[0].Instances[0].InstanceId' --output text)"
  echo "Target instance $IID before:"; aws ec2 describe-instances --instance-ids "$IID" --query 'Reservations[0].Instances[0].{SGs:SecurityGroups[].GroupName,Quarantine:Tags[?Key==`Quarantine`]|[0].Value}' --output table
  aws guardduty create-sample-findings --detector-id "$DET" --finding-types 'Backdoor:EC2/C&CActivity.B!DNS'
  for i in $(seq 1 40); do
    NOW="$(aws stepfunctions list-executions --state-machine-arn "$SM" --query 'length(executions)' --output text)"
    ST="$(aws stepfunctions list-executions --state-machine-arn "$SM" --max-results 1 --query 'executions[0].status' --output text)"
    echo "  [$(date +%T)] executions=$NOW latest=$ST"; [ "$NOW" -gt "$BEFORE" ] && [ "$ST" != "RUNNING" ] && break; sleep 10
  done
  E="$(aws stepfunctions list-executions --state-machine-arn "$SM" --max-results 1 --query 'executions[0].executionArn' --output text)"
  aws stepfunctions get-execution-history --execution-arn "$E" --query 'events[?type==`TaskStateEntered`||type==`SucceedStateEntered`].stateEnteredEventDetails.name' --output text
  echo "Target instance after:"; aws ec2 describe-instances --instance-ids "$IID" --query 'Reservations[0].Instances[0].{SGs:SecurityGroups[].GroupName,Quarantine:Tags[?Key==`Quarantine`]|[0].Value,Reason:Tags[?Key==`QuarantineReason`]|[0].Value,Previous:Tags[?Key==`PreviousSecurityGroups`]|[0].Value}' --output table
  QSG="$(aws ec2 describe-security-groups --filters Name=group-name,Values=capstone-quarantine --query 'SecurityGroups[0].[GroupId,length(IpPermissions),length(IpPermissionsEgress)]' --output text)"
  echo "Quarantine SG (id, ingress rules, egress rules): $QSG"
  B="capstone-ir-findings-${ACCOUNT_ID}"; K="$(aws s3api list-objects-v2 --bucket "$B" --prefix findings/ --query 'reverse(sort_by(Contents,&LastModified))[0].Key' --output text)"
  echo "Archived finding: s3://$B/$K"; aws s3api head-object --bucket "$B" --key "$K" --query '{SSE:ServerSideEncryption,KMSKey:SSEKMSKeyId,BucketKey:BucketKeyEnabled}' --output table
}

tls() {
  log "Data protection - HTTPS on the ALB with ACM certificate"
  aws elbv2 describe-listeners --load-balancer-arn "$(aws elbv2 describe-load-balancers --names capstone-alb --query 'LoadBalancers[0].LoadBalancerArn' --output text)" \
    --query 'Listeners[].{Port:Port,Protocol:Protocol,SslPolicy:SslPolicy,Cert:Certificates[0].CertificateArn,Action:DefaultActions[0].Type,Redirect:DefaultActions[0].RedirectConfig.StatusCode}' --output table
  echo | openssl s_client -connect "${ALB_DNS}:443" -servername "${ALB_DNS}" 2>/dev/null | openssl x509 -noout -subject -issuer -dates
  echo | openssl s_client -connect "${ALB_DNS}:443" -servername "${ALB_DNS}" 2>/dev/null | grep -E 'Protocol|Cipher' | head -2
  aws acm describe-certificate --certificate-arn "$(aws acm list-certificates --query "CertificateSummaryList[?DomainName=='${ALB_DNS}'].CertificateArn | [0]" --output text)" \
    --query 'Certificate.{Domain:DomainName,Type:Type,Status:Status,InUseBy:InUseBy[0],NotAfter:NotAfter}' --output table
}

case "${1:-all}" in
  s4) s4 ;; s1) s1 ;; s1-check) s1_check ;; s2) s2 ;; tls) tls ;;
  all) s4; s1; tls; sleep 180; s1_check; s2 ;;
esac
