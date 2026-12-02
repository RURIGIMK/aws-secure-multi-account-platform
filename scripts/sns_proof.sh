#!/usr/bin/env bash
# Capture SNS alerts in an SQS queue subscribed to capstone-alerts (proof of notification content).
set -uo pipefail
export AWS_DEFAULT_REGION="${AWS_REGION:-us-east-1}" AWS_PAGER=""
A="$(aws sts get-caller-identity --query Account --output text)"; T="arn:aws:sns:${AWS_DEFAULT_REGION}:${A}:capstone-alerts"
if [ "${1:-}" = "setup" ]; then
  U="$(aws sqs create-queue --queue-name capstone-sns-proof --query QueueUrl --output text)"
  Q="arn:aws:sqs:${AWS_DEFAULT_REGION}:${A}:capstone-sns-proof"
  P="{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"sns.amazonaws.com\"},\"Action\":\"sqs:SendMessage\",\"Resource\":\"$Q\",\"Condition\":{\"ArnEquals\":{\"aws:SourceArn\":\"$T\"}}}]}"
  aws sqs set-queue-attributes --queue-url "$U" --attributes "$(python3 -c 'import json,sys;print(json.dumps({"Policy":sys.argv[1]}))' "$P")"
  aws sns subscribe --topic-arn "$T" --protocol sqs --notification-endpoint "$Q" --query SubscriptionArn --output text
  exit 0
fi
U="$(aws sqs get-queue-url --queue-name capstone-sns-proof --query QueueUrl --output text)"
echo "==> Messages delivered by SNS topic capstone-alerts"
for i in 1 2 3; do
  aws sqs receive-message --queue-url "$U" --max-number-of-messages 10 --wait-time-seconds 3 --query 'Messages[].Body' --output text | tr '\t' '\n' | \
  python3 -c 'import sys,json
for l in sys.stdin:
    l=l.strip()
    if not l.startswith("{"): continue
    m=json.loads(l); print("-"*100); print("Subject:", m.get("Subject")); print("Time:   ", m["Timestamp"]); print("Message:", m["Message"][:400])'
done
