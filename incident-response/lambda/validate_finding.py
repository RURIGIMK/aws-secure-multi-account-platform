"""Validate a GuardDuty finding delivered by EventBridge and archive it to S3 (SSE-KMS).

Returns a normalised summary that the incident-response state machine uses to
decide whether to isolate an EC2 instance. Invalid events are rejected with
valid=False instead of raising, so the workflow takes its "ignored" branch.
"""
import datetime
import json
import logging
import os

import boto3

logger = logging.getLogger()
logger.setLevel("INFO")
s3 = boto3.client("s3")

BUCKET = os.environ["FINDINGS_BUCKET"]
KMS_KEY_ID = os.environ["KMS_KEY_ID"]
MIN_SEVERITY = float(os.environ.get("MIN_SEVERITY", "7.0"))


def lambda_handler(event, context):
    logger.info("Received event id=%s source=%s", event.get("id"), event.get("source"))
    reasons = []
    detail = event.get("detail") or {}

    if event.get("source") != "aws.guardduty" or event.get("detail-type") != "GuardDuty Finding":
        reasons.append("not a GuardDuty finding event")
    severity = float(detail.get("severity", 0))
    if severity < MIN_SEVERITY:
        reasons.append(f"severity {severity} below threshold {MIN_SEVERITY}")
    resource = detail.get("resource") or {}
    instance_id = (resource.get("instanceDetails") or {}).get("instanceId")
    if resource.get("resourceType") != "Instance" or not instance_id:
        reasons.append("finding does not target an EC2 instance")

    summary = {
        "valid": not reasons,
        "reasons": reasons,
        "findingId": detail.get("id"),
        "type": detail.get("type"),
        "severity": severity,
        "title": detail.get("title"),
        "instanceId": instance_id,
        "isSample": bool((detail.get("service") or {}).get("additionalInfo", {}).get("sample")),
        "account": event.get("account"),
        "region": event.get("region"),
    }

    now = datetime.datetime.utcnow()
    key = f"findings/{now:%Y/%m/%d}/{detail.get('id', event.get('id'))}.json"
    s3.put_object(
        Bucket=BUCKET,
        Key=key,
        Body=json.dumps({"summary": summary, "event": event}, indent=2).encode(),
        ContentType="application/json",
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=KMS_KEY_ID,
    )
    summary["s3Uri"] = f"s3://{BUCKET}/{key}"
    logger.info("Validation summary: %s", json.dumps(summary))
    return summary
