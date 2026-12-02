"""Print recent BLOCK entries from the WAF log group (CloudWatch Logs, KMS-encrypted)."""
import json, time, boto3
logs = boto3.client("logs")
since = int((time.time() - 3600) * 1000)
seen = {}
paginator = logs.get_paginator("filter_log_events")
for page in paginator.paginate(logGroupName="aws-waf-logs-capstone", startTime=since, filterPattern='{ $.action = "BLOCK" }'):
    for ev in page["events"]:
        e = json.loads(ev["message"])
        rule = e["terminatingRuleId"]
        seen.setdefault(rule, []).append(e)
for rule, items in seen.items():
    e = items[-1]; r = e["httpRequest"]
    print(f"WAF LOG  rule={rule:<34} blocked={len(items):<4} ip={r['clientIp']}  last uri={r['uri']}?{r.get('args','')[:70]}")
if not seen:
    print("no BLOCK entries yet (log delivery lags ~1-5 min)")
