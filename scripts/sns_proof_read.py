"""Read SNS notifications captured by the capstone-sns-proof SQS subscription."""
import json, boto3
sqs = boto3.client("sqs")
url = sqs.get_queue_url(QueueName="capstone-sns-proof")["QueueUrl"]
seen = set()
for _ in range(4):
    for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=5).get("Messages", []):
        b = json.loads(m["Body"])
        if b["MessageId"] in seen:
            continue
        seen.add(b["MessageId"])
        print("-" * 110)
        print("Subject:", b.get("Subject"))
        print("Time:   ", b["Timestamp"])
        print("Message:", b["Message"][:420])
print(f"\n{len(seen)} notification(s) delivered by SNS topic capstone-alerts")
