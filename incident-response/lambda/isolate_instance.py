"""Isolate a compromised EC2 instance: swap its security groups for a deny-all
quarantine group and tag it for forensics.

GuardDuty *sample* findings reference a fictitious instance (i-99999999). In that
case the function isolates the lab instance tagged IRDemoTarget=true instead, so
the full pipeline can be demonstrated end to end. Real findings use the real ID.
"""
import json
import logging

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel("INFO")
ec2 = boto3.client("ec2")

QUARANTINE_SG_NAME = "capstone-quarantine"


def _find_instance(instance_id):
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])
        return res["Reservations"][0]["Instances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("InvalidInstanceID.NotFound", "InvalidInstanceID.Malformed"):
            return None
        raise


def _demo_target():
    res = ec2.describe_instances(Filters=[
        {"Name": "tag:IRDemoTarget", "Values": ["true"]},
        {"Name": "instance-state-name", "Values": ["running", "stopped"]},
    ])
    for r in res["Reservations"]:
        for i in r["Instances"]:
            return i
    return None


def _quarantine_sg(vpc_id):
    found = ec2.describe_security_groups(Filters=[
        {"Name": "group-name", "Values": [QUARANTINE_SG_NAME]}, {"Name": "vpc-id", "Values": [vpc_id]}])["SecurityGroups"]
    if found:
        return found[0]["GroupId"]
    sg_id = ec2.create_security_group(
        GroupName=QUARANTINE_SG_NAME, VpcId=vpc_id,
        Description="Deny-all quarantine group used by automated incident response",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": QUARANTINE_SG_NAME}]}],
    )["GroupId"]
    # New groups allow all egress by default - remove it so the instance is fully cut off.
    ec2.revoke_security_group_egress(GroupId=sg_id, IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    return sg_id


def lambda_handler(event, context):
    logger.info("Isolation request: %s", json.dumps(event))
    requested = event.get("instanceId")
    instance = _find_instance(requested) if requested else None
    mode = "finding-target"
    if instance is None:
        instance = _demo_target()
        mode = "demo-target (sample finding references a non-existent instance)"
    if instance is None:
        raise RuntimeError(f"No instance to isolate for {requested}")

    instance_id = instance["InstanceId"]
    previous = [g["GroupId"] for g in instance["SecurityGroups"]]
    sg_id = _quarantine_sg(instance["VpcId"])
    ec2.modify_instance_attribute(InstanceId=instance_id, Groups=[sg_id])
    ec2.create_tags(Resources=[instance_id], Tags=[
        {"Key": "Quarantine", "Value": "true"},
        {"Key": "QuarantineReason", "Value": (event.get("type") or "GuardDuty finding")[:250]},
        {"Key": "QuarantineFindingId", "Value": str(event.get("findingId"))[:250]},
        {"Key": "PreviousSecurityGroups", "Value": ",".join(previous)[:250]},
    ])
    result = {"isolated": True, "instanceId": instance_id, "quarantineSecurityGroup": sg_id,
              "previousSecurityGroups": previous, "mode": mode}
    logger.info("Isolation result: %s", json.dumps(result))
    return result
