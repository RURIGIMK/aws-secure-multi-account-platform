"""Read-only AWS account audit: lists anything that bills while idle, in every enabled region.

Run in CloudShell:  python3 scripts/account_audit.py
Only Describe/List/Get calls are made. Nothing is changed.
"""
import concurrent.futures as cf
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, EndpointConnectionError

CFG = Config(retries={"max_attempts": 3, "mode": "standard"}, connect_timeout=5, read_timeout=15)
session = boto3.Session()
regions = [r["RegionName"] for r in session.client("ec2", "us-east-1", config=CFG).describe_regions(
    Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}])["Regions"]]


def c(svc, region):
    return session.client(svc, region_name=region, config=CFG)


def safe(fn):
    try:
        return fn()
    except (ClientError, EndpointConnectionError) as e:
        code = getattr(e, "response", {}).get("Error", {}).get("Code", str(e)) if isinstance(e, ClientError) else "endpoint"
        if code in ("AccessDeniedException", "SubscriptionRequiredException", "OptInRequired", "UnrecognizedClientException",
                    "InvalidAccessException", "endpoint", "UnsupportedOperation", "ResourceNotFoundException",
                    "InvalidClientTokenId", "AuthFailure"):
            return []
        return [f"(error {code})"]


def audit_region(r):
    f = []
    ec2 = c("ec2", r)
    add = lambda label, items: f.extend(f"{label}: {i}" for i in items)
    add("EC2 instance", safe(lambda: [f"{i['InstanceId']} {i['InstanceType']} {i['State']['Name']}"
        for res in ec2.describe_instances(Filters=[{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}])["Reservations"]
        for i in res["Instances"]]))
    add("EBS volume", safe(lambda: [f"{v['VolumeId']} {v['Size']}GiB {v['State']}" for v in ec2.describe_volumes()["Volumes"]]))
    add("EBS snapshot", safe(lambda: [f"{s['SnapshotId']} {s['VolumeSize']}GiB" for s in ec2.describe_snapshots(OwnerIds=["self"])["Snapshots"]]))
    add("AMI", safe(lambda: [i["ImageId"] for i in ec2.describe_images(Owners=["self"])["Images"]]))
    add("Elastic IP", safe(lambda: [f"{a['PublicIp']} assoc={a.get('AssociationId', 'NONE')}" for a in ec2.describe_addresses()["Addresses"]]))
    add("NAT gateway", safe(lambda: [n["NatGatewayId"] for n in ec2.describe_nat_gateways(Filter=[{"Name": "state", "Values": ["pending", "available"]}])["NatGateways"]]))
    add("VPC interface endpoint", safe(lambda: [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints()["VpcEndpoints"] if e["VpcEndpointType"] != "Gateway"]))
    add("VPN connection", safe(lambda: [v["VpnConnectionId"] for v in ec2.describe_vpn_connections()["VpnConnections"] if v["State"] != "deleted"]))
    add("Transit gateway", safe(lambda: [t["TransitGatewayId"] for t in ec2.describe_transit_gateways()["TransitGateways"] if t["State"] != "deleted"]))
    add("Non-default VPC", safe(lambda: [v["VpcId"] for v in ec2.describe_vpcs()["Vpcs"] if not v["IsDefault"]]))
    add("Load balancer (v2)", safe(lambda: [l["LoadBalancerName"] for l in c("elbv2", r).describe_load_balancers()["LoadBalancers"]]))
    add("Classic LB", safe(lambda: [l["LoadBalancerName"] for l in c("elb", r).describe_load_balancers()["LoadBalancerDescriptions"]]))
    add("RDS instance", safe(lambda: [f"{d['DBInstanceIdentifier']} {d['DBInstanceClass']} {d['DBInstanceStatus']}" for d in c("rds", r).describe_db_instances()["DBInstances"]]))
    add("RDS cluster", safe(lambda: [d["DBClusterIdentifier"] for d in c("rds", r).describe_db_clusters()["DBClusters"]]))
    add("RDS manual snapshot", safe(lambda: [s["DBSnapshotIdentifier"] for s in c("rds", r).describe_db_snapshots(SnapshotType="manual")["DBSnapshots"]]))
    add("DynamoDB table", safe(lambda: c("dynamodb", r).list_tables()["TableNames"]))
    add("ElastiCache", safe(lambda: [x["CacheClusterId"] for x in c("elasticache", r).describe_cache_clusters()["CacheClusters"]]))
    add("OpenSearch domain", safe(lambda: [d["DomainName"] for d in c("opensearch", r).list_domain_names()["DomainNames"]]))
    add("Redshift cluster", safe(lambda: [x["ClusterIdentifier"] for x in c("redshift", r).describe_clusters()["Clusters"]]))
    add("EKS cluster", safe(lambda: c("eks", r).list_clusters()["clusters"]))
    add("ECS cluster", safe(lambda: c("ecs", r).list_clusters()["clusterArns"]))
    add("ECR repo", safe(lambda: [x["repositoryName"] for x in c("ecr", r).describe_repositories()["repositories"]]))
    add("Kinesis stream", safe(lambda: c("kinesis", r).list_streams()["StreamNames"]))
    add("MSK cluster", safe(lambda: [x["ClusterName"] for x in c("kafka", r).list_clusters_v2()["ClusterInfoList"]]))
    add("SageMaker endpoint", safe(lambda: [x["EndpointName"] for x in c("sagemaker", r).list_endpoints()["Endpoints"]]))
    add("SageMaker notebook", safe(lambda: [x["NotebookInstanceName"] for x in c("sagemaker", r).list_notebook_instances()["NotebookInstances"] if x["NotebookInstanceStatus"] != "Deleted"]))
    add("App Runner service", safe(lambda: [x["ServiceName"] for x in c("apprunner", r).list_services()["ServiceSummaryList"]]))
    add("Elastic Beanstalk env", safe(lambda: [x["EnvironmentName"] for x in c("elasticbeanstalk", r).describe_environments(IncludeDeleted=False)["Environments"]]))
    add("Lightsail instance", safe(lambda: [x["name"] for x in c("lightsail", r).get_instances()["instances"]]))
    add("Lambda function", safe(lambda: [x["FunctionName"] for x in c("lambda", r).list_functions()["Functions"]]))
    add("Step Functions", safe(lambda: [x["name"] for x in c("stepfunctions", r).list_state_machines()["stateMachines"]]))
    add("SQS queue", safe(lambda: c("sqs", r).list_queues().get("QueueUrls", [])))
    add("SNS topic", safe(lambda: [t["TopicArn"].split(":")[-1] for t in c("sns", r).list_topics()["Topics"]]))
    add("Secrets Manager secret", safe(lambda: [s["Name"] for s in c("secretsmanager", r).list_secrets()["SecretList"]]))
    add("KMS customer key (enabled)", safe(lambda: [k["KeyId"] for k in c("kms", r).list_keys()["Keys"]
        if (m := c("kms", r).describe_key(KeyId=k["KeyId"])["KeyMetadata"])["KeyManager"] == "CUSTOMER" and m["KeyState"] == "Enabled"]))
    add("CloudWatch alarm", safe(lambda: [a["AlarmName"] for a in c("cloudwatch", r).describe_alarms()["MetricAlarms"]]))
    add("Log group (>1MB)", safe(lambda: [f"{g['logGroupName']} {g.get('storedBytes', 0)//1048576}MB" for g in c("logs", r).describe_log_groups()["logGroups"] if g.get("storedBytes", 0) > 1048576]))
    add("Config recorder", safe(lambda: [x["name"] for x in c("config", r).describe_configuration_recorders()["ConfigurationRecorders"]]))
    add("GuardDuty detector", safe(lambda: c("guardduty", r).list_detectors()["DetectorIds"]))
    add("Security Hub", safe(lambda: [c("securityhub", r).describe_hub()["HubArn"]]))
    add("Inspector", safe(lambda: [s for a in c("inspector2", r).batch_get_account_status()["accounts"]
        for s in [a["state"]["status"]] if s not in ("DISABLED",)]))
    add("Macie", safe(lambda: [c("macie2", r).get_macie_session()["status"]]))
    add("WAF web ACL", safe(lambda: [w["Name"] for w in c("wafv2", r).list_web_acls(Scope="REGIONAL")["WebACLs"]]))
    add("CloudFormation stack", safe(lambda: [s["StackName"] for s in c("cloudformation", r).list_stacks(
        StackStatusFilter=["CREATE_COMPLETE", "UPDATE_COMPLETE", "ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "IMPORT_COMPLETE"])["StackSummaries"]]))
    add("ACM certificate", safe(lambda: [x["DomainName"] for x in c("acm", r).list_certificates()["CertificateSummaryList"]]))
    add("Backup vault (with points)", safe(lambda: [v["BackupVaultName"] for v in c("backup", r).list_backup_vaults()["BackupVaultList"] if v.get("NumberOfRecoveryPoints", 0) > 0]))
    add("EFS file system", safe(lambda: [x["FileSystemId"] for x in c("efs", r).describe_file_systems()["FileSystems"]]))
    return r, f


def audit_global():
    f = []
    add = lambda label, items: f.extend(f"{label}: {i}" for i in items)
    s3 = c("s3", "us-east-1")
    add("S3 bucket", safe(lambda: [b["Name"] for b in s3.list_buckets()["Buckets"]]))
    add("CloudFront distribution", safe(lambda: [d["Id"] for d in c("cloudfront", "us-east-1").list_distributions().get("DistributionList", {}).get("Items", [])]))
    add("Route 53 hosted zone ($0.50/mo)", safe(lambda: [z["Name"] for z in c("route53", "us-east-1").list_hosted_zones()["HostedZones"]]))
    add("Route 53 domain", safe(lambda: [d["DomainName"] for d in c("route53domains", "us-east-1").list_domains()["Domains"]]))
    add("WAF (CloudFront scope)", safe(lambda: [w["Name"] for w in c("wafv2", "us-east-1").list_web_acls(Scope="CLOUDFRONT")["WebACLs"]]))
    add("Global Accelerator", safe(lambda: [a["Name"] for a in c("globalaccelerator", "us-west-2").list_accelerators()["Accelerators"]]))
    add("CloudTrail trail", safe(lambda: [t["Name"] for t in c("cloudtrail", "us-east-1").describe_trails(includeShadowTrails=True)["trailList"]]))
    add("IAM user", safe(lambda: [u["UserName"] for u in c("iam", "us-east-1").list_users()["Users"]]))
    add("IAM access key (root/users)", safe(lambda: [f"{u['UserName']}:{k['AccessKeyId']}" for u in c("iam", "us-east-1").list_users()["Users"]
        for k in c("iam", "us-east-1").list_access_keys(UserName=u["UserName"])["AccessKeyMetadata"]]))
    acct = safe(lambda: [c("iam", "us-east-1").get_account_summary()["SummaryMap"]])
    if acct and isinstance(acct[0], dict):
        f.append(f"Root access keys present: {acct[0].get('AccountAccessKeysPresent')}  | Root MFA enabled: {acct[0].get('AccountMFAEnabled')}")
    add("Organization account", safe(lambda: [f"{a['Name']} {a['Id']} {a['Status']}" for a in c("organizations", "us-east-1").list_accounts()["Accounts"]]))
    add("Budget", safe(lambda: [b["BudgetName"] for b in c("budgets", "us-east-1").describe_budgets(
        AccountId=c("sts", "us-east-1").get_caller_identity()["Account"]).get("Budgets", [])]))
    return f


print(f"Auditing {len(regions)} regions + global services (read-only)...\n")
with cf.ThreadPoolExecutor(max_workers=8) as pool:
    results = sorted(pool.map(audit_region, regions))
empty = []
for r, items in results:
    if items:
        print(f"== {r}")
        for i in items:
            print("   ", i)
    else:
        empty.append(r)
print("\n== GLOBAL")
for i in audit_global():
    print("   ", i)
print(f"\nRegions with nothing found: {len(empty)} -> {' '.join(empty)}")
