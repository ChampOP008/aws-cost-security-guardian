"""Run the real scanner against a simulated AWS account (moto), no AWS needed.

    pip install -r requirements-dev.txt
    python scripts/local_demo.py

Creates a few deliberately bad resources, runs the same Lambda handlers that
run in AWS, and prints the SNS alert text and the API response.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

for key, value in {
    "AWS_ACCESS_KEY_ID": "testing",
    "AWS_SECRET_ACCESS_KEY": "testing",
    "AWS_DEFAULT_REGION": "ap-south-1",
    "AWS_REGION": "ap-south-1",
    "TABLE_NAME": "guardian-findings",
    "REQUIRED_TAGS": "Owner,Environment,CostCenter",
}.items():
    os.environ.setdefault(key, value)

import boto3  # noqa: E402
from moto import mock_aws  # noqa: E402

from guardian import checks, handler, report  # noqa: E402

REGION = os.environ["AWS_REGION"]


def seed_bad_account(ec2):
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    sg = ec2.create_security_group(GroupName="legacy-web", Description="old web tier", VpcId=vpc)
    ec2.authorize_security_group_ingress(GroupId=sg["GroupId"], IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
    ])
    ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=100, VolumeType="gp3", Encrypted=True)
    ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=50, VolumeType="gp2")
    ec2.allocate_address(Domain="vpc")
    image = ec2.describe_images()["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, InstanceType="t3.medium",
                      TagSpecifications=[{"ResourceType": "instance",
                                          "Tags": [{"Key": "Owner", "Value": "abhay"}]}])


def main():
    with mock_aws():
        ddb = boto3.client("dynamodb", region_name=REGION)
        ddb.create_table(
            TableName=os.environ["TABLE_NAME"],
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"},
                       {"AttributeName": "scanned_at", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                                  {"AttributeName": "scanned_at", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        os.environ["TOPIC_ARN"] = boto3.client("sns", region_name=REGION).create_topic(Name="guardian-alerts")["TopicArn"]

        ec2 = boto3.client("ec2", region_name=REGION)
        seed_bad_account(ec2)

        print("=== scan_handler (EventBridge, daily) ===")
        summary = handler.scan_handler({}, None)
        print(json.dumps(summary, indent=2))

        print("\n=== SNS alert email ===")
        findings = checks.run_all(ec2, boto3.client("cloudwatch", region_name=REGION),
                                  os.environ["REQUIRED_TAGS"].split(","))
        print(report.format_alert(REGION, findings))

        print("\n=== GET /findings?severity=HIGH ===")
        resp = handler.api_handler({"queryStringParameters": {"severity": "HIGH"}}, None)
        body = json.loads(resp["body"])
        print(f"HTTP {resp['statusCode']}  scanned_at={body['scanned_at']}")
        for f in body["findings"]:
            print(json.dumps({k: f[k] for k in ("check", "severity", "resource_id", "details")}))


if __name__ == "__main__":
    main()
