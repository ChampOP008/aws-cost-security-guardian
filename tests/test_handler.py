import json

import boto3
import pytest
from moto import mock_aws

from conftest import REGION
from guardian import handler, report
from guardian.checks import Finding


@pytest.fixture
def stack(monkeypatch):
    with mock_aws():
        ddb = boto3.client("dynamodb", region_name=REGION)
        ddb.create_table(
            TableName="guardian-findings",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"},
                       {"AttributeName": "scanned_at", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                                  {"AttributeName": "scanned_at", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        sns = boto3.client("sns", region_name=REGION)
        topic = sns.create_topic(Name="guardian-alerts")["TopicArn"]
        monkeypatch.setenv("TABLE_NAME", "guardian-findings")
        monkeypatch.setenv("TOPIC_ARN", topic)
        monkeypatch.setenv("REQUIRED_TAGS", "Owner")
        yield boto3.client("ec2", region_name=REGION)


def test_api_returns_404_before_first_scan(stack):
    resp = handler.api_handler({}, None)
    assert resp["statusCode"] == 404


def test_scan_then_api_round_trip(stack):
    ec2 = stack
    ec2.create_volume(AvailabilityZone="ap-south-1a", Size=50, VolumeType="gp3")

    summary = handler.scan_handler({}, None)
    assert summary["total"] >= 1
    assert summary["estimated_monthly_waste_usd"] >= 4.0

    resp = handler.api_handler({"queryStringParameters": {"severity": "medium"}}, None)
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["findings"]
    assert all(f["severity"] == "MEDIUM" for f in body["findings"])
    assert "expires_at" not in body


def test_alert_text_is_sorted_and_truncated():
    findings = [Finding("c", "LOW", f"r{i}", "low thing") for i in range(20)]
    findings.append(Finding("c", "HIGH", "sg-1", "ssh open"))
    text = report.format_alert("ap-south-1", findings, limit=5)
    lines = text.splitlines()
    assert lines[4].startswith("[HIGH] sg-1")
    assert "and 16 more" in lines[-1]
