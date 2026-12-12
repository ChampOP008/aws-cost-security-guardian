"""Lambda entry points.

scan_handler  - run daily by EventBridge: scans, stores the result, alerts by SNS
api_handler   - behind API Gateway: GET /findings returns the latest scan
"""

from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timezone
from decimal import Decimal

import boto3
from boto3.dynamodb.conditions import Key

from guardian import checks, report

log = logging.getLogger()
log.setLevel(logging.INFO)

SCAN_ID = "scan"  # one partition; each scan is a new item sorted by scanned_at


def _env_list(name: str) -> list[str]:
    return [v.strip() for v in os.environ.get(name, "").split(",") if v.strip()]


def _to_dynamo(value):
    """DynamoDB rejects Python floats; convert them to Decimal recursively."""
    return json.loads(json.dumps(value), parse_float=Decimal)


def _from_dynamo(value):
    if isinstance(value, list):
        return [_from_dynamo(v) for v in value]
    if isinstance(value, dict):
        return {k: _from_dynamo(v) for k, v in value.items()}
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    return value


def scan_handler(event, context):
    region = os.environ.get("AWS_REGION", "ap-south-1")
    table = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])
    topic_arn = os.environ.get("TOPIC_ARN")
    min_alert = os.environ.get("ALERT_MIN_SEVERITY", "MEDIUM")

    ec2 = boto3.client("ec2", region_name=region)
    cloudwatch = boto3.client("cloudwatch", region_name=region)

    findings = report.sort_findings(checks.run_all(ec2, cloudwatch, _env_list("REQUIRED_TAGS")))
    summary = report.summarize(findings)
    now = datetime.now(timezone.utc)

    table.put_item(Item=_to_dynamo({
        "pk": SCAN_ID,
        "scanned_at": now.isoformat(),
        "region": region,
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
        "expires_at": int(time.time()) + 30 * 86400,  # TTL: keep 30 days of history
    }))

    threshold = report.SEVERITY_ORDER.get(min_alert, 1)
    alertable = [f for f in findings if report.SEVERITY_ORDER.get(f.severity, 9) <= threshold]
    if topic_arn and alertable:
        boto3.client("sns").publish(
            TopicArn=topic_arn,
            Subject=f"AWS Guardian: {len(alertable)} findings need attention",
            Message=report.format_alert(region, findings),
        )

    log.info(json.dumps({"event": "scan_complete", **summary}))
    return summary


def api_handler(event, context):
    table = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])
    result = table.query(
        KeyConditionExpression=Key("pk").eq(SCAN_ID),
        ScanIndexForward=False,
        Limit=1,
    )
    items = result.get("Items", [])
    if not items:
        return _response(404, {"message": "No scan has run yet"})

    item = _from_dynamo(items[0])
    params = (event or {}).get("queryStringParameters") or {}
    severity = params.get("severity", "").upper()
    if severity:
        item["findings"] = [f for f in item["findings"] if f["severity"] == severity]
    item.pop("expires_at", None)
    return _response(200, item)


def _response(status: int, body: dict) -> dict:
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(body),
    }
