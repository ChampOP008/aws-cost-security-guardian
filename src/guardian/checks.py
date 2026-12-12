"""Read-only checks that find wasted spend and risky settings in one AWS region.

Each check takes boto3 clients and returns a list of Finding objects, so it can
be unit-tested with moto or a fake client and never changes any resource.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone

# Approximate on-demand list prices (USD). Real bills vary by region and usage;
# these are only used to rank findings by rough monthly waste.
GP3_PER_GB_MONTH = 0.08
GP2_PER_GB_MONTH = 0.10
PUBLIC_IPV4_PER_MONTH = 3.65  # $0.005/hour for every public IPv4 address

ADMIN_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB"}
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}


@dataclass
class Finding:
    check: str
    severity: str  # HIGH | MEDIUM | LOW
    resource_id: str
    message: str
    monthly_waste_usd: float = 0.0
    category: str = "security"  # security | cost | governance
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _paginate(client, operation: str, key: str, **kwargs):
    paginator = client.get_paginator(operation)
    for page in paginator.paginate(**kwargs):
        yield from page.get(key, [])


def _port_range_hits(rule: dict) -> list[int]:
    """Return the admin ports a security-group rule exposes."""
    if rule.get("IpProtocol") == "-1":  # all traffic
        return sorted(ADMIN_PORTS)
    from_port, to_port = rule.get("FromPort"), rule.get("ToPort")
    if from_port is None or to_port is None:
        return []
    return [p for p in sorted(ADMIN_PORTS) if from_port <= p <= to_port]


def find_open_admin_ports(ec2) -> list[Finding]:
    """Security groups that open SSH, RDP or database ports to the whole internet."""
    findings = []
    for sg in _paginate(ec2, "describe_security_groups", "SecurityGroups"):
        for rule in sg.get("IpPermissions", []):
            cidrs = {r["CidrIp"] for r in rule.get("IpRanges", [])}
            cidrs |= {r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])}
            open_to = cidrs & OPEN_CIDRS
            if not open_to:
                continue
            for port in _port_range_hits(rule):
                findings.append(Finding(
                    check="open-admin-port",
                    severity="HIGH",
                    resource_id=sg["GroupId"],
                    message=f"{ADMIN_PORTS[port]} (port {port}) is open to {', '.join(sorted(open_to))} on {sg.get('GroupName', sg['GroupId'])}",
                    details={"port": port, "vpc_id": sg.get("VpcId")},
                ))
    return findings


def find_unattached_volumes(ec2) -> list[Finding]:
    """EBS volumes in the 'available' state are billed but attached to nothing."""
    findings = []
    filters = [{"Name": "status", "Values": ["available"]}]
    for vol in _paginate(ec2, "describe_volumes", "Volumes", Filters=filters):
        size = vol.get("Size", 0)
        rate = GP2_PER_GB_MONTH if vol.get("VolumeType") == "gp2" else GP3_PER_GB_MONTH
        findings.append(Finding(
            check="unattached-ebs-volume",
            severity="MEDIUM",
            category="cost",
            resource_id=vol["VolumeId"],
            message=f"{size} GiB {vol.get('VolumeType', 'ebs')} volume is not attached to any instance",
            monthly_waste_usd=round(size * rate, 2),
            details={"size_gib": size, "volume_type": vol.get("VolumeType")},
        ))
    return findings


def find_unencrypted_volumes(ec2) -> list[Finding]:
    findings = []
    filters = [{"Name": "encrypted", "Values": ["false"]}]
    for vol in _paginate(ec2, "describe_volumes", "Volumes", Filters=filters):
        findings.append(Finding(
            check="unencrypted-ebs-volume",
            severity="MEDIUM",
            resource_id=vol["VolumeId"],
            message="EBS volume is not encrypted at rest",
        ))
    return findings


def find_idle_elastic_ips(ec2) -> list[Finding]:
    """Elastic IPs not associated with anything still cost money every hour."""
    findings = []
    for addr in ec2.describe_addresses().get("Addresses", []):
        if addr.get("AssociationId") or addr.get("InstanceId") or addr.get("NetworkInterfaceId"):
            continue
        findings.append(Finding(
            check="idle-elastic-ip",
            severity="LOW",
            category="cost",
            resource_id=addr.get("AllocationId", addr.get("PublicIp", "unknown")),
            message=f"Elastic IP {addr.get('PublicIp')} is allocated but not associated",
            monthly_waste_usd=PUBLIC_IPV4_PER_MONTH,
        ))
    return findings


def find_missing_tags(ec2, required_tags: list[str]) -> list[Finding]:
    """Running or stopped instances without the tags finance needs for cost allocation."""
    if not required_tags:
        return []
    findings = []
    filters = [{"Name": "instance-state-name", "Values": ["running", "stopped"]}]
    for reservation in _paginate(ec2, "describe_instances", "Reservations", Filters=filters):
        for inst in reservation.get("Instances", []):
            present = {t["Key"] for t in inst.get("Tags", [])}
            missing = [t for t in required_tags if t not in present]
            if missing:
                findings.append(Finding(
                    check="missing-cost-tags",
                    severity="LOW",
                    category="governance",
                    resource_id=inst["InstanceId"],
                    message=f"Instance is missing required tags: {', '.join(missing)}",
                    details={"missing": missing},
                ))
    return findings


def find_idle_instances(ec2, cloudwatch, cpu_threshold: float = 5.0, days: int = 14,
                        now: datetime | None = None) -> list[Finding]:
    """Running instances whose average CPU stayed under the threshold for `days` days."""
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=days)
    findings = []
    filters = [{"Name": "instance-state-name", "Values": ["running"]}]
    for reservation in _paginate(ec2, "describe_instances", "Reservations", Filters=filters):
        for inst in reservation.get("Instances", []):
            stats = cloudwatch.get_metric_statistics(
                Namespace="AWS/EC2",
                MetricName="CPUUtilization",
                Dimensions=[{"Name": "InstanceId", "Value": inst["InstanceId"]}],
                StartTime=start,
                EndTime=now,
                Period=86400,
                Statistics=["Average"],
            )
            points = stats.get("Datapoints", [])
            if len(points) < days // 2:  # not enough history to judge
                continue
            avg = sum(p["Average"] for p in points) / len(points)
            if avg < cpu_threshold:
                findings.append(Finding(
                    check="idle-ec2-instance",
                    severity="MEDIUM",
                    category="cost",
                    resource_id=inst["InstanceId"],
                    message=f"{inst.get('InstanceType')} averaged {avg:.1f}% CPU over {days} days; consider downsizing or stopping it",
                    details={"avg_cpu": round(avg, 2), "instance_type": inst.get("InstanceType")},
                ))
    return findings


def run_all(ec2, cloudwatch, required_tags: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    findings += find_open_admin_ports(ec2)
    findings += find_unattached_volumes(ec2)
    findings += find_unencrypted_volumes(ec2)
    findings += find_idle_elastic_ips(ec2)
    findings += find_missing_tags(ec2, required_tags)
    findings += find_idle_instances(ec2, cloudwatch)
    return findings
