from datetime import datetime, timedelta, timezone

from guardian import checks


def _default_vpc(ec2):
    return ec2.describe_vpcs()["Vpcs"][0]["VpcId"]


def test_flags_ssh_open_to_world(ec2):
    sg = ec2.create_security_group(GroupName="web", Description="web", VpcId=_default_vpc(ec2))
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    )
    findings = [f for f in checks.find_open_admin_ports(ec2) if f.resource_id == sg["GroupId"]]
    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert findings[0].details["port"] == 22


def test_ignores_ssh_from_private_range(ec2):
    sg = ec2.create_security_group(GroupName="bastion", Description="b", VpcId=_default_vpc(ec2))
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                        "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}],
    )
    assert not [f for f in checks.find_open_admin_ports(ec2) if f.resource_id == sg["GroupId"]]


def test_wide_port_range_reports_every_admin_port():
    rule = {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535}
    assert checks._port_range_hits(rule) == sorted(checks.ADMIN_PORTS)


def test_https_only_rule_is_not_admin():
    rule = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443}
    assert checks._port_range_hits(rule) == []


def test_unattached_volume_has_cost(ec2):
    vol = ec2.create_volume(AvailabilityZone="ap-south-1a", Size=100, VolumeType="gp3")
    findings = checks.find_unattached_volumes(ec2)
    match = [f for f in findings if f.resource_id == vol["VolumeId"]]
    assert match and match[0].monthly_waste_usd == 8.0
    assert match[0].category == "cost"


def test_unencrypted_volume(ec2):
    plain = ec2.create_volume(AvailabilityZone="ap-south-1a", Size=8, Encrypted=False)
    safe = ec2.create_volume(AvailabilityZone="ap-south-1a", Size=8, Encrypted=True)
    ids = {f.resource_id for f in checks.find_unencrypted_volumes(ec2)}
    assert plain["VolumeId"] in ids
    assert safe["VolumeId"] not in ids


def test_idle_elastic_ip(ec2):
    alloc = ec2.allocate_address(Domain="vpc")
    findings = checks.find_idle_elastic_ips(ec2)
    assert [f.resource_id for f in findings] == [alloc["AllocationId"]]
    assert findings[0].monthly_waste_usd == checks.PUBLIC_IPV4_PER_MONTH


def test_missing_tags(ec2):
    image_id = ec2.describe_images()["Images"][0]["ImageId"]
    tagged = ec2.run_instances(
        ImageId=image_id, MinCount=1, MaxCount=1, InstanceType="t3.micro",
        TagSpecifications=[{"ResourceType": "instance",
                            "Tags": [{"Key": "Owner", "Value": "abhay"}, {"Key": "CostCenter", "Value": "lab"}]}],
    )["Instances"][0]["InstanceId"]
    untagged = ec2.run_instances(ImageId=image_id, MinCount=1, MaxCount=1, InstanceType="t3.micro")["Instances"][0]["InstanceId"]

    findings = checks.find_missing_tags(ec2, ["Owner", "CostCenter"])
    ids = {f.resource_id for f in findings}
    assert untagged in ids
    assert tagged not in ids


class FakeCloudWatch:
    def __init__(self, daily_avg: float, days: int):
        self.daily_avg = daily_avg
        self.days = days

    def get_metric_statistics(self, **kwargs):
        return {"Datapoints": [{"Average": self.daily_avg} for _ in range(self.days)]}


def test_idle_instance_detected(ec2):
    image_id = ec2.describe_images()["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=image_id, MinCount=1, MaxCount=1, InstanceType="m5.large")
    findings = checks.find_idle_instances(ec2, FakeCloudWatch(daily_avg=1.2, days=14))
    assert len(findings) == 1
    assert findings[0].details["avg_cpu"] == 1.2


def test_busy_instance_not_flagged(ec2):
    image_id = ec2.describe_images()["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=image_id, MinCount=1, MaxCount=1, InstanceType="m5.large")
    assert checks.find_idle_instances(ec2, FakeCloudWatch(daily_avg=42.0, days=14)) == []


def test_new_instance_without_history_is_skipped(ec2):
    image_id = ec2.describe_images()["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=image_id, MinCount=1, MaxCount=1, InstanceType="m5.large")
    now = datetime.now(timezone.utc) - timedelta(minutes=1)
    assert checks.find_idle_instances(ec2, FakeCloudWatch(daily_avg=0.5, days=2), now=now) == []
