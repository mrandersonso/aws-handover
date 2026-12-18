import json
from datetime import date

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from aws_handover import cli
from aws_handover.collectors import GLOBAL_COLLECTORS, REGIONAL, Collector, Resource
from aws_handover.readonly import ReadOnlyViolation, guarded_session
from aws_handover.report import render_markdown, write_outputs
from aws_handover.scan import scan

REGIONS = ["us-east-1", "eu-west-1"]


def factory():
    return guarded_session(region="us-east-1")


def build_account():
    """A small account in moto, set up with an unguarded session (the test's own setup)."""
    ec2 = boto3.client("ec2", region_name="us-east-1")
    image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ec2.run_instances(
        ImageId=image,
        MinCount=1,
        MaxCount=1,
        InstanceType="t3.micro",
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web-1"}]}
        ],
    )
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(
        Bucket="handover-test-logs",
        CreateBucketConfiguration={"LocationConstraint": "eu-west-1"},
    )
    boto3.client("sqs", region_name="eu-west-1").create_queue(QueueName="orders")
    boto3.client("sns", region_name="us-east-1").create_topic(Name="alerts")
    boto3.client("dynamodb", region_name="us-east-1").create_table(
        TableName="sessions",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    boto3.client("rds", region_name="us-east-1").create_db_instance(
        DBInstanceIdentifier="app-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        AllocatedStorage=20,
        MasterUsername="admin_user",
        MasterUserPassword="not-a-real-password-1",
    )


def found(result, service, rtype):
    return [r for r in result.resources if r.service == service and r.type == rtype]


@mock_aws
def test_scan_finds_resources_across_regions_through_the_guard():
    build_account()
    result = scan(factory, regions=REGIONS, include_cost=False)

    assert result.account == "123456789012"
    assert result.regions == REGIONS
    [instance] = found(result, "ec2", "instance")
    assert instance.name == "web-1"
    assert instance.region == "us-east-1"
    assert instance.details["type"] == "t3.micro"
    [bucket] = found(result, "s3", "bucket")
    assert bucket.region == "eu-west-1"
    [queue] = found(result, "sqs", "queue")
    assert (queue.name, queue.region) == ("orders", "eu-west-1")
    assert [t.name for t in found(result, "sns", "topic")] == ["alerts"]
    assert [t.name for t in found(result, "dynamodb", "table")] == ["sessions"]
    [db] = found(result, "rds", "db-instance")
    assert db.details["engine"].startswith("postgres")
    # Each region has its default VPC.
    assert sorted(v.region for v in found(result, "vpc", "vpc")) == sorted(REGIONS)


@mock_aws
def test_every_collector_runs_cleanly_on_an_empty_account():
    result = scan(factory, regions=["us-east-1"], include_cost=False)
    # Any gap here means a collector calls something moto or the guard rejects.
    assert result.gaps == [], result.gaps


def test_every_collector_is_listed_once():
    keys = [(c.service, c.type) for c in REGIONAL + GLOBAL_COLLECTORS]
    assert len(keys) == len(set(keys))


@mock_aws
def test_a_failing_collector_becomes_a_gap_and_the_scan_continues():
    def denied(session, region):
        raise ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "not allowed"}}, "DescribeThings"
        )

    def works(session, region):
        return [Resource("demo", "thing", f"t-{region}", region, "thing")]

    result = scan(
        factory,
        regions=REGIONS,
        include_cost=False,
        regional=[Collector("demo", "denied", denied), Collector("demo", "thing", works)],
        global_collectors=[],
        risk_checks=[],
    )
    assert [r.id for r in result.resources] == ["t-eu-west-1", "t-us-east-1"]
    assert [(g.region, g.type) for g in result.gaps] == [
        ("eu-west-1", "denied"),
        ("us-east-1", "denied"),
    ]
    assert "AccessDenied: not allowed" in result.gaps[0].error


@mock_aws
def test_a_collector_that_tries_to_write_stops_the_whole_scan():
    def bad(session, region):
        session.client("ec2", region_name=region).terminate_instances(InstanceIds=["i-1"])
        return []

    with pytest.raises(ReadOnlyViolation, match="ec2:TerminateInstances"):
        scan(
            factory,
            regions=["us-east-1"],
            include_cost=False,
            regional=[Collector("demo", "bad", bad)],
            global_collectors=[],
            risk_checks=[],
        )


@mock_aws
def test_regions_default_to_the_enabled_ones():
    result = scan(factory, include_cost=False, regional=[], global_collectors=[], risk_checks=[])
    assert "us-east-1" in result.regions
    assert result.regions == sorted(result.regions)


@mock_aws
def test_report_and_inventory_are_written(tmp_path):
    build_account()
    result = scan(factory, regions=REGIONS, include_cost=False)
    report, inventory = write_outputs(result, tmp_path / "out")

    text = report.read_text()
    assert text.startswith("# AWS handover report")
    assert "web-1" in text
    assert "### eu-west-1" in text
    assert "Cost was not collected" in text
    assert "None: every collector and check ran in every region." in text
    assert "not-a-real-password-1" not in text

    data = json.loads(inventory.read_text())
    assert data["account"] == "123456789012"
    assert any(r["id"] == "orders" or r["name"] == "orders" for r in data["resources"])
    assert "not-a-real-password-1" not in inventory.read_text()


def test_report_escapes_pipes_in_names():
    from aws_handover.scan import ScanResult

    result = ScanResult("1", "arn", "now", "0", ["us-east-1"])
    result.resources.append(Resource("ec2", "instance", "i-1", "us-east-1", "a|b"))
    assert "a\\|b" in render_markdown(result)


@mock_aws
def test_cli_scan_writes_the_report(tmp_path, capsys):
    build_account()
    out = tmp_path / "report"
    code = cli.main(["scan", "--regions", "us-east-1", "--no-cost", "--out", str(out)])
    assert code == 0
    printed = capsys.readouterr().out
    assert "Account   123456789012" in printed
    assert (out / "report.md").exists()
    assert (out / "inventory.json").exists()


def test_cost_period_is_three_full_months_plus_this_one():
    from aws_handover.cost import period

    start, end, months = period(date(2026, 2, 17))
    assert start == date(2025, 11, 1)
    assert end == date(2026, 2, 17)
    assert months == ["2025-11", "2025-12", "2026-01", "2026-02"]


@mock_aws
def test_regions_with_only_the_default_network_are_collapsed():
    build_account()  # us-east-1 and eu-west-1 hold real resources
    result = scan(factory, regions=REGIONS + ["ap-southeast-1"], include_cost=False)
    text = render_markdown(result)
    assert "- **Regions in use:** 2 (eu-west-1, us-east-1)" in text
    assert "- **Regions with nothing deployed:** 1 (ap-southeast-1;" in text
    assert "### ap-southeast-1" not in text
    # The raw inventory still has everything.
    assert any(r.region == "ap-southeast-1" for r in result.resources)


def test_a_region_with_gaps_is_never_called_idle():
    from aws_handover.report import split_idle_regions
    from aws_handover.scan import Gap, ScanResult

    result = ScanResult("1", "arn", "now", "0", ["us-east-1", "eu-west-1"])
    result.gaps.append(Gap("ec2", "instance", "eu-west-1", "AccessDenied: no"))
    _, idle = split_idle_regions(result)
    assert idle == ["us-east-1"]


@mock_aws
def test_an_account_with_only_default_networks_says_so_everywhere(tmp_path, capsys):
    # The first real-account run (an empty old account) printed "Resources 90" while the
    # report said 0, and left the Inventory heading empty.
    result = scan(factory, regions=["ap-southeast-1"], include_cost=False, risk_checks=[])
    hidden = len(result.resources)
    assert hidden > 0  # the default VPC, its subnets and its security group
    text = render_markdown(result)
    assert f"- **Resources found:** 0, plus {hidden} default network item(s): the default" in text
    glance = text.split("## At a glance")[1].split("## Cost")[0]
    inventory = text.split("## Inventory")[1].split("## Gaps")[0]
    for section in (glance, inventory):
        assert f"Nothing beyond {hidden} default network item(s)" in section

    code = cli.main(
        ["scan", "--regions", "ap-southeast-1", "--no-cost", "--out", str(tmp_path / "o")]
    )
    assert code == 0
    assert f"Resources 0 (plus {hidden} default network item(s), not listed)" in (
        capsys.readouterr().out
    )


def test_zero_spend_has_no_empty_region_table():
    from aws_handover.cost import CostSummary
    from aws_handover.scan import ScanResult

    result = ScanResult("1", "arn", "now", "0", ["us-east-1"])
    result.cost = CostSummary("2026-09-01", "2026-12-17", months=["2026-11", "2026-12"])
    text = render_markdown(result)
    assert "No spend was recorded in any region over the whole period." in text
    assert "| Region | Cost |" not in text


def test_service_managed_addresses_are_labelled():
    # Seen on the first real demo: AWS returns a load balancer's and a database's public
    # addresses from DescribeAddresses alongside real Elastic IPs.
    from aws_handover.collectors import ec2_addresses

    addresses = [
        {"AllocationId": "eipalloc-1", "PublicIp": "203.0.113.1", "InstanceId": "i-1"},
        {
            "AllocationId": "eipalloc-2",
            "PublicIp": "203.0.113.2",
            "NetworkInterfaceId": "eni-2",
            "ServiceManaged": "alb",
        },
    ]

    class Client:
        def describe_addresses(self):
            return {"Addresses": addresses}

    class Session:
        def client(self, *args, **kwargs):
            return Client()

    found = {r.id: r.details["managed_by"] for r in ec2_addresses(Session(), "us-east-1")}
    assert found == {"eipalloc-1": "this account", "eipalloc-2": "AWS (alb)"}


@mock_aws
def test_terminated_instances_are_left_out():
    # Seen after destroying the real demo: terminated instances stayed visible for about an
    # hour, so the scan listed them and called the region "in use".
    ec2 = boto3.client("ec2", region_name="us-east-1")
    image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ids = [
        i["InstanceId"]
        for i in ec2.run_instances(ImageId=image, MinCount=2, MaxCount=2)["Instances"]
    ]
    ec2.terminate_instances(InstanceIds=[ids[0]])
    result = scan(factory, regions=["us-east-1"], include_cost=False, risk_checks=[])
    assert [r.id for r in found(result, "ec2", "instance")] == [ids[1]]
