import xml.etree.ElementTree as ET
from datetime import datetime, timezone

import boto3
from moto import mock_aws

from aws_handover import diagram
from aws_handover.collectors import Resource
from aws_handover.readonly import guarded_session
from aws_handover.report import render_markdown, write_outputs
from aws_handover.risks import Finding
from aws_handover.scan import ScanResult, scan

NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)
REGION = "us-east-1"


def build_web_account():
    """DNS -> CloudFront -> ALB -> two web servers, a public database, a bucket origin."""
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    ec2.create_tags(Resources=[vpc], Tags=[{"Key": "Name", "Value": "prod"}])
    subnets = [
        ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{n}.0/24", AvailabilityZone=f"{REGION}{z}")[
            "Subnet"
        ]["SubnetId"]
        for n, z in ((1, "a"), (2, "b"))
    ]
    sg = ec2.create_security_group(GroupName="web", Description="web", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    instances = ec2.run_instances(
        ImageId=image,
        MinCount=2,
        MaxCount=2,
        InstanceType="t3.small",
        SubnetId=subnets[0],
        SecurityGroupIds=[sg],
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web"}]}],
    )["Instances"]

    elb = boto3.client("elbv2", region_name=REGION)
    lb = elb.create_load_balancer(Name="web-alb", Subnets=subnets, SecurityGroups=[sg])[
        "LoadBalancers"
    ][0]
    tg = elb.create_target_group(Name="web-tg", Protocol="HTTP", Port=80, VpcId=vpc)[
        "TargetGroups"
    ][0]
    elb.register_targets(
        TargetGroupArn=tg["TargetGroupArn"], Targets=[{"Id": i["InstanceId"]} for i in instances]
    )
    elb.create_listener(
        LoadBalancerArn=lb["LoadBalancerArn"],
        Protocol="HTTP",
        Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg["TargetGroupArn"]}],
    )

    boto3.client("s3", region_name=REGION).create_bucket(Bucket="site-assets")
    cf = boto3.client("cloudfront", region_name=REGION)
    origins = [
        ("alb", lb["DNSName"]),
        ("assets", "site-assets.s3.amazonaws.com"),
        ("legacy", "old-host.example.net"),
    ]
    dist = cf.create_distribution(
        DistributionConfig={
            "CallerReference": "test",
            "Comment": "",
            "Enabled": True,
            "Aliases": {"Quantity": 1, "Items": ["www.example.com"]},
            "Origins": {
                "Quantity": len(origins),
                "Items": [
                    {
                        "Id": oid,
                        "DomainName": domain,
                        "CustomOriginConfig": {
                            "HTTPPort": 80,
                            "HTTPSPort": 443,
                            "OriginProtocolPolicy": "https-only",
                        },
                    }
                    for oid, domain in origins
                ],
            },
            "DefaultCacheBehavior": {
                "TargetOriginId": "alb",
                "ViewerProtocolPolicy": "redirect-to-https",
                "MinTTL": 0,
                "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
                "TrustedSigners": {"Enabled": False, "Quantity": 0},
            },
        }
    )["Distribution"]

    r53 = boto3.client("route53", region_name=REGION)
    zone = r53.create_hosted_zone(Name="example.com", CallerReference="z")["HostedZone"]["Id"]
    r53.change_resource_record_sets(
        HostedZoneId=zone,
        ChangeBatch={
            "Changes": [
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": "www.example.com",
                        "Type": "CNAME",
                        "TTL": 300,
                        "ResourceRecords": [{"Value": dist["DomainName"]}],
                    },
                },
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": "api.example.com",
                        "Type": "CNAME",
                        "TTL": 300,
                        "ResourceRecords": [{"Value": lb["DNSName"]}],
                    },
                },
            ]
        },
    )
    boto3.client("rds", region_name=REGION).create_db_instance(
        DBInstanceIdentifier="app-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        AllocatedStorage=20,
        MasterUsername="admin_user",
        MasterUserPassword="not-a-real-password-1",
        PubliclyAccessible=True,
    )


def labels(built):
    return {n.label: n for n in built.nodes()}


def edge_pairs(built):
    names = {n.id: n.label for n in built.nodes()}
    return {(names[s], names[d], label) for s, d, label in built.edges}


@mock_aws
def test_diagram_follows_dns_cdn_load_balancer_and_marks_risks():
    build_web_account()
    result = scan(
        lambda: guarded_session(region=REGION), regions=[REGION], now=NOW, include_cost=False
    )
    built = diagram.build(result)
    nodes = labels(built)

    assert "example.com (DNS zone)" in nodes
    assert "CloudFront www.example.com" in nodes
    assert "ALB web-alb" in nodes
    assert "EC2 web x2 (t3.small)" in nodes  # two servers, one box
    assert "old-host.example.net" in nodes  # an origin outside the account

    edges = edge_pairs(built)
    assert ("example.com (DNS zone)", "CloudFront www.example.com", "www.example.com") in edges
    assert ("example.com (DNS zone)", "ALB web-alb", "api.example.com") in edges
    assert ("CloudFront www.example.com", "ALB web-alb", "origin") in edges
    assert ("CloudFront www.example.com", "S3 site-assets", "origin") in edges
    assert ("CloudFront www.example.com", "old-host.example.net", "origin") in edges
    assert ("ALB web-alb", "EC2 web x2 (t3.small)", "") in edges

    # SSH open to the world on the web servers, and a public database: both outlined red.
    assert nodes["EC2 web x2 (t3.small)"].risk
    assert next(n for label, n in nodes.items() if label.startswith("RDS app-db")).risk
    assert not nodes["ALB web-alb"].risk

    # The web servers and the ALB sit inside the prod VPC group.
    region = next(g for g in built.groups if g.label == "Region us-east-1")
    prod = next(g for g in region.groups if g.label.startswith("VPC prod"))
    assert {"ALB web-alb", "EC2 web x2 (t3.small)"} <= {n.label for n in prod.nodes}


@mock_aws
def test_report_embeds_mermaid_and_writes_drawio(tmp_path):
    build_web_account()
    result = scan(
        lambda: guarded_session(region=REGION), regions=[REGION], now=NOW, include_cost=False
    )
    write_outputs(result, tmp_path)

    text = (tmp_path / "report.md").read_text()
    assert text.index("## To confirm") < text.index("## Diagram") < text.index("## At a glance")
    block = text.split("```mermaid\n", 1)[1].split("```", 1)[0]
    assert block.startswith("flowchart LR")
    assert "class " in block and " risk" in block

    root = ET.fromstring((tmp_path / "diagram.drawio").read_text())
    cells = root.findall(".//mxCell")
    vertices = [c for c in cells if c.get("vertex") == "1"]
    edges = [c for c in cells if c.get("edge") == "1"]
    ids = {c.get("id") for c in cells}
    assert any(c.get("value") == "ALB web-alb" for c in vertices)
    assert edges and all(e.get("source") in ids and e.get("target") in ids for e in edges)
    assert all(c.get("parent") in ids for c in cells if c.get("parent"))
    assert any("strokeColor=#c62828" in (c.get("style") or "") for c in vertices)


def test_many_of_one_kind_collapse_into_a_more_node():
    result = ScanResult("1", "arn", "now", "0", [REGION])
    result.resources += [
        Resource("sqs", "queue", f"q{i}", REGION, f"queue-{i:02d}") for i in range(30)
    ]
    built = diagram.build(result)
    names = [n.label for n in built.nodes()]
    assert len([n for n in names if n.startswith("SQS ")]) == diagram.MAX_PER_KIND
    assert "+18 more sqs" in names


def test_labels_are_escaped_for_mermaid_and_drawio():
    result = ScanResult("1", "arn", "now", "0", [REGION])
    result.resources.append(Resource("sqs", "queue", "q", REGION, 'odd "name" & <tag>'))
    result.findings.append(Finding("high", "x", "t", "r", REGION, ref="none"))
    built = diagram.build(result)
    mermaid = diagram.to_mermaid(built)
    assert '"name"' not in mermaid and "#quot;name#quot;" in mermaid
    ET.fromstring(diagram.to_drawio(built))  # still valid XML


def test_an_empty_account_has_nothing_to_draw():
    result = ScanResult("1", "arn", "now", "0", [REGION])
    assert diagram.build(result).groups == []
    assert "Nothing to draw." in render_markdown(result)
