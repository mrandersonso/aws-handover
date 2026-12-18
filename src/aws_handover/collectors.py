"""Collectors: one small function per resource type, each listing what exists in a region.

Every collector only calls Describe, List or Get APIs through a guarded session, so it cannot
change anything. A collector that fails (no permission, service not offered in that region)
is recorded as a gap in the report; the rest of the scan carries on.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

GLOBAL = "global"


@dataclass
class Resource:
    service: str
    type: str
    id: str
    region: str
    name: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class Collector:
    service: str
    type: str
    fn: Callable[[Any, str], list[Resource]]
    is_global: bool = False


def _tag(tags: list[dict] | None, key: str = "Name") -> str:
    for tag in tags or []:
        if tag.get("Key") == key:
            return tag.get("Value", "")
    return ""


def _items(client, operation: str, key: str, **kwargs) -> Iterator[dict]:
    """All items under `key`, following pagination when the API has it."""
    if client.can_paginate(operation):
        for page in client.get_paginator(operation).paginate(**kwargs):
            yield from page.get(key, [])
    else:
        yield from getattr(client, operation)(**kwargs).get(key, [])


def _chunks(items: list, size: int) -> Iterator[list]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


# ---- EC2 and networking ----------------------------------------------------------------


def ec2_instances(session, region):
    """Instances, leaving out terminated ones: AWS keeps those visible for about an hour after
    deletion, but they no longer exist and cost nothing."""
    ec2 = session.client("ec2", region_name=region)
    found = []
    for reservation in _items(ec2, "describe_instances", "Reservations"):
        for i in reservation.get("Instances", []):
            if i.get("State", {}).get("Name") == "terminated":
                continue
            found.append(
                Resource(
                    "ec2",
                    "instance",
                    i["InstanceId"],
                    region,
                    _tag(i.get("Tags")),
                    {
                        "type": i.get("InstanceType"),
                        "state": i.get("State", {}).get("Name"),
                        "vpc": i.get("VpcId"),
                        "subnet": i.get("SubnetId"),
                        "private_ip": i.get("PrivateIpAddress"),
                        "public_ip": i.get("PublicIpAddress"),
                        "launched": str(i.get("LaunchTime", "")),
                        "security_groups": [g["GroupId"] for g in i.get("SecurityGroups", [])],
                        "asg": _tag(i.get("Tags"), "aws:autoscaling:groupName"),
                    },
                )
            )
    return found


def ec2_volumes(session, region):
    ec2 = session.client("ec2", region_name=region)
    return [
        Resource(
            "ec2",
            "volume",
            v["VolumeId"],
            region,
            _tag(v.get("Tags")),
            {
                "size_gb": v.get("Size"),
                "type": v.get("VolumeType"),
                "state": v.get("State"),
                "encrypted": v.get("Encrypted"),
                "attached_to": ",".join(a.get("InstanceId", "") for a in v.get("Attachments", [])),
            },
        )
        for v in _items(ec2, "describe_volumes", "Volumes")
    ]


def ec2_addresses(session, region):
    """Elastic IPs. AWS also returns here the public addresses it manages for load balancers
    and databases (ServiceManaged); those are labelled, so nobody mistakes them for forgotten
    Elastic IPs: they go away with their load balancer or database."""
    ec2 = session.client("ec2", region_name=region)
    return [
        Resource(
            "ec2",
            "elastic-ip",
            a.get("AllocationId") or a.get("PublicIp", ""),
            region,
            _tag(a.get("Tags")),
            {
                "public_ip": a.get("PublicIp"),
                "attached_to": a.get("InstanceId") or a.get("NetworkInterfaceId") or "",
                "managed_by": f"AWS ({a['ServiceManaged']})"
                if a.get("ServiceManaged")
                else "this account",
            },
        )
        for a in ec2.describe_addresses().get("Addresses", [])
    ]


def vpcs(session, region):
    ec2 = session.client("ec2", region_name=region)
    return [
        Resource(
            "vpc",
            "vpc",
            v["VpcId"],
            region,
            _tag(v.get("Tags")),
            {"cidr": v.get("CidrBlock"), "default": v.get("IsDefault", False)},
        )
        for v in _items(ec2, "describe_vpcs", "Vpcs")
    ]


def subnets(session, region):
    ec2 = session.client("ec2", region_name=region)
    return [
        Resource(
            "vpc",
            "subnet",
            s["SubnetId"],
            region,
            _tag(s.get("Tags")),
            {
                "vpc": s.get("VpcId"),
                "cidr": s.get("CidrBlock"),
                "az": s.get("AvailabilityZone"),
                "public_ip_on_launch": s.get("MapPublicIpOnLaunch", False),
            },
        )
        for s in _items(ec2, "describe_subnets", "Subnets")
    ]


def security_groups(session, region):
    ec2 = session.client("ec2", region_name=region)
    return [
        Resource(
            "vpc",
            "security-group",
            g["GroupId"],
            region,
            g.get("GroupName", ""),
            {
                "vpc": g.get("VpcId"),
                "inbound_rules": len(g.get("IpPermissions", [])),
                "description": g.get("Description", ""),
            },
        )
        for g in _items(ec2, "describe_security_groups", "SecurityGroups")
    ]


def nat_gateways(session, region):
    ec2 = session.client("ec2", region_name=region)
    return [
        Resource(
            "vpc",
            "nat-gateway",
            n["NatGatewayId"],
            region,
            _tag(n.get("Tags")),
            {"vpc": n.get("VpcId"), "subnet": n.get("SubnetId"), "state": n.get("State")},
        )
        for n in _items(ec2, "describe_nat_gateways", "NatGateways")
    ]


def load_balancers(session, region):
    elbv2 = session.client("elbv2", region_name=region)
    return [
        Resource(
            "elb",
            "load-balancer",
            lb["LoadBalancerArn"],
            region,
            lb.get("LoadBalancerName", ""),
            {
                "type": lb.get("Type"),
                "scheme": lb.get("Scheme"),
                "dns": lb.get("DNSName"),
                "vpc": lb.get("VpcId"),
            },
        )
        for lb in _items(elbv2, "describe_load_balancers", "LoadBalancers")
    ]


def target_groups(session, region):
    elbv2 = session.client("elbv2", region_name=region)
    found = []
    for tg in _items(elbv2, "describe_target_groups", "TargetGroups"):
        health = elbv2.describe_target_health(TargetGroupArn=tg["TargetGroupArn"])
        found.append(
            Resource(
                "elb",
                "target-group",
                tg["TargetGroupArn"],
                region,
                tg.get("TargetGroupName", ""),
                {
                    "target_type": tg.get("TargetType"),
                    "port": tg.get("Port"),
                    "load_balancers": tg.get("LoadBalancerArns", []),
                    "targets": [
                        t["Target"]["Id"] for t in health.get("TargetHealthDescriptions", [])
                    ],
                },
            )
        )
    return found


def classic_load_balancers(session, region):
    elb = session.client("elb", region_name=region)
    return [
        Resource(
            "elb",
            "classic-load-balancer",
            lb["LoadBalancerName"],
            region,
            lb["LoadBalancerName"],
            {
                "scheme": lb.get("Scheme"),
                "dns": lb.get("DNSName"),
                "vpc": lb.get("VPCId"),
                "instances": len(lb.get("Instances", [])),
                "targets": [i["InstanceId"] for i in lb.get("Instances", [])],
            },
        )
        for lb in _items(elb, "describe_load_balancers", "LoadBalancerDescriptions")
    ]


def autoscaling_groups(session, region):
    asg = session.client("autoscaling", region_name=region)
    return [
        Resource(
            "autoscaling",
            "group",
            g["AutoScalingGroupName"],
            region,
            g["AutoScalingGroupName"],
            {
                "min": g.get("MinSize"),
                "max": g.get("MaxSize"),
                "desired": g.get("DesiredCapacity"),
                "instances": len(g.get("Instances", [])),
            },
        )
        for g in _items(asg, "describe_auto_scaling_groups", "AutoScalingGroups")
    ]


# ---- Containers and functions ------------------------------------------------------------


def lambda_functions(session, region):
    lam = session.client("lambda", region_name=region)
    return [
        Resource(
            "lambda",
            "function",
            f["FunctionArn"],
            region,
            f.get("FunctionName", ""),
            {
                "runtime": f.get("Runtime") or f.get("PackageType"),
                "memory_mb": f.get("MemorySize"),
                "last_modified": f.get("LastModified"),
                "vpc": (f.get("VpcConfig") or {}).get("VpcId") or None,
            },
        )
        for f in _items(lam, "list_functions", "Functions")
    ]


def ecs_clusters_and_services(session, region):
    ecs = session.client("ecs", region_name=region)
    found = []
    arns = list(_items(ecs, "list_clusters", "clusterArns"))
    for batch in _chunks(arns, 100):
        for c in ecs.describe_clusters(clusters=batch).get("clusters", []):
            found.append(
                Resource(
                    "ecs",
                    "cluster",
                    c["clusterArn"],
                    region,
                    c.get("clusterName", ""),
                    {
                        "status": c.get("status"),
                        "services": c.get("activeServicesCount"),
                        "running_tasks": c.get("runningTasksCount"),
                    },
                )
            )
    for cluster in arns:
        service_arns = list(_items(ecs, "list_services", "serviceArns", cluster=cluster))
        for batch in _chunks(service_arns, 10):
            for s in ecs.describe_services(cluster=cluster, services=batch).get("services", []):
                found.append(
                    Resource(
                        "ecs",
                        "service",
                        s["serviceArn"],
                        region,
                        s.get("serviceName", ""),
                        {
                            "cluster": cluster.rsplit("/", 1)[-1],
                            "launch_type": s.get("launchType"),
                            "desired": s.get("desiredCount"),
                            "running": s.get("runningCount"),
                            "subnets": (s.get("networkConfiguration") or {})
                            .get("awsvpcConfiguration", {})
                            .get("subnets", []),
                            "target_groups": [
                                lb["targetGroupArn"]
                                for lb in s.get("loadBalancers", [])
                                if lb.get("targetGroupArn")
                            ],
                        },
                    )
                )
    return found


def eks_clusters(session, region):
    eks = session.client("eks", region_name=region)
    found = []
    for name in _items(eks, "list_clusters", "clusters"):
        c = eks.describe_cluster(name=name)["cluster"]
        found.append(
            Resource(
                "eks",
                "cluster",
                c.get("arn", name),
                region,
                name,
                {
                    "version": c.get("version"),
                    "status": c.get("status"),
                    "vpc": c.get("resourcesVpcConfig", {}).get("vpcId"),
                },
            )
        )
    return found


# ---- Data stores ---------------------------------------------------------------------------


def rds_instances(session, region):
    rds = session.client("rds", region_name=region)
    return [
        Resource(
            "rds",
            "db-instance",
            d["DBInstanceIdentifier"],
            region,
            d["DBInstanceIdentifier"],
            {
                "engine": f"{d.get('Engine')} {d.get('EngineVersion', '')}".strip(),
                "class": d.get("DBInstanceClass"),
                "multi_az": d.get("MultiAZ"),
                "storage_gb": d.get("AllocatedStorage"),
                "public": d.get("PubliclyAccessible"),
                "encrypted": d.get("StorageEncrypted"),
                "vpc": (d.get("DBSubnetGroup") or {}).get("VpcId"),
            },
        )
        for d in _items(rds, "describe_db_instances", "DBInstances")
    ]


def rds_clusters(session, region):
    rds = session.client("rds", region_name=region)
    return [
        Resource(
            "rds",
            "db-cluster",
            c["DBClusterIdentifier"],
            region,
            c["DBClusterIdentifier"],
            {
                "engine": f"{c.get('Engine')} {c.get('EngineVersion', '')}".strip(),
                "members": len(c.get("DBClusterMembers", [])),
                "encrypted": c.get("StorageEncrypted"),
            },
        )
        for c in _items(rds, "describe_db_clusters", "DBClusters")
    ]


def dynamodb_tables(session, region):
    ddb = session.client("dynamodb", region_name=region)
    found = []
    for name in _items(ddb, "list_tables", "TableNames"):
        t = ddb.describe_table(TableName=name)["Table"]
        found.append(
            Resource(
                "dynamodb",
                "table",
                t.get("TableArn", name),
                region,
                name,
                {
                    "items": t.get("ItemCount"),
                    "size_bytes": t.get("TableSizeBytes"),
                    "billing": t.get("BillingModeSummary", {}).get("BillingMode", "PROVISIONED"),
                },
            )
        )
    return found


def elasticache_clusters(session, region):
    ec = session.client("elasticache", region_name=region)
    return [
        Resource(
            "elasticache",
            "cache-cluster",
            c["CacheClusterId"],
            region,
            c["CacheClusterId"],
            {
                "engine": f"{c.get('Engine')} {c.get('EngineVersion', '')}".strip(),
                "node_type": c.get("CacheNodeType"),
                "nodes": c.get("NumCacheNodes"),
            },
        )
        for c in _items(ec, "describe_cache_clusters", "CacheClusters")
    ]


def msk_clusters(session, region):
    kafka = session.client("kafka", region_name=region)
    return [
        Resource(
            "msk",
            "cluster",
            c["ClusterArn"],
            region,
            c.get("ClusterName", ""),
            {"type": c.get("ClusterType"), "state": c.get("State")},
        )
        for c in _items(kafka, "list_clusters_v2", "ClusterInfoList")
    ]


# ---- Messaging, APIs and stacks ----------------------------------------------------------


def sqs_queues(session, region):
    sqs = session.client("sqs", region_name=region)
    return [
        Resource("sqs", "queue", url, region, url.rsplit("/", 1)[-1])
        for url in _items(sqs, "list_queues", "QueueUrls")
    ]


def sns_topics(session, region):
    sns = session.client("sns", region_name=region)
    return [
        Resource("sns", "topic", t["TopicArn"], region, t["TopicArn"].rsplit(":", 1)[-1])
        for t in _items(sns, "list_topics", "Topics")
    ]


def rest_apis(session, region):
    apigw = session.client("apigateway", region_name=region)
    return [
        Resource(
            "apigateway",
            "rest-api",
            a["id"],
            region,
            a.get("name", ""),
            {
                "endpoint": ",".join(a.get("endpointConfiguration", {}).get("types", [])),
                "dns": f"{a['id']}.execute-api.{region}.amazonaws.com",
            },
        )
        for a in _items(apigw, "get_rest_apis", "items")
    ]


def http_apis(session, region):
    apigw = session.client("apigatewayv2", region_name=region)
    return [
        Resource(
            "apigateway",
            "http-api",
            a["ApiId"],
            region,
            a.get("Name", ""),
            {"protocol": a.get("ProtocolType"), "endpoint": a.get("ApiEndpoint")},
        )
        for a in _items(apigw, "get_apis", "Items")
    ]


def cloudformation_stacks(session, region):
    cfn = session.client("cloudformation", region_name=region)
    return [
        Resource(
            "cloudformation",
            "stack",
            s.get("StackId", s["StackName"]),
            region,
            s["StackName"],
            {
                "status": s.get("StackStatus"),
                "created": str(s.get("CreationTime", "")),
                "updated": str(s.get("LastUpdatedTime", "")),
            },
        )
        for s in _items(cfn, "describe_stacks", "Stacks")
    ]


# ---- Global services -----------------------------------------------------------------------


def s3_buckets(session, _region):
    s3 = session.client("s3", region_name="us-east-1")
    found = []
    for b in _items(s3, "list_buckets", "Buckets"):
        location = s3.get_bucket_location(Bucket=b["Name"]).get("LocationConstraint")
        found.append(
            Resource(
                "s3",
                "bucket",
                b["Name"],
                location or "us-east-1",
                b["Name"],
                {"created": str(b.get("CreationDate", ""))},
            )
        )
    return found


def cloudfront_distributions(session, _region):
    cf = session.client("cloudfront", region_name="us-east-1")
    found = []
    for page in cf.get_paginator("list_distributions").paginate():
        for d in page.get("DistributionList", {}).get("Items", []):
            found.append(
                Resource(
                    "cloudfront",
                    "distribution",
                    d["Id"],
                    GLOBAL,
                    d.get("DomainName", ""),
                    {
                        "aliases": ",".join(d.get("Aliases", {}).get("Items", [])),
                        "origins": ",".join(
                            o.get("DomainName", "") for o in d.get("Origins", {}).get("Items", [])
                        ),
                        "enabled": d.get("Enabled"),
                    },
                )
            )
    return found


MAX_POINTERS_PER_ZONE = 500


def _pointers(r53, zone_id: str) -> list[list[str]]:
    """[record name, target DNS name] for alias and CNAME records (no other record values)."""
    pointers = []
    for record in _items(
        r53, "list_resource_record_sets", "ResourceRecordSets", HostedZoneId=zone_id
    ):
        name = record.get("Name", "").rstrip(".")
        alias = (record.get("AliasTarget") or {}).get("DNSName")
        if alias:
            pointers.append([name, alias])
        elif record.get("Type") == "CNAME":
            pointers += [[name, r["Value"]] for r in record.get("ResourceRecords", [])]
        if len(pointers) >= MAX_POINTERS_PER_ZONE:
            break
    return pointers


def route53_zones(session, _region):
    r53 = session.client("route53", region_name="us-east-1")
    found = []
    for z in _items(r53, "list_hosted_zones", "HostedZones"):
        zone_id = z["Id"].rsplit("/", 1)[-1]
        found.append(
            Resource(
                "route53",
                "hosted-zone",
                zone_id,
                GLOBAL,
                z.get("Name", "").rstrip("."),
                {
                    "private": z.get("Config", {}).get("PrivateZone", False),
                    "records": z.get("ResourceRecordSetCount"),
                    "pointers": _pointers(r53, zone_id),
                },
            )
        )
    return found


REGIONAL = [
    Collector("ec2", "instance", ec2_instances),
    Collector("ec2", "volume", ec2_volumes),
    Collector("ec2", "elastic-ip", ec2_addresses),
    Collector("vpc", "vpc", vpcs),
    Collector("vpc", "subnet", subnets),
    Collector("vpc", "security-group", security_groups),
    Collector("vpc", "nat-gateway", nat_gateways),
    Collector("elb", "load-balancer", load_balancers),
    Collector("elb", "target-group", target_groups),
    Collector("elb", "classic-load-balancer", classic_load_balancers),
    Collector("autoscaling", "group", autoscaling_groups),
    Collector("lambda", "function", lambda_functions),
    Collector("ecs", "cluster", ecs_clusters_and_services),
    Collector("eks", "cluster", eks_clusters),
    Collector("rds", "db-instance", rds_instances),
    Collector("rds", "db-cluster", rds_clusters),
    Collector("dynamodb", "table", dynamodb_tables),
    Collector("elasticache", "cache-cluster", elasticache_clusters),
    Collector("msk", "cluster", msk_clusters),
    Collector("sqs", "queue", sqs_queues),
    Collector("sns", "topic", sns_topics),
    Collector("apigateway", "rest-api", rest_apis),
    Collector("apigateway", "http-api", http_apis),
    Collector("cloudformation", "stack", cloudformation_stacks),
]

GLOBAL_COLLECTORS = [
    Collector("s3", "bucket", s3_buckets, is_global=True),
    Collector("cloudfront", "distribution", cloudfront_distributions, is_global=True),
    Collector("route53", "hosted-zone", route53_zones, is_global=True),
]
