"""Takeover risks: what a new owner should fix or confirm in the first week.

Each check reads configuration through the guarded session and returns findings. It never fixes
anything: the "fix" text is advice for a person. Severity, worst first:

- critical: someone outside the team could take or break the account or service now.
- high: likely exposure or a likely outage soon.
- medium: a weak spot to fix this month.
- low: tidy-up.
- review: not a fault, but the new owner must confirm it (who receives mail, who holds what).
"""

from __future__ import annotations

import csv
import io
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from botocore.exceptions import ClientError

from .collectors import GLOBAL, _items

SEVERITIES = ("critical", "high", "medium", "low", "review")
IDLE_DAYS = 90
OLD_KEY_DAYS = 365
CERT_WARN_DAYS = 30
DOMAIN_WARN_DAYS = 90
DOMAIN_URGENT_DAYS = 30

WORLD_V4 = "0.0.0.0/0"
WORLD_V6 = "::/0"
WEB_PORTS = {80, 443}
SENSITIVE_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    1433: "SQL Server",
    1521: "Oracle",
    2375: "Docker API",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5601: "Kibana",
    5900: "VNC",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}
PUBLIC_GRANTEES = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}
KEY_TYPES = [
    "RSA_1024",
    "RSA_2048",
    "RSA_3072",
    "RSA_4096",
    "EC_prime256v1",
    "EC_secp384r1",
    "EC_secp521r1",
]


@dataclass
class Finding:
    severity: str
    check: str
    title: str
    resource: str
    region: str
    detail: str = ""
    fix: str = ""
    # The inventory item this is about, as "service:name", so the diagram can mark it.
    ref: str = ""


@dataclass
class RiskCheck:
    id: str
    fn: Callable[[Any, str, datetime], list[Finding]]
    is_global: bool = False


def _home(session) -> str:
    return session.region_name or "us-east-1"


def _code(err: ClientError) -> str:
    return err.response.get("Error", {}).get("Code", "")


def _date(value: str | None) -> datetime | None:
    """A credential-report date, or None for N/A, no_information and not_supported."""
    if not value or not value[0].isdigit():
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _days(now: datetime, then: datetime) -> int:
    return (now - then).days


def _day(when: datetime | None) -> str:
    return when.date().isoformat() if when else "never"


# ---- IAM: root and users, from the credential report ---------------------------------------


def credential_report(session, _region, now, sleep=time.sleep) -> list[Finding]:
    iam = session.client("iam")
    for _ in range(30):  # IAM builds the report in a few seconds
        if iam.generate_credential_report().get("State") == "COMPLETE":
            break
        sleep(1)
    content = iam.get_credential_report()["Content"]
    text = content.decode("utf-8") if isinstance(content, bytes) else content
    return findings_from_credential_report(list(csv.DictReader(io.StringIO(text))), now)


def findings_from_credential_report(rows: list[dict], now: datetime) -> list[Finding]:
    found = []
    for row in rows:
        if row.get("user") == "<root_account>":
            found += _root_findings(row, now)
        else:
            found += _user_findings(row, now)
    return found


def _root_findings(row: dict, now: datetime) -> list[Finding]:
    found = []
    if row.get("mfa_active") != "true":
        found.append(
            Finding(
                "critical",
                "root-mfa",
                "Root user has no MFA",
                "root user",
                GLOBAL,
                "Anyone with the root email and password has full control of the account.",
                "Add MFA to the root user, held by the account's owner, and change the root "
                "password.",
            )
        )
    for n in ("1", "2"):
        if row.get(f"access_key_{n}_active") == "true":
            used = _date(row.get(f"access_key_{n}_last_used_date"))
            found.append(
                Finding(
                    "critical",
                    "root-access-key",
                    "Root user has an active access key",
                    f"root access key {n}",
                    GLOBAL,
                    f"Last used: {_day(used)}. A root key cannot be limited by any policy.",
                    "Find what uses it (last used above), move that to an IAM role, then "
                    "delete the key.",
                )
            )
    last_login = _date(row.get("password_last_used"))
    found.append(
        Finding(
            "review",
            "root-holder",
            "Confirm who holds the root password and MFA device",
            "root user",
            GLOBAL,
            f"Root last signed in: {_day(last_login)}.",
            "If a former team member held them, reset the root password through the root email "
            "and replace the MFA device.",
        )
    )
    return found


def _user_findings(row: dict, now: datetime) -> list[Finding]:
    user = row.get("user", "")
    created = _date(row.get("user_creation_time"))
    password_on = row.get("password_enabled") == "true"
    keys = [n for n in ("1", "2") if row.get(f"access_key_{n}_active") == "true"]
    activity = [
        d
        for d in (
            _date(row.get("password_last_used")),
            _date(row.get("access_key_1_last_used_date")),
            _date(row.get("access_key_2_last_used_date")),
        )
        if d
    ]
    last = max(activity) if activity else None
    found = []

    if password_on and row.get("mfa_active") != "true":
        found.append(
            Finding(
                "high",
                "user-no-mfa",
                "Console login without MFA",
                f"IAM user {user}",
                GLOBAL,
                f"Last console sign-in: {_day(_date(row.get('password_last_used')))}.",
                "Require MFA for this user, or remove the console password if they left.",
            )
        )

    since = last or created
    idle = since is not None and _days(now, since) > IDLE_DAYS
    if idle:
        live = []
        if password_on:
            live.append("a console password")
        if keys:
            live.append(f"{len(keys)} active access key(s)")
        found.append(
            Finding(
                "high" if live else "low",
                "user-inactive",
                "Inactive user, possibly a former team member",
                f"IAM user {user}",
                GLOBAL,
                f"No sign-in or key use for {_days(now, since)} days (last: {_day(last)}). "
                + (f"Still has {' and '.join(live)}." if live else "No live credentials."),
                "Confirm who this is. If they left, disable the password and keys now, and "
                "delete the user once nothing breaks.",
            )
        )
        return found  # the key findings below would repeat this one

    for n in keys:
        used = _date(row.get(f"access_key_{n}_last_used_date"))
        rotated = _date(row.get(f"access_key_{n}_last_rotated"))
        if used is None and rotated and _days(now, rotated) > IDLE_DAYS:
            title, detail = "Access key never used", f"Created {_day(rotated)}, never used."
        elif used and _days(now, used) > IDLE_DAYS:
            title, detail = "Access key unused", f"Last used {_day(used)}."
        elif rotated and _days(now, rotated) > OLD_KEY_DAYS:
            found.append(
                Finding(
                    "low",
                    "old-access-key",
                    f"Access key is {_days(now, rotated)} days old",
                    f"IAM user {user}, key {n}",
                    GLOBAL,
                    f"Created {_day(rotated)}; last used {_day(used)}.",
                    "Rotate it; better, move whatever uses it to an IAM role.",
                )
            )
            continue
        else:
            continue
        found.append(
            Finding(
                "medium",
                "unused-access-key",
                title,
                f"IAM user {user}, key {n}",
                GLOBAL,
                detail,
                "Deactivate it; delete it if nothing complains within a week.",
            )
        )
    return found


# ---- Logging ---------------------------------------------------------------------------------


def cloudtrail(session, _region, _now) -> list[Finding]:
    home = _home(session)
    trails = session.client("cloudtrail", region_name=home).describe_trails(
        includeShadowTrails=True
    )["trailList"]
    logging_multi, logging_any, org_unknown = False, False, False
    for trail in trails:
        client = session.client("cloudtrail", region_name=trail.get("HomeRegion") or home)
        try:
            is_logging = client.get_trail_status(Name=trail["TrailARN"]).get("IsLogging", False)
        except ClientError:
            if trail.get("IsOrganizationTrail"):
                org_unknown = True
                continue
            raise
        logging_any = logging_any or is_logging
        logging_multi = logging_multi or (is_logging and trail.get("IsMultiRegionTrail", False))

    if logging_multi:
        return []
    if org_unknown:
        return [
            Finding(
                "review",
                "cloudtrail-org",
                "Logging comes from an organization trail managed elsewhere",
                "CloudTrail",
                GLOBAL,
                "Its status could not be read from this account.",
                "Confirm with whoever runs the AWS Organization that it is logging.",
            )
        ]
    names = ", ".join(t.get("Name", "") for t in trails) or "none"
    return [
        Finding(
            "high",
            "cloudtrail-off",
            "Only some regions are logged" if logging_any else "No CloudTrail trail is logging",
            "CloudTrail",
            GLOBAL,
            f"Trails: {names}. Without a logging multi-region trail, API activity older than "
            "90 days is lost and some regions are not recorded at all.",
            "Create one multi-region trail that writes to an S3 bucket the new owner controls.",
        )
    ]


# ---- Who receives mail --------------------------------------------------------------------------


def alternate_contacts(session, _region, _now) -> list[Finding]:
    account = session.client("account", region_name="us-east-1")
    found, missing = [], []
    for kind in ("BILLING", "OPERATIONS", "SECURITY"):
        try:
            c = account.get_alternate_contact(AlternateContactType=kind)["AlternateContact"]
        except ClientError as err:
            if _code(err) != "ResourceNotFoundException":
                raise
            missing.append(kind.lower())
            continue
        found.append(
            Finding(
                "review",
                "contact",
                f"{kind.title()} contact: {c.get('Name', '')} <{c.get('EmailAddress', '')}>",
                f"{kind.lower()} contact",
                GLOBAL,
                "AWS sends this kind of notice here as well as to the root email.",
                "Confirm this person still works with the account; replace them if they left.",
            )
        )
    if "security" in missing:
        found.append(
            Finding(
                "low",
                "contact-missing",
                "No security contact is set",
                "security contact",
                GLOBAL,
                "AWS security notices (abuse reports, exposed keys) go only to the root email.",
                "Set a security contact that the new team reads.",
            )
        )
    return found


def sns_email_subscriptions(session, region, _now) -> list[Finding]:
    sns = session.client("sns", region_name=region)
    topics_by_endpoint: dict[tuple[str, str], list[str]] = defaultdict(list)
    for sub in _items(sns, "list_subscriptions", "Subscriptions"):
        protocol = sub.get("Protocol", "")
        if protocol in ("email", "email-json", "sms"):
            topic = sub.get("TopicArn", "").rsplit(":", 1)[-1]
            if sub.get("SubscriptionArn") == "PendingConfirmation":
                topic += " (never confirmed)"
            topics_by_endpoint[(protocol, sub.get("Endpoint", ""))].append(topic)
    return [
        Finding(
            "review",
            "alert-recipient",
            f"Alerts go to {endpoint}",
            f"SNS {protocol} subscription",
            region,
            f"Topics: {', '.join(sorted(topics))}.",
            "If this is a former team member, alerts reach no one: point them at the new team.",
        )
        for (protocol, endpoint), topics in sorted(topics_by_endpoint.items())
    ]


# ---- Expiry: certificates and domains ---------------------------------------------------------


def acm_certificates(session, region, now) -> list[Finding]:
    acm = session.client("acm", region_name=region)
    found = []
    summaries = _items(
        acm, "list_certificates", "CertificateSummaryList", Includes={"keyTypes": KEY_TYPES}
    )
    for summary in summaries:
        cert = summary
        if "NotAfter" not in cert:
            cert = acm.describe_certificate(CertificateArn=summary["CertificateArn"])["Certificate"]
        not_after = cert.get("NotAfter")
        if not_after is None:
            continue  # never issued
        name = summary.get("DomainName", summary["CertificateArn"])
        in_use = bool(cert.get("InUse") or cert.get("InUseBy"))
        days = (not_after - now).days
        renews = cert.get("Type") == "AMAZON_ISSUED" and cert.get("RenewalEligibility") in (
            "ELIGIBLE",
            None,
        )
        if days < 0:
            found.append(
                Finding(
                    "critical" if in_use else "low",
                    "cert-expired",
                    "Certificate expired" + (" and is still in use" if in_use else ""),
                    f"ACM certificate {name}",
                    region,
                    f"Expired {not_after.date().isoformat()}.",
                    "Replace it now." if in_use else "Delete it to avoid confusion.",
                )
            )
        elif days <= CERT_WARN_DAYS and in_use:
            found.append(
                Finding(
                    "medium" if renews else "high",
                    "cert-expiring",
                    f"Certificate expires in {days} days"
                    + ("" if renews else " and will not renew on its own"),
                    f"ACM certificate {name}",
                    region,
                    f"Expires {not_after.date().isoformat()}; type {cert.get('Type', '?')}.",
                    "AWS renews its own certificates only while their DNS validation records "
                    "exist; check them."
                    if renews
                    else "Request or import a new certificate and swap it in before that date.",
                )
            )
    return found


def domains(session, _region, now) -> list[Finding]:
    r53d = session.client("route53domains", region_name="us-east-1")
    found = []
    for d in _items(r53d, "list_domains", "Domains"):
        name = d["DomainName"]
        expiry, auto = d.get("Expiry"), d.get("AutoRenew", False)
        days = (expiry - now).days if expiry else None
        if days is not None and (days < 0 or (days <= DOMAIN_URGENT_DAYS and not auto)):
            sev, title = "critical", f"Domain expires in {days} days and auto-renew is off"
            if days < 0:
                title = "Domain has expired"
        elif days is not None and days <= DOMAIN_WARN_DAYS and not auto:
            sev, title = "high", f"Domain expires in {days} days and auto-renew is off"
        elif not auto:
            sev, title = "medium", "Domain auto-renew is off"
        else:
            sev, title = "", ""
        if sev:
            found.append(
                Finding(
                    sev,
                    "domain-expiry",
                    title,
                    f"domain {name}",
                    GLOBAL,
                    f"Expires {expiry.date().isoformat() if expiry else 'unknown'}.",
                    "Turn on auto-renew and check the account's payment method.",
                    ref=f"route53:{name}",
                )
            )
        detail = r53d.get_domain_detail(DomainName=name)
        emails = sorted(
            {
                (detail.get(role) or {}).get("Email", "")
                for role in ("RegistrantContact", "AdminContact", "TechContact")
            }
            - {""}
        )
        if emails:
            found.append(
                Finding(
                    "review",
                    "domain-contact",
                    f"Domain contacts: {', '.join(emails)}",
                    f"domain {name}",
                    GLOBAL,
                    "Renewal and transfer notices go to these addresses.",
                    "Make sure they reach the new owner; a lapsed domain takes the service down.",
                )
            )
    return found


# ---- Backups -------------------------------------------------------------------------------------


def rds_instances(session, region, _now) -> list[Finding]:
    rds = session.client("rds", region_name=region)
    found = []
    for d in _items(rds, "describe_db_instances", "DBInstances"):
        name = d["DBInstanceIdentifier"]
        if d.get("PubliclyAccessible"):
            found.append(
                Finding(
                    "high",
                    "rds-public",
                    "Database accepts connections from the internet",
                    f"RDS {name}",
                    region,
                    f"Engine {d.get('Engine')}; endpoint "
                    f"{(d.get('Endpoint') or {}).get('Address', '?')}.",
                    "Turn off public access unless something outside AWS really needs it; then "
                    "limit its security group to known addresses.",
                    ref=f"rds:{name}",
                )
            )
        if not d.get("DBClusterIdentifier") and d.get("BackupRetentionPeriod", 1) == 0:
            found.append(
                Finding(
                    "high",
                    "rds-no-backup",
                    "Database has no automated backups",
                    f"RDS {name}",
                    region,
                    "Backup retention is 0 days, so there is no point-in-time restore.",
                    "Set a backup retention period (7 days or more).",
                    ref=f"rds:{name}",
                )
            )
    return found


def dynamodb_pitr(session, region, _now) -> list[Finding]:
    ddb = session.client("dynamodb", region_name=region)
    found = []
    for name in _items(ddb, "list_tables", "TableNames"):
        desc = ddb.describe_continuous_backups(TableName=name)["ContinuousBackupsDescription"]
        status = desc.get("PointInTimeRecoveryDescription", {}).get("PointInTimeRecoveryStatus")
        if status != "ENABLED":
            found.append(
                Finding(
                    "medium",
                    "dynamodb-no-pitr",
                    "Table has point-in-time recovery off",
                    f"DynamoDB {name}",
                    region,
                    "A bad write or delete cannot be rolled back unless AWS Backup covers it.",
                    "Turn on point-in-time recovery, or confirm an AWS Backup plan covers it.",
                    ref=f"dynamodb:{name}",
                )
            )
    return found


# ---- Open to the internet ---------------------------------------------------------------------


def _open_ports(permission: dict) -> str | None:
    """A description of what this rule opens to the whole internet, or None."""
    world = any(r.get("CidrIp") == WORLD_V4 for r in permission.get("IpRanges", [])) or any(
        r.get("CidrIpv6") == WORLD_V6 for r in permission.get("Ipv6Ranges", [])
    )
    if not world:
        return None
    protocol = permission.get("IpProtocol")
    if protocol == "-1":
        return "all ports"
    if protocol in ("icmp", "icmpv6", "1", "58"):
        return None
    low, high = permission.get("FromPort", 0), permission.get("ToPort", 65535)
    if low == high:
        return f"{protocol}/{low}"
    return f"{protocol}/{low}-{high}"


def security_groups(session, region, _now) -> list[Finding]:
    ec2 = session.client("ec2", region_name=region)
    in_use = {
        g["GroupId"]
        for eni in _items(ec2, "describe_network_interfaces", "NetworkInterfaces")
        for g in eni.get("Groups", [])
    }
    found = []
    for group in _items(ec2, "describe_security_groups", "SecurityGroups"):
        sensitive, other = [], []
        for perm in group.get("IpPermissions", []):
            opened = _open_ports(perm)
            if opened is None:
                continue
            if opened == "all ports":
                sensitive.append("all ports")
                continue
            low, high = perm.get("FromPort", 0), perm.get("ToPort", 65535)
            hits = [f"{n} ({p})" for p, n in SENSITIVE_PORTS.items() if low <= p <= high]
            if hits:
                sensitive.extend(hits)
            elif not set(range(low, high + 1)) <= WEB_PORTS:
                other.append(opened)
        if not sensitive and not other:
            continue
        used = group["GroupId"] in in_use
        if sensitive:
            sev = "high" if used else "low"
            title = "Open to the internet: " + ", ".join(sorted(set(sensitive)))
        else:
            if not used:
                continue
            sev, title = "medium", "Open to the internet: " + ", ".join(sorted(set(other)))
        found.append(
            Finding(
                sev,
                "sg-open",
                title,
                f"security group {group['GroupId']} ({group.get('GroupName', '')})",
                region,
                "Attached to running network interfaces."
                if used
                else "Not attached to anything right now.",
                "Limit these rules to known addresses, or reach the servers through SSM Session "
                "Manager or a VPN instead.",
                ref=f"sg:{group['GroupId']}",
            )
        )
    return found


def s3_public(session, _region, _now) -> list[Finding]:
    account_id = session.client("sts").get_caller_identity()["Account"]
    control = session.client("s3control", region_name=_home(session))
    try:
        block = control.get_public_access_block(AccountId=account_id)[
            "PublicAccessBlockConfiguration"
        ]
    except ClientError as err:
        if _code(err) != "NoSuchPublicAccessBlockConfiguration":
            raise
        block = {}
    if block and all(block.values()):
        return []  # nothing in the account can be made public
    found = [
        Finding(
            "medium",
            "s3-account-block-off",
            "S3 Block Public Access is not fully on for the account",
            "S3 account settings",
            GLOBAL,
            "Any bucket can be made public by a policy or ACL change.",
            "Turn it on for the whole account unless a bucket must stay public; any public "
            "bucket is listed as its own risk.",
        )
    ]
    s3 = session.client("s3", region_name="us-east-1")
    for bucket in _items(s3, "list_buckets", "Buckets"):
        name = bucket["Name"]
        region = s3.get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1"
        client = session.client("s3", region_name=region)
        try:
            own = client.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        except ClientError as err:
            if _code(err) != "NoSuchPublicAccessBlockConfiguration":
                raise
            own = {}
        if own and all(own.values()):
            continue
        how = []
        try:
            if client.get_bucket_policy_status(Bucket=name)["PolicyStatus"].get("IsPublic"):
                how.append("its bucket policy")
        except ClientError as err:
            if _code(err) != "NoSuchBucketPolicy":
                raise
        grants = client.get_bucket_acl(Bucket=name).get("Grants", [])
        if any(g.get("Grantee", {}).get("URI") in PUBLIC_GRANTEES for g in grants):
            how.append("its ACL")
        if how:
            found.append(
                Finding(
                    "high",
                    "s3-public",
                    "Bucket is public",
                    f"S3 bucket {name}",
                    region,
                    f"Made public by {' and '.join(how)}.",
                    "Confirm it is meant to be public (a website, downloads). If not, turn on "
                    "Block Public Access for it.",
                    ref=f"s3:{name}",
                )
            )
    return found


GLOBAL_CHECKS = [
    RiskCheck("credential-report", credential_report, is_global=True),
    RiskCheck("cloudtrail", cloudtrail, is_global=True),
    RiskCheck("alternate-contacts", alternate_contacts, is_global=True),
    RiskCheck("domains", domains, is_global=True),
    RiskCheck("s3-public", s3_public, is_global=True),
]

REGIONAL_CHECKS = [
    RiskCheck("security-groups", security_groups),
    RiskCheck("rds", rds_instances),
    RiskCheck("dynamodb-pitr", dynamodb_pitr),
    RiskCheck("acm", acm_certificates),
    RiskCheck("sns-recipients", sns_email_subscriptions),
]


def sort_findings(findings: list[Finding]) -> list[Finding]:
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted(findings, key=lambda f: (order[f.severity], f.check, f.region, f.resource))
