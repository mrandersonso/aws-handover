import json
from datetime import datetime, timedelta, timezone

import boto3
from botocore.stub import Stubber
from moto import mock_aws

from aws_handover import risks
from aws_handover.readonly import guarded_session
from aws_handover.report import render_markdown
from aws_handover.risks import findings_from_credential_report
from aws_handover.scan import ScanResult, scan

NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)
REGION = "us-east-1"


def ago(days):
    return (NOW - timedelta(days=days)).isoformat()


def by_check(findings, check):
    return [f for f in findings if f.check == check]


def guarded():
    return guarded_session(region=REGION)


class Stubbed:
    """A session that hands out guarded, stubbed clients by service name."""

    region_name = REGION

    def __init__(self, *names):
        session = guarded()
        self.clients = {n: session.client(n, region_name=REGION) for n in names}
        self.stubbers = {n: Stubber(c) for n, c in self.clients.items()}

    def client(self, name, **_kwargs):
        return self.clients[name]

    def __enter__(self):
        for s in self.stubbers.values():
            s.activate()
        return self

    def __exit__(self, *exc):
        for s in self.stubbers.values():
            s.assert_no_pending_responses()
            s.deactivate()


# ---- Credential report ---------------------------------------------------------------------


def root_row(**overrides):
    row = {
        "user": "<root_account>",
        "password_last_used": ago(400),
        "mfa_active": "true",
        "access_key_1_active": "false",
        "access_key_2_active": "false",
        "access_key_1_last_used_date": "N/A",
    }
    row.update(overrides)
    return row


def user_row(name, **overrides):
    row = {
        "user": name,
        "user_creation_time": ago(1000),
        "password_enabled": "false",
        "password_last_used": "N/A",
        "mfa_active": "false",
        "access_key_1_active": "false",
        "access_key_1_last_rotated": "N/A",
        "access_key_1_last_used_date": "N/A",
        "access_key_2_active": "false",
        "access_key_2_last_rotated": "N/A",
        "access_key_2_last_used_date": "N/A",
    }
    row.update(overrides)
    return row


def test_root_without_mfa_and_with_a_key_is_critical():
    found = findings_from_credential_report(
        [
            root_row(
                mfa_active="false",
                access_key_1_active="true",
                access_key_1_last_used_date=ago(3),
            )
        ],
        NOW,
    )
    assert [f.check for f in found if f.severity == "critical"] == [
        "root-mfa",
        "root-access-key",
    ]
    assert "Last used: 2026-12-14" in by_check(found, "root-access-key")[0].detail
    assert by_check(found, "root-holder")[0].severity == "review"


def test_a_safe_root_still_asks_who_holds_it():
    found = findings_from_credential_report([root_row()], NOW)
    assert [(f.severity, f.check) for f in found] == [("review", "root-holder")]


def test_a_departed_user_with_live_keys_is_high():
    row = user_row(
        "former-dev",
        password_enabled="true",
        password_last_used=ago(200),
        mfa_active="true",
        access_key_1_active="true",
        access_key_1_last_rotated=ago(900),
        access_key_1_last_used_date=ago(150),
    )
    [finding] = findings_from_credential_report([row], NOW)
    assert (finding.severity, finding.check) == ("high", "user-inactive")
    assert "150 days" in finding.detail
    assert "a console password and 1 active access key(s)" in finding.detail


def test_an_inactive_user_with_nothing_live_is_low():
    [finding] = findings_from_credential_report([user_row("old-bot")], NOW)
    assert (finding.severity, finding.check) == ("low", "user-inactive")


def test_console_without_mfa_is_high():
    row = user_row("active-admin", password_enabled="true", password_last_used=ago(2))
    [finding] = findings_from_credential_report([row], NOW)
    assert (finding.severity, finding.check) == ("high", "user-no-mfa")


def test_access_keys_unused_never_used_and_old():
    row = user_row(
        "ci",
        access_key_1_active="true",
        access_key_1_last_rotated=ago(500),
        access_key_1_last_used_date=ago(1),  # in use, but old
        access_key_2_active="true",
        access_key_2_last_rotated=ago(120),  # never used
    )
    found = findings_from_credential_report([row], NOW)
    assert [(f.severity, f.check, f.resource) for f in found] == [
        ("low", "old-access-key", "IAM user ci, key 1"),
        ("medium", "unused-access-key", "IAM user ci, key 2"),
    ]


@mock_aws
def test_credential_report_runs_through_the_guard():
    # moto's report has no root row (real AWS always has one), so check a user instead.
    boto3.client("iam").create_user(UserName="someone")
    later = datetime.now(timezone.utc) + timedelta(days=200)
    found = risks.credential_report(guarded(), "global", later, sleep=lambda _s: None)
    assert [(f.check, f.resource) for f in found] == [("user-inactive", "IAM user someone")]


# ---- CloudTrail ------------------------------------------------------------------------------


@mock_aws
def test_no_trail_is_high():
    [finding] = risks.cloudtrail(guarded(), "global", NOW)
    assert (finding.severity, finding.title) == ("high", "No CloudTrail trail is logging")


@mock_aws
def test_a_logging_multi_region_trail_is_fine():
    boto3.client("s3", region_name=REGION).create_bucket(Bucket="trail-logs")
    ct = boto3.client("cloudtrail", region_name=REGION)
    ct.create_trail(Name="main", S3BucketName="trail-logs", IsMultiRegionTrail=True)
    ct.start_logging(Name="main")
    assert risks.cloudtrail(guarded(), "global", NOW) == []


@mock_aws
def test_a_single_region_trail_is_not_enough():
    boto3.client("s3", region_name=REGION).create_bucket(Bucket="trail-logs")
    ct = boto3.client("cloudtrail", region_name=REGION)
    ct.create_trail(Name="local", S3BucketName="trail-logs")
    ct.start_logging(Name="local")
    [finding] = risks.cloudtrail(guarded(), "global", NOW)
    assert finding.title == "Only some regions are logged"


# ---- Who receives mail -------------------------------------------------------------------------


def test_contacts_are_listed_and_a_missing_security_contact_is_flagged():
    with Stubbed("account") as session:
        stub = session.stubbers["account"]
        stub.add_response(
            "get_alternate_contact",
            {
                "AlternateContact": {
                    "AlternateContactType": "BILLING",
                    "Name": "Pat",
                    "EmailAddress": "pat@example.com",
                    "Title": "Finance",
                    "PhoneNumber": "+10000000000",
                }
            },
            {"AlternateContactType": "BILLING"},
        )
        stub.add_client_error("get_alternate_contact", "ResourceNotFoundException")
        stub.add_client_error("get_alternate_contact", "ResourceNotFoundException")
        found = risks.alternate_contacts(session, "global", NOW)
    assert [(f.severity, f.check) for f in found] == [
        ("review", "contact"),
        ("low", "contact-missing"),
    ]
    assert "pat@example.com" in found[0].title


@mock_aws
def test_email_alert_recipients_are_listed_for_review():
    sns = boto3.client("sns", region_name=REGION)
    topic = sns.create_topic(Name="prod-alarms")["TopicArn"]
    sns.subscribe(TopicArn=topic, Protocol="email", Endpoint="old-oncall@example.com")
    sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint="arn:aws:sqs:us-east-1:1:q")
    [finding] = risks.sns_email_subscriptions(guarded(), REGION, NOW)
    assert finding.severity == "review"
    assert finding.title == "Alerts go to old-oncall@example.com"
    assert "prod-alarms" in finding.detail


# ---- Certificates and domains -------------------------------------------------------------------


def cert(name, days_left, cert_type="AMAZON_ISSUED", in_use=True, eligible="ELIGIBLE"):
    return {
        "CertificateArn": f"arn:aws:acm:us-east-1:123456789012:certificate/{name}",
        "DomainName": f"{name}.example.com",
        "NotAfter": NOW + timedelta(days=days_left),
        "InUse": in_use,
        "Type": cert_type,
        "RenewalEligibility": eligible,
        "Status": "ISSUED" if days_left >= 0 else "EXPIRED",
    }


def test_certificates_by_expiry_and_renewal():
    with Stubbed("acm") as session:
        session.stubbers["acm"].add_response(
            "list_certificates",
            {
                "CertificateSummaryList": [
                    cert("gone", -3),
                    cert("old-unused", -40, in_use=False),
                    cert("imported", 10, cert_type="IMPORTED", eligible="INELIGIBLE"),
                    cert("auto", 20),
                    cert("fine", 200),
                ]
            },
        )
        found = risks.acm_certificates(session, REGION, NOW)
    summary = [(f.severity, f.resource.split()[-1].split(".")[0]) for f in found]
    assert summary == [
        ("critical", "gone"),
        ("low", "old-unused"),
        ("high", "imported"),
        ("medium", "auto"),
    ]


def test_domains_by_expiry_and_auto_renew_and_their_contacts():
    with Stubbed("route53domains") as session:
        stub = session.stubbers["route53domains"]
        stub.add_response(
            "list_domains",
            {
                "Domains": [
                    {
                        "DomainName": "urgent.com",
                        "AutoRenew": False,
                        "Expiry": NOW + timedelta(days=12),
                    },
                    {
                        "DomainName": "soon.com",
                        "AutoRenew": False,
                        "Expiry": NOW + timedelta(days=70),
                    },
                    {
                        "DomainName": "later.com",
                        "AutoRenew": False,
                        "Expiry": NOW + timedelta(days=300),
                    },
                    {
                        "DomainName": "fine.com",
                        "AutoRenew": True,
                        "Expiry": NOW + timedelta(days=5),
                    },
                ]
            },
        )
        for name in ("urgent.com", "soon.com", "later.com", "fine.com"):
            contact = {"Email": f"owner@{name}"}
            stub.add_response(
                "get_domain_detail",
                {
                    "DomainName": name,
                    "RegistrantContact": contact,
                    "AdminContact": contact,
                    "TechContact": contact,
                },
                {"DomainName": name},
            )
        found = risks.domains(session, "global", NOW)
    risky = [(f.severity, f.resource) for f in found if f.severity != "review"]
    assert risky == [
        ("critical", "domain urgent.com"),
        ("high", "domain soon.com"),
        ("medium", "domain later.com"),
    ]
    assert len([f for f in found if f.check == "domain-contact"]) == 4


# ---- Backups and exposure ----------------------------------------------------------------------


@mock_aws
def test_public_database_without_backups():
    boto3.client("rds", region_name=REGION).create_db_instance(
        DBInstanceIdentifier="legacy",
        DBInstanceClass="db.t3.micro",
        Engine="mysql",
        AllocatedStorage=20,
        MasterUsername="admin_user",
        MasterUserPassword="not-a-real-password-1",
        PubliclyAccessible=True,
        BackupRetentionPeriod=0,
    )
    found = risks.rds_instances(guarded(), REGION, NOW)
    assert sorted(f.check for f in found) == ["rds-no-backup", "rds-public"]
    assert all(f.severity == "high" for f in found)


@mock_aws
def test_dynamodb_without_point_in_time_recovery():
    ddb = boto3.client("dynamodb", region_name=REGION)
    for name in ("no-pitr", "with-pitr"):
        ddb.create_table(
            TableName=name,
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
    ddb.update_continuous_backups(
        TableName="with-pitr",
        PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
    )
    [finding] = risks.dynamodb_pitr(guarded(), REGION, NOW)
    assert finding.resource == "DynamoDB no-pitr"


def open_group(ec2, name, protocol, low=None, high=None):
    group = ec2.create_security_group(GroupName=name, Description=name)["GroupId"]
    perm = {"IpProtocol": protocol, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    if low is not None:
        perm.update(FromPort=low, ToPort=high if high is not None else low)
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[perm])
    return group


@mock_aws
def test_security_groups_open_to_the_internet():
    ec2 = boto3.client("ec2", region_name=REGION)
    ssh = open_group(ec2, "ssh", "tcp", 22)
    app = open_group(ec2, "app", "tcp", 8080)
    everything = open_group(ec2, "everything", "-1")
    web = open_group(ec2, "web", "tcp", 443)
    open_group(ec2, "unused-ssh", "tcp", 22)
    open_group(ec2, "unused-app", "tcp", 9000)
    image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ec2.run_instances(
        ImageId=image, MinCount=1, MaxCount=1, SecurityGroupIds=[ssh, app, everything, web]
    )

    found = risks.security_groups(guarded(), REGION, NOW)
    summary = sorted((f.severity, f.resource.split("(")[1].rstrip(")")) for f in found)
    assert summary == [
        ("high", "everything"),
        ("high", "ssh"),
        ("low", "unused-ssh"),
        ("medium", "app"),
    ]
    assert by_check(found, "sg-open")[0].fix


@mock_aws
def test_public_bucket_and_account_block():
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="private-bucket")
    s3.create_bucket(Bucket="open-bucket")
    s3.put_bucket_policy(
        Bucket="open-bucket",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::open-bucket/*",
                    }
                ],
            }
        ),
    )
    found = risks.s3_public(guarded(), "global", NOW)
    assert [(f.severity, f.check, f.resource) for f in found] == [
        ("medium", "s3-account-block-off", "S3 account settings"),
        ("high", "s3-public", "S3 bucket open-bucket"),
    ]

    boto3.client("s3control", region_name=REGION).put_public_access_block(
        AccountId="123456789012",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    assert risks.s3_public(guarded(), "global", NOW) == []


# ---- In the scan and the report --------------------------------------------------------------


@mock_aws
def test_scan_puts_risks_worst_first_in_the_report():
    ec2 = boto3.client("ec2", region_name=REGION)
    group = open_group(ec2, "ssh", "tcp", 22)
    image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, SecurityGroupIds=[group])

    result = scan(lambda: guarded(), regions=[REGION], include_cost=False, now=NOW)
    severities = [f.severity for f in result.findings]
    order = list(risks.SEVERITIES)
    assert severities == sorted(severities, key=order.index)
    assert result.gaps == []

    text = render_markdown(result)
    assert (
        text.index("## Takeover risks") < text.index("## To confirm") < text.index("## At a glance")
    )
    assert "Open to the internet: SSH (22)" in text
    assert "No CloudTrail trail is logging" in text
    assert "- **Takeover risks:** " in text


def test_report_says_when_checks_could_not_run():
    from aws_handover.scan import Gap

    result = ScanResult("1", "arn", "now", "0", [REGION])
    result.gaps.append(Gap("risk check", "cloudtrail", "global", "AccessDenied: no"))
    text = render_markdown(result)
    assert "None found by the checks that ran." in text
    assert "Some checks could not run (cloudtrail)" in text
