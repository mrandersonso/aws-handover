import pytest
from moto import mock_aws

from aws_handover.readonly import ReadOnlyViolation, guarded_session, is_allowed


@pytest.mark.parametrize(
    ("service", "operation"),
    [
        ("ec2", "DescribeInstances"),
        ("s3", "ListBuckets"),
        ("s3", "GetBucketPolicy"),
        ("iam", "GetCredentialReport"),
        ("iam", "GenerateCredentialReport"),
        ("iam", "SimulatePrincipalPolicy"),
        ("cloudtrail", "LookupEvents"),
    ],
)
def test_reads_are_allowed(service, operation):
    assert is_allowed(service, operation)


@pytest.mark.parametrize(
    ("service", "operation"),
    [
        ("ec2", "TerminateInstances"),
        ("ec2", "RunInstances"),
        ("s3", "PutObject"),
        ("s3", "DeleteBucket"),
        ("iam", "CreateAccessKey"),
        ("rds", "ModifyDBInstance"),
        ("lambda", "Invoke"),
        ("cloudformation", "CreateStack"),
        ("dynamodb", "Scan"),
    ],
)
def test_writes_are_refused(service, operation):
    assert not is_allowed(service, operation)


@pytest.mark.parametrize(
    ("service", "operation"),
    [
        ("s3", "GetObject"),
        ("secretsmanager", "GetSecretValue"),
        ("ssm", "GetParameter"),
        ("ssm", "GetParametersByPath"),
        ("logs", "GetLogEvents"),
        ("lambda", "GetFunction"),
        ("sts", "GetSessionToken"),
    ],
)
def test_data_reads_are_refused_even_with_a_read_name(service, operation):
    assert not is_allowed(service, operation)


@mock_aws
def test_guarded_session_refuses_a_write_before_it_is_sent():
    ec2 = guarded_session(region="us-east-1").client("ec2")
    with pytest.raises(ReadOnlyViolation, match="ec2:TerminateInstances"):
        ec2.terminate_instances(InstanceIds=["i-0123456789abcdef0"])


@mock_aws
def test_guarded_session_refuses_reading_object_data():
    s3 = guarded_session(region="us-east-1").client("s3")
    with pytest.raises(ReadOnlyViolation, match="s3:GetObject"):
        s3.get_object(Bucket="any-bucket", Key="any-key")


@mock_aws
def test_guarded_session_allows_reads():
    session = guarded_session(region="us-east-1")
    assert session.client("ec2").describe_instances()["Reservations"] == []
    assert session.client("s3").list_buckets()["Buckets"] == []
