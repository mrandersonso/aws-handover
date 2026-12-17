import boto3
import pytest
from botocore.stub import Stubber

from aws_handover.check import WRITE_PROBES, render, run_check

ACCOUNT = "123456789012"


class FakeSession:
    """Hands out pre-stubbed clients, so no request leaves the test."""

    def __init__(self):
        self.clients = {}
        self.stubbers = {}
        for name in ("sts", "iam"):
            client = boto3.client(name, region_name="us-east-1")
            self.clients[name] = client
            self.stubbers[name] = Stubber(client)

    def client(self, name):
        return self.clients[name]

    def __enter__(self):
        for stub in self.stubbers.values():
            stub.activate()
        return self

    def __exit__(self, *exc):
        for stub in self.stubbers.values():
            stub.assert_no_pending_responses()
            stub.deactivate()


def caller(session, arn):
    session.stubbers["sts"].add_response(
        "get_caller_identity", {"Account": ACCOUNT, "Arn": arn, "UserId": "AIDEXAMPLE"}
    )


def simulation(session, source, allowed=()):
    results = [
        {
            "EvalActionName": action,
            "EvalDecision": "allowed" if action in allowed else "implicitDeny",
        }
        for action in WRITE_PROBES
    ]
    session.stubbers["iam"].add_response(
        "simulate_principal_policy",
        {"EvaluationResults": results},
        {"PolicySourceArn": source, "ActionNames": list(WRITE_PROBES)},
    )


def test_root_is_flagged_without_asking_iam():
    with FakeSession() as session:
        caller(session, f"arn:aws:iam::{ACCOUNT}:root")
        result = run_check(session)
    assert result.is_root and result.can_write is True
    assert "root user" in render(result)


def test_user_that_can_write():
    user = f"arn:aws:iam::{ACCOUNT}:user/former-admin"
    with FakeSession() as session:
        caller(session, user)
        simulation(session, user, allowed={"ec2:TerminateInstances", "s3:DeleteBucket"})
        result = run_check(session)
    assert result.can_write is True
    assert result.write_actions == ["ec2:TerminateInstances", "s3:DeleteBucket"]
    assert "Writes    YES" in render(result)


def test_assumed_role_uses_the_full_role_arn_with_its_path():
    role_arn = (
        f"arn:aws:iam::{ACCOUNT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_ReadOnly_abc"
    )
    with FakeSession() as session:
        caller(session, f"arn:aws:sts::{ACCOUNT}:assumed-role/AWSReservedSSO_ReadOnly_abc/me")
        session.stubbers["iam"].add_response(
            "get_role",
            {
                "Role": {
                    "Path": "/aws-reserved/sso.amazonaws.com/",
                    "RoleName": "AWSReservedSSO_ReadOnly_abc",
                    "RoleId": "AROAEXAMPLEEXAMPLE01",
                    "Arn": role_arn,
                    "CreateDate": "2026-01-01T00:00:00Z",
                }
            },
            {"RoleName": "AWSReservedSSO_ReadOnly_abc"},
        )
        simulation(session, role_arn)
        result = run_check(session)
    assert result.can_write is False
    assert "read-only" in render(result)


def test_unknown_when_iam_refuses_to_answer():
    user = f"arn:aws:iam::{ACCOUNT}:user/limited"
    with FakeSession() as session:
        caller(session, user)
        session.stubbers["iam"].add_client_error(
            "simulate_principal_policy", service_error_code="AccessDenied", http_status_code=403
        )
        result = run_check(session)
    assert result.can_write is None
    assert "AccessDenied" in result.note
    assert "could not tell" in render(result)


@pytest.mark.parametrize("arn", [f"arn:aws:sts::{ACCOUNT}:federated-user/someone"])
def test_identities_the_simulator_cannot_check(arn):
    with FakeSession() as session:
        caller(session, arn)
        result = run_check(session)
    assert result.can_write is None
