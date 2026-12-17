"""`aws-handover check`: which account and identity are we using, and could it change things?"""

from __future__ import annotations

from dataclasses import dataclass, field

import boto3
from botocore.exceptions import ClientError

# A few representative changes. If the login may make any of these, it is not read-only.
WRITE_PROBES = (
    "ec2:TerminateInstances",
    "s3:DeleteBucket",
    "rds:DeleteDBInstance",
    "iam:CreateAccessKey",
)


@dataclass
class CheckResult:
    account: str
    arn: str
    is_root: bool = False
    # True: can write. False: cannot. None: could not tell.
    can_write: bool | None = None
    write_actions: list[str] = field(default_factory=list)
    note: str = ""


def _partition(arn: str) -> str:
    return arn.split(":")[1]


def principal_arn(session: boto3.Session, caller_arn: str) -> str | None:
    """The IAM user or role behind the caller, in the form IAM's policy simulator accepts."""
    resource = caller_arn.split(":", 5)[5]
    if resource.startswith("user/"):
        return caller_arn
    if resource.startswith("assumed-role/"):
        role_name = resource.split("/")[1]
        # get_role gives the full ARN, including any path (SSO roles have one).
        return session.client("iam").get_role(RoleName=role_name)["Role"]["Arn"]
    return None


def run_check(session: boto3.Session) -> CheckResult:
    identity = session.client("sts").get_caller_identity()
    result = CheckResult(account=identity["Account"], arn=identity["Arn"])

    if result.arn.endswith(":root"):
        result.is_root = True
        result.can_write = True
        result.note = "Signed in as the root user, which can do anything in the account."
        return result

    try:
        source = principal_arn(session, result.arn)
        if source is None:
            result.note = "This kind of identity cannot be checked with IAM's policy simulator."
            return result
        response = session.client("iam").simulate_principal_policy(
            PolicySourceArn=source, ActionNames=list(WRITE_PROBES)
        )
    except ClientError as err:
        code = err.response.get("Error", {}).get("Code", "error")
        result.note = f"Could not ask IAM what this login may do ({code})."
        return result

    allowed = [
        r["EvalActionName"] for r in response["EvaluationResults"] if r["EvalDecision"] == "allowed"
    ]
    result.can_write = bool(allowed)
    result.write_actions = allowed
    return result


def render(result: CheckResult) -> str:
    lines = [f"Account   {result.account}", f"Identity  {result.arn}"]
    if result.can_write is None:
        lines.append(f"Writes    could not tell. {result.note}")
    elif result.can_write:
        detail = result.note or "This login may make changes, for example: " + ", ".join(
            result.write_actions
        )
        lines.append(f"Writes    YES. {detail}")
        lines.append(
            "          aws-handover still only reads. For a login that cannot change anything,"
        )
        lines.append("          use the role in iam/readonly-role.yaml.")
    else:
        lines.append("Writes    no. This login looks read-only.")
    return "\n".join(lines)
