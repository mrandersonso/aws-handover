"""The read-only guard.

aws-handover must never change an account or read the data stored in it. IAM permissions are
one layer; this is the second. Every AWS call made through a guarded session is checked before
it is sent, and anything that is not a plain read of configuration is refused.
"""

from __future__ import annotations

import boto3

# Calls whose names start with these only read configuration and metadata.
READ_PREFIXES = ("Describe", "List", "Get", "Lookup")

# Read-only in effect, but their names do not start with a read prefix.
ALLOWED_CALLS = {
    # Asks IAM to build the credential report that the risk checks read. Changes nothing.
    ("iam", "GenerateCredentialReport"),
    # Asks IAM whether the current login could make changes. Changes nothing.
    ("iam", "SimulatePrincipalPolicy"),
}

# Reads that would return the data an account holds, not its configuration. Never allowed.
DATA_CALLS = {
    ("s3", "GetObject"),
    ("s3", "GetObjectAttributes"),
    ("s3", "GetObjectTorrent"),
    ("secretsmanager", "GetSecretValue"),
    ("secretsmanager", "BatchGetSecretValue"),
    ("ssm", "GetParameter"),
    ("ssm", "GetParameters"),
    ("ssm", "GetParametersByPath"),
    ("ssm", "GetParameterHistory"),
    ("dynamodb", "GetItem"),
    ("dynamodb", "BatchGetItem"),
    ("kinesis", "GetRecords"),
    ("logs", "GetLogEvents"),
    ("logs", "GetLogRecord"),
    ("logs", "GetQueryResults"),
    ("athena", "GetQueryResults"),
    ("lambda", "GetFunction"),
    ("ecr", "GetDownloadUrlForLayer"),
    ("ecr", "GetAuthorizationToken"),
    ("sts", "GetSessionToken"),
    ("sts", "GetFederationToken"),
}


class ReadOnlyViolation(RuntimeError):
    """Raised when code asks for a call that could change an account or read its data."""


def is_allowed(service: str, operation: str) -> bool:
    """Return True if the call only reads account configuration."""
    if (service, operation) in DATA_CALLS:
        return False
    if (service, operation) in ALLOWED_CALLS:
        return True
    return operation.startswith(READ_PREFIXES)


def _check(model, **_kwargs) -> None:
    service = model.service_model.service_name
    if not is_allowed(service, model.name):
        raise ReadOnlyViolation(
            f"Refused {service}:{model.name}. aws-handover only reads account configuration."
        )


def guarded_session(profile: str | None = None, region: str | None = None) -> boto3.Session:
    """A boto3 session where every client refuses anything but configuration reads."""
    session = boto3.Session(profile_name=profile, region_name=region)
    # Runs before each request is built, for every client this session creates.
    session.events.register("before-parameter-build", _check)
    return session
