"""The first-week runbook: the order to secure, document and hand over an inherited account.

Built only from what the scan found. Each step groups the findings it acts on, so the list stays
short however large the account is. aws-handover never does these steps itself.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .collectors import GLOBAL
from .risks import Finding
from .scan import ScanResult

MAX_ITEMS = 8  # per step; the rest are counted


@dataclass
class Step:
    text: str
    items: list[str] = field(default_factory=list)


@dataclass
class Phase:
    title: str
    why: str
    steps: list[Step] = field(default_factory=list)


PHASES = [
    ("Day 1: lock the doors", "Someone who left could still get in, or the public already can."),
    (
        "Days 2 and 3: make sure you will hear about problems",
        "Logs, alarms and AWS notices must reach the new team, not people who left.",
    ),
    ("Week 1: protect the data", "Backups and the remaining loose credentials and rules."),
    (
        "Week 1: write it down and hand over",
        "So the next person never has to start from zero again.",
    ),
]

# (check, severities it applies to or None for any, phase index, what to do). First match wins.
RULES: list[tuple[str, set[str] | None, int, str]] = [
    ("root-mfa", None, 0, "Add MFA to the root user and change its password"),
    ("root-access-key", None, 0, "Find what uses the root access key, then delete it"),
    (
        "root-holder",
        None,
        0,
        "Confirm who holds the root password and MFA device; reset both if a former team "
        "member did",
    ),
    (
        "user-inactive",
        {"critical", "high"},
        0,
        "Disable the passwords and access keys of inactive users (likely former team members)",
    ),
    ("user-no-mfa", None, 0, "Require MFA, or remove the console password, for these users"),
    ("cert-expired", {"critical"}, 0, "Replace expired certificates that are still in use"),
    ("domain-expiry", {"critical"}, 0, "Renew domains about to lapse and turn on auto-renew"),
    ("sg-open", {"critical", "high"}, 0, "Close internet access to sensitive ports"),
    ("rds-public", None, 0, "Turn off public access to databases"),
    ("s3-public", None, 0, "Confirm each public bucket is meant to be public; block the rest"),
    (
        "cloudtrail-off",
        None,
        1,
        "Create a multi-region CloudTrail trail that writes to a bucket the new owner controls",
    ),
    ("cloudtrail-org", None, 1, "Confirm with the AWS Organization's owner that its trail logs"),
    ("alert-recipient", None, 1, "Point alarm notifications at the new team"),
    ("contact", None, 1, "Confirm or replace the AWS alternate contacts"),
    ("contact-missing", None, 1, "Set a security contact that the new team reads"),
    ("domain-contact", None, 1, "Change domain contact emails to the new owner"),
    ("domain-expiry", None, 1, "Turn on auto-renew for domains"),
    ("cert-expiring", None, 1, "Renew certificates that expire within 30 days"),
    ("rds-no-backup", None, 2, "Turn on automated backups for databases"),
    (
        "dynamodb-no-pitr",
        None,
        2,
        "Turn on point-in-time recovery for tables, or confirm AWS Backup covers them",
    ),
    (
        "s3-account-block-off",
        None,
        2,
        "Turn on S3 Block Public Access for the whole account; if a bucket must stay public, "
        "settle that first",
    ),
    ("sg-open", None, 2, "Narrow the other rules open to the internet"),
    ("unused-access-key", None, 2, "Deactivate unused access keys, then delete them"),
    ("old-access-key", None, 2, "Rotate old access keys, or move their users to IAM roles"),
    ("user-inactive", None, 2, "Delete leftover users that have no live credentials"),
    ("cert-expired", None, 2, "Delete expired certificates that nothing uses"),
]

# Findings whose resource says nothing new beyond the step itself.
NO_ITEMS = {
    "root-mfa",
    "root-access-key",
    "root-holder",
    "cloudtrail-off",
    "cloudtrail-org",
    "contact-missing",
    "s3-account-block-off",
}
# Findings whose title, not resource, names the thing to act on.
ITEM_FROM_TITLE = {"alert-recipient", "contact", "domain-contact"}


def _rule(finding: Finding) -> tuple[int, str]:
    for check, severities, phase, text in RULES:
        if check == finding.check and (severities is None or finding.severity in severities):
            return phase, text
    # A check this table does not know yet: place it by severity.
    phase = (
        0 if finding.severity in ("critical", "high") else 1 if finding.severity == "review" else 2
    )
    return phase, finding.title


def _item(finding: Finding) -> str:
    text = finding.title if finding.check in ITEM_FROM_TITLE else finding.resource
    for prefix in ("Alerts go to ", "Domain contacts: "):
        text = text.removeprefix(prefix)
    return text if finding.region == GLOBAL else f"{text} in {finding.region}"


def _limit(items: list[str]) -> list[str]:
    if len(items) <= MAX_ITEMS:
        return items
    return items[:MAX_ITEMS] + [f"and {len(items) - MAX_ITEMS} more (see Takeover risks)"]


def _names(result: ScanResult, service: str, rtype: str, keep=lambda r: True) -> list[str]:
    return [
        r.name or r.id
        for r in result.resources
        if (r.service, r.type) == (service, rtype) and keep(r)
    ]


def build(result: ScanResult) -> list[Phase]:
    phases = [Phase(title, why) for title, why in PHASES]
    steps: dict[tuple[int, str], Step] = {}
    for finding in result.findings:  # already worst first
        phase, text = _rule(finding)
        step = steps.get((phase, text))
        if step is None:
            step = steps[(phase, text)] = Step(text)
            phases[phase].steps.append(step)
        if finding.check not in NO_ITEMS:
            item = _item(finding)
            if item not in step.items:
                step.items.append(item)

    if any(g.type == "credential-report" for g in result.gaps):
        phases[0].steps.insert(
            0,
            Step(
                "The IAM credential report could not be read, so root and user risks are "
                "unknown: get read access to it (iam:GenerateCredentialReport and "
                "iam:GetCredentialReport) and re-run"
            ),
        )

    handover = phases[3].steps
    handover.append(
        Step(
            "Store the root email, password and MFA recovery codes in the company's password "
            "manager, owned by a role rather than a person"
        )
    )
    ways_in = (
        [
            f"DNS zone {n}"
            for n in _names(
                result, "route53", "hosted-zone", lambda r: not r.details.get("private")
            )
        ]
        + [
            f"CloudFront {(r.details.get('aliases') or '').split(',')[0] or r.name}"
            for r in result.resources
            if (r.service, r.type) == ("cloudfront", "distribution")
        ]
        + [
            f"load balancer {n}"
            for n in _names(
                result, "elb", "load-balancer", lambda r: r.details.get("scheme") != "internal"
            )
        ]
        + [
            f"load balancer {n}"
            for n in _names(
                result,
                "elb",
                "classic-load-balancer",
                lambda r: r.details.get("scheme") != "internal",
            )
        ]
        + [f"API {n}" for n in _names(result, "apigateway", "rest-api")]
        + [f"API {n}" for n in _names(result, "apigateway", "http-api")]
    )
    if ways_in:
        handover.append(Step("Name an owner for each way in from the internet", ways_in))
    stacks = _names(result, "cloudformation", "stack")
    if stacks:
        handover.append(
            Step(
                "Find out how each CloudFormation stack is deployed (pipeline, console, CDK) and "
                "who owns it",
                stacks,
            )
        )
    cost = result.cost
    if cost and not cost.error and len(cost.months) >= 2:
        last_full = cost.months[-2]
        amount = cost.month_totals().get(last_full, 0.0)
        handover.append(
            Step(
                f"Record the cost baseline ({amount:,.2f} {cost.unit} in {last_full}) and set an "
                "AWS Budgets alert a little above it"
            )
        )
    else:
        handover.append(
            Step("Record a cost baseline from the Billing console and set an AWS Budgets alert")
        )
    if result.gaps:
        kinds = sorted({g.type for g in result.gaps})
        handover.append(
            Step(
                "Get read access for what this scan could not see, then re-run (see Gaps)",
                kinds,
            )
        )
    handover.append(
        Step("Keep this report, the diagram and this runbook with the account's documentation")
    )
    handover.append(Step("Re-run aws-handover in 30 days and compare with this report"))

    for phase in phases:
        for step in phase.steps:
            step.items = _limit(step.items)
    return phases


def to_markdown(phases: list[Phase], heading: str = "###") -> list[str]:
    lines: list[str] = []
    for phase in phases:
        lines += [f"{heading} {phase.title}", "", f"_{phase.why}_", ""]
        if not phase.steps:
            lines += ["Nothing to do here from what the scan could see.", ""]
            continue
        for step in phase.steps:
            text = step.text
            if step.items:
                text += ": " + "; ".join(step.items)
            lines.append(f"- [ ] {text}.")
        lines.append("")
    return lines
