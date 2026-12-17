from aws_handover import runbook
from aws_handover.collectors import Resource
from aws_handover.cost import CostRow, CostSummary
from aws_handover.report import render_markdown, render_runbook, write_outputs
from aws_handover.risks import Finding, sort_findings
from aws_handover.scan import Gap, ScanResult

REGION = "us-east-1"


def result_with(*findings, resources=(), gaps=(), cost=None):
    result = ScanResult("123456789012", "arn", "2026-12-17 09:00 UTC", "0.4.0", [REGION])
    result.findings = sort_findings(list(findings))
    result.resources = list(resources)
    result.gaps = list(gaps)
    result.cost = cost
    return result


def f(severity, check, resource="r", region="global", title="t"):
    return Finding(severity, check, title, resource, region)


def phase_steps(phases, index):
    return [s.text for s in phases[index].steps]


def test_steps_land_in_the_right_phase_in_risk_order():
    phases = runbook.build(
        result_with(
            f("critical", "root-mfa", "root user"),
            f("high", "user-inactive", "IAM user former-dev"),
            f("low", "user-inactive", "IAM user old-bot"),
            f("high", "sg-open", "security group sg-1 (ssh)", REGION),
            f("low", "sg-open", "security group sg-2 (unused)", REGION),
            f("high", "cloudtrail-off", "CloudTrail"),
            f("high", "rds-no-backup", "RDS legacy", REGION),
            f(
                "review",
                "alert-recipient",
                "SNS email subscription",
                REGION,
                "Alerts go to old-oncall@example.com",
            ),
            f("review", "root-holder", "root user"),
        )
    )
    day1 = phase_steps(phases, 0)
    assert day1[0] == "Add MFA to the root user and change its password"
    assert "Close internet access to sensitive ports" in day1
    assert any(t.startswith("Disable the passwords and access keys") for t in day1)
    assert any(t.startswith("Confirm who holds the root password") for t in day1)

    assert phase_steps(phases, 1)[0].startswith("Create a multi-region CloudTrail trail")
    alerts = next(s for s in phases[1].steps if s.text.startswith("Point alarm"))
    assert alerts.items == ["old-oncall@example.com in us-east-1"]

    week = phase_steps(phases, 2)
    assert "Turn on automated backups for databases" in week
    assert "Narrow the other rules open to the internet" in week
    assert "Delete leftover users that have no live credentials" in week


def test_findings_of_one_kind_share_one_step_with_their_items():
    phases = runbook.build(
        result_with(
            *[f("high", "user-inactive", f"IAM user dev{i}") for i in range(12)],
            f("critical", "root-mfa", "root user"),
        )
    )
    step = next(s for s in phases[0].steps if s.text.startswith("Disable"))
    assert len(step.items) == runbook.MAX_ITEMS + 1
    assert step.items[-1] == "and 4 more (see Takeover risks)"
    root = next(s for s in phases[0].steps if s.text.startswith("Add MFA"))
    assert root.items == []  # nothing to list beyond the step itself


def test_an_unknown_check_is_placed_by_severity():
    phases = runbook.build(result_with(f("high", "brand-new-check", title="Something bad")))
    assert "Something bad" in phase_steps(phases, 0)


def test_handover_steps_come_from_the_inventory_cost_and_gaps():
    resources = [
        Resource("route53", "hosted-zone", "Z1", "global", "example.com", {"private": False}),
        Resource("route53", "hosted-zone", "Z2", "global", "internal.lan", {"private": True}),
        Resource(
            "elb", "load-balancer", "arn:lb", REGION, "web-alb", {"scheme": "internet-facing"}
        ),
        Resource("elb", "load-balancer", "arn:lb2", REGION, "inner", {"scheme": "internal"}),
        Resource("cloudformation", "stack", "arn:stack", REGION, "app-stack"),
    ]
    cost = CostSummary(
        "2026-09-01", "2026-12-17", months=["2026-09", "2026-10", "2026-11", "2026-12"]
    )
    cost.rows = [CostRow("2026-11", "Amazon EC2", REGION, 1234.5, "USD")]
    gaps = [Gap("risk check", "credential-report", "global", "AccessDenied: no")]
    phases = runbook.build(result_with(resources=resources, gaps=gaps, cost=cost))

    assert phase_steps(phases, 0)[0].startswith("The IAM credential report could not be read")
    handover = {s.text: s.items for s in phases[3].steps}
    assert handover["Name an owner for each way in from the internet"] == [
        "DNS zone example.com",
        "load balancer web-alb",
    ]
    stack_step = next(t for t in handover if t.startswith("Find out how each CloudFormation"))
    assert handover[stack_step] == ["app-stack"]
    assert any("1,234.50 USD in 2026-11" in t for t in handover)
    assert handover["Get read access for what this scan could not see, then re-run (see Gaps)"] == [
        "credential-report"
    ]
    assert "Re-run aws-handover in 30 days and compare with this report" in handover


def test_an_empty_scan_still_gives_the_handover_steps():
    phases = runbook.build(result_with())
    assert [p.steps for p in phases[:3]] == [[], [], []]
    text = "\n".join(runbook.to_markdown(phases))
    assert "Nothing to do here from what the scan could see." in text
    assert "- [ ] Store the root email, password and MFA recovery codes" in text


def test_runbook_is_in_the_report_and_its_own_file(tmp_path):
    result = result_with(f("critical", "root-mfa", "root user"))
    text = render_markdown(result)
    assert (
        text.index("## To confirm") < text.index("## First-week runbook") < text.index("## Diagram")
    )
    assert "- [ ] Add MFA to the root user and change its password." in text

    standalone = render_runbook(result)
    assert standalone.startswith("# First-week runbook: AWS account 123456789012")
    assert "## Day 1: lock the doors" in standalone

    write_outputs(result, tmp_path)
    assert (tmp_path / "runbook.md").read_text() == standalone
