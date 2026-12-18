"""Turn a scan into the handover report (Markdown) and the raw inventory (JSON)."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import asdict
from pathlib import Path

from .collectors import GLOBAL
from .risks import SEVERITIES
from .scan import ScanResult

# Which details to show, in order, for each resource type. Others show all their details.
COLUMNS = {
    ("ec2", "instance"): ["type", "state", "vpc", "private_ip", "public_ip"],
    ("ec2", "volume"): ["size_gb", "type", "state", "encrypted", "attached_to"],
    ("vpc", "subnet"): ["vpc", "cidr", "az", "public_ip_on_launch"],
    ("vpc", "security-group"): ["vpc", "inbound_rules"],
    ("rds", "db-instance"): ["engine", "class", "multi_az", "storage_gb", "public", "encrypted"],
    ("elb", "target-group"): ["target_type", "port"],
    ("elb", "classic-load-balancer"): ["scheme", "dns", "vpc", "instances"],
    ("ecs", "service"): ["cluster", "launch_type", "desired", "running"],
    ("route53", "hosted-zone"): ["private", "records"],
}

TOP_SERVICES = 15


def _cell(value) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _table(headers: list[str], rows: list[list]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(_cell(v) for v in row) + " |" for row in rows]
    return lines


def _money(amount: float) -> str:
    return f"{amount:,.2f}"


def _cost_section(result: ScanResult) -> list[str]:
    cost = result.cost
    lines = ["## Cost", ""]
    if cost is None:
        return lines + ["Cost was not collected (`--no-cost`).", ""]
    if cost.error:
        return lines + [
            f"Cost Explorer could not be read: {cost.error}",
            "",
            "Cost needs `ce:GetCostAndUsage`, and Cost Explorer must have been opened once in "
            "the account's billing console.",
            "",
        ]
    labels = [m if m != cost.months[-1] else f"{m} (to date)" for m in cost.months]
    totals = cost.month_totals()
    lines += [
        f"Unblended cost in {cost.unit}, last three full months and this month so far "
        f"({cost.start} to {cost.end}). Reading it took {cost.requests} Cost Explorer "
        f"request(s), about ${cost.request_cost_usd:.2f}.",
        "",
    ]
    services = sorted(cost.by_service().items(), key=lambda kv: -sum(kv[1].values()))
    rows = [
        [name] + [_money(by_month.get(m, 0.0)) for m in cost.months]
        for name, by_month in services[:TOP_SERVICES]
    ]
    if len(services) > TOP_SERVICES:
        rest = services[TOP_SERVICES:]
        rows.append(
            [f"Other ({len(rest)} services)"]
            + [_money(sum(b.get(m, 0.0) for _, b in rest)) for m in cost.months]
        )
    rows.append(["**Total**"] + [f"**{_money(totals.get(m, 0.0))}**" for m in cost.months])
    lines += _table(["Service"] + labels, rows) + [""]

    regions = sorted(cost.by_region().items(), key=lambda kv: -kv[1])
    if not regions:
        return lines + ["No spend was recorded in any region over the whole period.", ""]
    lines += ["Spend by region over the whole period:", ""]
    lines += _table(["Region", "Cost"], [[r, _money(a)] for r, a in regions]) + [""]
    return lines


def _risk_section(result: ScanResult) -> list[str]:
    risks = [f for f in result.findings if f.severity != "review"]
    reviews = [f for f in result.findings if f.severity == "review"]
    lines = ["## Takeover risks", ""]
    if risks:
        lines += [
            "Worst first. aws-handover changes nothing: each fix is for a person to decide and do.",
            "",
        ]
        lines += _table(
            ["Severity", "Risk", "Resource", "Region", "Detail", "What to do"],
            [[f"**{f.severity}**", f.title, f.resource, f.region, f.detail, f.fix] for f in risks],
        )
    else:
        lines += ["None found by the checks that ran."]
    checks_with_gaps = sorted({g.type for g in result.gaps if g.service == "risk check"})
    if checks_with_gaps:
        lines += [
            "",
            f"Some checks could not run ({', '.join(checks_with_gaps)}), so risks there are "
            "unknown, not absent. See Gaps.",
        ]
    lines += ["", "## To confirm", ""]
    if reviews:
        lines += [
            "Not faults, but the new owner must confirm each: who receives mail and alerts, "
            "and who holds what.",
            "",
        ]
        lines += _table(
            ["Item", "Where", "Region", "Detail", "What to do"],
            [[f.title, f.resource, f.region, f.detail, f.fix] for f in reviews],
        )
    else:
        lines += ["Nothing."]
    return lines + [""]


def _runbook_section(result: ScanResult) -> list[str]:
    from . import runbook

    return [
        "## First-week runbook",
        "",
        "The order to take over safely, built from the findings above. `runbook.md` holds the "
        "same checklist to copy into a ticket.",
        "",
    ] + runbook.to_markdown(runbook.build(result))


def render_runbook(result: ScanResult) -> str:
    from . import runbook

    lines = [
        f"# First-week runbook: AWS account {result.account}",
        "",
        f"From aws-handover {result.tool_version}, {result.generated_at}. Details for every "
        "step are in `report.md`.",
        "",
    ] + runbook.to_markdown(runbook.build(result), heading="##")
    return "\n".join(lines).rstrip("\n") + "\n"


def _diagram_section(result: ScanResult) -> list[str]:
    from . import diagram  # imported here: diagram uses this module's region split

    built = diagram.build(result)
    lines = ["## Diagram", ""]
    if not built.groups:
        return lines + ["Nothing to draw.", ""]
    return lines + [
        diagram.LEGEND,
        "",
        "An editable copy is in `diagram.drawio` (open it at app.diagrams.net or in draw.io).",
        "",
        "```mermaid",
        diagram.to_mermaid(built).rstrip("\n"),
        "```",
        "",
    ]


def _is_default_network(resource, default_vpcs: set[str]) -> bool:
    """The VPC, subnets and security group AWS creates in every region on its own."""
    key = (resource.service, resource.type)
    if key == ("vpc", "vpc"):
        return bool(resource.details.get("default"))
    if key == ("vpc", "subnet"):
        return resource.details.get("vpc") in default_vpcs
    if key == ("vpc", "security-group"):
        return resource.name == "default" and resource.details.get("vpc") in default_vpcs
    return False


def split_idle_regions(result: ScanResult) -> tuple[list, list[str]]:
    """Resources worth listing, and the regions that hold only AWS's default network."""
    default_vpcs = {
        r.id
        for r in result.resources
        if (r.service, r.type) == ("vpc", "vpc") and r.details.get("default")
    }
    used = {r.region for r in result.resources if not _is_default_network(r, default_vpcs)}
    # A region where some collector failed is unknown, not idle.
    with_gaps = {g.region for g in result.gaps}
    idle = sorted(set(result.regions) - used - with_gaps)
    kept = [r for r in result.resources if r.region in used]
    return kept, idle


DEFAULT_NETWORK = (
    "the default VPCs, subnets and security groups AWS creates in every region; they are "
    "kept in `inventory.json`, not listed here"
)


def _nothing_found(hidden: int) -> list[str]:
    if hidden:
        return [f"Nothing beyond {hidden} default network item(s): {DEFAULT_NETWORK}.", ""]
    return ["No resources were found.", ""]


def render_markdown(result: ScanResult) -> str:
    resources, idle = split_idle_regions(result)
    hidden = len(result.resources) - len(resources)
    used_regions = sorted({r.region for r in resources} - {GLOBAL})
    by_service = Counter(r.service for r in resources)
    service_regions: dict[str, set] = defaultdict(set)
    for r in resources:
        service_regions[r.service].add(r.region)
    risk_counts = Counter(f.severity for f in result.findings)

    lines = [
        "# AWS handover report",
        "",
        f"- **Account:** {result.account}",
        f"- **Scanned as:** {result.arn}",
        f"- **Generated:** {result.generated_at} by aws-handover {result.tool_version}",
        f"- **Regions scanned:** {len(result.regions)}",
        f"- **Regions in use:** {len(used_regions)} ({', '.join(used_regions) or 'none'})",
        f"- **Regions with nothing deployed:** {len(idle)}"
        + (f" ({', '.join(idle)}; only the default network AWS creates)" if idle else ""),
        f"- **Resources found:** {len(resources)}"
        + (f", plus {hidden} default network item(s): {DEFAULT_NETWORK}" if hidden else ""),
        "- **Takeover risks:** "
        + (
            ", ".join(f"{risk_counts[s]} {s}" for s in SEVERITIES[:-1] if risk_counts[s])
            or "none found"
        )
        + f"; {risk_counts['review']} item(s) to confirm",
        f"- **Gaps:** {len(result.gaps)} collector or check run(s) could not complete "
        "(see the end)",
        "",
        "> Read-only scan: nothing in the account was changed, and no stored data (objects, "
        "secrets, parameters, logs) was read. This report contains account details: keep it "
        "with the account owner.",
        "",
    ]
    lines += _risk_section(result)
    lines += _runbook_section(result)
    lines += _diagram_section(result)
    lines += ["## At a glance", ""]
    if resources:
        rows = [
            [svc, count, ", ".join(sorted(service_regions[svc]))]
            for svc, count in sorted(by_service.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        lines += _table(["Service", "Resources", "Where"], rows) + [""]
    else:
        lines += _nothing_found(hidden)

    lines += _cost_section(result)

    lines += ["## Inventory", ""]
    by_region: dict[str, list] = defaultdict(list)
    for r in resources:
        by_region[r.region].append(r)
    region_order = sorted(by_region, key=lambda reg: (reg != GLOBAL, reg))
    if not region_order:
        lines += _nothing_found(hidden)
    for region in region_order:
        lines += [f"### {region}", ""]
        by_type: dict[tuple, list] = defaultdict(list)
        for r in by_region[region]:
            by_type[(r.service, r.type)].append(r)
        for (service, rtype), items in sorted(by_type.items()):
            columns = COLUMNS.get((service, rtype)) or sorted(
                {k for item in items for k, v in item.details.items() if not isinstance(v, list)}
            )
            lines += [f"#### {service} {rtype} ({len(items)})", ""]
            rows = [[r.name, r.id] + [r.details.get(c) for c in columns] for r in items]
            lines += _table(["Name", "ID"] + columns, rows) + [""]

    lines += ["## Gaps", ""]
    if result.gaps:
        lines += [
            "These runs failed, so the report may be missing these resource types or risk "
            "checks in these regions. AccessDenied means the scanning login lacks that read "
            "permission.",
            "",
        ]
        lines += _table(
            ["Region", "Service", "Type", "Error"],
            [[g.region, g.service, g.type, g.error] for g in result.gaps],
        )
    else:
        lines += ["None: every collector and check ran in every region."]
    return "\n".join(lines) + "\n"


def write_outputs(result: ScanResult, out_dir: Path) -> tuple[Path, Path]:
    from . import diagram

    out_dir.mkdir(parents=True, exist_ok=True)
    report = out_dir / "report.md"
    inventory = out_dir / "inventory.json"
    report.write_text(render_markdown(result), encoding="utf-8")
    (out_dir / "runbook.md").write_text(render_runbook(result), encoding="utf-8")
    (out_dir / "diagram.drawio").write_text(
        diagram.to_drawio(diagram.build(result)), encoding="utf-8"
    )
    inventory.write_text(json.dumps(asdict(result), indent=2, default=str), encoding="utf-8")
    return report, inventory
