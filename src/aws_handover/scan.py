"""Run every collector and risk check across the account's enabled regions, plus cost."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date, datetime, timezone

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from . import __version__
from .collectors import GLOBAL, GLOBAL_COLLECTORS, REGIONAL, Collector, Resource
from .cost import CostSummary, collect_cost
from .readonly import ReadOnlyViolation
from .risks import GLOBAL_CHECKS, REGIONAL_CHECKS, Finding, RiskCheck, sort_findings

SessionFactory = Callable[[], boto3.Session]


@dataclass
class Gap:
    """A collector or check that could not run: the report says what it could not see."""

    service: str
    type: str
    region: str
    error: str


@dataclass
class ScanResult:
    account: str
    arn: str
    generated_at: str
    tool_version: str
    regions: list[str]
    resources: list[Resource] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    cost: CostSummary | None = None
    findings: list[Finding] = field(default_factory=list)


def enabled_regions(session: boto3.Session) -> list[str]:
    """Regions switched on for this account (opt-in regions only if opted in)."""
    ec2 = session.client("ec2", region_name=session.region_name or "us-east-1")
    return sorted(r["RegionName"] for r in ec2.describe_regions()["Regions"])


def _describe_error(err: Exception) -> str:
    if isinstance(err, ClientError):
        error = err.response.get("Error", {})
        return f"{error.get('Code', 'Error')}: {error.get('Message', '')}".strip()
    return f"{type(err).__name__}: {err}"


def _run(factory: SessionFactory, job: Callable, label: tuple[str, str], region: str):
    try:
        # A session per task: boto3 sessions are not safe to share between threads.
        return job(factory(), region), None
    except ReadOnlyViolation:
        raise  # a bug in a collector or check; never hide it
    except (ClientError, BotoCoreError, NotImplementedError) as err:
        return [], Gap(label[0], label[1], region, _describe_error(err))


def scan(
    factory: SessionFactory,
    regions: list[str] | None = None,
    include_cost: bool = True,
    today: date | None = None,
    max_workers: int = 8,
    regional: list[Collector] | None = None,
    global_collectors: list[Collector] | None = None,
    risk_checks: list[RiskCheck] | None = None,
    now: datetime | None = None,
) -> ScanResult:
    session = factory()
    identity = session.client("sts").get_caller_identity()
    regions = regions or enabled_regions(session)
    regional = REGIONAL if regional is None else regional
    global_collectors = GLOBAL_COLLECTORS if global_collectors is None else global_collectors
    risk_checks = GLOBAL_CHECKS + REGIONAL_CHECKS if risk_checks is None else risk_checks
    now = now or datetime.now(timezone.utc)

    result = ScanResult(
        account=identity["Account"],
        arn=identity["Arn"],
        generated_at=now.strftime("%Y-%m-%d %H:%M UTC"),
        tool_version=__version__,
        regions=list(regions),
    )

    jobs: list[tuple[str, Callable, tuple[str, str], str]] = []
    for c in global_collectors:
        jobs.append(("resource", c.fn, (c.service, c.type), GLOBAL))
    for check in risk_checks:

        def fn(s, r, check=check):
            return check.fn(s, r, now)

        targets = [GLOBAL] if check.is_global else regions
        jobs += [("finding", fn, ("risk check", check.id), region) for region in targets]
    for region in regions:
        for c in regional:
            jobs.append(("resource", c.fn, (c.service, c.type), region))

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [
            (kind, pool.submit(_run, factory, fn, label, region))
            for kind, fn, label, region in jobs
        ]
        for kind, future in futures:
            items, gap = future.result()
            (result.resources if kind == "resource" else result.findings).extend(items)
            if gap:
                result.gaps.append(gap)

    result.resources.sort(key=lambda r: (r.region, r.service, r.type, r.name, r.id))
    result.findings = sort_findings(result.findings)
    result.gaps.sort(key=lambda g: (g.region, g.service, g.type))
    if include_cost:
        result.cost = collect_cost(session, today or now.date())
    return result
