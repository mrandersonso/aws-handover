"""Run every collector across the account's enabled regions, plus cost."""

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

SessionFactory = Callable[[], boto3.Session]


@dataclass
class Gap:
    """A collector that could not run: the report says what it could not see."""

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


def enabled_regions(session: boto3.Session) -> list[str]:
    """Regions switched on for this account (opt-in regions only if opted in)."""
    ec2 = session.client("ec2", region_name=session.region_name or "us-east-1")
    return sorted(r["RegionName"] for r in ec2.describe_regions()["Regions"])


def _describe_error(err: Exception) -> str:
    if isinstance(err, ClientError):
        error = err.response.get("Error", {})
        return f"{error.get('Code', 'Error')}: {error.get('Message', '')}".strip()
    return f"{type(err).__name__}: {err}"


def _run(
    factory: SessionFactory, collector: Collector, region: str
) -> tuple[list[Resource], Gap | None]:
    try:
        # A session per task: boto3 sessions are not safe to share between threads.
        return collector.fn(factory(), region), None
    except ReadOnlyViolation:
        raise  # a bug in a collector; never hide it
    except (ClientError, BotoCoreError, NotImplementedError) as err:
        return [], Gap(collector.service, collector.type, region, _describe_error(err))


def scan(
    factory: SessionFactory,
    regions: list[str] | None = None,
    include_cost: bool = True,
    today: date | None = None,
    max_workers: int = 8,
    regional: list[Collector] | None = None,
    global_collectors: list[Collector] | None = None,
) -> ScanResult:
    session = factory()
    identity = session.client("sts").get_caller_identity()
    regions = regions or enabled_regions(session)
    regional = REGIONAL if regional is None else regional
    global_collectors = GLOBAL_COLLECTORS if global_collectors is None else global_collectors

    result = ScanResult(
        account=identity["Account"],
        arn=identity["Arn"],
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        tool_version=__version__,
        regions=list(regions),
    )

    tasks = [(c, GLOBAL) for c in global_collectors]
    tasks += [(c, region) for region in regions for c in regional]
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(_run, factory, c, region) for c, region in tasks]
        for future in futures:
            found, gap = future.result()
            result.resources.extend(found)
            if gap:
                result.gaps.append(gap)

    result.resources.sort(key=lambda r: (r.region, r.service, r.type, r.name, r.id))
    result.gaps.sort(key=lambda g: (g.region, g.service, g.type))
    if include_cost:
        result.cost = collect_cost(session, today or date.today())
    return result
