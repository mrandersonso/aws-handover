"""Cost by service and region from Cost Explorer.

Cost Explorer charges $0.01 per API request (each page counts), so this makes one grouped
query and follows its pages. The number of requests is reported so the run's cost is known.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date

from botocore.exceptions import ClientError

PRICE_PER_REQUEST_USD = 0.01


@dataclass
class CostRow:
    month: str  # YYYY-MM
    service: str
    region: str
    amount: float
    unit: str


@dataclass
class CostSummary:
    start: str
    end: str
    months: list[str] = field(default_factory=list)
    rows: list[CostRow] = field(default_factory=list)
    requests: int = 0
    error: str = ""

    @property
    def request_cost_usd(self) -> float:
        return round(self.requests * PRICE_PER_REQUEST_USD, 2)

    def by_service(self) -> dict[str, dict[str, float]]:
        """service -> month -> amount."""
        table: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
        for row in self.rows:
            table[row.service][row.month] += row.amount
        return table

    def by_region(self) -> dict[str, float]:
        totals: dict[str, float] = defaultdict(float)
        for row in self.rows:
            totals[row.region or "global"] += row.amount
        return dict(totals)

    def month_totals(self) -> dict[str, float]:
        totals = {m: 0.0 for m in self.months}
        for row in self.rows:
            totals[row.month] = totals.get(row.month, 0.0) + row.amount
        return totals

    @property
    def unit(self) -> str:
        return self.rows[0].unit if self.rows else "USD"


def period(today: date, full_months: int = 3) -> tuple[date, date, list[str]]:
    """The last `full_months` complete months plus this month to date (end is exclusive)."""
    year, month = today.year, today.month - full_months
    while month < 1:
        month += 12
        year -= 1
    start = date(year, month, 1)
    months = []
    y, m = start.year, start.month
    for _ in range(full_months + 1):
        months.append(f"{y:04d}-{m:02d}")
        m += 1
        if m > 12:
            m, y = 1, y + 1
    return start, today, months


def collect_cost(session, today: date) -> CostSummary:
    start, end, months = period(today)
    summary = CostSummary(start=start.isoformat(), end=end.isoformat(), months=months)
    if start >= end:
        return summary
    ce = session.client("ce", region_name="us-east-1")
    request = {
        "TimePeriod": {"Start": summary.start, "End": summary.end},
        "Granularity": "MONTHLY",
        "Metrics": ["UnblendedCost"],
        "GroupBy": [
            {"Type": "DIMENSION", "Key": "SERVICE"},
            {"Type": "DIMENSION", "Key": "REGION"},
        ],
    }
    try:
        while True:
            response = ce.get_cost_and_usage(**request)
            summary.requests += 1
            for result in response.get("ResultsByTime", []):
                month = result["TimePeriod"]["Start"][:7]
                for group in result.get("Groups", []):
                    service, region = (group.get("Keys", []) + ["", ""])[:2]
                    metric = group.get("Metrics", {}).get("UnblendedCost", {})
                    amount = float(metric.get("Amount", 0) or 0)
                    if amount:
                        summary.rows.append(
                            CostRow(month, service, region, amount, metric.get("Unit", "USD"))
                        )
            token = response.get("NextPageToken")
            if not token:
                break
            request["NextPageToken"] = token
    except ClientError as err:
        error = err.response.get("Error", {})
        summary.error = f"{error.get('Code', 'Error')}: {error.get('Message', '')}".strip()
    return summary
