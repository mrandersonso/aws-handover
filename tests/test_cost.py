from datetime import date

from botocore.stub import ANY, Stubber

from aws_handover.cost import collect_cost
from aws_handover.readonly import guarded_session
from aws_handover.report import render_markdown
from aws_handover.scan import ScanResult

TODAY = date(2026, 12, 17)


def group(service, region, amount):
    return {
        "Keys": [service, region],
        "Metrics": {"UnblendedCost": {"Amount": str(amount), "Unit": "USD"}},
    }


def month(start, groups):
    return {"TimePeriod": {"Start": start, "End": start}, "Groups": groups, "Estimated": False}


class CeSession:
    """A guarded session whose Cost Explorer client is stubbed."""

    def __init__(self):
        self.ce = guarded_session(region="us-east-1").client("ce", region_name="us-east-1")
        self.stubber = Stubber(self.ce)

    def client(self, name, **_kwargs):
        assert name == "ce"
        return self.ce


def test_cost_follows_pages_and_counts_requests():
    session = CeSession()
    expected = {
        "TimePeriod": {"Start": "2026-09-01", "End": "2026-12-17"},
        "Granularity": "MONTHLY",
        "Metrics": ["UnblendedCost"],
        "GroupBy": ANY,
    }
    session.stubber.add_response(
        "get_cost_and_usage",
        {
            "ResultsByTime": [
                month("2026-09-01", [group("Amazon EC2", "us-east-1", 100.5)]),
                month("2026-10-01", [group("Amazon EC2", "us-east-1", 110)]),
            ],
            "NextPageToken": "page-2",
        },
        expected,
    )
    session.stubber.add_response(
        "get_cost_and_usage",
        {
            "ResultsByTime": [
                month("2026-11-01", [group("Amazon S3", "eu-west-1", 5), group("Tax", "", 0)]),
                month("2026-12-01", [group("Amazon EC2", "us-east-1", 55)]),
            ]
        },
        {**expected, "NextPageToken": "page-2"},
    )
    with session.stubber:
        summary = collect_cost(session, TODAY)

    assert summary.error == ""
    assert summary.requests == 2
    assert summary.request_cost_usd == 0.02
    assert summary.months == ["2026-09", "2026-10", "2026-11", "2026-12"]
    assert summary.by_service()["Amazon EC2"]["2026-10"] == 110
    assert summary.by_region() == {"us-east-1": 265.5, "eu-west-1": 5}
    assert summary.month_totals()["2026-11"] == 5
    # Zero-cost rows are dropped.
    assert all(row.service != "Tax" for row in summary.rows)

    result = ScanResult("123456789012", "arn", "now", "0", ["us-east-1"], cost=summary)
    text = render_markdown(result)
    assert "| Amazon EC2 | 100.50 | 110.00 | 0.00 | 55.00 |" in text
    assert "2026-12 (to date)" in text
    assert "2 Cost Explorer request(s), about $0.02" in text


def test_cost_explorer_not_enabled_is_reported_not_raised():
    session = CeSession()
    session.stubber.add_client_error(
        "get_cost_and_usage", "DataUnavailableException", "Data is not available."
    )
    with session.stubber:
        summary = collect_cost(session, TODAY)
    assert summary.error.startswith("DataUnavailableException")
    assert summary.requests == 0

    text = render_markdown(ScanResult("1", "arn", "now", "0", [], cost=summary))
    assert "Cost Explorer could not be read: DataUnavailableException" in text
