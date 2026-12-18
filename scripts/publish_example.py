"""Turn a real scan into the public example in docs/example.

    python scripts/publish_example.py <scan output folder>

It re-renders the scan's inventory.json after making it safe to publish:

- Only regional findings are kept. Account-wide ones (CloudTrail, IAM users, root, contacts,
  account settings) describe the account owner's real account, not the demo.
- The account number becomes AWS's documentation placeholder, public IP addresses become
  documentation addresses (192.0.2.x), and the account-specific part of database endpoints is
  replaced.
- inventory.json itself is not published.
"""

import json
import re
import sys
from pathlib import Path

from aws_handover.collectors import GLOBAL, Resource
from aws_handover.cost import CostRow, CostSummary
from aws_handover.report import write_outputs
from aws_handover.risks import Finding
from aws_handover.scan import Gap, ScanResult

PLACEHOLDER_ACCOUNT = "123456789012"
OUT = Path(__file__).resolve().parent.parent / "docs" / "example"


def scrub(text: str, account: str, public_ips: list[str]) -> str:
    text = text.replace(account, PLACEHOLDER_ACCOUNT)
    for n, ip in enumerate(public_ips, start=1):
        text = re.sub(rf"(?<![\d.]){re.escape(ip)}(?![\d.])", f"192.0.2.{n}", text)
    return re.sub(
        r"\.[a-z0-9]{12}\.([a-z0-9-]+)\.rds\.amazonaws\.com",
        r".abcdefghijkl.\1.rds.amazonaws.com",
        text,
    )


def load(path: Path) -> ScanResult:
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw)
    ips = sorted(
        {
            r["details"]["public_ip"]
            for r in data["resources"]
            if isinstance(r.get("details"), dict) and r["details"].get("public_ip")
        }
    )
    data = json.loads(scrub(raw, data["account"], ips))
    cost = data.get("cost")
    if cost:
        rows = [CostRow(**row) for row in cost.pop("rows", [])]
        cost = CostSummary(**cost)
        cost.rows = rows
    return ScanResult(
        account=data["account"],
        arn=data["arn"],
        generated_at=data["generated_at"],
        tool_version=data["tool_version"],
        regions=data["regions"],
        resources=[Resource(**r) for r in data["resources"]],
        gaps=[Gap(**g) for g in data["gaps"]],
        cost=cost,
        findings=[Finding(**f) for f in data["findings"] if f["region"] != GLOBAL],
    )


NOTE = (
    "> **Published example.** A real scan of a throwaway demo account (Terraform in `demo/`), "
    "edited only to be safe to publish: account-wide findings (CloudTrail, IAM users, root "
    "user, contacts, account settings) were removed because they describe the account "
    "owner's real setup, so sections they would fill show nothing; the account number, public "
    "IP addresses and database endpoint are replaced; `inventory.json` is not published. Cost "
    "shows 0.00 because the demo had run for a few hours and Cost Explorer lags about a day."
)


def add_note(path: Path) -> None:
    title, rest = path.read_text(encoding="utf-8").split("\n", 1)
    path.write_text(f"{title}\n\n{NOTE}\n{rest}", encoding="utf-8")


def main(scan_dir: Path) -> None:
    result = load(scan_dir / "inventory.json")
    for old in OUT.glob("*"):
        old.unlink()
    write_outputs(result, OUT)
    (OUT / "inventory.json").unlink()
    add_note(OUT / "report.md")
    add_note(OUT / "runbook.md")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
