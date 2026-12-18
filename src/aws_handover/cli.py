"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError

from . import __version__
from .check import render, run_check
from .readonly import ReadOnlyViolation, guarded_session
from .report import split_idle_regions, write_outputs
from .risks import SEVERITIES
from .scan import scan


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--profile", help="AWS profile to use (default: the usual AWS lookup)")
    parser.add_argument("--region", help="home region for the API calls (default: your AWS config)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aws-handover",
        description="Read-only handover report for an inherited AWS account.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser(
        "check", help="show the account and identity in use, and if it can write"
    )
    _common(check)

    scan_cmd = sub.add_parser("scan", help="list what runs, what it costs and what is risky")
    _common(scan_cmd)
    scan_cmd.add_argument(
        "--regions",
        help="comma-separated regions to scan (default: every region enabled in the account)",
    )
    scan_cmd.add_argument("--out", default="out", help="folder for the report (default: out)")
    scan_cmd.add_argument(
        "--no-cost", action="store_true", help="skip Cost Explorer ($0.01 per request)"
    )
    return parser


def _scan(args) -> None:
    regions = [r.strip() for r in args.regions.split(",") if r.strip()] if args.regions else None
    result = scan(
        lambda: guarded_session(profile=args.profile, region=args.region),
        regions=regions,
        include_cost=not args.no_cost,
    )
    report, inventory = write_outputs(result, Path(args.out))
    print(f"Account   {result.account}")
    print(f"Regions   {len(result.regions)}")
    listed, _ = split_idle_regions(result)
    hidden = len(result.resources) - len(listed)
    extra = f" (plus {hidden} default network item(s), not listed)" if hidden else ""
    print(f"Resources {len(listed)}{extra}")
    counts = Counter(f.severity for f in result.findings)
    risks = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES[:-1] if counts[s]) or "none found"
    print(f"Risks     {risks}; {counts['review']} to confirm")
    if result.gaps:
        print(f"Gaps      {len(result.gaps)} (listed at the end of the report)")
    if result.cost is not None:
        note = result.cost.error or f"{result.cost.requests} Cost Explorer request(s)"
        print(f"Cost      {note}")
    print(f"Report    {report}")
    print(f"Runbook   {inventory.parent / 'runbook.md'} (and in the report)")
    print(f"Diagram   {inventory.parent / 'diagram.drawio'} (and in the report)")
    print(f"Raw data  {inventory}")
    print("These files contain account details. Keep them with the account owner.")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "check":
            session = guarded_session(profile=args.profile, region=args.region)
            print(render(run_check(session)))
        elif args.command == "scan":
            _scan(args)
    except ReadOnlyViolation as err:
        print(f"Stopped: {err}", file=sys.stderr)
        return 3
    except (BotoCoreError, ClientError) as err:
        print(f"AWS error: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
