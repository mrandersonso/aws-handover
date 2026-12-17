"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys

from botocore.exceptions import BotoCoreError, ClientError

from . import __version__
from .check import render, run_check
from .readonly import ReadOnlyViolation, guarded_session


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
    check.add_argument("--profile", help="AWS profile to use (default: the usual AWS lookup)")
    check.add_argument("--region", help="region for the API calls (default: from your AWS config)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        session = guarded_session(profile=args.profile, region=args.region)
        if args.command == "check":
            print(render(run_check(session)))
    except ReadOnlyViolation as err:
        print(f"Stopped: {err}", file=sys.stderr)
        return 3
    except (BotoCoreError, ClientError) as err:
        print(f"AWS error: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
