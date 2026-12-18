"""Regenerate docs/example from a simulated (moto) account. Run: python scripts/make_example.py

Every ID in the output is fake. inventory.json is left out of the example.
"""

import sys
from pathlib import Path

import boto3
from moto import mock_aws

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

from test_diagram import build_web_account  # noqa: E402

from aws_handover.readonly import guarded_session  # noqa: E402
from aws_handover.report import write_outputs  # noqa: E402
from aws_handover.scan import scan  # noqa: E402

REGION = "us-east-1"


def main(out: Path) -> None:
    with mock_aws():
        build_web_account()
        sns = boto3.client("sns", region_name=REGION)
        topic = sns.create_topic(Name="prod-alarms")["TopicArn"]
        sns.subscribe(TopicArn=topic, Protocol="email", Endpoint="old-oncall@example.com")
        boto3.client("sqs", region_name=REGION).create_queue(QueueName="orders")
        boto3.client("dynamodb", region_name=REGION).create_table(
            TableName="sessions",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        result = scan(
            lambda: guarded_session(region=REGION),
            regions=[REGION, "eu-west-1"],
            include_cost=False,
        )
        write_outputs(result, out)
        (out / "inventory.json").unlink()


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "docs" / "example")
