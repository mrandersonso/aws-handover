import pytest

from aws_handover import __version__, cli
from aws_handover.check import CheckResult
from aws_handover.readonly import ReadOnlyViolation


def test_version(capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--version"])
    assert exit_info.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_check_prints_the_account(monkeypatch, capsys):
    monkeypatch.setattr(
        cli,
        "run_check",
        lambda session: CheckResult(account="123456789012", arn="arn:x", can_write=False),
    )
    assert cli.main(["check"]) == 0
    assert "123456789012" in capsys.readouterr().out


def test_a_refused_call_stops_the_run(monkeypatch, capsys):
    def refuse(session):
        raise ReadOnlyViolation("Refused ec2:TerminateInstances.")

    monkeypatch.setattr(cli, "run_check", refuse)
    assert cli.main(["check"]) == 3
    assert "Stopped" in capsys.readouterr().err
