import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from rich.text import Text
from typer.testing import CliRunner

from r2morph import cli
from r2morph.validation.validator import BinaryValidator, RuntimeComparisonConfig
from r2morph.validation.validator_runtime import ValidationResult
from tests.utils.assertions import expect


def test_runtime_validation_with_no_enabled_signals_is_not_run() -> None:
    validator = BinaryValidator(
        comparison=RuntimeComparisonConfig(
            compare_exitcode=False,
            compare_stdout=False,
            compare_stderr=False,
            compare_files=False,
        )
    )

    result = validator.validate(Path(sys.executable), Path(sys.executable))

    expect(result.status == "not_run")
    expect(result.checks_performed == 0)
    expect(result.passed is False)


def test_runtime_validation_launch_failure_is_an_error(tmp_path) -> None:
    missing_binary = tmp_path / "missing"
    validator = BinaryValidator()

    result = validator.validate(missing_binary, missing_binary)

    expect(result.status == "error")
    expect(result.checks_performed > 0)
    expect(result.passed is False)


@pytest.mark.parametrize("status", ["passed", "failed", "not_run", "error"])
def test_cli_runtime_status_matches_json_and_log(tmp_path, monkeypatch, status: str) -> None:
    original = tmp_path / "original"
    candidate = tmp_path / "candidate"
    original.touch()
    candidate.touch()
    validation = ValidationResult(
        passed=status == "passed",
        original_output="",
        mutated_output="",
        original_exitcode=0,
        mutated_exitcode=0,
        errors=[],
        similarity_score=0.0,
        status=status,
    )
    monkeypatch.setattr(
        cli,
        "_build_runtime_validator",
        lambda **_kwargs: SimpleNamespace(validate=lambda *_args: validation),
    )
    events = []
    monkeypatch.setattr(cli.logger, "info", lambda *_args, **kwargs: events.append(kwargs.get("extra", {})))

    result = CliRunner().invoke(cli.app, ["validate", str(original), str(candidate)])

    expect(result.exit_code == (0 if validation.passed else 1), result.output)
    expect(json.loads(Text.from_ansi(result.stdout).plain)["status"] == status)
    records = [event for event in events if event.get("event_name") == "cli.validate.result"]
    expect(len(records) == 1)
    expect(records[0]["status"] == status)
