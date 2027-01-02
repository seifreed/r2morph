import json
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from rich.text import Text
from typer.testing import CliRunner

from r2morph import cli
from r2morph.validation import validator_execution
from r2morph.validation.validator import BinaryValidator, RuntimeComparisonConfig
from r2morph.validation.validator_runtime import ValidationResult
from tests.utils.assertions import expect

_PRIVATE_MODE = 0o600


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
    expect(result.similarity_score == 0.0)


@pytest.mark.parametrize("compare_files", [False, True])
@pytest.mark.parametrize("missing_side", ["both", "original", "candidate"])
def test_runtime_validation_launch_failure_is_an_error(
    tmp_path, monkeypatch, compare_files: bool, missing_side: str
) -> None:
    missing_binary = tmp_path / "missing"
    existing_binary = tmp_path / "existing"
    existing_binary.write_bytes(b"executable fixture")
    monkeypatch.setattr(
        validator_execution,
        "run_process",
        lambda *_args, **_kwargs: SimpleNamespace(stdout_text="", stderr_text="", stdout=b"", stderr=b"", returncode=0),
    )
    validator = BinaryValidator(
        comparison=RuntimeComparisonConfig(compare_files=compare_files, monitored_files=["result.dat"])
    )

    result = validator.validate(
        existing_binary if missing_side == "candidate" else missing_binary,
        existing_binary if missing_side == "original" else missing_binary,
    )

    expect(result.status == "error")
    expect(result.checks_performed > 0)
    expect(result.passed is False)
    expect(result.similarity_score == 0.0)
    expect(not result.file_differences)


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


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink and permission regression")
@pytest.mark.parametrize("link_kind", ["file", "directory", "broken", "binary_collision"])
@pytest.mark.parametrize("compare_files", [False, True])
def test_working_directory_symlinks_are_rejected_before_binary_copy_or_execution(
    tmp_path, monkeypatch, link_kind: str, compare_files: bool
) -> None:
    working = tmp_path / "work"
    working.mkdir()
    program = tmp_path / "program"
    program.write_bytes(b"executable fixture")
    program.chmod(_PRIVATE_MODE)
    target = tmp_path / "outside"
    if link_kind == "directory":
        target.mkdir()
        protected = target / "original"
    else:
        protected = target
    if link_kind != "broken":
        protected.write_bytes(b"preserve")
        protected.chmod(_PRIVATE_MODE)
    link = working / (program.name if link_kind == "binary_collision" else "linked")
    link.symlink_to(target, target_is_directory=link_kind == "directory")
    executions = []
    monkeypatch.setattr(
        validator_execution,
        "run_process",
        lambda *_args, **_kwargs: executions.append(True)
        or SimpleNamespace(stdout_text="", stderr_text="", stdout=b"", stderr=b"", returncode=0),
    )
    validator = BinaryValidator(
        comparison=RuntimeComparisonConfig(compare_files=compare_files, monitored_files=["result.dat"])
    )
    validator.load_test_cases([{"working_dir": str(working)}])

    result = validator.validate(program, program)

    expect(result.status == "error" and not result.passed)
    expect(result.similarity_score == 0.0)
    expect(not result.file_differences)
    expect(result.original_exitcode == result.mutated_exitcode == -1)
    expect(not executions)
    expect(program.read_bytes() == b"executable fixture")
    expect(stat.S_IMODE(program.stat().st_mode) == _PRIVATE_MODE)
    expect(link.is_symlink() and link.readlink() == target)
    if link_kind == "broken":
        expect(not target.exists())
    else:
        expect(protected.read_bytes() == b"preserve")
        expect(stat.S_IMODE(protected.stat().st_mode) == _PRIVATE_MODE)
