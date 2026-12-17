import sys
from pathlib import Path

from r2morph.validation.validator import BinaryValidator, RuntimeComparisonConfig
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
