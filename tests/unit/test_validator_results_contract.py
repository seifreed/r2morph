"""Contracts for validation result helpers."""

from r2morph.validation.validator_results import build_validation_result, calculate_similarity
from r2morph.validation.validator_runtime import RuntimeComparisonConfig, ValidationObservations, ValidationTestCase
from tests.utils.assertions import expect

_EXPECTED_RESULT_SIMILARITY_SCORE_100_0 = 100.0
_EXPECTED_SIMILARITY_50_0 = 50.0


def test_calculate_similarity_respects_enabled_signals() -> None:
    comparison = RuntimeComparisonConfig(
        compare_exitcode=True,
        compare_stdout=True,
        compare_stderr=False,
        compare_files=False,
    )

    similarity = calculate_similarity(
        [
            {"exitcode": 0, "stdout": "a", "stderr": ""},
            {"exitcode": 1, "stdout": "b", "stderr": ""},
        ],
        [
            {"exitcode": 0, "stdout": "a", "stderr": ""},
            {"exitcode": 9, "stdout": "x", "stderr": ""},
        ],
        comparison,
    )

    expect(similarity == _EXPECTED_SIMILARITY_50_0)


def test_calculate_similarity_uses_normalized_text_when_configured() -> None:
    similarity = calculate_similarity(
        [{"exitcode": 0, "stdout": "result  \n", "stderr": ""}],
        [{"exitcode": 0, "stdout": "result\n", "stderr": ""}],
        RuntimeComparisonConfig(
            compare_exitcode=False, compare_stdout=True, compare_stderr=False, normalize_whitespace=True
        ),
    )

    expect(similarity == _EXPECTED_RESULT_SIMILARITY_SCORE_100_0)


def test_build_validation_result_serializes_runtime_details() -> None:
    comparison = RuntimeComparisonConfig(
        compare_exitcode=True,
        compare_stdout=True,
        compare_stderr=True,
        compare_files=True,
        normalize_whitespace=True,
    )
    test_case = ValidationTestCase(
        args=["--help"],
        stdin="input",
        env={"A": "1"},
        expected_exitcode=0,
        description="help",
        working_dir="test-data",
        monitored_files=["out.txt"],
    )

    result = build_validation_result(
        ValidationObservations(
            all_outputs_match=True,
            errors=[],
            original_outputs=[{"stdout": "out\n", "stderr": "err\n", "exitcode": 0, "files": {"out.txt": "aa"}}],
            mutated_outputs=[{"stdout": "out\n", "stderr": "err\n", "exitcode": 0, "files": {"out.txt": "aa"}}],
            file_differences={},
            runtime_details=[
                {
                    "description": "help",
                    "args": ["--help"],
                    "working_dir": "test-data",
                    "original_exitcode": 0,
                    "mutated_exitcode": 0,
                    "stdout_match": True,
                    "stderr_match": True,
                    "files_compared": ["out.txt"],
                }
            ],
            test_cases=[test_case],
        ),
        comparison=comparison,
    )

    expect(not (result.passed is not True))
    expect(result.similarity_score == _EXPECTED_RESULT_SIMILARITY_SCORE_100_0)
    expect(not (result.compared_signals["files"] is not True))
    expect(result.runtime_details[0]["description"] == "help")
    expect(result.test_cases[0]["description"] == "help")
    expect(not ("original_stdout_sha256" not in result.output_hashes))


def test_completed_failure_retains_observed_similarity() -> None:
    result = build_validation_result(
        ValidationObservations(
            all_outputs_match=False,
            errors=["stdout mismatch"],
            original_outputs=[{"stdout": "a", "stderr": "", "exitcode": 0}],
            mutated_outputs=[{"stdout": "b", "stderr": "", "exitcode": 0}],
            file_differences={},
            runtime_details=[],
            test_cases=[],
        ),
        comparison=RuntimeComparisonConfig(compare_stderr=False),
    )

    expect(result.status == "failed" and not result.passed)
    expect(result.similarity_score == _EXPECTED_SIMILARITY_50_0)
