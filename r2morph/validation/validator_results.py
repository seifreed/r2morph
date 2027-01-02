"""Validation result assembly helpers."""

from __future__ import annotations

from typing import Any

from r2morph.validation.validator_execution_text import normalize_output
from r2morph.validation.validator_results_artifacts import build_compared_signals, build_output_hashes
from r2morph.validation.validator_runtime import RuntimeComparisonConfig, ValidationObservations, ValidationResult


def calculate_similarity(
    original_outputs: list[dict[str, Any]],
    mutated_outputs: list[dict[str, Any]],
    comparison: RuntimeComparisonConfig,
) -> float:
    """Calculate similarity percentage between validation outputs."""
    if len(original_outputs) != len(mutated_outputs):
        return 0.0

    total_enabled_checks = 0
    total_matches = 0

    scalar_checks = sum((comparison.compare_exitcode, comparison.compare_stdout, comparison.compare_stderr))
    if not scalar_checks and not comparison.compare_files:
        return 0.0

    for orig, mut in zip(original_outputs, mutated_outputs, strict=False):
        total_enabled_checks += scalar_checks

        if comparison.compare_exitcode and orig["exitcode"] == mut["exitcode"]:
            total_matches += 1
        if comparison.compare_stdout and _output_value(orig, "stdout", comparison) == _output_value(
            mut, "stdout", comparison
        ):
            total_matches += 1
        if comparison.compare_stderr and _output_value(orig, "stderr", comparison) == _output_value(
            mut, "stderr", comparison
        ):
            total_matches += 1
        if comparison.compare_files:
            for path in set(orig.get("files", {})) | set(mut.get("files", {})):
                total_enabled_checks += 1
                if orig.get("files", {}).get(path) == mut.get("files", {}).get(path):
                    total_matches += 1

    return (total_matches / total_enabled_checks * 100) if total_enabled_checks > 0 else 0.0


def _output_value(output: dict[str, Any], stream: str, comparison: RuntimeComparisonConfig) -> bytes | str:
    text = output.get(stream, "")
    if not isinstance(text, str):
        text = str(text)
    if comparison.normalize_whitespace:
        return normalize_output(text, True)
    raw = output.get(f"{stream}_bytes")
    return raw if isinstance(raw, bytes) else text.encode("utf-8")


def build_validation_result(
    observations: ValidationObservations,
    comparison: RuntimeComparisonConfig,
) -> ValidationResult:
    """Build a `ValidationResult` from collected runtime observations."""
    original_outputs = observations.original_outputs
    mutated_outputs = observations.mutated_outputs
    similarity = calculate_similarity(original_outputs, mutated_outputs, comparison)
    checks_performed = len(original_outputs) * sum(
        (comparison.compare_exitcode, comparison.compare_stdout, comparison.compare_stderr)
    )
    if comparison.compare_files:
        checks_performed += sum(len(detail["files_compared"]) for detail in observations.runtime_details)
    orig_combined = "\n".join(o["stdout"] for o in original_outputs)
    mut_combined = "\n".join(o["stdout"] for o in mutated_outputs)
    orig_exitcode = original_outputs[0]["exitcode"] if original_outputs else 0
    mut_exitcode = mutated_outputs[0]["exitcode"] if mutated_outputs else 0

    execution_error = any(output.get("exitcode") == -1 for output in (*original_outputs, *mutated_outputs))
    status = (
        "not_run"
        if checks_performed == 0
        else (
            "error"
            if execution_error
            else "passed" if observations.all_outputs_match and not observations.errors else "failed"
        )
    )

    return ValidationResult(
        passed=status == "passed",
        original_output=orig_combined,
        mutated_output=mut_combined,
        original_exitcode=orig_exitcode,
        mutated_exitcode=mut_exitcode,
        errors=observations.errors,
        similarity_score=0.0 if status in {"error", "not_run"} else similarity,
        compared_signals=build_compared_signals(comparison),
        file_differences=observations.file_differences,
        output_hashes=build_output_hashes(original_outputs, mutated_outputs, comparison),
        runtime_details=observations.runtime_details,
        test_cases=[case.to_dict() for case in observations.test_cases],
        status=status,
        checks_performed=checks_performed,
    )
