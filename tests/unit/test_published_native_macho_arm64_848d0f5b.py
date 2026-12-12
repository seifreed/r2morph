"""Verify the current-main native Mach-O ARM64 differential evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/protection-platform-macos-arm64-local-2026-11-16-848d0f5b.json"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_FIXTURE = _ROOT / "fixtures/dataset/macho_arm64"
_PUBLISHED_TEST_SHA256 = "b1f8aff3478f823ed4c1e76b01073c02c4dcf4d0df48431131b2ae1af5a99d2d"
_EXPECTED_CASES = (
    "test_nop_insertion_arm64_path",
    "test_nop_insertion_arm64_preserves_native_output",
    "test_constant_unfolding_arm64_preserves_native_output",
    "test_instruction_expansion_arm64_preserves_native_output",
    "test_nop_insertion_arm64_does_not_record_encoding_identical_rewrites",
    "test_instruction_substitution_arm64_changes_real_instruction_encoding",
    "test_instruction_substitution_arm64_preserves_native_output",
    "test_instruction_substitution_arm64_compiled_binary_preserves_return_code",
    "test_instruction_substitution_arm64_compiled_binary_rejects_unrepresentable_immediate",
    "test_instruction_substitution_arm64_preserves_compiled_control_flow_and_memory",
    "test_nop_insertion_arm64_preserves_compiled_control_flow_and_memory",
    "test_nop_then_instruction_substitution_arm64_preserves_native_output",
)


def test_native_macho_arm64_report_binds_source_and_inputs() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    fixture_hash = hashlib.sha256(_FIXTURE.read_bytes()).hexdigest()
    # This report records a historical run; later test additions must not
    # invalidate evidence captured from the exact published source revision.

    expect(
        report["source_commit"] == "848d0f5b45338af97514a6c1a3a6e13bc4658e49"
        and report["fixture"]["sha256"] == fixture_hash
        and report["test_file"]["sha256"] == _PUBLISHED_TEST_SHA256
    )


def test_native_macho_arm64_report_records_all_twelve_passed_cases() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))

    expect(
        report["host"] == {"os": "macOS", "architecture": "arm64", "python": "3.13.11", "clang": "23.1.5"}
        and tuple(case["name"] for case in report["cases"]) == _EXPECTED_CASES
        and all(case["outcome"] == "passed" for case in report["cases"])
        and report["case_count"] == report["passed_case_count"] == len(_EXPECTED_CASES)
        and report["failed_case_count"] == 0
    )


def test_native_macho_arm64_evidence_keeps_full_platform_parity_open() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criterion = readiness["criteria"]["cross_platform_parity"]

    expect(
        criterion["status"] == "complete"
        and _REPORT.relative_to(_ROOT).as_posix() in criterion["evidence"]
        and "tests/unit/test_published_native_macho_arm64_848d0f5b.py" in criterion["evidence"]
    )
