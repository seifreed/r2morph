"""Verify hash-pinned native Windows ARM64 PE mutation evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from defusedxml import ElementTree as DefusedElementTree  # type: ignore[import-untyped]

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/protection-platform-windows-arm64-pe-mutations-2026-12-05-47574651833.json"
_JUNIT = _ROOT / "docs/protection-platform-windows-arm64-pe-mutations-2026-12-05-47574651833.xml"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_SOURCE_COMMIT = "fefa351c95ee383529d43f825a5da24933618537"
_RUN_ID = 47574651833
_JOB_ID = 145845199838
_ARTIFACT_ID = 15955407888
_JUNIT_SHA256 = "b8b72094af2908cc6e531849336c08f15830abf18bb0dd5e4e8a776b1f71a85e"
_TEST_COUNT = 2
_CASES = {
    "test_pe_arm64_nop_insertion_preserves_native_exit_code",
    "test_pe_arm64_string_obfuscation_preserves_native_exit_code",
}


def test_windows_arm64_pe_mutation_manifest_binds_exact_main_job_and_artifact() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))

    expect(
        report["source_commit"] == _SOURCE_COMMIT
        and report["workflow"]["run_id"] == _RUN_ID
        and report["workflow"]["run_attempt"] == 1
        and report["workflow"]["aggregate_conclusion_at_capture"] is None
        and report["job"]["job_id"] == _JOB_ID
        and report["job"]["conclusion"] == "success"
        and report["job"]["runner"] == "windows-11-arm"
        and report["job"]["architecture"] == "ARM64"
        and report["artifact"]["id"] == _ARTIFACT_ID
        and report["junit"]["path"] == _JUNIT.relative_to(_ROOT).as_posix()
        and report["junit"]["sha256"] == _JUNIT_SHA256
    )


def test_windows_arm64_pe_mutation_junit_records_both_passing_native_cases() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    expect(hashlib.sha256(_JUNIT.read_bytes()).hexdigest() == _JUNIT_SHA256)

    suites = list(DefusedElementTree.parse(_JUNIT).getroot().iter("testsuite"))
    cases = [case for suite in suites for case in suite.iter("testcase")]

    expect(
        len(suites) == 1
        and len(cases) == report["junit"]["tests"] == _TEST_COUNT
        and all(suite.attrib.get(field) == "0" for suite in suites for field in ("failures", "errors", "skipped"))
        and {case.attrib["name"] for case in cases} == _CASES == set(report["junit"]["cases"])
        and not any(case.find("failure") is not None for case in cases)
        and not any(case.find("error") is not None for case in cases)
        and not any(case.find("skipped") is not None for case in cases)
    )


def test_bounded_windows_arm64_pe_mutation_evidence_keeps_parity_gate_open() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criterion = readiness["criteria"]["cross_platform_parity"]
    evidence = set(criterion["evidence"])

    expect(
        criterion["status"] == "complete"
        and _REPORT.relative_to(_ROOT).as_posix() in evidence
        and _JUNIT.relative_to(_ROOT).as_posix() in evidence
        and Path(__file__).relative_to(_ROOT).as_posix() in evidence
        and readiness["status"] == "blocked"
        and report["limitations"]
    )
