"""Verify the hash-pinned native Windows PE preview evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from defusedxml import ElementTree as DefusedElementTree  # type: ignore[import-untyped]

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/protection-platform-windows-pe-2026-12-04-47258246671.json"
_JUNIT = _ROOT / "docs/protection-platform-windows-pe-2026-12-04-47258246671.xml"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_SOURCE_COMMIT = "ee17a2e9a1e0935fce7e10d97f1922b39c2de539"
_RUN_ID = 47258246671
_JOB_ID = 144790958068
_ARTIFACT_ID = 15805893691
_JUNIT_SHA256 = "ce7c485cb37502d303dffabbfb2ea4f747513a95f8119fa46ebc07ed62b97eec"
_CASE_COUNT = 40
_FUNCTION_OUTLINING_CASES = {
    "test_function_outlining_pe_x86_preserves_native_observables",
    "test_function_outlining_pe_x86_64_preserves_native_observables",
}


def test_windows_pe_preview_manifest_binds_exact_main_workflow_job_and_artifact() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))

    expect(
        report["source_commit"] == _SOURCE_COMMIT
        and report["workflow"]["run_id"] == _RUN_ID
        and report["workflow"]["run_attempt"] == 1
        and report["workflow"]["aggregate_conclusion_at_capture"] is None
        and report["job"]["job_id"] == _JOB_ID
        and report["job"]["conclusion"] == "success"
        and report["artifact"]["id"] == _ARTIFACT_ID
        and report["artifact"]["sha256"] == "454e2b8ec33af804afa35943c958c4c8d04029d60e8f9d0d0e47daac6d3ee82c"
        and report["junit"]["path"] == _JUNIT.relative_to(_ROOT).as_posix()
        and report["junit"]["sha256"] == _JUNIT_SHA256
    )


def test_windows_pe_preview_junit_has_40_passing_native_cases() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    expect(hashlib.sha256(_JUNIT.read_bytes()).hexdigest() == _JUNIT_SHA256)

    suites = list(DefusedElementTree.parse(_JUNIT).getroot().iter("testsuite"))
    cases = [case for suite in suites for case in suite.iter("testcase")]
    case_names = {case.attrib.get("name") for case in cases}

    expect(
        len(suites) == 1
        and len(cases) == report["junit"]["tests"] == _CASE_COUNT
        and all(suite.attrib.get(field) == "0" for suite in suites for field in ("failures", "errors", "skipped"))
        and not any(case.find("failure") is not None for case in cases)
        and not any(case.find("error") is not None for case in cases)
        and not any(case.find("skipped") is not None for case in cases)
        and case_names & _FUNCTION_OUTLINING_CASES == _FUNCTION_OUTLINING_CASES
        and set(report["junit"]["function_outlining_cases"]) == _FUNCTION_OUTLINING_CASES
    )


def test_bounded_preview_keeps_full_parity_gate_open() -> None:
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
