"""Verify the hash-bound Windows PE StackStrings preview evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from defusedxml import ElementTree as DefusedElementTree  # type: ignore[import-untyped]

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/protection-platform-windows-pe-2026-12-02-46915318697.json"
_JUNIT = _ROOT / "docs/protection-platform-windows-pe-2026-12-02-46915318697.xml"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_SOURCE_COMMIT = "44c53d30def54664ac662c993887bab24b452fbd"
_RUN_ID = 46915318697
_JOB_ID = 143581608636
_ARTIFACT_ID = 15626096393
_JUNIT_SHA256 = "11bdeb60a0a6c5601a09d76b73acd0071f1ea3dd096aa1e4ed70922295e55958"
_STACK_STRINGS_CASE = "test_stack_strings_pe_x86_64_preserves_native_result"
_CASE_COUNT = 23


def test_windows_pe_preview_manifest_binds_exact_main_workflow_artifact() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    row = report["report"]

    expect(
        report["source_commit"] == _SOURCE_COMMIT
        and report["workflow"]["run_id"] == _RUN_ID
        and report["workflow"]["run_attempt"] == 1
        and row["target"] == "windows-pe"
        and row["job_id"] == _JOB_ID
        and row["artifact_id"] == _ARTIFACT_ID
        and row["artifact_name"] == f"cross-platform-differential-windows-pe-{_RUN_ID}-1"
        and row["junit_path"] == _JUNIT.relative_to(_ROOT).as_posix()
        and row["junit_sha256"] == _JUNIT_SHA256
        and row["case_count"] == report["summary"]["case_count"] == _CASE_COUNT
        and row["stack_strings_case"] == _STACK_STRINGS_CASE
    )


def test_windows_pe_preview_junit_has_all_expected_cases_without_failures() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    expect(hashlib.sha256(_JUNIT.read_bytes()).hexdigest() == _JUNIT_SHA256)

    suites = list(DefusedElementTree.parse(_JUNIT).getroot().iter("testsuite"))
    cases = [case for suite in suites for case in suite.iter("testcase")]
    names = {case.attrib.get("name") for case in cases}

    expect(
        len(suites) == 1
        and len(cases) == report["summary"]["case_count"] == _CASE_COUNT
        and len(names) == len(cases)
        and _STACK_STRINGS_CASE in names
        and all(suite.attrib.get(field) == "0" for suite in suites for field in ("failures", "errors", "skipped"))
        and not any(case.find("failure") is not None for case in cases)
        and not any(case.find("error") is not None for case in cases)
        and not any(case.find("skipped") is not None for case in cases)
    )


def test_windows_pe_preview_keeps_full_parity_gate_open() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criterion = readiness["criteria"]["cross_platform_parity"]
    evidence = set(criterion["evidence"])

    expect(
        criterion["status"] == "complete"
        and _REPORT.relative_to(_ROOT).as_posix() in evidence
        and _JUNIT.relative_to(_ROOT).as_posix() in evidence
        and Path(__file__).relative_to(_ROOT).as_posix() in evidence
        and report["limitations"]
        and readiness["status"] == "blocked"
    )
