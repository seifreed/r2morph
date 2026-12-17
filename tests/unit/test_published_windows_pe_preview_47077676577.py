"""Verify the hash-pinned native Windows PE preview evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from defusedxml import ElementTree as DefusedElementTree  # type: ignore[import-untyped]

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/protection-platform-windows-pe-2026-12-03-47077676577.json"
_JUNIT = _ROOT / "docs/protection-platform-windows-pe-2026-12-03-47077676577.xml"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_SOURCE_COMMIT = "7d091598a604d13c016d494033c238ce74f7120c"
_RUN_ID = 47077676577
_JOB_ID = 144153078540
_ARTIFACT_ID = 15704563007
_JUNIT_SHA256 = "3d064faf59e97024d365c69985b0172fed1151a419b2578e078d60506dfb03a5"
_CASE_COUNT = 31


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
        and report["artifact"]["sha256"] == "5d009c2c5c4ed5f60dfbb8f49bf9d906ca609ca869462536080c3d4b35fc78c5"
        and report["junit"]["path"] == _JUNIT.relative_to(_ROOT).as_posix()
        and report["junit"]["sha256"] == _JUNIT_SHA256
    )


def test_windows_pe_preview_junit_has_31_passing_cases_and_no_skips() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    expect(hashlib.sha256(_JUNIT.read_bytes()).hexdigest() == _JUNIT_SHA256)

    suites = list(DefusedElementTree.parse(_JUNIT).getroot().iter("testsuite"))
    cases = [case for suite in suites for case in suite.iter("testcase")]

    expect(
        len(suites) == 1
        and len(cases) == report["junit"]["tests"] == _CASE_COUNT
        and all(suite.attrib.get(field) == "0" for suite in suites for field in ("failures", "errors", "skipped"))
        and not any(case.find("failure") is not None for case in cases)
        and not any(case.find("error") is not None for case in cases)
        and not any(case.find("skipped") is not None for case in cases)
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
