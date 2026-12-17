"""Verify the hash-pinned native Windows ARM64 PE NOP smoke."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from defusedxml import ElementTree as DefusedElementTree  # type: ignore[import-untyped]

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/protection-platform-windows-arm64-nop-2026-12-05-47538242193.json"
_JUNIT = _ROOT / "docs/protection-platform-windows-arm64-nop-2026-12-05-47538242193.xml"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_SOURCE_COMMIT = "21249cae52cb1b6b2d5b4a41cf84b6469ab1a487"
_RUN_ID = 47538242193
_JOB_ID = 145730523501
_ARTIFACT_ID = 15940606581
_JUNIT_SHA256 = "64113e1ffffe679e217faa5a396ce8fcae382d34e061f111f17a1d70b81a62c4"


def test_windows_arm64_nop_manifest_binds_exact_main_job_and_artifact() -> None:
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
        and report["artifact"]["sha256"] == "371e923195be03eb315306a9487fd5607369fb0594d4fb0e646260f462ab2bd5"
        and report["junit"]["path"] == _JUNIT.relative_to(_ROOT).as_posix()
        and report["junit"]["sha256"] == _JUNIT_SHA256
    )


def test_windows_arm64_nop_junit_records_one_passing_native_case() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    expect(hashlib.sha256(_JUNIT.read_bytes()).hexdigest() == _JUNIT_SHA256)

    suites = list(DefusedElementTree.parse(_JUNIT).getroot().iter("testsuite"))
    cases = [case for suite in suites for case in suite.iter("testcase")]

    expect(
        len(suites) == 1
        and len(cases) == report["junit"]["tests"] == 1
        and all(suite.attrib.get(field) == "0" for suite in suites for field in ("failures", "errors", "skipped"))
        and cases[0].attrib["name"] == report["junit"]["case"]
        and not any(case.find("failure") is not None for case in cases)
        and not any(case.find("error") is not None for case in cases)
        and not any(case.find("skipped") is not None for case in cases)
    )


def test_bounded_windows_arm64_nop_evidence_keeps_parity_gate_open() -> None:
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
