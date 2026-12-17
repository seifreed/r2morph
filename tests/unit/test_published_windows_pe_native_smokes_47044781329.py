"""Verify hash-bound native Windows PE preview evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from defusedxml import ElementTree as DefusedElementTree  # type: ignore[import-untyped]

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_MANIFEST = _ROOT / "docs/protection-platform-windows-pe-2026-12-03-47044781329.json"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_SOURCE_COMMIT = "35eeab6d2988fa6ede24e7ca428ea4cf61516cd9"
_RUN_ID = 47044781329
_JOB_ID = 144041887529
_ARTIFACT_ID = 15690570303
_ARTIFACT_SHA256 = "94ac7ae7a81c66d6e491f0908498b7d9cbb8919d7ce4aed1c643f7a81b784aee"
_EXPECTED_CASES = {
    "test_stack_strings_pe_x86_preserves_native_result",
    "test_anti_disassembly_pe_x86_preserves_native_result",
    "test_anti_disassembly_pe_x86_64_preserves_native_result",
    "test_data_flow_mutation_pe_x86_preserves_native_observables",
    "test_data_flow_mutation_pe_x86_64_preserves_native_observables",
}


def test_native_windows_pe_manifest_pins_exact_main_ci_artifact() -> None:
    manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    report = manifest["report"]

    expect(
        manifest["source_commit"] == _SOURCE_COMMIT
        and manifest["workflow"]["run_id"] == _RUN_ID
        and manifest["workflow"]["run_attempt"] == 1
        and manifest["workflow"]["conclusion"] == "success"
        and report["target"] == "windows-pe"
        and report["job_id"] == _JOB_ID
        and report["artifact_id"] == _ARTIFACT_ID
        and report["artifact_name"] == f"windows-pe-preview-smoke-{_RUN_ID}-1"
        and report["artifact_sha256"] == _ARTIFACT_SHA256
        and manifest["summary"]
        == {
            "platform_slices": 1,
            "case_count": 5,
            "passed_case_count": 5,
            "failed_case_count": 0,
            "error_case_count": 0,
            "skipped_case_count": 0,
        }
        and {case["case"] for case in report["cases"]} == _EXPECTED_CASES
        and len(report["cases"]) == manifest["summary"]["case_count"]
        and manifest["limitations"]
    )


def test_native_windows_pe_junit_reports_match_their_hashes_and_pass() -> None:
    manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))

    for row in manifest["report"]["cases"]:
        junit = _ROOT / row["junit_path"]
        expect(hashlib.sha256(junit.read_bytes()).hexdigest() == row["junit_sha256"])

        suites = list(DefusedElementTree.parse(junit).getroot().iter("testsuite"))
        cases = [case for suite in suites for case in suite.iter("testcase")]
        expect(
            len(suites) == 1
            and len(cases) == 1
            and cases[0].attrib.get("name") == row["case"]
            and all(suite.attrib.get(field) == "0" for suite in suites for field in ("failures", "errors", "skipped"))
            and all(case.find(tag) is None for case in cases for tag in ("failure", "error", "skipped"))
        )


def test_native_windows_preview_keeps_full_parity_gate_open() -> None:
    manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    evidence = set(readiness["criteria"]["cross_platform_parity"]["evidence"])

    expect(
        readiness["status"] == "blocked"
        and readiness["criteria"]["cross_platform_parity"]["status"] == "complete"
        and _MANIFEST.relative_to(_ROOT).as_posix() in evidence
        and all(row["junit_path"] in evidence for row in manifest["report"]["cases"])
        and Path(__file__).relative_to(_ROOT).as_posix() in evidence
        and manifest["limitations"]
    )
