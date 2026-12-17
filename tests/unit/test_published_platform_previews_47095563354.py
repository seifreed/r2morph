"""Verify hash-bound native ELF x86-32 and Windows PE preview evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from defusedxml import ElementTree as DefusedElementTree  # type: ignore[import-untyped]

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_SOURCE_COMMIT = "84e5695bea966529afc0cbe6270d7be84788c0ca"
_RUN_ID = 47095563354
_ROWS = (
    (
        "elf-x86-32",
        144215481195,
        15711583886,
        "496f09c53ac60685d0bdedaa464715cb7fb5c2c07db22860e9890509bf129bda",
        "3a6242044be100f527507920a5085a7e226a6b7495a1e065816f55876e78a7f5",
        21,
        {
            "test_elf_x86_32_control_flow_flattening_preserves_exit_code",
            "test_elf_x86_32_import_obfuscation_preserves_native_exit_code",
        },
    ),
    (
        "windows-pe",
        144215481383,
        15713681168,
        "f9ee4bc561d7782790dfab0813a7a3db661eca5ed609fa07dbf5a484774264c4",
        "b790ba7379da2b60d6234f1b77b872414eb699f0d95ce1199f2944ff65211d3d",
        32,
        {
            "test_short_jump_patching_pe_x86_preserves_flags",
            "test_short_jump_patching_pe_x86_64_preserves_flags",
        },
    ),
)


def _report_and_junit(target: str) -> tuple[dict[str, object], Path]:
    report_path = _ROOT / f"docs/protection-platform-{target}-2026-12-03-{_RUN_ID}.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    junit_path = _ROOT / report["junit"]["path"]
    return report, junit_path


def test_native_platform_preview_manifests_pin_exact_main_artifacts() -> None:
    for target, job_id, artifact_id, artifact_sha, junit_sha, case_count, _ in _ROWS:
        report, junit = _report_and_junit(target)
        expect(
            report["source_commit"] == _SOURCE_COMMIT
            and report["workflow"]["run_id"] == _RUN_ID
            and report["workflow"]["run_attempt"] == 1
            and report["workflow"]["aggregate_conclusion_at_capture"] is None
            and report["job"]["job_id"] == job_id
            and report["job"]["conclusion"] == "success"
            and report["artifact"]["id"] == artifact_id
            and report["artifact"]["sha256"] == artifact_sha
            and report["junit"]["sha256"] == junit_sha
            and report["junit"]["tests"] == case_count
            and hashlib.sha256(junit.read_bytes()).hexdigest() == junit_sha
        )


def test_native_platform_preview_junits_contain_expected_passing_cases() -> None:
    for target, _, _, _, _, case_count, expected_cases in _ROWS:
        report, junit = _report_and_junit(target)
        suites = list(DefusedElementTree.parse(junit).getroot().iter("testsuite"))
        cases = [case for suite in suites for case in suite.iter("testcase")]
        names = {case.attrib.get("name", "") for case in cases}

        expect(
            len(suites) == 1
            and len(cases) == case_count == report["junit"]["tests"]
            and all(suite.attrib.get(field) == "0" for suite in suites for field in ("failures", "errors", "skipped"))
            and expected_cases <= names
            and all(case.find(tag) is None for case in cases for tag in ("failure", "error", "skipped"))
        )


def test_bounded_platform_evidence_keeps_global_parity_gate_open() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criterion = readiness["criteria"]["cross_platform_parity"]
    evidence = set(criterion["evidence"])

    expect(
        readiness["status"] == "blocked"
        and criterion["status"] == "complete"
        and all(
            f"docs/protection-platform-{target}-2026-12-03-{_RUN_ID}.{suffix}" in evidence
            for target, *_ in _ROWS
            for suffix in ("json", "xml")
        )
        and Path(__file__).relative_to(_ROOT).as_posix() in evidence
    )
