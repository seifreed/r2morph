"""Verify the complete bounded platform smoke used by the 1.0 readiness gate."""

from __future__ import annotations

import json
from pathlib import Path

from scripts.one_zero_release_gate import check_one_zero_release_gate
from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/platform-evidence-summary-47974564937.json"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_RUN_ID = 47974564937
_SOURCE_SHA = "45fd69304ba7f27ca5ea641059d8d5588750fb89"
_PLATFORMS = {
    "elf-arm-32",
    "elf-arm64",
    "elf-x86-32",
    "elf-x86-64",
    "macos-arm64",
    "macos-x86-64",
    "windows-arm64-pe",
    "windows-pe",
}


def test_published_smoke_has_complete_evidence_for_all_eight_platforms() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    expect(
        report["measurement"] == "cross-platform-differential-smoke"
        and report["workflow_run"] == {"run_id": _RUN_ID, "run_attempt": 1, "source_sha": _SOURCE_SHA}
        and report["summary"]
        == {"platform_count": 8, "complete_platforms": 8, "incomplete_platforms": [], "status": "complete"}
        and set(report["platforms"]) == _PLATFORMS
    )
    for platform in report["platforms"].values():
        expect(
            platform["status"] == "complete"
            and platform["case_count"] > 0
            and platform["failure_count"] == platform["error_count"] == platform["skipped_count"] == 0
            and platform["required_case_present"]
            and platform["missing_required_cases"] == []
            and all(row["status"] == "complete" for row in platform["pass_evidence"].values())
        )


def test_published_smoke_closes_only_the_bounded_parity_gate() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    parity = readiness["criteria"]["cross_platform_parity"]
    report_path = _REPORT.relative_to(_ROOT).as_posix()
    test_path = Path(__file__).relative_to(_ROOT).as_posix()
    expect(
        readiness["status"] == "blocked"
        and readiness["blocking_criteria"] == ["scale_representativeness"]
        and parity["status"] == "complete"
        and parity["scope"] == "bounded-eight-group-platform-smoke"
        and parity["source_sha"] == _SOURCE_SHA
        and report_path in parity["evidence"]
        and test_path in parity["evidence"]
        and readiness["criteria"]["published_resistance_results"]["status"] == "not-in-scope"
    )
    rejected = False
    try:
        check_one_zero_release_gate("1.0.0", _READINESS, _ROOT, candidate_source_sha=_SOURCE_SHA)
    except ValueError as error:
        rejected = "scale_representativeness" in str(error)

    expect(rejected)
