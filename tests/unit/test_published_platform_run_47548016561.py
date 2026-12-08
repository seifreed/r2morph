"""Verify native and host platform smoke reports from one exact-source run."""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path

from defusedxml import ElementTree

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/platform-differential-run-2026-12-05-47548016561.json"
_SUMMARY = _ROOT / "docs/platform-evidence-summary-47548016561.json.gz"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_RUN_ID = 47548016561
_SOURCE_COMMIT = "9aadde615bc1a5bf71c6365b576ee10055c371d8"
_CASE_COUNT = 138
_PLATFORM_COUNT = 6
_ARTIFACT_ID = 15944898348
_AGGREGATE_SHA256 = "2f8883670efab817cf56594bf2db4b15bf97d058dcf6e47e8ba2ebc1e7bd6fa0"
_XML_REPORTS = {
    "elf-arm-32": ("elf-arm-32-native.xml", "platform-elf-arm32-47548016561.xml.gz"),
    "elf-arm64": ("elf-arm64-native.xml", "platform-elf-arm64-47548016561.xml.gz"),
    "elf-x86-32": ("elf-x86-32-native.xml", "platform-elf-x86-32-47548016561.xml.gz"),
    "macos-arm64": ("cross-platform-differential.xml", "platform-macos-arm64-47548016561.xml.gz"),
    "macos-x86-64": ("macos-x86-64-differential.xml", "platform-macos-x86-64-47548016561.xml.gz"),
    "windows-pe": ("windows-format-differential.xml", "platform-windows-pe-47548016561.xml.gz"),
}


def _read_gzip_json(path: Path) -> tuple[dict, str]:
    compressed = path.read_bytes()
    content = gzip.decompress(compressed)
    return json.loads(content), hashlib.sha256(content).hexdigest()


def _junit_counts(path: Path) -> tuple[int, int, int, int]:
    root = ElementTree.fromstring(
        gzip.decompress(path.read_bytes()),
        forbid_dtd=True,
        forbid_entities=True,
        forbid_external=True,
    )
    suites = root.findall(".//testsuite")
    return tuple(
        sum(int(suite.get(field, "0")) for suite in suites) for field in ("tests", "failures", "errors", "skipped")
    )


def test_platform_manifest_binds_complete_run_and_source() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    summary, digest = _read_gzip_json(_SUMMARY)

    expect(
        report["run_id"] == _RUN_ID
        and report["source_commit"] == _SOURCE_COMMIT
        and report["conclusion"] == "success"
        and report["jobs"] == {"total": 86, "passed": 86, "failed": 0, "cancelled": 0}
        and report["aggregate_artifact"]["id"] == _ARTIFACT_ID
        and report["aggregate_artifact"]["sha256"] == _AGGREGATE_SHA256
        and digest == report["summary_sha256"]
        and summary["summary"]
        == {"complete_platforms": 6, "incomplete_platforms": [], "platform_count": 6, "status": "complete"}
    )


def test_each_platform_junit_matches_complete_aggregate_evidence() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    summary, _ = _read_gzip_json(_SUMMARY)

    expect(
        report["case_count"] == _CASE_COUNT
        and report["failure_count"] == report["error_count"] == report["skipped_count"] == 0
        and report["platform_count"] == report["complete_platform_count"] == _PLATFORM_COUNT
        and report["support_matrix_evidence_cells"]
        == "104/242 (unchanged; test cases are not counted as new matrix cells)"
    )
    for platform, evidence in summary["platforms"].items():
        report_name, junit_archive = _XML_REPORTS[platform]
        junit_path = _ROOT / "docs" / junit_archive
        junit_bytes = gzip.decompress(junit_path.read_bytes())
        tests, failures, errors, skipped = _junit_counts(junit_path)
        expect(
            evidence["report"] == report_name
            and hashlib.sha256(junit_bytes).hexdigest() == report["reports"][junit_archive]["sha256"]
            and report["platforms"][platform]["status"] == "complete"
            and report["platforms"][platform]["case_count"] == tests == evidence["case_count"]
            and report["platforms"][platform]["failure_count"] == failures == 0
            and report["platforms"][platform]["error_count"] == errors == 0
            and report["platforms"][platform]["skipped_count"] == skipped == 0
            and report["platforms"][platform]["required_case_present"]
            and report["platforms"][platform]["missing_required_case_count"] == 0
            and all(row["status"] == "complete" for row in evidence["pass_evidence"].values())
        )


def test_platform_run_does_not_close_global_readiness_gates() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    parity = readiness["criteria"]["cross_platform_parity"]
    correctness = readiness["criteria"]["published_correctness_results"]

    expect(
        report["readiness_gates"] == {"cross_platform_parity": "open", "published_resistance_results": "open"}
        and parity["status"] == "complete"
        and readiness["criteria"]["published_resistance_results"]["status"] == "not-in-scope"
        and _REPORT.relative_to(_ROOT).as_posix() in parity["evidence"]
        and _REPORT.relative_to(_ROOT).as_posix() in correctness["evidence"]
        and Path(__file__).relative_to(_ROOT).as_posix() in parity["evidence"]
        and Path(__file__).relative_to(_ROOT).as_posix() in correctness["evidence"]
    )
