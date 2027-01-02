"""Immutable bounded platform evidence for candidate 247605a1."""

import hashlib
import json
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/platform-evidence-summary-53319001847.json"
_TOTAL_CASE_COUNT = 1077
_CASE_COUNTS = {
    "elf-arm-32": 146,
    "elf-arm64": 164,
    "elf-x86-32": 238,
    "elf-x86-64": 35,
    "macos-arm64": 210,
    "macos-x86-64": 111,
    "windows-arm64-pe": 29,
    "windows-pe": 144,
}


def test_published_platform_smoke_preserves_candidate_and_case_evidence() -> None:
    raw = _REPORT.read_bytes()
    report = json.loads(raw)
    expect(hashlib.sha256(raw).hexdigest() == "f5965effbab327b348e6884ac7c0674549b1e335006487ba1ba39710e5677d01")
    expect(report["measurement"] == "cross-platform-differential-smoke")
    expect(
        report["workflow_run"]
        == {"run_id": 53319001847, "run_attempt": 1, "source_sha": "247605a1fbb40acf5000ea2ab60cf9ced89cb183"}
    )
    expect(
        report["summary"]
        == {"platform_count": 8, "complete_platforms": 8, "incomplete_platforms": [], "status": "complete"}
    )
    expect({name: row["case_count"] for name, row in report["platforms"].items()} == _CASE_COUNTS)
    expect(sum(row["case_count"] for row in report["platforms"].values()) == _TOTAL_CASE_COUNT)
    for row in report["platforms"].values():
        expect(row["status"] == "complete")
        expect(row["failure_count"] == row["error_count"] == row["skipped_count"] == 0)
        expect(row["required_case_present"] and row["missing_required_cases"] == [])
        expect(all(evidence["status"] == "complete" for evidence in row["pass_evidence"].values()))
