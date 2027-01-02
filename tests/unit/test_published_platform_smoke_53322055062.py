"""Immutable bounded platform evidence for candidate faa2fbe9."""

import hashlib
import json
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/platform-evidence-summary-53322055062.json"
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
    expect(hashlib.sha256(raw).hexdigest() == "f046e36eb6d3408146779bc512aa7b9d50d46caf551a54877f7bd18c421c0fe4")
    expect(report["measurement"] == "cross-platform-differential-smoke")
    expect(
        report["workflow_run"]
        == {"run_id": 53322055062, "run_attempt": 1, "source_sha": "faa2fbe9af849ea6e5f4bcca91e9760e0bdccefb"}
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
