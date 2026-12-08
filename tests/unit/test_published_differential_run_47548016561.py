"""Verify the current-main differential campaign and its archived reports."""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/differential-run-2026-12-05-47548016561.json"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_SOURCE_COMMIT = "9aadde615bc1a5bf71c6365b576ee10055c371d8"
_RUN_ID = 47548016561
_ARTIFACT_ID = 15946140832
_CORE_TOTALS = (10860, 3510, 7350)
_EXTENDED_TOTALS = (13032, 3409, 9623)
_MATURITY_PASS_COUNT = 22
_PUBLIC_SAMPLE_COUNT = 370
_STATIC_RECOVERY_MEASUREMENTS = 2220
_ARTIFACTS = {
    "differential-corpus-merged-47548016561.json.gz": "differential-corpus-merged.json",
    "extended-maturity-merged-47548016561.json.gz": "extended-maturity-merged.json",
    "maturity-evidence-merged-47548016561.json.gz": "maturity-evidence-merged.json",
    "public-compatibility-merged-47548016561.json.gz": "public-compatibility-merged.json",
    "vm-semantic-contracts-merged-47548016561.json.gz": "vm-semantic-contracts-merged.json",
}


def _archived_report(filename: str) -> tuple[dict, str]:
    compressed = (_ROOT / "docs" / filename).read_bytes()
    content = gzip.decompress(compressed)
    return json.loads(content), hashlib.sha256(content).hexdigest()


def test_campaign_manifest_binds_successful_run_to_exact_source() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))

    expect(
        report["run_id"] == _RUN_ID
        and report["run_attempt"] == 1
        and report["source_commit"] == _SOURCE_COMMIT
        and report["conclusion"] == "success"
        and report["jobs"] == {"total": 86, "passed": 86, "failed": 0, "cancelled": 0}
        and report["aggregate_artifact"]["id"] == _ARTIFACT_ID
        and report["aggregate_artifact"]["name"] == "differential-corpus-merged-47548016561-1"
        and report["aggregate_artifact"]["sha256"] == "f1a86de2c73d4e3856e49a50e16206d73c505e4ee73ffc06d66458f9d7958b88"
    )


def test_archived_reports_match_complete_error_free_campaign_totals() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    hashes = report["aggregate_artifact"]["reports"]
    archived = {}
    for filename in _ARTIFACTS:
        archived[filename], digest = _archived_report(filename)
        expect(digest == hashes[filename])

    core = archived["differential-corpus-merged-47548016561.json.gz"]["campaign_summary"]
    extended = archived["extended-maturity-merged-47548016561.json.gz"]["campaign_summary"]
    expect(
        core["total_classified_runs"]
        == core["total_complete_evidence_runs"]
        == report["core_differential"]["classified_seed_runs"]
        == _CORE_TOTALS[0]
        and core["total_applied_runs"] == _CORE_TOTALS[1]
        and core["total_omitted_runs"] == _CORE_TOTALS[2]
        and core["total_failed_seed_runs"] == core["total_error_runs"] == 0
        and core["total_complete_evidence_missing_runs"] == 0
        and extended["total_classified_runs"]
        == extended["total_complete_evidence_runs"]
        == report["extended_differential"]["classified_seed_runs"]
        == _EXTENDED_TOTALS[0]
        and extended["total_applied_runs"] == _EXTENDED_TOTALS[1]
        and extended["total_omitted_runs"] == _EXTENDED_TOTALS[2]
        and extended["total_failed_seed_runs"] == extended["total_error_runs"] == 0
        and extended["total_complete_evidence_missing_runs"] == 0
    )


def test_public_maturity_evidence_and_readiness_keep_limits_explicit() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    maturity = _archived_report("maturity-evidence-merged-47548016561.json.gz")[0]
    public = _archived_report("public-compatibility-merged-47548016561.json.gz")[0]
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    correctness = readiness["criteria"]["published_correctness_results"]
    parity = readiness["criteria"]["cross_platform_parity"]

    expect(
        report["maturity_evidence"]["pass_count"] == _MATURITY_PASS_COUNT
        and maturity["summary"]["blocker_totals"]
        == {
            "affected_instructions": 0,
            "behavioral_false_positive": 0,
            "composition": 0,
            "decompiler": 22,
            "performance": 0,
        }
        and report["public_compatibility"]["sample_count"] == _PUBLIC_SAMPLE_COUNT
        and report["public_compatibility"]["static_recovery_measurements"] == _STATIC_RECOVERY_MEASUREMENTS
        and public["matrix"]["failed_samples"] == 0
        and public["static_recovery"]["failed_samples"] == 0
        and correctness["status"] == "complete"
        and parity["status"] == "complete"
        and readiness["criteria"]["published_resistance_results"]["status"] == "not-in-scope"
        and _REPORT.relative_to(_ROOT).as_posix() in correctness["evidence"]
        and _REPORT.relative_to(_ROOT).as_posix() in parity["evidence"]
        and Path(__file__).relative_to(_ROOT).as_posix() in correctness["evidence"]
        and Path(__file__).relative_to(_ROOT).as_posix() in parity["evidence"]
    )
