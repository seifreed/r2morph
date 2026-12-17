"""Verify the hash-pinned completed differential campaign evidence."""

from __future__ import annotations

import json
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/differential-run-2026-12-04-47260193614.json"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_REPORT_PATH = _REPORT.relative_to(_ROOT).as_posix()
_TEST_PATH = Path(__file__).relative_to(_ROOT).as_posix()
_SOURCE_COMMIT = "81ebab85b2be49dedb4294d4ff1462c2362d350d"
_RUN_ID = 47260193614
_COMPLETED_JOBS = 86
_PLATFORM_CASES = 130
_CORE_PASSES = 10
_CORE_CLASSIFIED_RUNS = 10860
_CORE_APPLIED_RUNS = 3510
_CORE_OMITTED_RUNS = 7350
_EXTENDED_PASSES = 12
_EXTENDED_CLASSIFIED_RUNS = 13032
_EXTENDED_APPLIED_RUNS = 3409
_EXTENDED_OMITTED_RUNS = 9623
_EVIDENCE_PERCENT = 100.0
_PLATFORM_COUNT = 6
_PUBLIC_SAMPLES = 370
_STATIC_RECOVERY_MEASUREMENTS = 2220


def test_differential_campaign_manifest_binds_completed_workflow_artifacts() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))

    expect(
        report["source_commit"] == _SOURCE_COMMIT
        and report["workflow"]["run_id"] == _RUN_ID
        and report["workflow"]["conclusion"] == "success"
        and report["workflow"]["completed_jobs"] == report["workflow"]["total_jobs"] == _COMPLETED_JOBS
        and report["aggregate_jobs"]["differential_corpus"]["conclusion"] == "success"
        and report["aggregate_jobs"]["differential_corpus"]["artifact_digest"]
        == "sha256:cc16bf30d63caab001df2df6180e7c729bb89dd99d9b15e341534a9f08a2feea"
        and report["aggregate_jobs"]["platforms"]["artifact_digest"]
        == "sha256:1dcf41468ee9ccd35c4b91de53521d820bcc292d5b842f8280a31fc845085771"
    )


def test_differential_campaign_has_complete_zero_error_pass_evidence() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    core = report["core_matrix"]
    extended = report["extended_matrix"]
    platforms = report["aggregate_jobs"]["platforms"]
    public = report["aggregate_jobs"]["public_compatibility"]

    expect(
        core["passes"] == core["expected_passes"] == _CORE_PASSES
        and core["classified_runs"] == _CORE_CLASSIFIED_RUNS
        and core["applied_runs"] == _CORE_APPLIED_RUNS
        and core["omitted_runs"] == _CORE_OMITTED_RUNS
        and core["error_runs"] == core["failed_seed_runs"] == 0
        and core["complete_evidence_percent"] == _EVIDENCE_PERCENT
        and extended["passes"] == extended["expected_passes"] == _EXTENDED_PASSES
        and extended["classified_runs"] == _EXTENDED_CLASSIFIED_RUNS
        and extended["applied_runs"] == _EXTENDED_APPLIED_RUNS
        and extended["omitted_runs"] == _EXTENDED_OMITTED_RUNS
        and extended["error_runs"] == extended["failed_seed_runs"] == 0
        and extended["complete_evidence_percent"] == _EVIDENCE_PERCENT
        and platforms["complete_platforms"] == platforms["platform_count"] == _PLATFORM_COUNT
        and platforms["preview_case_count"] == _PLATFORM_CASES
        and platforms["failure_count"] == platforms["error_count"] == platforms["skipped_count"] == 0
        and public["sample_count"] == _PUBLIC_SAMPLES
        and public["static_recovery_measurements"] == _STATIC_RECOVERY_MEASUREMENTS
        and public["failure_count"] == 0
    )


def test_bounded_campaign_does_not_close_global_parity_or_resistance_gates() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criteria = readiness["criteria"]

    expect(
        report["readiness_at_capture"]["cross_platform_parity"] == "open"
        and report["readiness_at_capture"]["published_resistance_results"] == "open"
        and report["limitations"]
        and readiness["status"] == "blocked"
        and criteria["cross_platform_parity"]["status"] == "complete"
        and criteria["published_resistance_results"]["status"] == "not-in-scope"
        and _REPORT_PATH in criteria["cross_platform_parity"]["evidence"]
        and _TEST_PATH in criteria["cross_platform_parity"]["evidence"]
        and _REPORT_PATH in criteria["published_resistance_results"]["evidence"]
        and _TEST_PATH in criteria["published_resistance_results"]["evidence"]
    )
