"""Verify the hash-pinned completed differential campaign evidence."""

from __future__ import annotations

import json
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/differential-run-2026-12-05-47483552811.json"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_REPORT_PATH = _REPORT.relative_to(_ROOT).as_posix()
_TEST_PATH = Path(__file__).relative_to(_ROOT).as_posix()
_SOURCE_COMMIT = "30f7925fbc50ff51b0736b9fa7f145001db57c7b"
_RUN_ID = 47483552811
_COMPLETED_JOBS = 86
_CORE_PASSES = 10
_EXTENDED_PASSES = 12
_EVIDENCE_PERCENT = 100.0
_PLATFORM_COUNT = 6
_DECOMPILER_BLOCKERS = 22
_EXACT_MAIN_CI_JOBS = 19
_LIMITATION_COUNT = 4
_CORE_CLASSIFIED_RUNS = 10860
_CORE_APPLIED_RUNS = 3510
_CORE_OMITTED_RUNS = 7350
_EXTENDED_CLASSIFIED_RUNS = 13032
_EXTENDED_APPLIED_RUNS = 3409
_EXTENDED_OMITTED_RUNS = 9623
_PLATFORM_CASES = 138
_PUBLIC_SAMPLES = 370
_STATIC_RECOVERY_MEASUREMENTS = 2220


def test_differential_campaign_manifest_binds_completed_workflow_artifacts() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    artifacts = report["aggregate_jobs"]

    expect(
        report["source_commit"] == _SOURCE_COMMIT
        and report["workflow"]["run_id"] == _RUN_ID
        and report["workflow"]["conclusion"] == "success"
        and report["workflow"]["completed_jobs"]
        == report["workflow"]["total_jobs"]
        == _COMPLETED_JOBS
        and artifacts["differential_corpus"]["conclusion"] == "success"
        and artifacts["differential_corpus"]["artifact_digest"]
        == "sha256:867e5f956e5bbeb6bb7e1afc55d7c8672561a7c76b6aa2edb3d5119266c5d276"
        and artifacts["platforms"]["artifact_digest"]
        == "sha256:69658215e2b7923bd2e85fcb80e220f9a74818bd52c79047296e1f3294e57ae8"
        and artifacts["public_compatibility"]["artifact_digest"]
        == "sha256:3a339503fdacc638366026db5c09ec6ad7bca139ccde8786c20cd0894b8b078"
        and artifacts["vm_semantic_contracts"]["report_sha256"]
        == "c33bbe548a96c91d92b1cea5420179c75a5872f803c0cbd11758e1a511861fcf"
    )


def test_completed_campaign_reports_complete_error_free_bounded_evidence() -> None:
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
        and platforms["failure_count"]
        == platforms["error_count"]
        == platforms["skipped_count"]
        == 0
        and sum(platforms["platforms"].values()) == _PLATFORM_CASES
        and public["sample_count"] == _PUBLIC_SAMPLES
        and public["static_recovery_measurements"] == _STATIC_RECOVERY_MEASUREMENTS
        and public["failure_count"] == 0
        and report["aggregate_jobs"]["differential_corpus"]["maturity_blocker_totals"]["decompiler"]
        == _DECOMPILER_BLOCKERS
    )


def test_bounded_campaign_keeps_global_parity_and_resistance_open() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criteria = readiness["criteria"]

    expect(
        report["exact_main_ci"]["source_commit"] == _SOURCE_COMMIT
        and report["exact_main_ci"]["conclusion"] == "success"
        and report["exact_main_ci"]["passed_jobs"]
        == report["exact_main_ci"]["total_jobs"]
        == _EXACT_MAIN_CI_JOBS
        and report["readiness_at_capture"]["cross_platform_parity"] == "open"
        and report["readiness_at_capture"]["published_resistance_results"] == "open"
        and len(report["limitations"]) >= _LIMITATION_COUNT
        and readiness["status"] == "blocked"
        and criteria["cross_platform_parity"]["status"] == "open"
        and criteria["published_resistance_results"]["status"] == "open"
        and _REPORT_PATH in criteria["cross_platform_parity"]["evidence"]
        and _TEST_PATH in criteria["cross_platform_parity"]["evidence"]
        and _REPORT_PATH in criteria["published_resistance_results"]["evidence"]
        and _TEST_PATH in criteria["published_resistance_results"]["evidence"]
    )
