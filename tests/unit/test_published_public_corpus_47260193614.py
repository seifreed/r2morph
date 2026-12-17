"""Verify the hash-pinned public compatibility corpus aggregate."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/public-compatibility-corpus-2026-12-04-47260193614.json"
_AGGREGATE = _ROOT / "docs/public-compatibility-aggregate-2026-12-04-47260193614.json"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_RUN_ID = 47260193614
_JOB_ID = 144808398160
_ARTIFACT_ID = 15809102317
_SHARD_COUNT = 4
_SAMPLE_COUNT = 370
_STATIC_RECOVERY_MEASUREMENTS = 2220
_AGGREGATE_SHA256 = "005cb955ff08fb81a11a3f259dfda829db63bc7b7be64705ffca2382314315df"


def test_public_corpus_aggregate_manifest_binds_run_job_and_artifact() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))

    expect(
        report["source_commit"] == "81ebab85b2be49dedb4294d4ff1462c2362d350d"
        and report["workflow"]["run_id"] == _RUN_ID
        and report["workflow"]["status_at_capture"] == "in_progress"
        and report["job"]["job_id"] == _JOB_ID
        and report["job"]["conclusion"] == "success"
        and report["artifact"]["id"] == _ARTIFACT_ID
        and report["artifact"]["digest"] == "sha256:8496b313fec64a2f5abc2e7de03ba5ade818ae8bfa73c66ec50b963a36112ab8"
        and report["aggregate_report"]["sha256"] == _AGGREGATE_SHA256
    )


def test_public_corpus_aggregate_has_complete_zero_failure_coverage() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    aggregate = json.loads(_AGGREGATE.read_text(encoding="utf-8"))

    expect(hashlib.sha256(_AGGREGATE.read_bytes()).hexdigest() == _AGGREGATE_SHA256)
    expect(
        aggregate["status"] == "passed"
        and aggregate["shards"] == report["aggregate_report"]["shards"] == _SHARD_COUNT
        and aggregate["sample_count"] == report["aggregate_report"]["sample_count"] == _SAMPLE_COUNT
        and report["aggregate_report"]["static_recovery_measurements"] == _STATIC_RECOVERY_MEASUREMENTS
        and aggregate["differential_failed_samples"] == 0
        and aggregate["static_recovery_failed_samples"] == 0
        and aggregate["passes"] == report["aggregate_report"]["passes"]
    )


def test_public_corpus_partial_aggregate_keeps_global_gates_open() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))

    expect(
        report["limitations"]
        and readiness["status"] == "blocked"
        and readiness["criteria"]["cross_platform_parity"]["status"] == "complete"
        and readiness["criteria"]["published_resistance_results"]["status"] == "not-in-scope"
    )
