"""Integrity contract for the current-source adversarial IDA replay."""

import gzip
import hashlib
import json
import tarfile
from pathlib import Path

from tests.utils.assertions import expect

_DOCS = Path(__file__).resolve().parents[2] / "docs"
_STEM = "protection-adversarial-idat-replay-2026-12-04-47275215587"
_CAMPAIGN_RUN_ID = 47275215587
_EXPECTED_JOB_COUNT = 33
_EXPECTED_FIXTURE_COUNT = 362
_EXPECTED_PAIR_COUNT = 7964
_EXPECTED_APPLIED_PAIR_COUNT = 2371
_EXPECTED_UNIQUE_BINARY_COUNT = 2376
_EXPECTED_PSEUDOCODE_COUNT = 2367
_EXPECTED_NO_PSEUDOCODE_COUNT = 9
_EXPECTED_RETRY_COUNT = 37
_EXPECTED_SHARD_COUNT = 32
_REQUIRED_ANALYZERS = ("angr", "custom", "ghidra", "ida-pro", "objdump", "radare2", "triton", "unicorn")


def test_published_current_source_ida_replay_integrity() -> None:
    summary_path = _DOCS / f"{_STEM}-summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    report_path = _DOCS / f"{_STEM}.json.gz"
    report_bytes = report_path.read_bytes()
    expect(hashlib.sha256(report_bytes).hexdigest() == summary["artifacts"]["merged_report_sha256"])
    with gzip.open(report_path, "rb") as report_file:
        report_bytes = report_file.read()
    expect(hashlib.sha256(report_bytes).hexdigest() == summary["artifacts"]["merged_report_uncompressed_sha256"])
    report = json.loads(report_bytes)

    campaign = summary["campaign"]
    summary_results = summary["results"]
    campaign_summary = report["summary"]
    expect(
        campaign["run_id"] == _CAMPAIGN_RUN_ID
        and campaign["jobs_completed"] == campaign["jobs_expected"] == _EXPECTED_JOB_COUNT
        and report["sample_count"] == summary_results["fixtures"] == _EXPECTED_FIXTURE_COUNT
        and campaign_summary["expected_pass_runs"] == summary_results["pass_pairs"] == _EXPECTED_PAIR_COUNT
        and campaign_summary["applied_pass_runs"]
        == summary_results["applied_pass_pairs"]
        == _EXPECTED_APPLIED_PAIR_COUNT
        and campaign_summary["completed_tool_runs_by_tool"]["ida-pro"] == _EXPECTED_PAIR_COUNT
        and set(summary_results["completed_analyzers"]) == set(_REQUIRED_ANALYZERS)
        and summary_results["completed_rows_by_analyzer"]
        == {tool: _EXPECTED_PAIR_COUNT for tool in _REQUIRED_ANALYZERS}
        and campaign_summary["error_tool_runs"] == 0
        and summary_results["unique_binary_sha256_count"]
        == summary_results["ida_completed_binary_count"]
        == _EXPECTED_UNIQUE_BINARY_COUNT
        and summary_results["ida_analysis_errors"] == summary_results["ida_decompiler_errors"] == 0
        and summary_results["ida_pseudocode_binaries"] == _EXPECTED_PSEUDOCODE_COUNT
        and summary_results["ida_no_pseudocode_binaries"] == _EXPECTED_NO_PSEUDOCODE_COUNT
        and summary_results["ida_first_attempt_timeouts_retried"]
        == summary_results["ida_retries_completed"]
        == _EXPECTED_RETRY_COUNT
        and summary_results["open_release_gates"] == ["cross_platform_parity", "published_resistance_results"]
        and summary_results["binary_ninja"]["required"] is False
        and "binary-ninja" in campaign_summary["tools_without_full_completion"]
    )
    readiness = json.loads((_DOCS / "one-zero-readiness.json").read_text(encoding="utf-8"))
    expect(
        readiness["status"] == "blocked"
        and readiness["criteria"]["cross_platform_parity"]["status"] == "complete"
        and readiness["criteria"]["published_resistance_results"]["status"] == "not-in-scope"
        and "docs/release-blockers.md" in readiness["criteria"]["cross_platform_parity"]["evidence"]
        and f"docs/{_STEM}.json.gz" in readiness["criteria"]["published_resistance_results"]["evidence"]
    )

    archive_path = _DOCS / f"{_STEM}-input-manifests.tar.gz"
    archive_bytes = archive_path.read_bytes()
    expect(hashlib.sha256(archive_bytes).hexdigest() == summary["artifacts"]["input_manifest_archive_sha256"])
    expected = {f"shard-{row['shard']:02d}/manifest.json": row for row in summary["artifacts"]["input_manifests"]}
    with tarfile.open(archive_path, "r:gz") as archive:
        members = {member.name: member for member in archive.getmembers() if member.isfile()}
        expect(set(members) == set(expected) and len(members) == _EXPECTED_SHARD_COUNT)
        for name, member in members.items():
            data = archive.extractfile(member)
            if data is None:
                raise ValueError(f"missing archived manifest: {name}")
            manifest_bytes = data.read()
            row = expected[name]
            manifest = json.loads(manifest_bytes)
            expect(
                hashlib.sha256(manifest_bytes).hexdigest() == row["manifest_sha256"]
                and manifest["report_sha256"] == row["benchmark_report_sha256"]
            )
