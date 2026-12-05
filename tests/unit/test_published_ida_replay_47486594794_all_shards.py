"""Pin the complete local IDA replay of the December 5 adversarial campaign."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from collections import Counter
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT_PATH = "docs/protection-adversarial-idat-replay-2026-12-05-47486594794-all-shards.json"
_BUNDLE_PATH = "docs/protection-adversarial-idat-replay-2026-12-05-47486594794-all-shards-inputs.tar.gz"
_MERGED_PATH = "docs/protection-adversarial-idat-replay-2026-12-05-47486594794-all-shards-merged.json.gz"
_REPORT_SHA256 = "4284790c4f0b1245cc8d5daf3ddba979b7b1b789484094016139a74aa7a33794"
_BUNDLE_SHA256 = "3552b89df6641f5b9c3a9656c5dac1e7f8fe56e29bce81fd2ce75eacaa73246f"
_MERGED_SHA256 = "c8dc9ee1a4744a7aeb025a8437a9daba7f5334cc3dd302d70267084fed3187ae"
_WORKFLOW_RUN = 47486594794
_SOURCE_WORKFLOW_RUN = 47467099240
_SOURCE_COMMIT = "30f7925fbc50ff51b0736b9fa7f145001db57c7b"
_PASS_PAIRS = 7964
_UNIQUE_BINARIES = 2376
_DECOMPILER_OUTPUTS = 2367
_NO_PSEUDOCODE = 9
_PAIRS_WITH_BOTH_OUTPUTS = 7937
_PAIRS_PER_PASS = 362
_INITIAL_TIMEOUT_COUNT = 39
_RETRY_TIMEOUT_SECONDS = 180
_WORKFLOW_JOBS = 33
_SHARDS = 32
_BUNDLE_MEMBERS = 64


def test_current_source_ida_replay_covers_every_adversarial_shard() -> None:
    report_bytes = (_ROOT / _REPORT_PATH).read_bytes()
    bundle_bytes = (_ROOT / _BUNDLE_PATH).read_bytes()
    merged_bytes = (_ROOT / _MERGED_PATH).read_bytes()
    report = json.loads(report_bytes)
    readiness = json.loads((_ROOT / "docs/one-zero-readiness.json").read_text(encoding="utf-8"))
    analyzer_gate = readiness["criteria"]["all_named_adversarial_analyzers"]
    resistance_gate = readiness["criteria"]["published_resistance_results"]
    metrics = report["metrics_by_sha256"]
    summary = report["summary"]

    expect(
        hashlib.sha256(report_bytes).hexdigest() == _REPORT_SHA256
        and hashlib.sha256(bundle_bytes).hexdigest() == _BUNDLE_SHA256
        and hashlib.sha256(merged_bytes).hexdigest() == _MERGED_SHA256
        and report["workflow_run_id"] == _WORKFLOW_RUN
        and report["source_workflow_run_id"] == _SOURCE_WORKFLOW_RUN
        and report["source_commit"] == _SOURCE_COMMIT
        and report["environment"]["tool_version"] == "9.5.261026.365f1f33"
        and report["input_bundle_sha256"] == _BUNDLE_SHA256
        and analyzer_gate["status"] == "complete"
        and resistance_gate["status"] == "open"
        and readiness["blocking_criteria"] == ["cross_platform_parity", "published_resistance_results"]
    )
    expect(
        summary["pass_pair_count"] == len(report["pass_pairs"]) == _PASS_PAIRS
        and summary["unique_binary_count"] == len(metrics) == _UNIQUE_BINARIES
        and summary["ida_analysis_completed"] == _UNIQUE_BINARIES
        and summary["ida_analysis_errors"] == summary["decompiler_errors"] == 0
        and summary["decompiler_completed"] == _DECOMPILER_OUTPUTS
        and summary["decompiler_unavailable"] == _NO_PSEUDOCODE
        and summary["pairs_with_both_decompiler_outputs"] == _PAIRS_WITH_BOTH_OUTPUTS
        and summary["pairs_per_pass"] == _PAIRS_PER_PASS
        and summary["initial_timeout_count_at_60_seconds"] == _INITIAL_TIMEOUT_COUNT
        and summary["retry_timeout_seconds"] == _RETRY_TIMEOUT_SECONDS
        and summary["workflow_conclusion"] == "success"
        and summary["workflow_jobs_completed"] == _WORKFLOW_JOBS
        and Counter(metric["status"] for metric in metrics.values()) == {"completed": _UNIQUE_BINARIES}
    )

    with tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:gz") as bundle:
        members = {member.name: bundle.extractfile(member).read() for member in bundle if member.isfile()}
    expect(len(members) == _BUNDLE_MEMBERS and len(report["shards"]) == _SHARDS)

    expected_pairs = []
    referenced_hashes = set()
    for shard in report["shards"]:
        index = shard["index"]
        prefix = f"shard-{index:02d}"
        benchmark_bytes = members[f"{prefix}/benchmark.json"]
        manifest_bytes = members[f"{prefix}/manifest.json"]
        expect(
            hashlib.sha256(benchmark_bytes).hexdigest() == shard["benchmark_report_sha256"]
            and hashlib.sha256(manifest_bytes).hexdigest() == shard["replay_input_manifest_sha256"]
        )
        benchmark, manifest = json.loads(benchmark_bytes), json.loads(manifest_bytes)
        expect(
            manifest["report_sha256"] == shard["benchmark_report_sha256"]
            and len(manifest["artifacts"]) == shard["pass_pair_count"]
            and benchmark["fixture_shard"] == {"index": index, "count": 32}
            and benchmark["summary"]["error_pass_runs"] == benchmark["summary"]["missing_pass_runs"] == 0
        )
        for artifact in manifest["artifacts"]:
            referenced_hashes.update((artifact["original_sha256"], artifact["protected_sha256"]))
            expected_pairs.append({**artifact, "shard_index": index})

    expect(expected_pairs == report["pass_pairs"] and referenced_hashes == set(metrics))
    expect(set(Counter(pair["pass_name"] for pair in report["pass_pairs"]).values()) == {_PAIRS_PER_PASS})
    expect(
        sum(
            metrics[pair["original_sha256"]]["decompiler_status"] == "completed"
            and metrics[pair["protected_sha256"]]["decompiler_status"] == "completed"
            for pair in report["pass_pairs"]
        )
        == summary["pairs_with_both_decompiler_outputs"]
    )

    with gzip.open(io.BytesIO(merged_bytes), "rt", encoding="utf-8") as stream:
        merged = json.load(stream)
    ida = merged["tool_summary"]["ida-pro"]
    expect(
        ida["completed"] == _PASS_PAIRS
        and ida["errors"] == ida["unavailable"] == 0
        and merged["summary"]["error_pass_runs"] == merged["summary"]["missing_pass_runs"] == 0
        and merged["summary"]["unavailable_tools"] == ["binary-ninja"]
    )
    for gate in (analyzer_gate, resistance_gate):
        expect({_REPORT_PATH, _BUNDLE_PATH, _MERGED_PATH, f"tests/unit/{Path(__file__).name}"} <= set(gate["evidence"]))
