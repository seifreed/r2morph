"""Integrity checks for the local IDA replay of adversarial shards 4 and 23."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT_PATH = _ROOT / "docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shards-04-23.json"
_RUN_ID = 47097582326
_SHARDS = {4: (12, 264), 23: (11, 242)}
_PAIR_COUNT = 506
_PAIRS_PER_PASS = 23
_UNIQUE_BINARY_COUNT = 180
_DECOMPILER_COMPLETED = 179
_DECOMPILER_UNAVAILABLE = 1
_UNAVAILABLE_HASH = "14d6d36a34d86378b3333dd15cad8769ddf2f0041e4ef055fde5700231d3ff4c"


def test_published_ida_replay_is_complete_and_hash_bound() -> None:
    report = json.loads(_REPORT_PATH.read_text(encoding="utf-8"))

    expect(report["source_commit"] == "906279d1df47da76ce699a5affbf6d084f4a9723")
    expect(report["workflow_run_id"] == _RUN_ID)
    expect(report["environment"]["tool_version"] == "9.5.261026.365f1f33")
    expect(report["fixture_shards"]["indices"] == list(_SHARDS))
    expect(report["summary"]["pass_pair_count"] == _PAIR_COUNT)
    expect(report["summary"]["pairs_per_pass"] == _PAIRS_PER_PASS)
    expect(report["summary"]["unique_binary_count"] == _UNIQUE_BINARY_COUNT)
    expect(report["summary"]["ida_analysis_completed"] == _UNIQUE_BINARY_COUNT)
    expect(report["summary"]["decompiler_completed"] == _DECOMPILER_COMPLETED)
    expect(report["summary"]["decompiler_unavailable"] == _DECOMPILER_UNAVAILABLE)
    expect(report["summary"]["decompiler_errors"] == 0)
    expect(report["summary"]["pairs_with_both_decompiler_outputs"] == _PAIR_COUNT - 1)

    metrics = report["metrics_by_sha256"]
    expect(len(metrics) == _UNIQUE_BINARY_COUNT)
    expect(
        all(
            metric["status"] == "completed" and metric.get("decompiler_error_count", 0) == 0
            for metric in metrics.values()
        )
    )
    expect(sum(metric["decompiler_status"] == "completed" for metric in metrics.values()) == _DECOMPILER_COMPLETED)
    expect(sum(metric["decompiler_status"] == "unavailable" for metric in metrics.values()) == _DECOMPILER_UNAVAILABLE)
    expect(metrics[_UNAVAILABLE_HASH]["functions"] == 0)
    expect(metrics[_UNAVAILABLE_HASH]["decompiler_entrypoints"] == 0)
    expect(metrics[_UNAVAILABLE_HASH]["decompiler_reason"] == "decompiler produced no pseudocode")

    pairs = report["pass_pairs"]
    expect(len(pairs) == _PAIR_COUNT)
    expect(set(Counter(pair["pass_name"] for pair in pairs).values()) == {_PAIRS_PER_PASS})
    expect(all(pair["original_sha256"] in metrics and pair["protected_sha256"] in metrics for pair in pairs))

    shard_rows = {shard["index"]: shard for shard in report["shards"]}
    expect(set(shard_rows) == set(_SHARDS))
    for index, (fixture_count, pair_count) in _SHARDS.items():
        shard = shard_rows[index]
        manifest_path = _ROOT / shard["replay_input_manifest"]
        manifest_bytes = manifest_path.read_bytes()
        expect(hashlib.sha256(manifest_bytes).hexdigest() == shard["replay_input_manifest_sha256"])
        manifest = json.loads(manifest_bytes)
        expect(manifest["report_sha256"] == shard["benchmark_report_sha256"])
        manifest_pairs = {
            (row["original_name"], row["pass_name"], row["original_sha256"], row["protected_sha256"])
            for row in manifest["artifacts"]
        }
        replay_pairs = {
            (row["original_name"], row["pass_name"], row["original_sha256"], row["protected_sha256"])
            for row in pairs
            if row["shard_index"] == index
        }
        expect(shard["fixture_count"] == fixture_count)
        expect(shard["pass_pair_count"] == pair_count)
        expect(len(manifest_pairs) == pair_count)
        expect(replay_pairs == manifest_pairs)
