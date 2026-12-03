"""Integrity checks for the local IDA replay of adversarial shards 0 and 9."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT_PATH = _ROOT / "docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shards-00-09.json"
_SOURCE_COMMIT = "906279d1df47da76ce699a5affbf6d084f4a9723"
_RUN_ID = 47097582326
_IDA_VERSION = "9.5.261026.365f1f33"
_SHARDS = (0, 9)
_TOTAL_PAIR_COUNT = 528
_UNIQUE_BINARY_COUNT = 170
_PAIR_COUNT_PER_SHARD = 264
_PAIRS_PER_PASS = 24


def test_published_ida_replay_is_complete_and_hash_bound() -> None:
    report = json.loads(_REPORT_PATH.read_text(encoding="utf-8"))

    expect(report["source_commit"] == _SOURCE_COMMIT)
    expect(report["workflow_run_id"] == _RUN_ID)
    expect(report["environment"]["tool_version"] == _IDA_VERSION)
    expect(report["fixture_shards"]["indices"] == list(_SHARDS))
    expect(report["summary"]["pass_pair_count"] == _TOTAL_PAIR_COUNT)
    expect(report["summary"]["unique_binary_count"] == _UNIQUE_BINARY_COUNT)
    expect(report["summary"]["ida_analysis_completed"] == _UNIQUE_BINARY_COUNT)
    expect(report["summary"]["decompiler_completed"] == _UNIQUE_BINARY_COUNT)
    expect(report["summary"]["decompiler_unavailable"] == 0)
    expect(report["summary"]["decompiler_errors"] == 0)

    metrics = report["metrics_by_sha256"]
    expect(len(metrics) == _UNIQUE_BINARY_COUNT)
    expect(
        all(
            metric["status"] == "completed"
            and metric["decompiler_status"] == "completed"
            and metric["decompiler_entrypoints"] > 0
            and metric.get("decompiler_error_count", 0) == 0
            for metric in metrics.values()
        )
    )

    pairs = report["pass_pairs"]
    expect(len(pairs) == _TOTAL_PAIR_COUNT)
    expect(set(Counter(pair["pass_name"] for pair in pairs).values()) == {_PAIRS_PER_PASS})
    expect(all(pair["original_sha256"] in metrics and pair["protected_sha256"] in metrics for pair in pairs))

    for shard in report["shards"]:
        index = shard["index"]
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
        expect(len(manifest_pairs) == _PAIR_COUNT_PER_SHARD)
        expect(replay_pairs == manifest_pairs)
