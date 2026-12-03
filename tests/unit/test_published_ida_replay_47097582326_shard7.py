"""Integrity checks for the local IDA replay of adversarial shard 7."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

from tests.utils.assertions import expect

_REPORT_PATH = (
    Path(__file__).resolve().parents[2] / "docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shard7.json"
)
_ROOT = Path(__file__).resolve().parents[2]
_SOURCE_COMMIT = "906279d1df47da76ce699a5affbf6d084f4a9723"
_RUN_ID = 47097582326
_BENCHMARK_SHA256 = "3c1554963166efb1739ea9c4fc67be6352d0bad5103f6d68fe365540dda85464"
_IDA_VERSION = "9.5.261026.365f1f33"
_SHARD = {"count": 32, "fixture_count": 12, "index": 7, "pass_pair_count": 264}
_UNIQUE_INPUT_COUNT = 87
_PAIRS_PER_PASS = 12


def test_published_ida_replay_is_complete_and_hash_bound() -> None:
    report = json.loads(_REPORT_PATH.read_text(encoding="utf-8"))

    expect(report["source_commit"] == _SOURCE_COMMIT)
    expect(report["workflow_run_id"] == _RUN_ID)
    expect(report["benchmark_report_sha256"] == _BENCHMARK_SHA256)
    expect(report["fixture_shard"] == _SHARD)
    expect(report["environment"]["tool_version"] == _IDA_VERSION)

    manifest_path = _ROOT / report["replay_input_manifest"]
    manifest_bytes = manifest_path.read_bytes()
    expect(hashlib.sha256(manifest_bytes).hexdigest() == report["replay_input_manifest_sha256"])
    manifest = json.loads(manifest_bytes)
    expect(manifest["report_sha256"] == _BENCHMARK_SHA256)

    metrics = report["metrics_by_sha256"]
    expect(len(metrics) == _UNIQUE_INPUT_COUNT)
    expect(
        all(
            result["status"] == "completed"
            and result["decompiler_status"] == "completed"
            and result["decompiler_entrypoints"] > 0
            for result in metrics.values()
        )
    )

    pairs = report["pass_pairs"]
    expect(len(pairs) == _SHARD["pass_pair_count"])
    expect(set(Counter(pair["pass_name"] for pair in pairs).values()) == {_PAIRS_PER_PASS})
    expect(all(pair["original_sha256"] in metrics and pair["protected_sha256"] in metrics for pair in pairs))
    manifest_pairs = {
        (row["original_name"], row["pass_name"], row["original_sha256"], row["protected_sha256"])
        for row in manifest["artifacts"]
    }
    ida_pairs = {
        (row["original_name"], row["pass_name"], row["original_sha256"], row["protected_sha256"]) for row in pairs
    }
    expect(ida_pairs == manifest_pairs)
