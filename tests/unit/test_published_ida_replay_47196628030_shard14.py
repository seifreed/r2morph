"""Integrity checks for the current-source local IDA replay of shard 14."""

from __future__ import annotations

import gzip
import hashlib
import json
from collections import Counter
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/protection-adversarial-idat-replay-2026-12-03-47196628030-shard14.json"
_BENCHMARK = _ROOT / "docs/protection-adversarial-benchmark-shard14-2026-12-03-47196628030.json.gz"
_MANIFEST = _ROOT / "docs/protection-adversarial-idat-replay-2026-12-03-47196628030-shard14-manifest.json"
_SOURCE_COMMIT = "61bcc71fb7386cb48f26319bde1223f8c26f4744"
_RUN_ID = 47196628030
_SHARD = {"count": 32, "index": 14, "fixture_count": 11, "pass_pair_count": 242}
_UNIQUE_BINARY_COUNT = 83
_PAIRS_WITH_DECOMPILATION = 241
_UNCHANGED_EXIT_CODE = 42
_BLOCK_REORDERING = "BlockReordering"
_NO_PSEUDOCODE = "cb58a94de6db98e5c7b0dfdb165f5b2388d50ba74c0e3facfaf0ede091e3c2df"


def test_current_source_ida_replay_is_hash_bound_and_records_limited_decompilation() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    benchmark_bytes = gzip.decompress(_BENCHMARK.read_bytes())
    benchmark = json.loads(benchmark_bytes)
    manifest_bytes = _MANIFEST.read_bytes()
    manifest = json.loads(manifest_bytes)

    expect(report["source_commit"] == _SOURCE_COMMIT)
    expect(report["workflow_run_id"] == _RUN_ID)
    expect(report["benchmark_report"] == _BENCHMARK.relative_to(_ROOT).as_posix())
    expect(report["benchmark_report_sha256"] == hashlib.sha256(benchmark_bytes).hexdigest())
    expect(report["replay_input_manifest"] == _MANIFEST.relative_to(_ROOT).as_posix())
    expect(report["replay_input_manifest_sha256"] == hashlib.sha256(manifest_bytes).hexdigest())
    expect(manifest["report_sha256"] == report["benchmark_report_sha256"])
    expect(report["fixture_shard"] == _SHARD)
    expect(report["environment"]["tool_version"] == "9.5.261026.365f1f33")

    metrics = report["metrics_by_sha256"]
    pairs = report["pass_pairs"]
    expect(len(metrics) == _UNIQUE_BINARY_COUNT)
    expect(len(pairs) == _SHARD["pass_pair_count"])
    expect(all(row["status"] == "completed" for row in metrics.values()))
    expect(all(row["decompiler_error_count"] == 0 for row in metrics.values()))
    expect(set(row["decompiler_status"] for row in metrics.values()) == {"completed", "unavailable"})
    expect(metrics[_NO_PSEUDOCODE]["functions"] == 0)
    expect(metrics[_NO_PSEUDOCODE]["decompiler_status"] == "unavailable")
    expect(metrics[_NO_PSEUDOCODE]["decompiler_entrypoints"] == 0)
    expect(report["summary"]["ida_analysis_errors"] == 0)
    expect(report["summary"]["decompiler_unavailable"] == 1)
    expect(report["summary"]["pairs_with_both_decompiler_outputs"] == _PAIRS_WITH_DECOMPILATION)

    manifest_pairs = {
        (row["original_name"], row["pass_name"], row["original_sha256"], row["protected_sha256"])
        for row in manifest["artifacts"]
    }
    replay_pairs = {
        (row["original_name"], row["pass_name"], row["original_sha256"], row["protected_sha256"]) for row in pairs
    }
    expect(replay_pairs == manifest_pairs)
    expect(set(Counter(row["pass_name"] for row in pairs).values()) == {11})
    expect({row[hash_key] for row in pairs for hash_key in ("original_sha256", "protected_sha256")} == set(metrics))

    sample = next(row for row in benchmark["samples"] if row["original"] == "elf_vm_incdecsynth_x86_64")
    block_reordering = next(row for row in sample["passes"] if row["pass_name"] == _BLOCK_REORDERING)
    expect(block_reordering["status"] == "applied")
    expect(block_reordering["protected_sha256"] == _NO_PSEUDOCODE)
    tools = {row["tool"]: row for row in sample["tools"] if row["pass_name"] == _BLOCK_REORDERING}
    expect(tools["unicorn"]["status"] == "completed")
    expect(
        tools["unicorn"]["original"]["exit_code"] == tools["unicorn"]["protected"]["exit_code"] == _UNCHANGED_EXIT_CODE
    )
    for tool_name in ("radare2", "angr", "ghidra"):
        expect(tools[tool_name]["protected"]["decompiler_entrypoints"] > 0)
