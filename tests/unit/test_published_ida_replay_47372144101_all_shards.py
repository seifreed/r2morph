"""Pin the complete local IDA replay of the current-source adversarial run."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from collections import Counter
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/protection-adversarial-idat-replay-2026-12-04-47372144101-all-shards.json"
_BUNDLE = _ROOT / "docs/protection-adversarial-idat-replay-2026-12-04-47372144101-all-shards-inputs.tar.gz"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_REPORT_SHA256 = "7e9534d26647701af9d97682065ce9e0f2c9cf8256709d073f0cb2576f2e8862"
_BUNDLE_SHA256 = "b03f88b2f709e2559f4462a5e2ec0c5af824d230e84a85353c7ca0c6b910d6b0"
_WORKFLOW_RUN = 47372144101
_SOURCE_WORKFLOW_RUN = 47346426795
_SOURCE_COMMIT = "f15edc7e8db2321a4c2980fcd41f7513675cfe47"
_PASS_PAIRS = 7964
_UNIQUE_BINARIES = 2376
_PSEUDOCODE_OUTPUTS = 2367
_NO_PSEUDOCODE = 9
_PAIRS_WITH_BOTH_OUTPUTS = 7937
_PAIRS_PER_PASS = 362
_TIMEOUT_RETRY_COUNT = 3
_TIMEOUT_ATTEMPTS_AT_60_SECONDS = 9
_RETRY_TIMEOUT_SECONDS = 180
_BUNDLE_MEMBERS = 64


def test_current_source_ida_replay_covers_every_adversarial_shard() -> None:
    report_bytes = _REPORT.read_bytes()
    bundle_bytes = _BUNDLE.read_bytes()
    report = json.loads(report_bytes)
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    analyzer_gate = readiness["criteria"]["all_named_adversarial_analyzers"]
    resistance_gate = readiness["criteria"]["published_resistance_results"]
    metrics = report["metrics_by_sha256"]

    expect(
        hashlib.sha256(report_bytes).hexdigest() == _REPORT_SHA256
        and hashlib.sha256(bundle_bytes).hexdigest() == _BUNDLE_SHA256
        and report["workflow_run_id"] == _WORKFLOW_RUN
        and report["source_workflow_run_id"] == _SOURCE_WORKFLOW_RUN
        and report["source_commit"] == _SOURCE_COMMIT
        and report["environment"]["tool_version"] == "9.5.261026.365f1f33"
        and report["input_bundle_sha256"] == _BUNDLE_SHA256
        and analyzer_gate["status"] == "complete"
        and _REPORT.relative_to(_ROOT).as_posix() in analyzer_gate["evidence"]
        and resistance_gate["status"] == "not-in-scope"
        and _REPORT.relative_to(_ROOT).as_posix() in resistance_gate["evidence"]
        and "binary-ninja" in analyzer_gate["optional_analyzers"]
        and "binary-ninja" not in analyzer_gate["required_analyzers"]
    )
    expect(
        report["summary"]["pass_pair_count"] == len(report["pass_pairs"]) == _PASS_PAIRS
        and report["summary"]["unique_binary_count"] == len(metrics) == _UNIQUE_BINARIES
        and report["summary"]["ida_analysis_completed"] == _UNIQUE_BINARIES
        and report["summary"]["ida_analysis_errors"] == 0
        and report["summary"]["decompiler_completed"] == _PSEUDOCODE_OUTPUTS
        and report["summary"]["decompiler_unavailable"] == _NO_PSEUDOCODE
        and report["summary"]["decompiler_errors"] == 0
        and report["summary"]["pairs_with_both_decompiler_outputs"] == _PAIRS_WITH_BOTH_OUTPUTS
        and report["summary"]["pairs_per_pass"] == _PAIRS_PER_PASS
        and report["summary"]["unique_binaries_retried_after_60s_timeout"] == _TIMEOUT_RETRY_COUNT
        and report["summary"]["timeout_attempts_at_60_seconds"] == _TIMEOUT_ATTEMPTS_AT_60_SECONDS
        and report["summary"]["retry_timeout_seconds"] == _RETRY_TIMEOUT_SECONDS
        and set(report["summary"]["no_pseudocode_sha256"])
        == {digest for digest, metric in metrics.items() if metric["decompiler_status"] == "unavailable"}
        and all(metric["status"] == "completed" for metric in metrics.values())
    )

    with tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:gz") as bundle:
        members = {}
        for member in bundle:
            if member.isfile():
                stream = bundle.extractfile(member)
                expect(stream is not None)
                members[member.name] = stream.read()

    expect(len(members) == 2 * len(report["shards"]) == _BUNDLE_MEMBERS)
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
            and shard["benchmark_artifact"] == f"adversarial-benchmark-{index}-{_WORKFLOW_RUN}-1"
            and shard["replay_input_artifact"] == f"adversarial-replay-inputs-{index}-{_WORKFLOW_RUN}-1"
        )
        benchmark, manifest = json.loads(benchmark_bytes), json.loads(manifest_bytes)
        expect(
            manifest["report_sha256"] == shard["benchmark_report_sha256"]
            and len(manifest["artifacts"]) == shard["pass_pair_count"]
            and benchmark["fixture_shard"] == {"index": index, "count": 32}
            and benchmark["summary"]["expected_pass_runs"] == shard["pass_pair_count"]
            and benchmark["summary"]["error_pass_runs"] == benchmark["summary"]["missing_pass_runs"] == 0
        )
        for artifact in manifest["artifacts"]:
            referenced_hashes.update((artifact["original_sha256"], artifact["protected_sha256"]))
            expected_pairs.append({**artifact, "shard_index": index})

    expect(expected_pairs == report["pass_pairs"])
    expect(referenced_hashes == set(metrics))
    expect(
        sum(metric.get("timeout_attempts_at_60_seconds", 0) for metric in metrics.values())
        == _TIMEOUT_ATTEMPTS_AT_60_SECONDS
        and all(
            metric["timeout_attempts_at_60_seconds"] == _TIMEOUT_RETRY_COUNT
            and metric["retry_timeout_seconds"] == _RETRY_TIMEOUT_SECONDS
            for metric in metrics.values()
            if "timeout_attempts_at_60_seconds" in metric
        )
    )
    expect(
        set(Counter(pair["pass_name"] for pair in report["pass_pairs"]).values()) == {_PAIRS_PER_PASS}
        and all(
            metrics[digest]["decompiler_status"] in {"completed", "unavailable"}
            and metrics[digest]["decompiler_error_count"] == 0
            for digest in referenced_hashes
        )
    )
