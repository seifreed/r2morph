"""Verify the required analyzer union across the corrected 32-shard campaign."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from collections import Counter
from pathlib import Path
from typing import Any

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_DOCS = _ROOT / "docs"
_EXPECTED_ROWS = 7_964
_SHARD_COUNT = 32
_EXPECTED_SHARDS = set(range(_SHARD_COUNT))
_BATCH_COUNT = 6
_UNAVAILABLE_UNICORN_PAIRS = 4
_REPAIRED_UNICORN_ROWS = 8
_CORE_ANALYZERS = {"angr", "custom", "ghidra", "objdump", "radare2", "triton"}
_UNSUPPORTED_UNICORN_FIXTURES = {
    "elf_vm_vex256_packusdw_mem_x86_64",
    "elf_vm_vex256_packusdw_x86_64",
    "elf_vm_vex256_unpack_x86_64",
    "elf_vm_vex_word_shuffle_x86_64",
}
_IDA_SHARD_03_SUMMARY = _DOCS / "protection-adversarial-current-main-shard-03-2026-12-02-8c8cd25-summary.json"
_IDA_SHARD_03_REPORT = _DOCS / "protection-adversarial-current-main-shard-03-2026-12-02-8c8cd25.json.gz"
_IDA_SHARD_03_CI_BASE = _DOCS / "protection-adversarial-current-main-shard-03-2026-12-02-8c8cd25-ci-base.json.gz"
_UNICORN_REPORT = _DOCS / "protection-adversarial-current-main-unicorn-avx-replay-2026-12-02-223135c.json.gz"


def _collect_ci_matrix() -> tuple[set[int], int, dict[str, Counter[str]]]:
    ci_shards: set[int] = set()
    ci_rows = 0
    tool_statuses: dict[str, Counter[str]] = {}

    def consume_ci_report(ci: dict[str, Any]) -> None:
        nonlocal ci_rows
        shard = ci["fixture_shard"]["index"]
        expect(shard not in ci_shards)
        ci_shards.add(shard)
        expected_rows = ci["summary"]["expected_pass_runs"]
        expect(
            ci["fixture_shard"]["count"] == _SHARD_COUNT
            and ci["summary"]["error_pass_runs"] == ci["summary"]["missing_pass_runs"] == 0
            and expected_rows == len(ci["samples"]) * len(ci["pass_names"])
        )
        ci_rows += expected_rows
        for sample in ci["samples"]:
            for row in sample["tools"]:
                tool_statuses.setdefault(row["tool"], Counter())[row["status"]] += 1

    bundles = sorted(_DOCS.glob("protection-adversarial-current-main-ida-shards-*-inputs.tar.gz"))
    expect(len(bundles) == _BATCH_COUNT)
    for bundle_path in bundles:
        stem = bundle_path.name.removesuffix("-inputs.tar.gz")
        summary_path = _DOCS / f"{stem}-summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        bundle_bytes = bundle_path.read_bytes()
        expect(summary["artifacts"][bundle_path.name] == hashlib.sha256(bundle_bytes).hexdigest())
        source_reports = {row["shard"]: row for row in summary["source_reports"]}
        with tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:gz") as bundle:
            for shard in summary["shards"]:
                prefix = f"shard-{shard:02d}"
                ci_bytes = bundle.extractfile(f"{prefix}/ci-report.json").read()
                manifest_bytes = bundle.extractfile(f"{prefix}/manifest.json").read()
                source = source_reports[shard]
                expect(
                    hashlib.sha256(ci_bytes).hexdigest() == source["ci_report_sha256"]
                    and hashlib.sha256(manifest_bytes).hexdigest() == source["input_manifest_sha256"]
                )
                consume_ci_report(json.loads(ci_bytes))

    shard_03_summary = json.loads(_IDA_SHARD_03_SUMMARY.read_text(encoding="utf-8"))
    ci_base_bytes = _IDA_SHARD_03_CI_BASE.read_bytes()
    expect(
        shard_03_summary["artifacts"][_IDA_SHARD_03_CI_BASE.name]
        == hashlib.sha256(ci_base_bytes).hexdigest()
    )
    consume_ci_report(json.loads(gzip.decompress(ci_base_bytes)))
    return ci_shards, ci_rows, tool_statuses


def _collect_ida_replay_rows() -> int:
    ida_rows = 0
    for summary_path in sorted(_DOCS.glob("protection-adversarial-current-main-ida-shards-*-summary.json")):
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        report_path = _DOCS / summary_path.name.replace("-summary.json", ".json.gz")
        report_bytes = report_path.read_bytes()
        expect(summary["artifacts"][report_path.name] == hashlib.sha256(report_bytes).hexdigest())
        report = json.loads(gzip.decompress(report_bytes))
        expect(report["summary"]["completed_rows"] == summary["ida"]["completed_rows"])
        expect(report["summary"]["error_rows"] == report["summary"]["unavailable_rows"] == 0)
        expect(all(row["status"] == "completed" for row in report["rows"]))
        ida_rows += len(report["rows"])
    shard_03_summary = json.loads(_IDA_SHARD_03_SUMMARY.read_text(encoding="utf-8"))
    shard_03_report = json.loads(gzip.decompress(_IDA_SHARD_03_REPORT.read_bytes()))
    shard_03_ida_rows = [row for row in shard_03_report["replay_measurements"] if row["tools"] == ["ida-pro"]]
    expect(
        len(shard_03_ida_rows) == shard_03_summary["ida_replay"]["completed_rows"]
        and shard_03_summary["ida_replay"]["errors"] == shard_03_summary["ida_replay"]["unavailable"] == 0
    )
    return ida_rows + len(shard_03_ida_rows)


def test_current_main_adversarial_required_analyzers_cover_every_campaign_row() -> None:
    ci_shards, ci_rows, tool_statuses = _collect_ci_matrix()
    expect(ci_shards == _EXPECTED_SHARDS and ci_rows == _EXPECTED_ROWS)
    expected_ci_tools = _CORE_ANALYZERS | {"ida-pro", "unicorn", "binary-ninja"}
    expect(set(tool_statuses) == expected_ci_tools)
    expect(all(tool_statuses[name] == {"completed": _EXPECTED_ROWS} for name in _CORE_ANALYZERS))
    expect(tool_statuses["ida-pro"] == {"unavailable": _EXPECTED_ROWS})
    expect(
        tool_statuses["unicorn"]
        == {"completed": _EXPECTED_ROWS - _UNAVAILABLE_UNICORN_PAIRS, "unavailable": _UNAVAILABLE_UNICORN_PAIRS}
    )
    expect(tool_statuses["binary-ninja"] == {"unavailable": _EXPECTED_ROWS})

    expect(_collect_ida_replay_rows() == _EXPECTED_ROWS)

    unicorn_report = json.loads(gzip.decompress(_UNICORN_REPORT.read_bytes()))
    repaired_fixtures = {row["fixture"] for row in unicorn_report["rows"]}
    expect(
        repaired_fixtures == _UNSUPPORTED_UNICORN_FIXTURES
        and unicorn_report["summary"]["pairs"] == _UNAVAILABLE_UNICORN_PAIRS
        and unicorn_report["summary"]["completed_rows"] == _REPAIRED_UNICORN_ROWS
        and all(row["outcome"] == "matched" for row in unicorn_report["rows"])
        and tool_statuses["unicorn"]["completed"] + len(repaired_fixtures) == _EXPECTED_ROWS
    )

    readiness = json.loads((_DOCS / "one-zero-readiness.json").read_text(encoding="utf-8"))
    analyzer_gate = readiness["criteria"]["all_named_adversarial_analyzers"]
    expect(
        analyzer_gate["status"] == "complete"
        and _CORE_ANALYZERS | {"ida-pro", "unicorn"} == set(analyzer_gate["required_analyzers"])
        and analyzer_gate["optional_analyzers"] == ["binary-ninja"]
        and "all_named_adversarial_analyzers" not in readiness["blocking_criteria"]
        and readiness["status"] == "blocked"
    )
