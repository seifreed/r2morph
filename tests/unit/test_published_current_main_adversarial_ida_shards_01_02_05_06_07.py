"""Pin IDA Pro replay for completed shards in the corrected workflow run."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from collections import Counter
from pathlib import Path, PurePosixPath

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_STEM = "protection-adversarial-current-main-ida-shards-01-02-05-06-07-2026-12-02-8c8cd25"
_SUMMARY = _ROOT / "docs" / f"{_STEM}-summary.json"
_REPORT = _ROOT / "docs" / f"{_STEM}.json.gz"
_INPUTS = _ROOT / "docs" / f"{_STEM}-inputs.tar.gz"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_TEST_PATH = "tests/unit/test_published_current_main_adversarial_ida_shards_01_02_05_06_07.py"
_SHARDS = (1, 2, 5, 6, 7)
_WORKFLOW_RUN = 46804665651
_ROWS_PER_SHARD = 264
_REPORT_SHA256 = "abb3c4839b24c82680a978d408ebdbefea592e17f956fd168171ba4f65f6e078"
_INPUTS_SHA256 = "249747aec27c6cd09a0d6fb858bf7fa0f9e8a48a2ba2d6eb02d2117ca6e299fb"
_SUMMARY_SHA256 = "3bc13b9e40348c627962052653a6a5a214c9bc94c381e3db0f54f5da1ab4988e"


def test_current_main_adversarial_ida_shards_are_complete_and_hash_bound() -> None:
    summary_bytes = _SUMMARY.read_bytes()
    report_bytes = gzip.decompress(_REPORT.read_bytes())
    summary = json.loads(summary_bytes)
    report = json.loads(report_bytes)
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criterion = readiness["criteria"]["all_named_adversarial_analyzers"]

    expect(
        summary["measurement"] == report["measurement"] == "current-main-adversarial-ida-replay"
        and summary["workflow_run"] == report["workflow_run"] == _WORKFLOW_RUN
        and summary["source_commit"] == report["source_commit"] == "8c8cd256038559e9f3abdb4e15bece806f11f600"
        and summary["shards"] == report["shards"] == list(_SHARDS)
        and summary["pass_rows"]
        == report["summary"]["pass_rows"]
        == len(report["rows"])
        == _ROWS_PER_SHARD * len(_SHARDS)
        and summary["ida"]["version"] == report["tool_version"] == "IDA Pro 9.5"
        and summary["ida"]["completed_rows"] == len(report["rows"])
        and summary["ida"]["error_rows"] == summary["ida"]["unavailable_rows"] == 0
        and summary["ida"]["decompiler_error_count"] == 0
        and criterion["status"] == "complete"
        and _SUMMARY.relative_to(_ROOT).as_posix() in criterion["evidence"]
        and _REPORT.relative_to(_ROOT).as_posix() in criterion["evidence"]
        and _INPUTS.relative_to(_ROOT).as_posix() in criterion["evidence"]
        and _TEST_PATH in criterion["evidence"]
    )
    expect(
        hashlib.sha256(summary_bytes).hexdigest() == _SUMMARY_SHA256
        and hashlib.sha256(_REPORT.read_bytes()).hexdigest() == _REPORT_SHA256
        and hashlib.sha256(_INPUTS.read_bytes()).hexdigest() == _INPUTS_SHA256
    )

    expect(
        all(
            row["status"] == row["original"]["status"] == row["protected"]["status"] == "completed"
            and row["original"]["decompiler_error_count"] == row["protected"]["decompiler_error_count"] == 0
            for row in report["rows"]
        )
    )

    with tarfile.open(fileobj=io.BytesIO(_INPUTS.read_bytes()), mode="r:gz") as bundle:
        expected_pairs = []
        for shard, source in zip(_SHARDS, summary["source_reports"], strict=True):
            prefix = f"shard-{shard:02d}"
            report_stream = bundle.extractfile(f"{prefix}/ci-report.json")
            manifest_stream = bundle.extractfile(f"{prefix}/manifest.json")
            expect(report_stream is not None and manifest_stream is not None)
            ci_report_bytes, manifest_bytes = report_stream.read(), manifest_stream.read()
            ci_report, manifest = json.loads(ci_report_bytes), json.loads(manifest_bytes)
            expect(
                hashlib.sha256(ci_report_bytes).hexdigest() == source["ci_report_sha256"]
                and hashlib.sha256(manifest_bytes).hexdigest() == source["input_manifest_sha256"]
                and ci_report["fixture_shard"] == {"index": shard, "count": 32}
                and len(manifest["artifacts"]) == _ROWS_PER_SHARD
            )
            for artifact in manifest["artifacts"]:
                expected_pairs.append(
                    (
                        shard,
                        artifact["original_name"],
                        artifact["pass_name"],
                        artifact["original_sha256"],
                        artifact["protected_sha256"],
                    )
                )
                for path_key, hash_key in (("original", "original_sha256"), ("protected", "protected_sha256")):
                    member_path = str(PurePosixPath(prefix) / "inputs" / artifact[path_key])
                    binary = bundle.extractfile(member_path)
                    expect(binary is not None, f"replay input is missing: {member_path}")
                    expect(hashlib.sha256(binary.read()).hexdigest() == artifact[hash_key], member_path)

    measured_pairs = [
        (row["shard"], row["fixture"], row["pass_name"], row["original_sha256"], row["protected_sha256"])
        for row in report["rows"]
    ]
    expect(Counter(measured_pairs) == Counter(expected_pairs))
