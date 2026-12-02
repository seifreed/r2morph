"""Pin the final IDA Pro replay batch for the corrected workflow."""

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
_STEM = "protection-adversarial-current-main-ida-shards-16-28-29-30-31-2026-12-02-8c8cd25"
_SUMMARY = _ROOT / "docs" / f"{_STEM}-summary.json"
_REPORT = _ROOT / "docs" / f"{_STEM}.json.gz"
_INPUTS = _ROOT / "docs" / f"{_STEM}-inputs.tar.gz"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_TEST_PATH = "tests/unit/test_published_current_main_adversarial_ida_shards_16_28_29_30_31.py"
_SHARD_ROWS = {16: 242, 28: 242, 29: 242, 30: 242, 31: 242}
_WORKFLOW_RUN = 46804665651
_SUMMARY_SHA256 = "8c59cc8608a1e0717ebe7f158d6e3dbf5b3af03d3b06136bb9db197b18dad7e8"
_REPORT_SHA256 = "8186d64bb6a7e93d639415ef53ead96d674ba3eae117cbe29f427b3d8dc6eb2d"
_INPUTS_SHA256 = "619d3f9db0a7dbc5c8b7ea48dc63eb3d60e21494803b53cebf123a2d285899f9"


def test_current_main_adversarial_ida_shards_are_complete_and_hash_bound() -> None:
    summary_bytes = _SUMMARY.read_bytes()
    summary = json.loads(summary_bytes)
    report = json.loads(gzip.decompress(_REPORT.read_bytes()))
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criterion = readiness["criteria"]["all_named_adversarial_analyzers"]
    expected_rows = sum(_SHARD_ROWS.values())

    expect(
        summary["measurement"] == report["measurement"] == "current-main-adversarial-ida-replay"
        and summary["workflow_run"] == report["workflow_run"] == _WORKFLOW_RUN
        and summary["source_commit"] == report["source_commit"] == "8c8cd256038559e9f3abdb4e15bece806f11f600"
        and summary["shards"] == report["shards"] == list(_SHARD_ROWS)
        and summary["pass_rows"] == report["summary"]["pass_rows"] == len(report["rows"]) == expected_rows
        and summary["ida"]["version"] == report["tool_version"] == "IDA Pro 9.5"
        and summary["ida"]["completed_rows"] == expected_rows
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
        and summary["artifacts"]
        == {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in (_REPORT, _INPUTS)}
    )
    expect(
        summary["ida"]["retried_rows"] == 1
        and report["replay_retries"] == summary["ida"]["replay_retries"]
        and report["replay_retries"]
        == [
            {
                "shard": 28,
                "fixture": "generated_threads_gcc-static-o2",
                "pass_name": "ControlFlowFlattening",
                "original_sha256": "687f2610c7ec1d589d267a2dfb0c382351e01ff3010c2a1db7ee2c3d8a554811",
                "protected_sha256": "0b2a2f19b1141a7a60ecdcc450143a0bc6ed1f829b642c806bc08cd745506b3b",
                "attempts": [
                    {"status": "timeout", "timeout_seconds": 60},
                    {"status": "completed", "timeout_seconds": 300},
                ],
                "final_original_duration_seconds": 56.47298091597622,
                "final_protected_duration_seconds": 58.12586516700685,
                "final_error_count": 0,
            }
        ]
    )
    expect(
        all(
            row["status"] == row["original"]["status"] == row["protected"]["status"] == "completed"
            and row["original"]["decompiler_error_count"] == row["protected"]["decompiler_error_count"] == 0
            for row in report["rows"]
        )
    )

    measured_pairs = [
        (row["shard"], row["fixture"], row["pass_name"], row["original_sha256"], row["protected_sha256"])
        for row in report["rows"]
    ]
    with tarfile.open(fileobj=io.BytesIO(_INPUTS.read_bytes()), mode="r:gz") as bundle:
        bundle_members = {}
        for member in bundle:
            stream = bundle.extractfile(member)
            expect(stream is not None)
            bundle_members[member.name] = stream.read()
        expected_pairs = []
        for shard, row_count in _SHARD_ROWS.items():
            prefix = f"shard-{shard:02d}"
            ci_report_bytes = bundle_members.get(f"{prefix}/ci-report.json")
            manifest_bytes = bundle_members.get(f"{prefix}/manifest.json")
            expect(ci_report_bytes is not None and manifest_bytes is not None)
            ci_report, manifest = json.loads(ci_report_bytes), json.loads(manifest_bytes)
            source = next(item for item in summary["source_reports"] if item["shard"] == shard)
            expect(
                hashlib.sha256(ci_report_bytes).hexdigest() == source["ci_report_sha256"]
                and hashlib.sha256(manifest_bytes).hexdigest() == source["input_manifest_sha256"]
                and ci_report["fixture_shard"] == {"index": shard, "count": 32}
                and ci_report["summary"]["expected_pass_runs"] == row_count
                and ci_report["summary"]["error_pass_runs"] == ci_report["summary"]["missing_pass_runs"] == 0
                and source["pass_rows"] == row_count
                and source["ida_completed_rows"] == row_count
                and source["ida_error_rows"] == source["ida_unavailable_rows"] == 0
                and len(manifest["artifacts"]) == row_count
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
                    binary = bundle_members.get(member_path)
                    expect(binary is not None, f"replay input is missing: {member_path}")
                    expect(hashlib.sha256(binary).hexdigest() == artifact[hash_key], member_path)

    expect(Counter(measured_pairs) == Counter(expected_pairs))
