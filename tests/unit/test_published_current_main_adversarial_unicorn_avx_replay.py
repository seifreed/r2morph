"""Pin Unicorn's completed replay of the four AVX campaign gaps."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path, PurePosixPath

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_STEM = "protection-adversarial-current-main-unicorn-avx-replay-2026-12-02-223135c"
_SUMMARY = _ROOT / "docs" / f"{_STEM}-summary.json"
_REPORT = _ROOT / "docs" / f"{_STEM}.json.gz"
_INPUTS = _ROOT / "docs" / f"{_STEM}-inputs.tar.gz"
_SUMMARY_SHA256 = "b83428556d4086a57ed9793566f414dda5286c49ab71e8513cf7b3201cfc1b1d"
_REPORT_SHA256 = "bc27a2418b40dd25001628ea632a7fe73ca07d4852e6229730d5b6a0fc82d133"
_INPUTS_SHA256 = "3803eb1ccbed4459303237d32978db732b45eb01dbf9c6f8b520551691af2b5f"
_WORKFLOW_RUN = 46804665651
_PAIR_COUNT = 4
_ROW_COUNT = 8
_EXPECTED_EXIT_CODE = 42
_PASS_NAME = "CodeVirtualization"  # noqa: S105 — mutation pass label, not a credential.
_COMPLETED = "completed"
_UNAVAILABLE = "unavailable"
_MATCHED = "matched"
_EXPECTED = {
    "elf_vm_vex256_packusdw_mem_x86_64": (
        26,
        "b4212fa01e4907b85d43d4f9fedaf26d3fecbfbacd8fb3b069ff7fe5999be31c",
        "1aa27c5609433dbe944204df6049701995fc9f6c1e0150f04bd11a1985993764",
    ),
    "elf_vm_vex256_packusdw_x86_64": (
        27,
        "29a53acefd4f9f649c0d93a4e88e6dd952b8a9316a41e30df34999be94edea8d",
        "7287cbcf6cf2f31ace54673845796f678fc10edd268124d2c86ba75928d68100",
    ),
    "elf_vm_vex256_unpack_x86_64": (
        28,
        "6f57550090c95edc0a5a12109fe21ef045f981dc047d7359fcd0237a6c988e53",
        "ddafa7d393585777a98e807ea9f75842aa2790a361532dce2dba8b24afaf39f9",
    ),
    "elf_vm_vex_word_shuffle_x86_64": (
        29,
        "98de211a7d227b30f4400a0d7cbc131b0e6d40df2e07337c1e5a03278ad308c0",
        "6b7fa4e488ed076b3c9aaae71adc0c7a36acacffac7f872ce0bf89600f5b8329",
    ),
}


def test_campaign_unicorn_avx_gaps_complete_on_hash_bound_inputs() -> None:
    summary_bytes = _SUMMARY.read_bytes()
    summary = json.loads(summary_bytes)
    report_bytes = _REPORT.read_bytes()
    report = json.loads(gzip.decompress(report_bytes))
    bundle_bytes = _INPUTS.read_bytes()
    expect(
        hashlib.sha256(summary_bytes).hexdigest() == _SUMMARY_SHA256
        and hashlib.sha256(report_bytes).hexdigest() == _REPORT_SHA256
        and hashlib.sha256(bundle_bytes).hexdigest() == _INPUTS_SHA256
        and summary["artifacts"] == {_REPORT.name: _REPORT_SHA256, _INPUTS.name: _INPUTS_SHA256}
    )
    expect(
        summary["workflow_run"] == report["workflow_run"] == _WORKFLOW_RUN
        and summary["campaign_source_commit"]
        == report["campaign_source_commit"]
        == "8c8cd256038559e9f3abdb4e15bece806f11f600"
        and summary["replay_source_commit"]
        == report["replay_source_commit"]
        == "223135ca1733cddb239109a1ad26eae4d2dfd604"
        and summary["tool"] == "Unicorn"
        and report["tool"] == "unicorn"
        and summary["tool_version"] == report["tool_version"] == "2.1.4"
        and summary["pairs"] == report["summary"]["pairs"] == _PAIR_COUNT
        and summary["completed_rows"] == report["summary"]["completed_rows"] == _ROW_COUNT
        and summary["error_rows"] == report["summary"]["error_rows"] == 0
        and summary["unavailable_rows"] == report["summary"]["unavailable_rows"] == 0
        and summary["outcome_mismatches"] == report["summary"]["outcome_mismatches"] == 0
    )

    rows_by_fixture = {row["fixture"]: row for row in report["rows"]}
    expect(set(rows_by_fixture) == set(_EXPECTED))
    with tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:gz") as bundle:
        members = {}
        for member in bundle:
            stream = bundle.extractfile(member)
            expect(stream is not None)
            members[member.name] = stream.read()
        source_by_fixture = {row["fixture"]: row for row in report["source_reports"]}
        for fixture, (shard, original_sha, protected_sha) in _EXPECTED.items():
            row = rows_by_fixture[fixture]
            prefix = f"shard-{shard:02d}"
            ci_bytes = members[f"{prefix}/ci-report.json"]
            manifest_bytes = members[f"{prefix}/manifest.json"]
            source = source_by_fixture[fixture]
            expect(
                hashlib.sha256(ci_bytes).hexdigest() == source["ci_report_sha256"]
                and hashlib.sha256(manifest_bytes).hexdigest() == source["input_manifest_sha256"]
            )
            ci = json.loads(ci_bytes)
            manifest = json.loads(manifest_bytes)
            artifact = next(
                item
                for item in manifest["artifacts"]
                if item["original_name"] == fixture and item["pass_name"] == _PASS_NAME
            )
            sample = next(item for item in ci["samples"] if item["original_sha256"] == original_sha)
            original_ci = next(
                item for item in sample["tools"] if item["tool"] == "unicorn" and item["pass_name"] == _PASS_NAME
            )
            expect(
                artifact["original_sha256"] == original_sha
                and artifact["protected_sha256"] == protected_sha
                and source["shard"] == shard
                and original_ci["status"] == _UNAVAILABLE
                and "unsupported instruction" in original_ci["reason"]
                and row["source_ci_status"] == original_ci["status"]
                and row["original_sha256"] == original_sha
                and row["protected_sha256"] == protected_sha
                and row["shard"] == shard
                and row["pass_name"] == _PASS_NAME
                and row["outcome"] == _MATCHED
            )
            for side, expected_sha in (("original", original_sha), ("protected", protected_sha)):
                binary_path = str(PurePosixPath(prefix) / "inputs" / artifact[side])
                binary = members[binary_path]
                measured = row[side]
                expect(
                    hashlib.sha256(binary).hexdigest() == expected_sha
                    and measured["status"] == _COMPLETED
                    and measured["exit_code"] == _EXPECTED_EXIT_CODE
                    and measured["duration_seconds"] > 0
                )
