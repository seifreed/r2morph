"""Pin the current-main repository-only analyzer shard and its limits."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_SUMMARY = _ROOT / "docs/protection-adversarial-local-current-main-repository-shard-01-2026-12-02-7096f07-summary.json"
_REPORT = _ROOT / "docs/protection-adversarial-local-current-main-repository-shard-01-2026-12-02-7096f07.json.gz"
_ARTIFACTS = (
    _ROOT / "docs/protection-adversarial-local-current-main-repository-shard-01-2026-12-02-7096f07-artifacts.tar.gz"
)
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_TEST_PATH = "tests/unit/test_published_current_main_adversarial_repository_shard_01_7096f07.py"
_COMPLETED_TOOLS = {"angr", "custom", "ghidra", "ida-pro", "objdump", "radare2", "unicorn"}
_UNAVAILABLE_TOOLS = {"binary-ninja", "triton"}
_FIXTURE_COUNT = 6
_PASS_COUNT = 22
_PASS_RUN_COUNT = 132
_APPLIED_PASS_RUN_COUNT = 13
_TOOL_ROW_COUNT = 1_188
_COMPLETED_ROWS = 924
_UNAVAILABLE_ROWS = 264


def test_current_main_adversarial_shard_hashes_scope_and_release_policy() -> None:
    summary = json.loads(_SUMMARY.read_text(encoding="utf-8"))
    compressed_report = _REPORT.read_bytes()
    raw_report = gzip.decompress(compressed_report)
    report = json.loads(raw_report)
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criterion = readiness["criteria"]["all_named_adversarial_analyzers"]
    scope = summary["scope"]
    measured = report["summary"]

    expect(
        summary["source_commit"] == "7096f07cbf32e7c491d36360fcfa13162e1ffd5c"
        and summary["source_tree_oids"]
        == {
            "r2morph": "54b5c7eb2cdcf56a684757f0147a539dec05ab87",
            "scripts": "fe2cc00ebdb2682aa3b50583f63e3e50c5acc372",
        }
        and summary["artifacts"]["report_sha256"] == hashlib.sha256(compressed_report).hexdigest()
        and summary["artifacts"]["report_uncompressed_sha256"] == hashlib.sha256(raw_report).hexdigest()
        and report["fixture_shard"] == {"count": 32, "index": 1}
        and report["sample_count"] == scope["fixture_count"] == _FIXTURE_COUNT
        and len(report["pass_names"]) == scope["pass_count"] == _PASS_COUNT
        and measured["expected_pass_runs"] == scope["expected_pass_runs"] == _PASS_RUN_COUNT
        and measured["missing_pass_runs"] == measured["error_pass_runs"] == 0
        and measured["applied_pass_runs"] == scope["applied_pass_runs"] == _APPLIED_PASS_RUN_COUNT
        and measured["expected_tool_runs"] == scope["expected_tool_rows"] == _TOOL_ROW_COUNT
        and measured["completed_tool_runs"] == scope["completed_tool_rows"] == _COMPLETED_ROWS
        and measured["unavailable_tool_runs"] == scope["unavailable_tool_rows"] == _UNAVAILABLE_ROWS
        and measured["error_tool_runs"] == measured["missing_tool_runs"] == 0
        and set(measured["completed_tool_runs_by_tool"]) == _COMPLETED_TOOLS
        and all(measured["completed_tool_runs_by_tool"][tool] == _PASS_RUN_COUNT for tool in _COMPLETED_TOOLS)
        and set(measured["unavailable_tool_runs_by_tool"]) == _UNAVAILABLE_TOOLS
        and all(measured["unavailable_tool_runs_by_tool"][tool] == _PASS_RUN_COUNT for tool in _UNAVAILABLE_TOOLS)
        and criterion["status"] == "complete"
        and "binary-ninja" in criterion["optional_analyzers"]
        and "triton" in criterion["required_analyzers"]
        and summary["artifacts"]["report_path"] in criterion["evidence"]
        and summary["artifacts"]["artifact_bundle_path"] in criterion["evidence"]
        and _SUMMARY.relative_to(_ROOT).as_posix() in criterion["evidence"]
        and _TEST_PATH in criterion["evidence"]
        and summary["limits"]
    )

    observed_fixtures = {
        fixture["name"]: hashlib.sha256((_ROOT / fixture["path"]).read_bytes()).hexdigest()
        for fixture in scope["fixtures"]
    }
    report_fixtures = {sample["original"]: sample["original_sha256"] for sample in report["samples"]}
    expect(observed_fixtures == report_fixtures == {item["name"]: item["sha256"] for item in scope["fixtures"]})


def test_current_main_adversarial_shard_artifact_bundle_matches_report() -> None:
    summary = json.loads(_SUMMARY.read_text(encoding="utf-8"))
    report = json.loads(gzip.decompress(_REPORT.read_bytes()))
    compressed_bundle = _ARTIFACTS.read_bytes()

    expect(summary["artifacts"]["artifact_bundle_sha256"] == hashlib.sha256(compressed_bundle).hexdigest())
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(compressed_bundle)), mode="r:") as bundle:
        manifest_stream = bundle.extractfile("manifest.json")
        expect(manifest_stream is not None, "artifact manifest is missing from replay bundle")
        manifest = json.loads(manifest_stream.read())
        expect(manifest["artifacts"] == report["artifacts"])

        checked: set[str] = set()
        for artifact in report["artifacts"]:
            for path_key, hash_key in (("original", "original_sha256"), ("protected", "protected_sha256")):
                path = artifact[path_key]
                if path in checked:
                    continue
                checked.add(path)
                stream = bundle.extractfile(path)
                expect(stream is not None, f"replay artifact is missing: {path}")
                expect(
                    hashlib.sha256(stream.read()).hexdigest() == artifact[hash_key], f"artifact hash mismatch: {path}"
                )
