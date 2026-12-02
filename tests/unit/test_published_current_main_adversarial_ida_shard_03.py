"""Pin the IDA Pro replay for corrected adversarial workflow shard 3."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from collections import Counter
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_STEM = "protection-adversarial-current-main-shard-03-2026-12-02-8c8cd25"
_SUMMARY = _ROOT / "docs" / f"{_STEM}-summary.json"
_REPORT = _ROOT / "docs" / f"{_STEM}.json.gz"
_CI_BASE = _ROOT / "docs" / f"{_STEM}-ci-base.json.gz"
_REPLAY_BUNDLE = _ROOT / "docs" / f"{_STEM}-replay-inputs.tar.gz"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_TEST_PATH = "tests/unit/test_published_current_main_adversarial_ida_shard_03.py"
_WORKFLOW_RUN = 46804665651
_PASS_ROWS = 264
_SUMMARY_SHA256 = "a51b563a5f4d5d5ddf1640ff096581cddbe21fb1df1b1516b0f3086b15bb65b0"
_REPORT_SHA256 = "4fa46e22c4ecc76c4ce4572c3c576292fe86979453bf9908ff09ce709667e837"
_CI_BASE_SHA256 = "82e865440418cdf952fcc30401622b28df9f23074bef6db75c4d02190dc80168"
_REPLAY_BUNDLE_SHA256 = "79d20e3d3703fe8d4945999d273ed9565f8ff267b500504a4e613a9844443741"


def test_current_main_adversarial_ida_shard_03_is_complete_and_hash_bound() -> None:
    summary = json.loads(_SUMMARY.read_text(encoding="utf-8"))
    report_bytes = gzip.decompress(_REPORT.read_bytes())
    report = json.loads(report_bytes)
    base = json.loads(gzip.decompress(_CI_BASE.read_bytes()))
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criterion = readiness["criteria"]["all_named_adversarial_analyzers"]

    expect(
        summary["measurement"] == "current-main-adversarial-ida-replay"
        and summary["workflow_run"] == _WORKFLOW_RUN
        and summary["source_commit"] == "8c8cd256038559e9f3abdb4e15bece806f11f600"
        and summary["shard"] == {"index": 3, "count": 32}
        and summary["scope"] == {"fixtures": 12, "passes": 22, "pass_rows": _PASS_ROWS}
        and summary["benchmark"]["report_sha256"] == hashlib.sha256(gzip.decompress(_CI_BASE.read_bytes())).hexdigest()
        and summary["ida_replay"]["version"] == "IDA Pro 9.5"
        and summary["ida_replay"]["completed_rows"] == _PASS_ROWS
        and summary["ida_replay"]["errors"] == summary["ida_replay"]["unavailable"] == 0
        and summary["campaign"]["missing_pass_rows"] == 0
        and summary["campaign"]["missing_tool_runs"] == summary["campaign"]["error_tool_runs"] == 0
        and summary["campaign"]["optional_binary_ninja_unavailable_rows"] == _PASS_ROWS
        and criterion["status"] == "complete"
        and _SUMMARY.relative_to(_ROOT).as_posix() in criterion["evidence"]
        and _REPORT.relative_to(_ROOT).as_posix() in criterion["evidence"]
        and _TEST_PATH in criterion["evidence"]
    )
    expect(
        hashlib.sha256(_SUMMARY.read_bytes()).hexdigest() == _SUMMARY_SHA256
        and hashlib.sha256(_REPORT.read_bytes()).hexdigest() == _REPORT_SHA256
        and hashlib.sha256(_CI_BASE.read_bytes()).hexdigest() == _CI_BASE_SHA256
        and hashlib.sha256(_REPLAY_BUNDLE.read_bytes()).hexdigest() == _REPLAY_BUNDLE_SHA256
    )
    expect(
        summary["artifacts"]
        == {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in (_REPORT, _CI_BASE, _REPLAY_BUNDLE)}
    )

    expect(
        base["fixture_shard"] == report["fixture_shard"] == {"index": 3, "count": 32}
        and report["summary"]["expected_pass_runs"] == _PASS_ROWS
        and report["summary"]["completed_tool_runs_by_tool"]["ida-pro"] == _PASS_ROWS
        and report["summary"]["missing_tool_runs"] == report["summary"]["error_tool_runs"] == 0
        and report["summary"]["unavailable_tool_runs_by_tool"]["binary-ninja"] == _PASS_ROWS
    )

    with tarfile.open(fileobj=io.BytesIO(_REPLAY_BUNDLE.read_bytes()), mode="r:gz") as bundle:
        manifest_stream = bundle.extractfile("manifest.json")
        expect(manifest_stream is not None, "replay input manifest is missing")
        manifest_bytes = manifest_stream.read()
        manifest = json.loads(manifest_bytes)
        artifact_hashes = {
            member.name: hashlib.sha256(bundle.extractfile(member).read()).hexdigest()
            for member in bundle.getmembers()
            if member.isfile() and member.name != "manifest.json"
        }

    expected_pairs = [
        (
            artifact["pass_name"],
            artifact["original_sha256"],
            artifact["protected_sha256"],
        )
        for artifact in manifest["artifacts"]
    ]
    expect(
        summary["benchmark"]["manifest_sha256"] == hashlib.sha256(manifest_bytes).hexdigest()
        and all(
            artifact_hashes.get(artifact[path_key]) == artifact[hash_key]
            for artifact in manifest["artifacts"]
            for path_key, hash_key in (("original", "original_sha256"), ("protected", "protected_sha256"))
        ),
        "replay input binaries do not match their SHA-256 manifest",
    )
    measured_pairs = [
        (row["pass_name"], row["original_sha256"], row["protected_sha256"])
        for row in report["replay_measurements"]
        if row["tools"] == ["ida-pro"]
    ]
    measured_rows = [row for row in report["replay_measurements"] if row["tools"] == ["ida-pro"]]
    expect(
        len(manifest["artifacts"]) == len(measured_rows) == _PASS_ROWS
        and Counter(measured_pairs) == Counter(expected_pairs)
    )
