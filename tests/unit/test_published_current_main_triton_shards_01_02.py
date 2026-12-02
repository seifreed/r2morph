"""Pin the cross-host Triton replay for current-main repository shards 1-2."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/protection-adversarial-triton-current-main-shards-01-02-2026-12-02.json"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_SHARD_BUNDLES = (
    _ROOT / "docs/protection-adversarial-local-current-main-repository-shard-01-2026-12-02-7096f07-artifacts.tar.gz",
    _ROOT / "docs/protection-adversarial-local-current-main-repository-shard-02-2026-12-02-c4b3581-artifacts.tar.gz",
)
_REPORT_SHA256 = "5dfd3632a9789c14a42d9ae27fbf758264a0398b7e9d0a889308792eef8f3134"
_TEST_PATH = "tests/unit/test_published_current_main_triton_shards_01_02.py"
_SHARD_COUNTS = {1: 132, 2: 110}


def test_current_main_triton_replay_is_complete_and_matches_published_pairs() -> None:
    raw_report = _REPORT.read_bytes()
    report = json.loads(raw_report)
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criterion = readiness["criteria"]["all_named_adversarial_analyzers"]

    expect(
        hashlib.sha256(raw_report).hexdigest() == _REPORT_SHA256
        and report["measurement"] == "current-main-triton-cross-host-replay"
        and report["source_commits"]
        == ["7096f07cbf32e7c491d36360fcfa13162e1ffd5c", "c4b358171658c8931a9469f88b473b4e4427d9fe"]
        and report["tool"] == "triton"
        and report["tool_version"] == "1.0.0rc4"
        and report["python"] == "3.12.16"
        and report["platform"].startswith("Linux-")
        and len(report["rows"]) == sum(_SHARD_COUNTS.values())
        and all(sum(row["shard"] == shard for row in report["rows"]) == count for shard, count in _SHARD_COUNTS.items())
        and all(
            row["status"] == "completed"
            and row["original"]["status"] == row["protected"]["status"] == "completed"
            and row["original"]["analyzer_version"] == row["protected"]["analyzer_version"] == "1.0.0rc4"
            for row in report["rows"]
        )
        and criterion["status"] == "complete"
        and _REPORT.relative_to(_ROOT).as_posix() in criterion["evidence"]
        and _TEST_PATH in criterion["evidence"]
    )

    expected_pairs: set[tuple[int, str, str, str, str]] = set()
    for shard, bundle_path in enumerate(_SHARD_BUNDLES, start=1):
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(bundle_path.read_bytes())), mode="r:") as bundle:
            stream = bundle.extractfile("manifest.json")
            expect(stream is not None, f"shard {shard} replay manifest is missing")
            manifest = json.loads(stream.read())
        expected_pairs.update(
            (
                shard,
                artifact["original_name"],
                artifact["pass_name"],
                artifact["original_sha256"],
                artifact["protected_sha256"],
            )
            for artifact in manifest["artifacts"]
        )

    measured_pairs = {
        (row["shard"], row["fixture"], row["pass_name"], row["original_sha256"], row["protected_sha256"])
        for row in report["rows"]
    }
    expect(measured_pairs == expected_pairs, "Triton replay rows do not match the published artifact manifests")
