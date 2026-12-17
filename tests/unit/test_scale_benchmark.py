from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import pytest

from scripts import scale_benchmark
from scripts.protection_maturity_baseline import _peak_rss_bytes
from scripts.scale_benchmark import SIZE_THRESHOLD_BYTES, load_manifest, percentile, summarize_runs
from tests.utils.assertions import expect

_EXPECTED_MEDIAN = 3.0


def _elf(symbols: bool) -> bytes:
    section_count = 2 if symbols else 1
    data = bytearray(64 + section_count * 64)
    data[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<HHIQQQIHHHHHH", data, 16, 2, 62, 1, 0, 0, 64, 0, 64, 56, 0, 64, section_count, 0)
    if symbols:
        struct.pack_into("<I", data, 64 + 4, 2)
    return bytes(data)


def _manifest(path: Path, binary: Path, *, symbols: bool = True) -> None:
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "binaries": [
                    {
                        "id": "fixture-c-o2",
                        "project": "independent-fixture",
                        "revision": "abc123",
                        "language": "C",
                        "symbols": symbols,
                        "path": binary.name,
                        "sha256": digest,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )


def test_percentile_interpolates_and_handles_empty_samples() -> None:
    expect(percentile([], 0.95) is None)
    expect(percentile([1.0, 3.0, 5.0], 0.50) == _EXPECTED_MEDIAN)
    expect(percentile([1.0, 3.0, 5.0], 0.95) == pytest.approx(4.8))


def test_report_redacts_local_repository_and_binary_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scale_benchmark, "ROOT", Path("/work/repo"))
    result = scale_benchmark._redact_local_paths(
        {"error": "/work/repo: /work/repo/input.elf failed"},
        "/work/repo/input.elf",
    )

    expect(result == {"error": "<repo>: <binary> failed"})


def test_manifest_pins_binary_hash_and_records_size_class(tmp_path: Path) -> None:
    binary = tmp_path / "sample"
    binary.write_bytes(_elf(symbols=True))
    manifest = tmp_path / "manifest.json"
    _manifest(manifest, binary)

    [entry] = load_manifest(manifest)

    expect(entry["size_bytes"] == len(_elf(symbols=True)))
    expect(entry["size_class"] == "below-50-MiB")
    expect(entry["path"] == str(binary.resolve()))

    binary.write_bytes(_elf(symbols=False))
    with pytest.raises(ValueError, match="sha256 mismatch"):
        load_manifest(manifest)


def test_manifest_rejects_duplicate_ids_and_unmeasured_targets(tmp_path: Path) -> None:
    binary = tmp_path / "sample"
    binary.write_bytes(_elf(symbols=True))
    manifest = tmp_path / "manifest.json"
    _manifest(manifest, binary)
    content = json.loads(manifest.read_text(encoding="utf-8"))
    content["binaries"].append(dict(content["binaries"][0]))
    manifest.write_text(json.dumps(content), encoding="utf-8")

    with pytest.raises(ValueError, match="unique"):
        load_manifest(manifest)

    content["binaries"] = [content["binaries"][0]]
    content["binaries"][0]["target"] = "windows-pe-x86_64"
    manifest.write_text(json.dumps(content), encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported target"):
        load_manifest(manifest)


def test_manifest_rejects_mismatched_symbol_metadata(tmp_path: Path) -> None:
    binary = tmp_path / "sample"
    binary.write_bytes(_elf(symbols=False))
    manifest = tmp_path / "manifest.json"
    _manifest(manifest, binary)
    content = json.loads(manifest.read_text(encoding="utf-8"))
    content["binaries"][0]["symbols"] = True
    manifest.write_text(json.dumps(content), encoding="utf-8")

    with pytest.raises(ValueError, match="symbol-table metadata"):
        load_manifest(manifest)


def test_manifest_accepts_a_verified_stripped_elf(tmp_path: Path) -> None:
    binary = tmp_path / "stripped-sample"
    binary.write_bytes(_elf(symbols=False))
    manifest = tmp_path / "manifest.json"
    _manifest(manifest, binary, symbols=False)

    [entry] = load_manifest(manifest)

    expect(entry["symbols"] is False)


def test_manifest_marks_exactly_fifty_mib_as_large(tmp_path: Path) -> None:
    binary = tmp_path / "large-sample"
    binary.write_bytes(_elf(symbols=True))
    with binary.open("r+b") as stream:
        stream.truncate(SIZE_THRESHOLD_BYTES)
    manifest = tmp_path / "manifest.json"
    _manifest(manifest, binary)

    [entry] = load_manifest(manifest)

    expect(entry["size_class"] == "at-or-above-50-MiB")


def test_scale_summary_counts_outcomes_and_reports_missing_measurements() -> None:
    runs = [
        {
            "transform_duration_seconds": 1.0,
            "peak_rss_bytes": 4096,
            "output_size": 110,
            "transformation": {"status": "applied"},
            "runtime_observable_equal": True,
        },
        {
            "transform_duration_seconds": 3.0,
            "peak_rss_bytes": None,
            "output_size": 95,
            "transformation": {"status": "omitted"},
            "runtime_input_observable_equal": False,
            "baseline_runtime_inputs": [{"status": "completed"}],
            "runtime_inputs": [{"status": "completed"}],
        },
        {
            "status": "error",
            "output_sha256": "baseline",
            "baseline_sha256": "baseline",
            "transformation": {"status": "error"},
            "runtime_observable_equal": False,
            "baseline_runtime": {"status": "error"},
            "runtime": {"status": "error"},
        },
    ]

    result = summarize_runs(runs, 100)

    expect(result["duration_seconds"] == {"p50": 2.0, "p95": 2.9})
    expect(result["peak_rss_bytes"] == {"max": 4096})
    expect(result["output_size_delta_bytes"] == {"min": -5, "max": 10, "median": 2.5})
    expect(result["applied_runs"] == 1)
    expect(result["omitted_runs"] == 1)
    expect(result["error_runs"] == 1)
    expect(result["applied_percent"] == pytest.approx(100 / 3))
    expect(result["omitted_percent"] == pytest.approx(100 / 3))
    expect(result["runtime_divergence_runs"] == 1)
    expect(result["comparable_runtime_runs"] == 1)
    expect(result["restored_after_error_runs"] == 1)
    expect(result["evidence_coverage"] == {"duration_runs": 2, "peak_rss_runs": 1, "output_size_runs": 2})


def test_baseline_worker_exposes_peak_rss_on_supported_hosts() -> None:
    peak = _peak_rss_bytes()
    expect(peak is None or peak > 0)


def test_size_boundary_is_exactly_fifty_mib() -> None:
    expect(SIZE_THRESHOLD_BYTES == 50 * 1024 * 1024)
