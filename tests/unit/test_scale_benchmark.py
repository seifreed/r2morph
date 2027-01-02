from __future__ import annotations

import hashlib
import json
import os
import shlex
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import scale_benchmark
from scripts.protection_maturity_baseline import _parse_runtime_arguments, _peak_rss_bytes, _runtime_artifacts
from scripts.scale_benchmark import SIZE_THRESHOLD_BYTES, compare_reports, load_manifest, percentile, summarize_runs
from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_EXPECTED_MEDIAN = 3.0
_REUSABLE_CORPUS_CONSUMER_COUNT = 2
_EXPECTED_SYMBOL_VARIANT_COUNT = 2
_BENCHMARK_ENVIRONMENT = {
    "os": "Linux",
    "os_release": "6.8.0",
    "machine": "x86_64",
    "processor": "Generic",
    "logical_cpu_count": 8,
    "python": "3.15.3",
}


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
                        "source_url": "https://example.org/project",
                        "license": "MIT",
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


def test_scale_environment_records_host_and_runtime_context() -> None:
    environment = scale_benchmark.environment_metadata()

    expect(environment["os"] and environment["os_release"] and environment["machine"])
    expect(environment["python"] and (environment["logical_cpu_count"] is None or environment["logical_cpu_count"] > 0))
    expect("processor" in environment)


def test_scale_report_pins_manifest_hash(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = tmp_path / "corpus.json"
    manifest.write_text('{"schema_version": 1}', encoding="utf-8")
    output = tmp_path / "report.json"
    monkeypatch.setattr(scale_benchmark, "load_manifest", lambda _: [{"id": "fixture", "path": str(tmp_path)}])
    timeouts: list[float] = []

    def fake_measure(_binary: object, _pass_name: str, _repeats: int, timeout: float) -> dict[str, object]:
        timeouts.append(timeout)
        return {"pass": "FixturePass", "measurement_errors": []}

    monkeypatch.setattr(scale_benchmark, "measure", fake_measure)
    monkeypatch.setattr(scale_benchmark.subprocess, "run", lambda *_args, **_kwargs: SimpleNamespace(stdout="a" * 40))
    monkeypatch.setattr(
        sys,
        "argv",
        ["scale_benchmark.py", str(manifest), "--output", str(output), "--passes", "FixturePass"],
    )

    scale_benchmark.main()
    report = json.loads(output.read_text(encoding="utf-8"))

    expect(report["manifest_sha256"] == hashlib.sha256(manifest.read_bytes()).hexdigest())
    expect(timeouts == [3600])


def test_scale_report_is_written_before_measurement_errors_fail_cli(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    manifest = tmp_path / "corpus.json"
    manifest.write_text('{"schema_version": 1}', encoding="utf-8")
    output = tmp_path / "report.json"
    monkeypatch.setattr(scale_benchmark, "load_manifest", lambda _: [{"id": "fixture", "path": str(tmp_path)}])
    monkeypatch.setattr(
        scale_benchmark,
        "measure",
        lambda *_: {"pass": "FixturePass", "measurement_errors": [{"error_type": "timeout"}]},
    )
    monkeypatch.setattr(scale_benchmark.subprocess, "run", lambda *_args, **_kwargs: SimpleNamespace(stdout="a" * 40))
    monkeypatch.setattr(
        sys,
        "argv",
        ["scale_benchmark.py", str(manifest), "--output", str(output), "--passes", "FixturePass"],
    )

    with pytest.raises(SystemExit, match="measurement errors recorded") as error:
        scale_benchmark.main()

    expect(error.value.code == "measurement errors recorded; see the report and uploaded shard artifact")
    expect(json.loads(output.read_text(encoding="utf-8"))["results"][0]["measurements"][0]["measurement_errors"])


def test_scale_workflow_builds_or_accepts_and_retains_its_corpus() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "scale-benchmark.yml").read_text(encoding="utf-8")

    expect("required: false" in workflow and "python scripts/build_scale_corpus.py" in workflow)
    expect("runs-on: ubuntu-24.04" in workflow)
    expect("dtolnay/rust-toolchain@1.100.1" in workflow and 'go-version: "1.27.5"' in workflow)
    expect("SCons==4.10.1" in workflow)
    expect("--timeout-seconds 3600" in workflow and "if: always()" in workflow)
    expect("scale-corpus-${{ github.run_id }}" in workflow)
    expect("corpus_run_id:" in workflow and "actions: read" in workflow)
    expect("inputs.manifest_path == '' && inputs.corpus_run_id == ''" in workflow)
    expect("select_reusable_corpus_artifact" in workflow and "--paginate --slurp" in workflow)
    expect("name: ${{ steps.reusable-corpus.outputs.artifact_name }}" in workflow)
    expect(
        workflow.count("name: ${{ needs.build-corpus.outputs.corpus_artifact_name }}")
        == _REUSABLE_CORPUS_CONSUMER_COUNT
    )
    expect("run-id: ${{ inputs.corpus_run_id || github.run_id }}" in workflow)
    expect('builds[0].get("conclusion") != "success"' in workflow)
    expect("include: ${{ fromJSON(needs.build-corpus.outputs.shards) }}" in workflow)
    expect("actions/download-artifact@v8" in workflow and "scripts/merge_scale_reports.py" in workflow)


@pytest.mark.parametrize("corpus_expired", [False, True])
def test_reusable_corpus_falls_back_to_retained_evidence(corpus_expired: bool) -> None:
    artifacts = [
        {"name": "scale-corpus-123", "expired": corpus_expired},
        {"name": "scale-benchmark-123", "expired": False},
    ]
    name = scale_benchmark.select_reusable_corpus_artifact(artifacts, "123")
    expect(name == ("scale-benchmark-123" if corpus_expired else "scale-corpus-123"))


def test_reusable_corpus_rejects_expired_or_unrelated_artifacts() -> None:
    with pytest.raises(ValueError, match="no retained corpus"):
        scale_benchmark.select_reusable_corpus_artifact(
            [{"name": "scale-corpus-123", "expired": True}, {"name": "scale-benchmark-456", "expired": False}],
            "123",
        )


def test_representativeness_counts_projects_and_profiles_not_runs() -> None:
    binary = {
        "id": "symbols",
        "sha256": "a" * 64,
        "project": "Fixture",
        "source_url": "https://example.org/fixture",
        "language": "C",
        "symbols": True,
        "size_class": "below-50-MiB",
    }
    results = [
        {"binary": binary, "measurements": [{"runs": [{}] * 5}]},
        {"binary": {**binary, "id": "stripped", "symbols": False, "sha256": "b" * 64}, "measurements": []},
        {"binary": {"id": "legacy"}, "measurements": []},
    ]
    summary = scale_benchmark.summarize_representativeness(results)
    expect(summary["binary_count"] == len(results))
    expect(summary["unique_binary_sha256_count"] == _EXPECTED_SYMBOL_VARIANT_COUNT)
    expect(summary["source_project_count"] == 1)
    expect(summary["source_projects"] == ["https://example.org/fixture"])
    expect(summary["languages"] == ["C"])
    expect(summary["covered_profile_count"] == _EXPECTED_SYMBOL_VARIANT_COUNT)
    expect(summary["unclassified_binary_count"] == 1)


def test_report_redacts_local_repository_and_binary_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scale_benchmark, "ROOT", Path("/work/repo"))
    result = scale_benchmark._redact_local_paths(
        {"error": "/work/repo: /work/repo/input.elf failed"},
        "/work/repo/input.elf",
    )

    expect(result == {"error": "<repo>: <binary> failed"})


def test_report_redacts_windows_paths_with_mixed_separators(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scale_benchmark, "ROOT", Path(r"C:\work\repo"))
    result = scale_benchmark._redact_local_paths(
        {"error": r"c:/WORK/repo: C:\WORK\repo\input.elf failed"},
        r"C:\work\repo\input.elf",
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
    expect(entry["source_url"] == "https://example.org/project" and entry["license"] == "MIT")

    binary.write_bytes(_elf(symbols=False))
    with pytest.raises(ValueError, match="sha256 mismatch"):
        load_manifest(manifest)


def test_manifest_can_load_one_binary_without_hashing_the_other_shards(tmp_path: Path) -> None:
    first = tmp_path / "first"
    first.write_bytes(_elf(symbols=True))
    second = tmp_path / "second"
    second.write_bytes(_elf(symbols=True))
    manifest = tmp_path / "manifest.json"
    _manifest(manifest, first)
    content = json.loads(manifest.read_text(encoding="utf-8"))
    second_row = dict(content["binaries"][0], id="second", path=second.name, sha256="0" * 64)
    content["binaries"].append(second_row)
    manifest.write_text(json.dumps(content), encoding="utf-8")

    [entry] = load_manifest(manifest, binary_id="fixture-c-o2")

    expect(entry["id"] == "fixture-c-o2")
    with pytest.raises(ValueError, match="binary id is not present"):
        load_manifest(manifest, binary_id="missing")


def test_manifest_accepts_and_validates_runtime_arguments(tmp_path: Path) -> None:
    binary = tmp_path / "sample"
    binary.write_bytes(_elf(symbols=True))
    manifest = tmp_path / "manifest.json"
    _manifest(manifest, binary)
    content = json.loads(manifest.read_text(encoding="utf-8"))
    content["binaries"][0]["runtime_args"] = ["--background", "--version"]
    manifest.write_text(json.dumps(content), encoding="utf-8")

    [entry] = load_manifest(manifest)
    expect(entry["runtime_args"] == ["--background", "--version"])

    content["binaries"][0]["runtime_args"] = ["--bad\0arg"]
    manifest.write_text(json.dumps(content), encoding="utf-8")
    with pytest.raises(ValueError, match="runtime_args"):
        load_manifest(manifest)


def test_scale_measure_passes_runtime_arguments_as_argv_json(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    captured: list[str] = []

    def fake_run(command: list[str], **_kwargs: object) -> SimpleNamespace:
        captured.extend(command)
        report_path = Path(command[command.index("--output") + 1])
        report_path.write_text(
            json.dumps(
                {
                    "fixtures": [
                        {
                            "runs": [{}],
                            "baseline_sha256": "0" * 64,
                            "baseline_runtime": {},
                            "baseline_runtime_inputs": [],
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(scale_benchmark.subprocess, "run", fake_run)
    scale_benchmark.measure(
        {"id": "fixture", "path": str(tmp_path / "sample"), "size_bytes": 64, "runtime_args": ["--version"]},
        "NopInsertion",
        1,
        1,
    )

    index = captured.index("--runtime-arguments-json")
    expect(json.loads(captured[index + 1]) == ["--version"])
    expect(
        capsys.readouterr().out == "Starting fixture NopInsertion repeat 1/1 (timeout 1s)\n"
        "Completed fixture NopInsertion repeat 1/1\n"
    )


@pytest.mark.skipif(os.name != "posix", reason="runtime fixture uses a POSIX shebang")
def test_runtime_arguments_preserve_shell_free_argv(tmp_path: Path) -> None:
    program = tmp_path / "argv-reader"
    program.write_text(
        f"#!{shlex.quote(sys.executable)} -I\nimport sys\nsys.stdout.write(sys.argv[1])\n",
        encoding="utf-8",
    )
    program.chmod(0o700)

    result = _runtime_artifacts(program, ("value with spaces",))

    expect(
        result["status"] == "completed"
        and result["stdout"]["sha256"] == hashlib.sha256(b"value with spaces").hexdigest()
    )


def test_runtime_arguments_must_be_json_string_arrays() -> None:
    expect(_parse_runtime_arguments('["--background", "--version"]') == ("--background", "--version"))
    with pytest.raises(ValueError, match="array of strings"):
        _parse_runtime_arguments('["--version", 1]')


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


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("source_url", "http://example.org/project"),
        ("source_url", "https://user:pass@example.org/project"),
        ("source_url", "https://[::broken"),
        ("license", ""),
    ],
)
def test_manifest_requires_safe_source_and_license_metadata(tmp_path: Path, field: str, value: str) -> None:
    binary = tmp_path / "sample"
    binary.write_bytes(_elf(symbols=True))
    manifest = tmp_path / "manifest.json"
    _manifest(manifest, binary)
    content = json.loads(manifest.read_text(encoding="utf-8"))
    content["binaries"][0][field] = value
    manifest.write_text(json.dumps(content), encoding="utf-8")

    with pytest.raises(ValueError, match=r"source_url|license"):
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
            "analysis_scope": {"mode": "full"},
        },
        {
            "transform_duration_seconds": 3.0,
            "peak_rss_bytes": None,
            "output_size": 95,
            "transformation": {"status": "omitted"},
            "runtime_input_observable_equal": False,
            "baseline_runtime_inputs": [{"status": "completed"}],
            "runtime_inputs": [{"status": "completed"}],
            "analysis_scope": {"mode": "bounded-static-address-scope"},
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
    expect(result["analysis_scope_counts"] == {"full": 1, "bounded-static-address-scope": 1, "unavailable": 1})
    expect(result["evidence_coverage"] == {"duration_runs": 2, "peak_rss_runs": 1, "output_size_runs": 2})


def test_legacy_or_failed_analysis_scopes_do_not_discard_partial_measurements() -> None:
    runs = [
        {"analysis_scope": None, "transform_duration_seconds": 1.0},
        {"analysis_scope": "unavailable", "status": "error"},
        {"status": "error"},
    ]
    summary = summarize_runs(runs, 100)
    expect(summary["sample_count"] == len(runs))
    expect(summary["analysis_scope_counts"] == {"unavailable": len(runs)})
    expect(summary["duration_seconds"] == {"p50": 1.0, "p95": 1.0})


def test_baseline_comparison_reports_deltas_for_the_same_hashed_inputs() -> None:
    def report(commit: str, digest: str, duration: float, memory: int, applied: float) -> dict[str, object]:
        return {
            "schema_version": 1,
            "measurement": "r2morph-large-binary-scale",
            "environment": dict(_BENCHMARK_ENVIRONMENT),
            "source_commit": commit,
            "results": [
                {
                    "binary": {"id": "sample", "sha256": digest},
                    "measurements": [
                        {
                            "pass": "RegisterSubstitution",
                            "summary": {
                                "duration_seconds": {"p50": duration},
                                "peak_rss_bytes": {"max": memory},
                                "output_size_delta_bytes": {"median": 20.0},
                                "applied_percent": applied,
                                "omitted_percent": 100 - applied,
                                "error_runs": 0,
                                "runtime_divergence_runs": 0,
                            },
                        }
                    ],
                }
            ],
        }

    result = compare_reports(
        report("new", "a" * 64, 12.0, 1200, 75.0),
        report("old", "a" * 64, 10.0, 1000, 50.0),
    )

    expect(result["baseline_source_commit"] == "old")
    expect(
        result["comparisons"]
        == [
            {
                "binary_id": "sample",
                "pass": "RegisterSubstitution",
                "duration_p50_change_percent": 20.0,
                "peak_rss_change_percent": 20.0,
                "output_size_delta_change_bytes": 0.0,
                "application_rate_change_percentage_points": 25.0,
                "omission_rate_change_percentage_points": -25.0,
                "error_run_change": 0,
                "runtime_divergence_run_change": 0,
            }
        ]
    )


def test_baseline_comparison_rejects_different_binary_hashes() -> None:
    report = {
        "schema_version": 1,
        "measurement": "r2morph-large-binary-scale",
        "environment": dict(_BENCHMARK_ENVIRONMENT),
        "results": [
            {
                "binary": {"id": "sample", "sha256": "a"},
                "measurements": [{"pass": "RegisterSubstitution", "summary": {}}],
            }
        ],
    }

    with pytest.raises(ValueError, match="binary hash differs"):
        compare_reports(
            report,
            {
                **report,
                "results": [
                    {
                        "binary": {"id": "sample", "sha256": "b"},
                        "measurements": [{"pass": "RegisterSubstitution", "summary": {}}],
                    }
                ],
            },
        )


def test_baseline_comparison_rejects_different_runner_environments() -> None:
    report = {
        "schema_version": 1,
        "measurement": "r2morph-large-binary-scale",
        "environment": dict(_BENCHMARK_ENVIRONMENT),
        "results": [],
    }
    baseline = {
        **report,
        "environment": {**_BENCHMARK_ENVIRONMENT, "machine": "arm64"},
    }

    with pytest.raises(ValueError, match="same runner environment"):
        compare_reports(report, baseline)


def test_baseline_comparison_rejects_reports_without_runner_environment() -> None:
    report = {
        "schema_version": 1,
        "measurement": "r2morph-large-binary-scale",
        "results": [],
    }

    with pytest.raises(ValueError, match="must include runner environment"):
        compare_reports(report, report)


def test_baseline_worker_exposes_peak_rss_on_supported_hosts() -> None:
    peak = _peak_rss_bytes()
    expect(peak is None or peak > 0)


def test_size_boundary_is_exactly_fifty_mib() -> None:
    expect(SIZE_THRESHOLD_BYTES == 50 * 1024 * 1024)
