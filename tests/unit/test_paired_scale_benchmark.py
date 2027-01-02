from __future__ import annotations

import copy
import json
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import paired_scale_benchmark as paired
from scripts.scale_benchmark import DEFAULT_PASSES, compare_reports
from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPEATS = 3
_BASELINE_MEDIAN = 2.0
_CANDIDATE_MEDIAN = 4.0
_DOUBLING_PERCENT = 100.0
_DEFAULT_PAIR_MATRIX_SIZE = 240
_BASELINE_SHA = "a" * 40
_CANDIDATE_SHA = "b" * 40
_WORKFLOW_SHA = "c" * 40
_ENVIRONMENT = {"os": "Linux", "os_release": "azure", "machine": "x86_64", "python": "3.15.2", "logical_cpu_count": 4}


def _attempts() -> list[dict[str, Any]]:
    binary = {"id": "demo", "sha256": "d" * 64, "size_bytes": 100, "filename": "demo"}
    attempts = []
    for pass_name in DEFAULT_PASSES:
        for repetition in range(_REPEATS):
            pair = {
                "schema_version": 1,
                "measurement": "r2morph-paired-scale-attempt",
                "baseline_source_commit": _BASELINE_SHA,
                "candidate_source_commit": _CANDIDATE_SHA,
                "workflow_source_commit": _WORKFLOW_SHA,
                "protocol": paired.protocol_fingerprint(_ROOT),
                "repeats": _REPEATS,
                "repetition": repetition,
                "seed": paired._FIRST_SEED + repetition,
            }
            for role, source, durations in (
                ("baseline", _BASELINE_SHA, [1.0, 2.0, 100.0]),
                ("candidate", _CANDIDATE_SHA, [3.0, 4.0, 50.0]),
            ):
                run = {
                    "seed": pair["seed"],
                    "status": "passed",
                    "transform_duration_seconds": durations[repetition],
                    "transformation": {"status": "omitted", "reason": "no eligible function was transformed"},
                    "unicorn": {"status": "error", "error_type": "EmulationMemoryLimitError"},
                }
                pair[role] = {
                    "schema_version": 1,
                    "measurement": "r2morph-large-binary-scale",
                    "source_commit": source,
                    "manifest_sha256": "e" * 64,
                    "threshold_bytes": paired.SIZE_THRESHOLD_BYTES,
                    "method": paired._METHOD,
                    "environment": {**_ENVIRONMENT, "os_release": "aws" if repetition else "azure"},
                    "results": [
                        {
                            "binary": binary,
                            "measurements": [
                                {"pass": pass_name, "runs": [run], "measurement_errors": [], "summary": {}}
                            ],
                        }
                    ],
                }
            attempts.append(pair)
    return attempts


def test_paired_aggregation_recomputes_percentiles_and_preserves_each_real_environment() -> None:
    baseline, candidate = paired.merge_pairs(_attempts(), expected_binary_ids=["demo"])
    before = baseline["results"][0]["measurements"][0]
    after = candidate["results"][0]["measurements"][0]
    expect(before["summary"]["duration_seconds"]["p50"] == _BASELINE_MEDIAN)
    expect(after["summary"]["duration_seconds"]["p50"] == _CANDIDATE_MEDIAN)
    expect(before["summary"]["duration_seconds"]["p95"] == pytest.approx(90.2))
    expect(before["summary"]["omitted_runs"] == _REPEATS)
    expect(after["runs"][0]["unicorn"]["error_type"] == "EmulationMemoryLimitError")
    environments = baseline["environment"]["shards"][f"demo:{DEFAULT_PASSES[0]}"]["paired_seeds"]
    expect(environments[str(paired._FIRST_SEED)]["os_release"] == "azure")
    expect(environments[str(paired._FIRST_SEED + 1)]["os_release"] == "aws")
    expect(baseline["environment"] == candidate["environment"])
    comparison = compare_reports(candidate, baseline)
    expect(comparison["baseline_source_commit"] == _BASELINE_SHA)
    expect(comparison["comparisons"][0]["duration_p50_change_percent"] == _DOUBLING_PERCENT)
    expect(candidate["paired_provenance"]["workflow_source_commit"] == _WORKFLOW_SHA)


def test_paired_aggregation_keeps_measurement_errors_and_omissions_separate() -> None:
    attempts = _attempts()
    measurement = attempts[0]["baseline"]["results"][0]["measurements"][0]
    measurement["runs"] = []
    error = {"repetition": 0, "error_type": "timeout", "stderr": "original worker detail"}
    measurement["measurement_errors"] = [error]
    baseline, candidate = paired.merge_pairs(attempts, expected_binary_ids=["demo"])
    result = baseline["results"][0]["measurements"][0]
    expect(result["measurement_errors"] == [error])
    expect(result["summary"]["sample_count"] == _REPEATS - 1)
    expect(result["summary"]["requested_runs"] == _REPEATS)
    expect(result["summary"]["measurement_error_runs"] == 1)
    expect(result["summary"]["omitted_runs"] == _REPEATS - 1)
    expect(candidate["results"][0]["measurements"][0]["summary"]["omitted_runs"] == _REPEATS)


@pytest.mark.parametrize("change", ["source", "seed", "manifest", "workflow", "duplicate", "missing", "environment"])
def test_paired_aggregation_rejects_mixed_or_missing_provenance(change: str) -> None:
    attempts = _attempts()
    if change == "source":
        attempts[0]["baseline"]["source_commit"] = _CANDIDATE_SHA
    elif change == "seed":
        attempts[0]["baseline"]["results"][0]["measurements"][0]["runs"][0]["seed"] += 1
    elif change == "manifest":
        attempts[1]["baseline"]["manifest_sha256"] = "f" * 64
    elif change == "workflow":
        attempts[0]["workflow_source_commit"] = "f" * 40
    elif change == "duplicate":
        attempts.append(copy.deepcopy(attempts[0]))
    elif change == "missing":
        attempts.pop()
    else:
        attempts[0]["baseline"]["environment"] = None
    with pytest.raises(ValueError):
        paired.merge_pairs(attempts, expected_binary_ids=["demo"])


def test_pairing_does_not_weaken_the_strict_environment_comparator() -> None:
    attempts = _attempts()
    attempts[0]["candidate"]["environment"]["os_release"] = "different actual kernel"
    baseline, candidate = paired.merge_pairs(attempts, expected_binary_ids=["demo"])
    with pytest.raises(ValueError, match="same runner environment"):
        compare_reports(candidate, baseline)


def test_paired_aggregation_rejects_an_entire_missing_manifest_binary() -> None:
    with pytest.raises(ValueError, match="binary/pass groups from the manifest"):
        paired.merge_pairs(_attempts(), expected_binary_ids=["demo", "fully-missing-binary"])


def test_paired_matrix_does_not_truncate_requested_work() -> None:
    shards = [{"binary_id": str(index), "pass_name": name} for index in range(16) for name in DEFAULT_PASSES]
    matrix = paired.paired_matrix(shards, 5)
    expect(len(matrix) == _DEFAULT_PAIR_MATRIX_SIZE)
    expect({row["seed"] for row in matrix} == set(range(paired._FIRST_SEED, paired._FIRST_SEED + 5)))
    with pytest.raises(ValueError, match="not truncated"):
        paired.paired_matrix(shards, 6)
    with pytest.raises(ValueError):
        paired.paired_matrix(shards, 0)


def _protocol_files(root: Path) -> None:
    for relative in paired._PROTOCOL_FILES:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("same protocol\n", encoding="utf-8")
    (root / "pyproject.toml").write_text('[project]\nversion="1"\ndependencies=["r2pipe"]\n', encoding="utf-8")


def test_protocol_fingerprint_distinguishes_worker_or_dependency_changes_from_package_version(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    candidate = tmp_path / "candidate"
    for root in (baseline, candidate):
        _protocol_files(root)
    (candidate / "pyproject.toml").write_text('[project]\nversion="2"\ndependencies=["r2pipe"]\n', encoding="utf-8")
    expect(paired.protocol_fingerprint(baseline) == paired.protocol_fingerprint(candidate))
    worker = candidate / "scripts/protection_maturity_worker.py"
    worker.write_text("different deadline protocol\n", encoding="utf-8")
    expect(paired.protocol_fingerprint(baseline) != paired.protocol_fingerprint(candidate))
    worker.write_text("same protocol\n", encoding="utf-8")
    (candidate / "pyproject.toml").write_text('[project]\ndependencies=["different dependency"]\n', encoding="utf-8")
    expect(paired.protocol_fingerprint(baseline) != paired.protocol_fingerprint(candidate))


def _commit_repository(root: Path) -> str:
    paired._git(root, "init", "-b", "main")
    paired._git(root, "config", "user.name", "Scale fixture")
    paired._git(root, "config", "user.email", "scale@example.invalid")
    paired._git(root, "add", ".")
    paired._git(root, "commit", "-m", "Fixture protocol")
    source = paired._git(root, "rev-parse", "HEAD")
    paired._git(root, "update-ref", "refs/remotes/origin/main", source)
    return source


def test_baseline_reference_requires_immutable_main_ancestry_and_clean_actual_checkout(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    tracked = root / "source.txt"
    tracked.write_text("original", encoding="utf-8")
    source = _commit_repository(root)
    paired.validate_baseline_reference(root, source, source)
    with pytest.raises(ValueError, match="immutable"):
        paired.validate_baseline_reference(root, "main", source)
    paired._git(root, "checkout", "--orphan", "unrelated")
    paired._git(root, "commit", "-m", "Unrelated history")
    unrelated = paired._git(root, "rev-parse", "HEAD")
    paired._git(root, "checkout", "main")
    with pytest.raises(ValueError, match="reachable"):
        paired.validate_baseline_reference(root, unrelated, source)
    tracked.write_text("uncommitted measurement change", encoding="utf-8")
    with pytest.raises(ValueError, match="clean tracked"):
        paired.validate_baseline_reference(root, source, source)


def test_main_reachable_protocol_change_is_rejected_before_measurement(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    _protocol_files(baseline)
    baseline_sha = _commit_repository(baseline)
    candidate = tmp_path / "candidate"
    paired._git(tmp_path, "clone", str(baseline), str(candidate))
    paired._git(candidate, "config", "user.name", "Scale fixture")
    paired._git(candidate, "config", "user.email", "scale@example.invalid")
    worker = candidate / "scripts/protection_maturity_worker.py"
    worker.write_text("different supervision protocol", encoding="utf-8")
    paired._git(candidate, "add", ".")
    paired._git(candidate, "commit", "-m", "Change protocol")
    candidate_sha = paired._git(candidate, "rev-parse", "HEAD")
    paired._git(candidate, "update-ref", "refs/remotes/origin/main", candidate_sha)
    with pytest.raises(ValueError, match="protocols or dependencies differ"):
        paired.validate_sources(baseline, candidate, baseline_sha, candidate_sha)


def test_pair_workflow_keeps_normal_mode_and_uses_same_runner_seed_pairs() -> None:
    workflow = yaml.safe_load((_ROOT / ".github/workflows/scale-benchmark.yml").read_text(encoding="utf-8"))
    steps = {step["name"]: step for step in workflow["jobs"]["measure"]["steps"]}
    expect(steps["Measure one binary and pass"]["if"] == "inputs.baseline_source_sha == ''")
    pair = steps["Measure paired baseline and candidate seed"]
    expect(pair["if"] == "inputs.baseline_source_sha != ''")
    expect("--repetition" in pair["run"] and "--timeout-seconds 3600" in pair["run"])
    expect(pair["env"]["WORKFLOW_SOURCE_SHA"] == "${{ github.workflow_sha }}")
    expect(steps["Store paired measurement attempt"]["if"].startswith("always()"))
    publish = {step["name"]: step for step in workflow["jobs"]["publish-evidence"]["steps"]}
    expect("scale-baseline-results.json" in publish["Assemble scale evidence"]["run"])
    expect("paired_scale_benchmark.py merge" in publish["Merge both paired measurements and compare strictly"]["run"])


def test_direct_merge_cli_publishes_both_raw_aggregates_when_strict_comparison_fails(tmp_path: Path) -> None:
    attempts = _attempts()
    binary = tmp_path / "demo"
    data = bytearray(128)
    data[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<HHIQQQIHHHHHH", data, 16, 2, 62, 1, 0, 0, 64, 0, 64, 56, 0, 64, 1, 0)
    binary.write_bytes(data)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "binaries": [
                    {
                        "id": "demo",
                        "project": "demo",
                        "revision": "a" * 40,
                        "source_url": "https://example.org/demo",
                        "license": "MIT",
                        "language": "C",
                        "symbols": False,
                        "path": binary.name,
                        "sha256": paired.sha256(binary),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    metadata = {key: value for key, value in paired.load_manifest(manifest)[0].items() if key != "path"}
    metadata["filename"] = binary.name
    for pair in attempts:
        for role in ("baseline", "candidate"):
            pair[role]["manifest_sha256"] = paired.sha256(manifest)
            pair[role]["results"][0]["binary"] = metadata
    attempts[0]["candidate"]["environment"]["os_release"] = "actual mismatch"
    reports = []
    for index, pair in enumerate(attempts):
        path = tmp_path / f"pair-{index}.json"
        path.write_text(json.dumps(pair), encoding="utf-8")
        reports.append(str(path))
    output = tmp_path / "published"
    result = subprocess.run(  # noqa: S603 - checked-in CLI, isolated test inputs.
        [
            sys.executable,
            str(_ROOT / "scripts/paired_scale_benchmark.py"),
            "merge",
            *reports,
            "--baseline-sha",
            _BASELINE_SHA,
            "--candidate-sha",
            _CANDIDATE_SHA,
            "--workflow-sha",
            _WORKFLOW_SHA,
            "--manifest",
            str(manifest),
            "--output-directory",
            str(output),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    expect(result.returncode != 0)
    expect("same runner environment" in result.stderr)
    baseline = json.loads((output / "scale-baseline-results.json").read_text(encoding="utf-8"))
    candidate = json.loads((output / "scale-results.json").read_text(encoding="utf-8"))
    expect(baseline["source_commit"] == _BASELINE_SHA)
    expect(candidate["source_commit"] == _CANDIDATE_SHA)
