from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

import pytest

from scripts.merge_scale_reports import merge_reports
from scripts.one_zero_release_gate import _validate_scale_evidence
from scripts.scale_benchmark import DEFAULT_PASSES
from tests.utils.assertions import expect
from tests.utils.process import run_command

_PASS_COUNT = len(DEFAULT_PASSES)


def _report(pass_name: str, *, environment: dict[str, object] | None = None) -> dict[str, object]:
    return {
        "schema_version": 1,
        "measurement": "r2morph-large-binary-scale",
        "source_commit": "a" * 40,
        "manifest_sha256": "b" * 64,
        "threshold_bytes": 50 * 1024 * 1024,
        "method": "isolated sample",
        "environment": environment
        or {
            "os": "Linux",
            "os_release": "Ubuntu 24.04",
            "machine": "x86_64",
            "processor": "runner",
            "logical_cpu_count": 4,
            "python": "3.15.3",
        },
        "results": [
            {
                "binary": {"id": "fixture", "sha256": "c" * 64, "filename": "fixture"},
                "measurements": [{"pass": pass_name, "runs": [1, 2, 3, 4, 5]}],
            }
        ],
    }


def test_merge_scale_reports_combines_passes_and_records_each_runner() -> None:
    reports = [
        _report(pass_name, environment={**_report(pass_name)["environment"], "processor": f"runner-{index}"})
        for index, pass_name in enumerate(DEFAULT_PASSES)
    ]

    merged = merge_reports(reports)

    expect(len(merged["results"]) == 1)
    result = merged["results"][0]
    expect([row["pass"] for row in result["measurements"]] == list(DEFAULT_PASSES))
    expect(merged["environment"]["processor"] is None)
    expect(len(merged["environment"]["shards"]) == _PASS_COUNT)
    expect(merged["representativeness"]["binary_count"] == 1)
    expect(merged["representativeness"]["unclassified_binary_count"] == 1)


def test_merge_scale_report_script_runs_outside_checkout_without_pythonpath(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("PYTHONPATH", raising=False)
    shards = []
    for pass_name in DEFAULT_PASSES:
        path = tmp_path / f"{pass_name}.json"
        path.write_text(json.dumps(_report(pass_name)), encoding="utf-8")
        shards.append(str(path))
    output = tmp_path / "merged.json"
    script = Path(__file__).resolve().parents[2] / "scripts" / "merge_scale_reports.py"

    result = run_command([sys.executable, str(script), *shards, "--output", str(output)], cwd=tmp_path, timeout=30)

    expect(result.returncode == 0, result.stderr)
    merged = json.loads(output.read_text(encoding="utf-8"))
    expect(len(merged["results"]) == 1)
    expect(len(merged["results"][0]["measurements"]) == len(DEFAULT_PASSES))


def test_merge_scale_reports_rejects_missing_passes() -> None:
    with pytest.raises(ValueError, match="every binary must have one shard"):
        merge_reports([_report(DEFAULT_PASSES[0])])


def test_merge_scale_reports_rejects_duplicate_binary_pass_shards() -> None:
    report = _report(DEFAULT_PASSES[0])
    duplicate = copy.deepcopy(report)
    with pytest.raises(ValueError, match="duplicate binary/pass shard"):
        merge_reports([report, duplicate, _report(DEFAULT_PASSES[1]), _report(DEFAULT_PASSES[2])])


def test_merge_scale_reports_rejects_mismatched_corpus_metadata() -> None:
    report = _report(DEFAULT_PASSES[0])
    other = _report(DEFAULT_PASSES[1])
    other["manifest_sha256"] = "d" * 64
    with pytest.raises(ValueError, match="must share schema"):
        merge_reports([report, other, _report(DEFAULT_PASSES[2])])


def test_merged_full_matrix_report_passes_the_scale_release_gate(tmp_path: Path) -> None:
    shards = []
    for language in ("C", "C++", "Rust", "Go"):
        for symbols in (True, False):
            for large in (False, True):
                identifier = f"{language}-{symbols}-{large}"
                binary = {
                    "id": identifier,
                    "project": f"project-{identifier}",
                    "revision": "a" * 40,
                    "source_url": "https://example.org/project",
                    "license": "MIT",
                    "language": language,
                    "symbols": symbols,
                    "target": "linux-elf-x86_64",
                    "size_bytes": 50 * 1024 * 1024 if large else 1024,
                    "size_class": "at-or-above-50-MiB" if large else "below-50-MiB",
                    "sha256": hashlib.sha256(identifier.encode()).hexdigest(),
                    "filename": identifier,
                }
                for pass_name in DEFAULT_PASSES:
                    shard = _report(pass_name)
                    shard["results"] = [
                        {
                            "binary": binary,
                            "measurements": [
                                {
                                    "pass": pass_name,
                                    "runs": [{"status": "passed"}] * 3,
                                    "measurement_errors": [],
                                    "summary": {
                                        "sample_count": 3,
                                        "requested_runs": 3,
                                        "measurement_error_runs": 0,
                                        "error_runs": 0,
                                        "runtime_divergence_runs": 0,
                                        "comparable_runtime_runs": 3,
                                        "applied_runs": 1,
                                        "omitted_runs": 2,
                                    },
                                }
                            ],
                        }
                    ]
                    shards.append(shard)

    report_path = tmp_path / "merged.json"
    report_path.write_text(json.dumps(merge_reports(shards)), encoding="utf-8")

    _validate_scale_evidence([report_path.name], tmp_path)
