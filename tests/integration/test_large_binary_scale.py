from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from scripts.scale_benchmark import load_manifest

_PASSES = ("ControlFlowFlattening", "RegisterSubstitution", "DeadCodeInjection")
_LANGUAGES = {"C", "C++", "Rust", "Go"}
_REQUIRED_SYMBOL_STATES = {False, True}
_REQUIRED_SIZE_CLASSES = {"below-50-MiB", "at-or-above-50-MiB"}

pytestmark = [pytest.mark.integration, pytest.mark.large_binary]


@pytest.fixture(scope="module")
def scale_manifest() -> Path:
    configured = os.environ.get("R2MORPH_SCALE_MANIFEST")
    if not configured:
        pytest.skip("set R2MORPH_SCALE_MANIFEST to run the opt-in large-binary campaign")
    manifest = Path(configured).resolve()
    entries = load_manifest(manifest)
    by_language = {language: [entry for entry in entries if entry["language"] == language] for language in _LANGUAGES}
    if any(not by_language[language] for language in _LANGUAGES):
        pytest.fail("scale manifest must include C, C++, Rust, and Go binaries")
    if any({entry["symbols"] for entry in rows} != _REQUIRED_SYMBOL_STATES for rows in by_language.values()):
        pytest.fail("each language needs symbol-rich and stripped binaries")
    if any({entry["size_class"] for entry in rows} != _REQUIRED_SIZE_CLASSES for rows in by_language.values()):
        pytest.fail("each language needs binaries below and at/above 50 MiB")
    project_owners: dict[str, set[str]] = {}
    for language, rows in by_language.items():
        for project in {str(entry["project"]) for entry in rows}:
            project_owners.setdefault(project, set()).add(language)
    if any(len(owners) > 1 for owners in project_owners.values()):
        pytest.fail("each language must be represented by an independent source project")
    return manifest


@pytest.mark.parametrize("pass_name", _PASSES)
def test_large_binary_pass_scale_evidence(scale_manifest: Path, pass_name: str) -> None:
    repeats = int(os.environ.get("R2MORPH_SCALE_REPEATS", "5"))
    timeout = float(os.environ.get("R2MORPH_SCALE_TIMEOUT_SECONDS", "1800"))
    if repeats < 1 or timeout <= 0:
        pytest.fail("scale repeats and timeout must be positive")
    with tempfile.TemporaryDirectory(prefix="r2morph-large-scale-test-") as temp_dir:
        report_path = Path(temp_dir) / "report.json"
        command = [
            sys.executable,
            "scripts/scale_benchmark.py",
            str(scale_manifest),
            "--repeats",
            str(repeats),
            "--passes",
            pass_name,
            "--timeout-seconds",
            str(timeout),
            "--output",
            str(report_path),
        ]
        result = subprocess.run(  # noqa: S603 - fixed script, executes only the explicitly supplied benign corpus.
            command,
            cwd=Path(__file__).resolve().parents[2],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout * repeats * 20,
        )
        if result.returncode != 0:
            pytest.fail(f"scale campaign failed: {result.stderr[-3000:]}")
        report = json.loads(report_path.read_text(encoding="utf-8"))
    expect_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],  # noqa: S607 - fixed read-only source revision query.
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    if report["source_commit"] != expect_commit:
        pytest.fail("scale report is not bound to the tested source commit")
    total_applied_runs = 0
    for binary_result in report["results"]:
        summary = binary_result["measurements"][0]["summary"]
        if summary["requested_runs"] != repeats or summary["measurement_error_runs"]:
            pytest.fail(f"incomplete runs for {binary_result['binary']['id']}: {summary}")
        if summary["evidence_coverage"]["peak_rss_runs"] != repeats:
            pytest.fail(f"missing peak RSS evidence for {binary_result['binary']['id']}: {summary}")
        if summary["comparable_runtime_runs"] != repeats:
            pytest.fail(f"incomplete runtime parity evidence for {binary_result['binary']['id']}: {summary}")
        if summary["error_runs"] or summary["runtime_divergence_runs"]:
            pytest.fail(f"mutation errors or comparable runtime divergences: {binary_result['binary']['id']}")
        total_applied_runs += summary["applied_runs"]
    if not total_applied_runs:
        pytest.fail(f"{pass_name} did not apply to any large-corpus sample")
