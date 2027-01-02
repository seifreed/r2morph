"""Regression tests for the stable-major evidence gate."""

from __future__ import annotations

import hashlib
import importlib
import importlib.abc
import json
import multiprocessing
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from scripts.check_release_contract import _check_one_zero_release_gate
from scripts.one_zero_release_gate import _platform_source_matches_candidate, _validate_scale_evidence
from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_READINESS = _ROOT / "docs" / "one-zero-readiness.json"
_PLATFORM_PARITY = json.loads(_READINESS.read_text(encoding="utf-8"))["criteria"]["cross_platform_parity"]
_PUBLISHED_PLATFORM_SUMMARY = next(
    reference
    for reference in _PLATFORM_PARITY["evidence"]
    if reference.startswith("docs/platform-evidence-summary-")
    and reference.endswith(".json")
    and json.loads((_ROOT / reference).read_text(encoding="utf-8")).get("workflow_run", {}).get("source_sha")
    == _PLATFORM_PARITY["source_sha"]
)
_PASS_MATURITY = _ROOT / "docs" / "pass-maturity.md"
_RELEASE_BLOCKERS = _ROOT / "docs" / "release-blockers.md"
_HOST_ADVERSARIAL_SHARD = "docs/protection-host-adversarial-shard-2026-11-12-2867d63b-shard-00.json"
_CRITERIA = (
    "all_named_adversarial_analyzers",
    "complete_compatibility_contract",
    "cross_platform_parity",
    "documented_resistance_scope",
    "published_cost_results",
    "published_correctness_results",
    "scale_representativeness",
    "stable_api_cli",
)
_EXPECTED_DECLARED_PASSES = 22
_EXPECTED_SEED_RUNS = 23892
_EXPECTED_APPLIED_RUNS = 6939
_EXPECTED_SUPPORT_MATRIX_CELLS = 264
_PLATFORM_SMOKE_TARGETS = (
    "elf-arm-32",
    "elf-arm64",
    "elf-x86-32",
    "elf-x86-64",
    "macos-arm64",
    "macos-x86-64",
    "windows-arm64-pe",
    "windows-pe",
)
_SCALE_LANGUAGES = ("C", "C++", "Rust", "Go")
_SCALE_PASSES = ("ControlFlowFlattening", "RegisterSubstitution", "DeadCodeInjection")
_SCALE_THRESHOLD = 50 * 1024 * 1024


def _write_complete_platform_smoke(path: Path, source_sha: str) -> None:
    platforms = {
        name: {
            "status": "complete",
            "case_count": 1,
            "failure_count": 0,
            "error_count": 0,
            "skipped_count": 0,
            "required_case_present": True,
            "missing_required_cases": [],
            "pass_evidence": {"fixture": {"status": "complete"}},
        }
        for name in _PLATFORM_SMOKE_TARGETS
    }
    report = {
        "schema_version": 1,
        "measurement": "cross-platform-differential-smoke",
        "workflow_run": {"run_id": 123, "run_attempt": 1, "source_sha": source_sha},
        "platforms": platforms,
        "summary": {
            "status": "complete",
            "platform_count": len(platforms),
            "complete_platforms": len(platforms),
            "incomplete_platforms": [],
        },
    }
    path.write_text(json.dumps(report), encoding="utf-8")


def _write_repo_platform_smoke(tmp_path: Path, source_sha: str) -> tuple[Path, str]:
    reference = f"docs/.platform-smoke-{tmp_path.name}.json"
    path = _ROOT / reference
    _write_complete_platform_smoke(path, source_sha)
    return path, reference


def _write_complete_scale_report(
    path: Path,
    *,
    zero_applied: set[tuple[str, str]] | None = None,
) -> None:
    results = []
    zero_applied = zero_applied or set()
    for language in _SCALE_LANGUAGES:
        for symbols in (True, False):
            for large in (False, True):
                profile_index = len(results)
                size_bytes = _SCALE_THRESHOLD if large else _SCALE_THRESHOLD - 1
                binary = {
                    "id": f"profile-{profile_index}",
                    "project": f"{language.lower()}-project-{profile_index}",
                    "revision": "a" * 40,
                    "source_url": f"https://example.org/project-{profile_index}",
                    "license": "MIT",
                    "language": language,
                    "symbols": symbols,
                    "target": "linux-elf-x86_64",
                    "size_bytes": size_bytes,
                    "size_class": "at-or-above-50-MiB" if large else "below-50-MiB",
                    "sha256": hashlib.sha256(f"binary-{profile_index}".encode()).hexdigest(),
                }
                measurements = [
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
                            "applied_runs": 0 if (binary["id"], pass_name) in zero_applied else 1,
                            "omitted_runs": 3 if (binary["id"], pass_name) in zero_applied else 2,
                        },
                    }
                    for pass_name in _SCALE_PASSES
                ]
                results.append({"binary": binary, "measurements": measurements})
    report = {
        "schema_version": 1,
        "measurement": "r2morph-large-binary-scale",
        "source_commit": "b" * 40,
        "manifest_sha256": "c" * 64,
        "environment": {
            "os": "Linux",
            "os_release": "test",
            "machine": "x86_64",
            "python": "3.15.3",
            "logical_cpu_count": 8,
        },
        "threshold_bytes": _SCALE_THRESHOLD,
        "results": results,
    }
    path.write_text(json.dumps(report), encoding="utf-8")


def _complete_scale_criterion(readiness: dict[str, Any], tmp_path: Path, *, repository_evidence: bool = False) -> Path:
    scale_report = (
        _ROOT / "docs" / f".scale-report-{tmp_path.name}.json"
        if repository_evidence
        else tmp_path / "scale-report.json"
    )
    _write_complete_scale_report(scale_report)
    reference = scale_report.relative_to(_ROOT).as_posix() if repository_evidence else scale_report.name
    readiness["criteria"]["scale_representativeness"].update(
        {
            "status": "complete",
            "scope": "independent-linux-elf-x86_64-corpus",
            "evidence": [reference],
        }
    )
    return scale_report


def test_release_gate_import_does_not_require_keystone() -> None:
    process = multiprocessing.get_context("spawn").Process(target=_import_release_gate_without_keystone)
    process.start()
    process.join(timeout=30)
    if process.is_alive():
        process.terminate()
        process.join()

    expect(process.exitcode == 0, "release gate import unexpectedly required Keystone")


def _import_release_gate_without_keystone() -> None:
    class BlockKeystone(importlib.abc.MetaPathFinder):
        def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> None:
            if fullname == "keystone":
                raise ModuleNotFoundError("keystone deliberately unavailable")

    sys.meta_path.insert(0, BlockKeystone())
    importlib.import_module("scripts.check_release_contract")


def test_one_zero_gate_allows_alpha_with_complete_readiness() -> None:
    expect(_check_one_zero_release_gate("0.4.0-alpha.3", _READINESS, _ROOT) is None)


def test_current_readiness_matches_evidence_gate() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    blockers = sorted(name for name in _CRITERIA if readiness["criteria"][name]["status"] != "complete")

    expect(readiness["blocking_criteria"] == blockers and readiness["status"] == ("blocked" if blockers else "ready"))
    expect(_check_one_zero_release_gate("0.4.0", _READINESS, _ROOT) is None)


def test_one_zero_gate_blocks_stable_major_without_scale_corpus(tmp_path: Path) -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    readiness["criteria"]["scale_representativeness"]["status"] = "open"
    readiness["status"] = "blocked"
    readiness["blocking_criteria"] = ["scale_representativeness"]
    readiness_path = tmp_path / "readiness.json"
    readiness_path.write_text(json.dumps(readiness), encoding="utf-8")
    rejected = False
    try:
        _check_one_zero_release_gate("1.0.0", readiness_path, _ROOT)
    except ValueError as error:
        rejected = "scale_representativeness" in str(error)

    expect(rejected)


def test_one_zero_gate_blocks_stable_major_with_open_readiness(tmp_path: Path) -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    readiness["status"] = "blocked"
    readiness["blocking_criteria"] = ["cross_platform_parity", "scale_representativeness"]
    readiness["criteria"]["cross_platform_parity"]["status"] = "open"
    readiness["criteria"]["scale_representativeness"]["status"] = "open"
    readiness_path = tmp_path / "readiness.json"
    readiness_path.write_text(json.dumps(readiness), encoding="utf-8")
    rejected = False
    try:
        _check_one_zero_release_gate("1.0.0", readiness_path, _ROOT)
    except ValueError as error:
        rejected = "blocked by incomplete 1.0 criteria" in str(error)

    expect(rejected)


def test_readiness_keeps_resistance_results_informational_and_out_of_scope() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    pass_maturity = " ".join(_PASS_MATURITY.read_text(encoding="utf-8").split())
    release_blockers = " ".join(_RELEASE_BLOCKERS.read_text(encoding="utf-8").split())
    criteria = readiness["criteria"]

    expect(
        criteria["documented_resistance_scope"]["status"] == "complete"
        and criteria["published_resistance_results"]["status"] == "not-in-scope"
        and "published_resistance_results" in readiness["non_goals"]
        and "published_resistance_results" not in readiness["blocking_criteria"]
        and "does not establish general resistance to professional reverse engineering" in pass_maturity
        and "Published resistance results are outside the active 1.0 objectives" in pass_maturity
        and "does not establish general resistance to professional reverse engineering" in release_blockers
    )


@pytest.mark.parametrize("scale_complete", [False, True])
def test_stable_release_gate_ignores_resistance_evidence_marked_as_a_non_goal(
    tmp_path: Path, scale_complete: bool
) -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    scale_report = _complete_scale_criterion(readiness, tmp_path, repository_evidence=True)
    source_sha = "b" * 40
    summary, reference = _write_repo_platform_smoke(tmp_path, source_sha)
    readiness["criteria"]["cross_platform_parity"]["status"] = "complete"
    readiness["criteria"]["cross_platform_parity"]["source_sha"] = source_sha
    parity_evidence = readiness["criteria"]["cross_platform_parity"]["evidence"]
    parity_evidence.remove(_PUBLISHED_PLATFORM_SUMMARY)
    parity_evidence.append(reference)
    if not scale_complete:
        readiness["criteria"]["scale_representativeness"]["status"] = "open"
    readiness["status"] = "ready" if scale_complete else "blocked"
    readiness["blocking_criteria"] = [] if scale_complete else ["scale_representativeness"]
    path = tmp_path / "readiness.json"
    path.write_text(json.dumps(readiness), encoding="utf-8")

    try:
        expect(_check_one_zero_release_gate("0.4.0", path, _ROOT) is None)
        if scale_complete:
            expect(_check_one_zero_release_gate("1.0.0", path, _ROOT, candidate_source_sha=source_sha) is None)
        else:
            with pytest.raises(ValueError, match=r"stable-major release blocked.*scale_representativeness"):
                _check_one_zero_release_gate("1.0.0", path, _ROOT, candidate_source_sha=source_sha)
    finally:
        summary.unlink()
        scale_report.unlink()


def test_readiness_tracks_host_shard_without_closing_open_criteria() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criteria = readiness["criteria"]

    expect(
        _HOST_ADVERSARIAL_SHARD in criteria["all_named_adversarial_analyzers"]["evidence"]
        and _HOST_ADVERSARIAL_SHARD in criteria["published_resistance_results"]["evidence"]
        and criteria["all_named_adversarial_analyzers"]["status"] == "complete"
        and criteria["published_resistance_results"]["status"] == "not-in-scope"
    )


def test_readiness_tracks_thirteenth_host_shard_without_closing_open_criteria() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criteria = readiness["criteria"]
    report = "docs/protection-host-adversarial-shard-2026-11-12-0ab74d02-shard-11.json"

    expect(
        report in criteria["all_named_adversarial_analyzers"]["evidence"]
        and report in criteria["published_resistance_results"]["evidence"]
        and criteria["all_named_adversarial_analyzers"]["status"] == "complete"
        and criteria["published_resistance_results"]["status"] == "not-in-scope"
    )


def test_readiness_tracks_current_host_shard_without_closing_open_criteria() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criteria = readiness["criteria"]
    reports = (
        "docs/protection-host-adversarial-shard-2026-11-13-134af4ff-shard-13.json",
        "docs/protection-host-adversarial-shard-2026-11-13-134af4ff-shard-13-summary.json",
    )

    expect(
        all(
            report in criteria[criterion]["evidence"]
            for report in reports
            for criterion in ("all_named_adversarial_analyzers", "published_resistance_results")
        )
        and criteria["all_named_adversarial_analyzers"]["status"] == "complete"
        and criteria["published_resistance_results"]["status"] == "not-in-scope"
    )


def test_readiness_tracks_current_all_pass_host_shard_without_closing_open_criteria() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criteria = readiness["criteria"]
    reports = (
        "docs/protection-host-adversarial-allpasses-2026-11-13-24b306ee-shard-13.json",
        "docs/protection-host-adversarial-allpasses-2026-11-13-24b306ee-shard-13-summary.json",
    )

    expect(
        all(
            report in criteria[criterion]["evidence"]
            for report in reports
            for criterion in ("all_named_adversarial_analyzers", "published_resistance_results")
        )
        and criteria["all_named_adversarial_analyzers"]["status"] == "complete"
        and criteria["published_resistance_results"]["status"] == "not-in-scope"
    )


def test_readiness_tracks_fourteenth_all_pass_host_shard_without_closing_open_criteria() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criteria = readiness["criteria"]
    reports = (
        "docs/protection-host-adversarial-allpasses-2026-11-13-2c9be637-shard-14.json",
        "docs/protection-host-adversarial-allpasses-2026-11-13-2c9be637-shard-14-summary.json",
    )

    expect(
        all(
            report in criteria[criterion]["evidence"]
            for report in reports
            for criterion in ("all_named_adversarial_analyzers", "published_resistance_results")
        )
        and criteria["all_named_adversarial_analyzers"]["status"] == "complete"
        and criteria["published_resistance_results"]["status"] == "not-in-scope"
    )


def test_readiness_tracks_fifteenth_all_pass_host_shard_without_closing_open_criteria() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criteria = readiness["criteria"]
    reports = (
        "docs/protection-host-adversarial-allpasses-2026-11-13-5806a27d-shard-15.json",
        "docs/protection-host-adversarial-allpasses-2026-11-13-5806a27d-shard-15-summary.json",
    )

    expect(
        all(
            report in criteria[criterion]["evidence"]
            for report in reports
            for criterion in ("all_named_adversarial_analyzers", "published_resistance_results")
        )
        and criteria["all_named_adversarial_analyzers"]["status"] == "complete"
        and criteria["published_resistance_results"]["status"] == "not-in-scope"
    )


def test_readiness_tracks_new_32_shard_ida_evidence_without_closing_open_criteria() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criteria = readiness["criteria"]
    reports = (
        "docs/protection-host-adversarial-allpasses-2026-11-13-acfc0995-shard-14-32.json",
        "docs/protection-host-adversarial-allpasses-2026-11-13-acfc0995-shard-14-32-summary.json",
    )

    expect(
        all(
            report in criteria[criterion]["evidence"]
            for report in reports
            for criterion in ("all_named_adversarial_analyzers", "published_resistance_results")
        )
        and criteria["all_named_adversarial_analyzers"]["status"] == "complete"
        and criteria["published_resistance_results"]["status"] == "not-in-scope"
    )


def test_readiness_tracks_sixteenth_all_pass_host_shard_without_closing_open_criteria() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criteria = readiness["criteria"]
    reports = (
        "docs/protection-host-adversarial-allpasses-2026-11-13-61f152e2-shard-16-32.json",
        "docs/protection-host-adversarial-allpasses-2026-11-13-61f152e2-shard-16-32-summary.json",
    )

    expect(
        all(
            report in criteria[criterion]["evidence"]
            for report in reports
            for criterion in ("all_named_adversarial_analyzers", "published_resistance_results")
        )
        and criteria["all_named_adversarial_analyzers"]["status"] == "complete"
        and criteria["published_resistance_results"]["status"] == "not-in-scope"
    )


def test_readiness_tracks_seventeenth_all_pass_host_shard_without_closing_open_criteria() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    criteria = readiness["criteria"]
    reports = (
        "docs/protection-host-adversarial-allpasses-2026-11-13-b012cd0a-shard-17-32.json",
        "docs/protection-host-adversarial-allpasses-2026-11-13-b012cd0a-shard-17-32-summary.json",
    )

    expect(
        all(
            report in criteria[criterion]["evidence"]
            for report in reports
            for criterion in ("all_named_adversarial_analyzers", "published_resistance_results")
        )
        and criteria["all_named_adversarial_analyzers"]["status"] == "complete"
        and criteria["published_resistance_results"]["status"] == "not-in-scope"
    )


def test_readiness_publishes_correctness_and_cost_for_all_declared_passes() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    core_path = _ROOT / "docs" / "protection-differential-2026-11-11-019a0551.json"
    extended_path = _ROOT / "docs" / "protection-extended-differential-2026-11-11-019a0551.json"
    core = json.loads(core_path.read_text(encoding="utf-8"))
    extended = json.loads(extended_path.read_text(encoding="utf-8"))
    criteria = readiness["criteria"]
    extended_summary = extended["summary"]

    expect(
        criteria["published_correctness_results"]["status"] == "complete"
        and criteria["published_cost_results"]["status"] == "complete"
        and "published_correctness_results" not in readiness["blocking_criteria"]
        and "published_cost_results" not in readiness["blocking_criteria"]
        and core["campaign"]["core_passes"] + extended_summary["extended_pass_count"] == _EXPECTED_DECLARED_PASSES
        and core["campaign"]["seed_runs"] + extended["corpus_scope"]["total_seed_runs"] == _EXPECTED_SEED_RUNS
        and core["campaign"]["applied_runs"] + extended_summary["applied_runs"] == _EXPECTED_APPLIED_RUNS
        and core["campaign"]["semantic_failures"] + extended_summary["semantic_failures"] == 0
        and extended_summary["runtime_observable_failures"] == 0
        and extended_summary["complete_evidence_missing_runs"] == 0
    )


def test_readiness_completes_compatibility_contract_without_claiming_parity() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    support_matrix = json.loads((_ROOT / "docs" / "support-matrix.json").read_text(encoding="utf-8"))
    matrix = support_matrix["matrix"]
    official = support_matrix["official_target"]
    non_official_cells = [
        cell
        for cell in matrix["cells"]
        if (cell["format"], cell["architecture"]) != (official["format"], official["architecture"])
    ]
    supported_non_official = {
        (cell["pass"], cell["format"], cell["architecture"])
        for cell in non_official_cells
        if cell["support_status"] == "supported"
    }
    criteria = readiness["criteria"]

    expect(
        criteria["complete_compatibility_contract"]["status"] == "complete"
        and "complete_compatibility_contract" not in readiness["blocking_criteria"]
        and criteria["cross_platform_parity"]["status"] == "complete"
        and "cross_platform_parity" not in readiness["blocking_criteria"]
        and matrix["cell_count"] == _EXPECTED_SUPPORT_MATRIX_CELLS
        and len(matrix["cells"]) == _EXPECTED_SUPPORT_MATRIX_CELLS
        and supported_non_official
        == {
            ("code-virtualization", "Mach-O", "x86"),
            ("import-obfuscation", "Mach-O", "x86"),
            ("import-obfuscation", "Mach-O", "ARM"),
            ("nop", "PE", "AArch64"),
            ("nop", "PE", "x86"),
            ("nop", "ELF", "x86"),
            ("nop", "ELF", "AArch64"),
            ("nop", "ELF", "ARM"),
            ("nop", "PE", "ARM"),
            ("nop", "PE", "x86-64"),
            ("instruction-expansion", "ELF", "ARM"),
            ("instruction-expansion", "Mach-O", "ARM"),
            ("instruction-expansion", "Mach-O", "x86-64"),
            ("api-hashing", "PE", "AArch64"),
            ("dead-code-injection", "ELF", "ARM"),
            ("substitute", "ELF", "ARM"),
            ("register", "ELF", "ARM"),
            ("substitute", "Mach-O", "ARM"),
            ("register", "Mach-O", "ARM"),
            ("register", "Mach-O", "x86"),
            ("block-reordering", "Mach-O", "ARM"),
            ("block-reordering", "Mach-O", "x86"),
            ("substitute", "Mach-O", "x86"),
            ("dead-code-injection", "Mach-O", "x86"),
            ("substitute", "PE", "ARM"),
            ("stack-strings", "PE", "AArch64"),
            ("string-obfuscation", "ELF", "ARM"),
            ("string-obfuscation", "ELF", "x86"),
            ("import-obfuscation", "Mach-O", "x86-64"),
            ("api-hashing", "Mach-O", "x86-64"),
            ("import-obfuscation", "Mach-O", "AArch64"),
            ("anti-disassembly", "Mach-O", "x86-64"),
            ("anti-disassembly", "Mach-O", "x86"),
            ("control-flow-flattening", "Mach-O", "x86-64"),
            ("opaque-predicates", "Mach-O", "x86-64"),
            ("short-jump-patching", "Mach-O", "x86-64"),
            ("function-outlining", "Mach-O", "x86-64"),
            ("pattern-substitution", "Mach-O", "x86-64"),
            ("substitute", "Mach-O", "x86-64"),
            ("nop", "Mach-O", "x86-64"),
            ("polymorphic-engine", "PE", "x86-64"),
            ("polymorphic-engine", "ELF", "x86"),
            ("polymorphic-engine", "ELF", "AArch64"),
            ("polymorphic-engine", "ELF", "ARM"),
            ("polymorphic-engine", "Mach-O", "x86-64"),
            ("polymorphic-engine", "Mach-O", "x86"),
            ("polymorphic-engine", "Mach-O", "AArch64"),
            ("polymorphic-engine", "Mach-O", "ARM"),
            ("polymorphic-engine", "PE", "AArch64"),
            ("polymorphic-engine", "PE", "ARM"),
            ("pattern-substitution", "Mach-O", "x86"),
            ("control-flow-flattening", "Mach-O", "x86"),
            ("control-flow-flattening", "PE", "AArch64"),
            ("function-outlining", "ELF", "AArch64"),
            ("control-flow-flattening", "PE", "x86"),
            ("control-flow-flattening", "PE", "x86-64"),
            ("substitute", "ELF", "x86"),
            ("substitute", "ELF", "AArch64"),
            ("control-flow-flattening", "ELF", "x86"),
            ("data-flow-mutation", "ELF", "x86"),
            ("pattern-substitution", "ELF", "x86"),
            ("register", "ELF", "AArch64"),
            ("register", "ELF", "x86"),
            ("register", "Mach-O", "x86-64"),
            ("short-jump-patching", "PE", "AArch64"),
            ("short-jump-patching", "ELF", "AArch64"),
            ("function-outlining", "PE", "AArch64"),
            ("function-outlining", "Mach-O", "AArch64"),
            ("function-outlining", "ELF", "x86"),
            ("constant-unfolding", "ELF", "x86"),
            ("constant-unfolding", "ELF", "AArch64"),
            ("opaque-predicates", "ELF", "AArch64"),
            ("constant-unfolding", "PE", "AArch64"),
            ("code-mobility", "PE", "AArch64"),
            ("code-mobility", "PE", "x86"),
            ("code-mobility", "ELF", "x86"),
            ("code-mobility", "ELF", "ARM"),
            ("code-virtualization", "ELF", "ARM"),
            ("code-virtualization", "ELF", "AArch64"),
            ("code-virtualization", "ELF", "x86"),
            ("code-virtualization", "PE", "ARM"),
            ("code-virtualization", "Mach-O", "ARM"),
            ("data-flow-mutation", "ELF", "AArch64"),
            ("dead-code-injection", "Mach-O", "x86-64"),
            ("instruction-expansion", "PE", "AArch64"),
            ("instruction-expansion", "PE", "ARM"),
            ("dead-code-injection", "PE", "AArch64"),
            ("substitute", "PE", "AArch64"),
            ("nop", "Mach-O", "AArch64"),
            ("nop", "Mach-O", "ARM"),
            ("nop", "Mach-O", "x86"),
            ("substitute", "Mach-O", "AArch64"),
            ("register", "Mach-O", "AArch64"),
            ("instruction-expansion", "Mach-O", "AArch64"),
            ("dead-code-injection", "Mach-O", "AArch64"),
            ("data-flow-mutation", "Mach-O", "AArch64"),
            ("constant-unfolding", "Mach-O", "AArch64"),
            ("anti-disassembly", "Mach-O", "AArch64"),
            ("api-hashing", "Mach-O", "AArch64"),
            ("string-obfuscation", "Mach-O", "AArch64"),
            ("string-obfuscation", "PE", "AArch64"),
            ("string-obfuscation", "PE", "x86"),
            ("stack-strings", "PE", "x86"),
            ("string-obfuscation", "PE", "x86-64"),
            ("stack-strings", "PE", "x86-64"),
            ("opaque-predicates", "PE", "AArch64"),
            ("data-flow-mutation", "PE", "AArch64"),
            ("data-flow-mutation", "PE", "ARM"),
            ("opaque-predicates", "PE", "x86"),
            ("opaque-predicates", "PE", "x86-64"),
            ("data-flow-mutation", "PE", "x86"),
            ("function-outlining", "PE", "x86"),
            ("function-outlining", "PE", "AArch64"),
            ("function-outlining", "Mach-O", "AArch64"),
            ("pattern-substitution", "PE", "AArch64"),
            ("pattern-substitution", "PE", "ARM"),
            ("pattern-substitution", "PE", "x86"),
            ("pattern-substitution", "PE", "x86-64"),
            ("block-reordering", "PE", "AArch64"),
            ("block-reordering", "PE", "ARM"),
            ("anti-disassembly", "PE", "AArch64"),
            ("register", "PE", "AArch64"),
            ("register", "PE", "x86"),
            ("substitute", "PE", "x86-64"),
            ("substitute", "PE", "x86"),
            ("register", "PE", "x86-64"),
            ("instruction-expansion", "PE", "x86-64"),
            ("instruction-expansion", "PE", "x86"),
            ("instruction-expansion", "ELF", "x86"),
            ("instruction-expansion", "ELF", "AArch64"),
            ("block-reordering", "PE", "x86-64"),
            ("block-reordering", "PE", "x86"),
            ("block-reordering", "ELF", "x86"),
            ("block-reordering", "ELF", "AArch64"),
            ("block-reordering", "ELF", "ARM"),
            ("anti-disassembly", "ELF", "ARM"),
            ("import-obfuscation", "ELF", "ARM"),
            ("function-outlining", "ELF", "ARM"),
            ("pattern-substitution", "ELF", "ARM"),
            ("self-modifying-code", "ELF", "ARM"),
            ("stack-strings", "ELF", "ARM"),
            ("stack-strings", "PE", "ARM"),
            ("block-reordering", "Mach-O", "x86-64"),
            ("block-reordering", "Mach-O", "AArch64"),
            ("dead-code-injection", "ELF", "x86"),
            ("dead-code-injection", "ELF", "AArch64"),
            ("dead-code-injection", "PE", "x86-64"),
            ("dead-code-injection", "PE", "x86"),
            ("data-flow-mutation", "PE", "x86-64"),
            ("short-jump-patching", "ELF", "x86"),
            ("short-jump-patching", "ELF", "ARM"),
            ("short-jump-patching", "PE", "x86-64"),
            ("short-jump-patching", "PE", "x86"),
            ("constant-unfolding", "PE", "x86-64"),
            ("constant-unfolding", "PE", "x86"),
            ("code-mobility", "PE", "x86-64"),
            ("function-outlining", "PE", "x86-64"),
            ("anti-disassembly", "PE", "x86"),
            ("anti-disassembly", "PE", "x86-64"),
            ("anti-disassembly", "ELF", "AArch64"),
            ("api-hashing", "PE", "x86-64"),
            ("api-hashing", "PE", "x86"),
            ("api-hashing", "ELF", "ARM"),
            ("import-obfuscation", "PE", "x86"),
            ("import-obfuscation", "PE", "x86-64"),
            ("import-obfuscation", "ELF", "AArch64"),
            ("api-hashing", "ELF", "AArch64"),
            ("api-hashing", "ELF", "x86"),
            ("import-obfuscation", "ELF", "x86"),
            ("self-modifying-code", "PE", "x86"),
            ("self-modifying-code", "PE", "x86-64"),
            ("self-modifying-code", "ELF", "AArch64"),
            ("self-modifying-code", "ELF", "x86"),
            ("anti-disassembly", "ELF", "x86"),
            ("opaque-predicates", "ELF", "x86"),
            ("short-jump-patching", "Mach-O", "x86"),
            ("short-jump-patching", "PE", "ARM"),
            ("code-mobility", "Mach-O", "x86"),
            ("code-mobility", "PE", "ARM"),
            ("instruction-expansion", "Mach-O", "x86"),
            ("dead-code-injection", "Mach-O", "ARM"),
            ("dead-code-injection", "PE", "ARM"),
            ("polymorphic-engine", "PE", "x86"),
            ("code-virtualization", "Mach-O", "x86-64"),
            ("code-virtualization", "Mach-O", "AArch64"),
            ("code-virtualization", "PE", "AArch64"),
            ("stack-strings", "Mach-O", "AArch64"),
            ("data-flow-mutation", "ELF", "ARM"),
            ("code-virtualization", "PE", "x86"),
            ("control-flow-flattening", "ELF", "ARM"),
            ("opaque-predicates", "PE", "ARM"),
            ("data-flow-mutation", "Mach-O", "x86-64"),
            ("anti-disassembly", "Mach-O", "ARM"),
            ("anti-disassembly", "PE", "ARM"),
            ("api-hashing", "Mach-O", "ARM"),
            ("api-hashing", "Mach-O", "x86"),
            ("api-hashing", "PE", "ARM"),
            ("code-mobility", "ELF", "AArch64"),
            ("code-mobility", "Mach-O", "AArch64"),
            ("code-mobility", "Mach-O", "ARM"),
            ("code-mobility", "Mach-O", "x86-64"),
            ("code-virtualization", "PE", "x86-64"),
            ("constant-unfolding", "ELF", "ARM"),
            ("constant-unfolding", "Mach-O", "ARM"),
            ("constant-unfolding", "Mach-O", "x86"),
            ("constant-unfolding", "Mach-O", "x86-64"),
            ("constant-unfolding", "PE", "ARM"),
            ("control-flow-flattening", "ELF", "AArch64"),
            ("control-flow-flattening", "Mach-O", "AArch64"),
            ("control-flow-flattening", "Mach-O", "ARM"),
            ("control-flow-flattening", "PE", "ARM"),
            ("data-flow-mutation", "Mach-O", "ARM"),
            ("data-flow-mutation", "Mach-O", "x86"),
            ("function-outlining", "Mach-O", "ARM"),
            ("function-outlining", "Mach-O", "x86"),
            ("function-outlining", "PE", "ARM"),
            ("import-obfuscation", "PE", "AArch64"),
            ("import-obfuscation", "PE", "ARM"),
            ("opaque-predicates", "ELF", "ARM"),
            ("opaque-predicates", "Mach-O", "AArch64"),
            ("opaque-predicates", "Mach-O", "ARM"),
            ("opaque-predicates", "Mach-O", "x86"),
            ("pattern-substitution", "ELF", "AArch64"),
            ("pattern-substitution", "Mach-O", "AArch64"),
            ("pattern-substitution", "Mach-O", "ARM"),
            ("register", "PE", "ARM"),
            ("self-modifying-code", "Mach-O", "AArch64"),
            ("self-modifying-code", "Mach-O", "ARM"),
            ("self-modifying-code", "Mach-O", "x86"),
            ("self-modifying-code", "Mach-O", "x86-64"),
            ("self-modifying-code", "PE", "AArch64"),
            ("self-modifying-code", "PE", "ARM"),
            ("short-jump-patching", "Mach-O", "AArch64"),
            ("short-jump-patching", "Mach-O", "ARM"),
            ("stack-strings", "ELF", "AArch64"),
            ("stack-strings", "ELF", "x86"),
            ("stack-strings", "Mach-O", "ARM"),
            ("stack-strings", "Mach-O", "x86"),
            ("stack-strings", "Mach-O", "x86-64"),
            ("string-obfuscation", "ELF", "AArch64"),
            ("string-obfuscation", "Mach-O", "ARM"),
            ("string-obfuscation", "Mach-O", "x86"),
            ("string-obfuscation", "Mach-O", "x86-64"),
            ("string-obfuscation", "PE", "ARM"),
        }
    )


def test_one_zero_gate_accepts_complete_linked_evidence(tmp_path: Path) -> None:
    criteria: dict[str, Any] = {}
    for name in _CRITERIA:
        evidence_path = tmp_path / f"{name}.md"
        evidence_path.write_text("verified evidence\n", encoding="utf-8")
        criteria[name] = {"status": "complete", "evidence": [evidence_path.name]}
    source_sha = "b" * 40
    platform_summary = tmp_path / "platform-summary.json"
    _write_complete_platform_smoke(platform_summary, source_sha)
    criteria["cross_platform_parity"].update(
        {
            "scope": "bounded-eight-group-platform-smoke",
            "source_sha": source_sha,
            "evidence": [platform_summary.name],
        }
    )
    scale_report = tmp_path / "scale-report.json"
    _write_complete_scale_report(scale_report)
    criteria["scale_representativeness"].update(
        {
            "scope": "independent-linux-elf-x86_64-corpus",
            "evidence": [scale_report.name],
        }
    )
    resistance_evidence = tmp_path / "resistance-results.md"
    resistance_evidence.write_text("informational evidence\n", encoding="utf-8")
    criteria["published_resistance_results"] = {"status": "not-in-scope", "evidence": [resistance_evidence.name]}
    criteria["all_named_adversarial_analyzers"].update(
        {
            "required_analyzers": [
                "angr",
                "custom",
                "ghidra",
                "ida-pro",
                "objdump",
                "radare2",
                "triton",
                "unicorn",
            ],
            "optional_analyzers": ["binary-ninja"],
        }
    )
    report = {
        "schema_version": 1,
        "status": "ready",
        "blocking_criteria": [],
        "non_goals": ["published_resistance_results"],
        "criteria": criteria,
    }
    report_path = tmp_path / "readiness.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")

    rejected = False
    try:
        _check_one_zero_release_gate("1.0.0", report_path, tmp_path)
    except ValueError as error:
        rejected = "candidate source SHA" in str(error)

    expect(rejected)
    expect(_check_one_zero_release_gate("1.0.0", report_path, tmp_path, candidate_source_sha=source_sha) is None)


def test_one_zero_gate_rejects_scale_report_missing_a_required_profile(tmp_path: Path) -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    scale_report = _complete_scale_criterion(readiness, tmp_path, repository_evidence=True)
    report = json.loads(scale_report.read_text(encoding="utf-8"))
    report["results"].pop()
    scale_report.write_text(json.dumps(report), encoding="utf-8")
    readiness["status"] = "ready"
    readiness["blocking_criteria"] = []
    report_path = tmp_path / "readiness.json"
    report_path.write_text(json.dumps(readiness), encoding="utf-8")

    rejected = False
    try:
        _check_one_zero_release_gate("1.0.0", report_path, _ROOT)
    except ValueError as error:
        rejected = "all 16" in str(error)

    expect(rejected)
    scale_report.unlink()


def test_scale_gate_allows_a_pass_to_be_omitted_for_an_individual_binary(tmp_path: Path) -> None:
    report_path = tmp_path / "scale-report.json"
    _write_complete_scale_report(
        report_path,
        zero_applied={("profile-0", "ControlFlowFlattening")},
    )

    _validate_scale_evidence([report_path.name], tmp_path)


def test_scale_gate_requires_each_representative_pass_to_apply_across_the_corpus(tmp_path: Path) -> None:
    zero_applied = {(f"profile-{index}", "ControlFlowFlattening") for index in range(len(_SCALE_LANGUAGES) * 4)}
    report_path = tmp_path / "scale-report.json"
    _write_complete_scale_report(report_path, zero_applied=zero_applied)

    rejected = False
    try:
        _validate_scale_evidence([report_path.name], tmp_path)
    except ValueError as error:
        rejected = "apply every representative mutation pass" in str(error)

    expect(rejected)


def test_scale_gate_rejects_a_measurement_from_another_candidate(tmp_path: Path) -> None:
    report_path = tmp_path / "scale-report.json"
    _write_complete_scale_report(report_path)
    _validate_scale_evidence([report_path.name], tmp_path, candidate_source_sha="b" * 40)

    rejected = False
    try:
        _validate_scale_evidence([report_path.name], tmp_path, candidate_source_sha="a" * 40)
    except ValueError as error:
        rejected = "source commit does not match the release candidate" in str(error)

    expect(rejected)


def test_one_zero_gate_rejects_platform_summary_from_a_different_source_sha(tmp_path: Path) -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    scale_report = _complete_scale_criterion(readiness, tmp_path, repository_evidence=True)
    summary, reference = _write_repo_platform_smoke(tmp_path, "c" * 40)
    readiness["criteria"]["cross_platform_parity"]["status"] = "complete"
    readiness["criteria"]["cross_platform_parity"]["source_sha"] = "d" * 40
    parity_evidence = readiness["criteria"]["cross_platform_parity"]["evidence"]
    parity_evidence.remove(_PUBLISHED_PLATFORM_SUMMARY)
    parity_evidence.append(reference)
    readiness["status"] = "ready"
    readiness["blocking_criteria"] = []
    report_path = tmp_path / "readiness.json"
    report_path.write_text(json.dumps(readiness), encoding="utf-8")

    rejected = False
    try:
        _check_one_zero_release_gate("1.0.0", report_path, _ROOT)
    except ValueError as error:
        rejected = "source SHA" in str(error)

    expect(rejected)
    summary.unlink()
    scale_report.unlink()


def test_one_zero_gate_rejects_platform_evidence_stale_for_candidate_commit(tmp_path: Path) -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    scale_report = _complete_scale_criterion(readiness, tmp_path, repository_evidence=True)
    source_sha = "c" * 40
    summary, reference = _write_repo_platform_smoke(tmp_path, source_sha)
    readiness["criteria"]["cross_platform_parity"]["status"] = "complete"
    readiness["criteria"]["cross_platform_parity"]["source_sha"] = source_sha
    evidence = readiness["criteria"]["cross_platform_parity"]["evidence"]
    evidence.remove(_PUBLISHED_PLATFORM_SUMMARY)
    evidence.append(reference)
    readiness["status"] = "ready"
    readiness["blocking_criteria"] = []
    report_path = tmp_path / "readiness.json"
    report_path.write_text(json.dumps(readiness), encoding="utf-8")

    rejected = False
    try:
        _check_one_zero_release_gate("1.0.0", report_path, _ROOT, candidate_source_sha="d" * 40)
    except ValueError as error:
        rejected = "does not match the release candidate" in str(error)

    expect(rejected)
    summary.unlink()
    scale_report.unlink()


def test_platform_evidence_allows_only_post_run_evidence_commits(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git_executable = shutil.which("git")
    if git_executable is None:
        raise RuntimeError("git must be installed for this release-gate test")

    def git(*args: str) -> str:
        return subprocess.run(  # noqa: S603 - test uses fixed git arguments and a resolved executable.
            [git_executable, *args], cwd=repo, check=True, capture_output=True, text=True
        ).stdout.strip()

    git("init", "-q")
    git("config", "user.name", "r2morph test")
    git("config", "user.email", "test@example.invalid")
    source_file = repo / "r2morph" / "gate.py"
    source_file.parent.mkdir()
    source_file.write_text("source = True\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "measured source")
    source_sha = git("rev-parse", "HEAD")

    summary = repo / "docs" / "platform-evidence-summary-123.json"
    summary.parent.mkdir()
    summary.write_text("{}\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "publish platform evidence")
    evidence_sha = git("rev-parse", "HEAD")

    expect(_platform_source_matches_candidate(source_sha, evidence_sha, repo))

    scale_summary = repo / "docs" / "scale-results.json"
    scale_summary.write_text("{}\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "publish scale evidence")
    scale_evidence_sha = git("rev-parse", "HEAD")

    expect(_platform_source_matches_candidate(source_sha, scale_evidence_sha, repo))

    for relative_path in ("r2morph/gate.py", "tests/test_gate.py", ".github/workflows/ci.yml", "fixtures/input.bin"):
        changed_file = repo / relative_path
        changed_file.parent.mkdir(parents=True, exist_ok=True)
        changed_file.write_text("changed input\n", encoding="utf-8")
        git("add", ".")
        git("commit", "-qm", "change measured input")
        changed_source_sha = git("rev-parse", "HEAD")
        expect(not _platform_source_matches_candidate(source_sha, changed_source_sha, repo), relative_path)
        git("reset", "--hard", scale_evidence_sha)


def test_one_zero_gate_rejects_completed_platform_summary_with_a_skip(tmp_path: Path) -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    scale_report = _complete_scale_criterion(readiness, tmp_path, repository_evidence=True)
    source_sha = "e" * 40
    summary, reference = _write_repo_platform_smoke(tmp_path, source_sha)
    report = json.loads(summary.read_text(encoding="utf-8"))
    report["platforms"]["windows-pe"]["skipped_count"] = 1
    summary.write_text(json.dumps(report), encoding="utf-8")
    readiness["criteria"]["cross_platform_parity"]["status"] = "complete"
    readiness["criteria"]["cross_platform_parity"]["source_sha"] = source_sha
    parity_evidence = readiness["criteria"]["cross_platform_parity"]["evidence"]
    parity_evidence.remove(_PUBLISHED_PLATFORM_SUMMARY)
    parity_evidence.append(reference)
    readiness["status"] = "ready"
    readiness["blocking_criteria"] = []
    report_path = tmp_path / "readiness.json"
    report_path.write_text(json.dumps(readiness), encoding="utf-8")

    rejected = False
    try:
        _check_one_zero_release_gate("1.0.0", report_path, _ROOT, candidate_source_sha="e" * 40)
    except ValueError as error:
        rejected = "incomplete target report" in str(error)

    expect(rejected)
    summary.unlink()
    scale_report.unlink()


def test_binary_ninja_is_optional_and_never_a_release_blocker() -> None:
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    analyzer_criterion = readiness["criteria"]["all_named_adversarial_analyzers"]
    required = set(analyzer_criterion["required_analyzers"])
    optional = set(analyzer_criterion["optional_analyzers"])

    expect(
        "binary-ninja" not in required
        and "binary-ninja" in optional
        and "all_named_adversarial_analyzers" not in readiness["blocking_criteria"]
    )


def test_one_zero_gate_rejects_evidence_paths_outside_the_readiness_root(tmp_path: Path) -> None:
    report = json.loads(_READINESS.read_text(encoding="utf-8"))
    report["criteria"][_CRITERIA[0]]["evidence"] = ["../outside.md"]
    report_path = tmp_path / "readiness.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")

    rejected = False
    try:
        _check_one_zero_release_gate("0.4.0-alpha.3", report_path, tmp_path)
    except ValueError as error:
        rejected = "missing or unsafe" in str(error)

    expect(rejected)


def test_one_zero_gate_rejects_evidence_symlink_outside_the_readiness_root(
    tmp_path: Path,
) -> None:
    evidence_root = tmp_path / "evidence"
    evidence_root.mkdir()
    external_evidence = tmp_path / "external.md"
    external_evidence.write_text("external evidence\n", encoding="utf-8")
    evidence_link = evidence_root / "evidence.md"
    evidence_link.symlink_to(external_evidence)
    report = json.loads(_READINESS.read_text(encoding="utf-8"))
    report["criteria"][_CRITERIA[0]]["evidence"] = [evidence_link.name]
    report_path = evidence_root / "readiness.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")

    rejected = False
    try:
        _check_one_zero_release_gate("0.4.0-alpha.3", report_path, evidence_root)
    except ValueError as error:
        rejected = "missing or unsafe" in str(error)

    expect(rejected)
