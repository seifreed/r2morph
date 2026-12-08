"""Pin the current-source adversarial campaign and explicit analyzer limits."""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path

from defusedxml import ElementTree

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_MANIFEST = _ROOT / "docs/protection-adversarial-run-2026-12-06-47607326376.json"
_REPORT = _ROOT / "docs/protection-adversarial-campaign-2026-12-06-47607326376.json.gz"
_MATURITY = _ROOT / "docs/maturity-evidence-adversarial-2026-12-06-47607326376.json.gz"
_VM_ADVERSARIAL = _ROOT / "docs/protection-vm-resistance-adversarial-2026-12-06-47607326376.json"
_VM_JUNIT = _ROOT / "docs/protection-vm-resistance-adversarial-2026-12-06-47607326376.xml.gz"
_VM_GRAMMAR = _ROOT / "docs/protection-vm-resistance-bytecode-grammar-2026-12-06-47607326376.json"
_VM_SEEDS = _ROOT / "docs/protection-vm-resistance-seed-diversity-2026-12-06-47607326376.json"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_RUN_ID = 47607326376
_SOURCE_DIFFERENTIAL_RUN_ID = 47604409770
_SOURCE_COMMIT = "8f6d1e89872f697a4a44b9067c759ee2839edd9b"
_PASS_RUNS = 7964
_TOOL_RUNS = 71676
_FIXTURE_COUNT = 362
_PASS_COUNT = 22
_UNAVAILABLE_RUNS = 15928
_VM_FIXTURE_COUNT = 15
_VM_SEED_COUNT = 10
_HANDLER_STRIDE_COUNT = 12
_TARGET_STRIDE_COUNT = 3
_DISPATCH_VARIANT_COUNT = 4
_OPCODE_ASSIGNMENT_COUNT = 10
_VM_JUNIT_TEST_COUNT = 10
_ZERO = 0


def _read_gzip_json(path: Path) -> tuple[dict[str, object], bytes]:
    compressed = path.read_bytes()
    raw = gzip.decompress(compressed)
    return json.loads(raw), raw


def test_campaign_manifest_binds_exact_source_run_and_artifacts() -> None:
    manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    report, raw_report = _read_gzip_json(_REPORT)
    maturity, raw_maturity = _read_gzip_json(_MATURITY)

    expect(
        manifest["run_id"] == _RUN_ID
        and manifest["source_commit"] == _SOURCE_COMMIT
        and manifest["source_differential_run_id"] == _SOURCE_DIFFERENTIAL_RUN_ID
        and manifest["conclusion"] == "success"
        and manifest["jobs"] == {"total": 33, "passed": 33, "failed": 0, "cancelled": 0}
        and hashlib.sha256(_REPORT.read_bytes()).hexdigest() == manifest["reports"]["adversarial"]["sha256"]
        and hashlib.sha256(raw_report).hexdigest() == manifest["reports"]["adversarial"]["uncompressed_sha256"]
        and hashlib.sha256(_MATURITY.read_bytes()).hexdigest() == manifest["maturity"]["sha256"]
        and hashlib.sha256(raw_maturity).hexdigest() == manifest["maturity"]["uncompressed_sha256"]
        and report["sample_count"] == _FIXTURE_COUNT
        and len(report["pass_names"]) == manifest["summary_counts"]["pass_count"] == _PASS_COUNT
        and report["summary"]["expected_pass_runs"] == report["summary"]["observed_pass_runs"] == _PASS_RUNS
        and report["summary"]["expected_tool_runs"] == report["summary"]["observed_tool_runs"] == _TOOL_RUNS
        and report["summary"]["completed_tool_runs"] == manifest["summary_counts"]["completed_analyzer_runs"]
        and report["summary"]["unavailable_tool_runs"] == _UNAVAILABLE_RUNS
        and report["summary"]["error_tool_runs"] == report["summary"]["missing_tool_runs"] == _ZERO
        and maturity["summary"]["adversarial_evidence_attached"] is True
        and maturity["summary"]["blocker_totals"]
        == {
            "affected_instructions": 0,
            "behavioral_false_positive": 0,
            "composition": 0,
            "decompiler": 0,
            "performance": 0,
        }
    )


def test_campaign_records_analyzer_availability_without_promoting_it() -> None:
    manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    report, _ = _read_gzip_json(_REPORT)
    tools = report["tool_summary"]
    ida = manifest["tool_limits"]["ida-pro"]
    binary_ninja = manifest["tool_limits"]["binary-ninja"]

    expect(
        tools["angr"]["completed"] == tools["custom"]["completed"] == tools["ghidra"]["completed"] == _PASS_RUNS
        and tools["radare2"]["completed"] == tools["objdump"]["completed"] == tools["triton"]["completed"] == _PASS_RUNS
        and tools["ida-pro"]["completed"] == 0
        and tools["ida-pro"]["unavailable"] == ida["runs"] == _PASS_RUNS
        and ida["status"] == "unavailable"
        and ida["reason"] == "executable 'idat' is unavailable"
        and tools["binary-ninja"]["completed"] == 0
        and tools["binary-ninja"]["unavailable"] == binary_ninja["runs"] == _PASS_RUNS
        and binary_ninja["required"] is False
        and binary_ninja["status"] == "unavailable"
        and binary_ninja["reason"] == "module 'binaryninja' is unavailable"
    )


def test_vm_smokes_preserve_automated_results_and_pending_human_review() -> None:
    manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    vm = json.loads(_VM_ADVERSARIAL.read_text(encoding="utf-8"))
    grammar = json.loads(_VM_GRAMMAR.read_text(encoding="utf-8"))
    seeds = json.loads(_VM_SEEDS.read_text(encoding="utf-8"))
    junit_root = ElementTree.fromstring(
        gzip.decompress(_VM_JUNIT.read_bytes()),
        forbid_dtd=True,
        forbid_entities=True,
        forbid_external=True,
    )
    suites = junit_root.findall(".//testsuite")
    tests = sum(int(suite.get("tests", "0")) for suite in suites)
    failures = sum(int(suite.get("failures", "0")) for suite in suites)
    errors = sum(int(suite.get("errors", "0")) for suite in suites)
    skipped = sum(int(suite.get("skipped", "0")) for suite in suites)

    expect(
        vm["fixture_count"] == _VM_FIXTURE_COUNT
        and vm["seed_count"] == _VM_SEED_COUNT
        and vm["semantic_parity"] is True
        and vm["tamper_evidence_status"] == "completed"
        and vm["automated_validation"]["status"] == "completed"
        and vm["human_adversarial_review"]["status"] == "pending-human-adversarial-review"
        and grammar["seed_count"] == _VM_SEED_COUNT
        and grammar["all_handler_stride_unique_count"] == _HANDLER_STRIDE_COUNT
        and grammar["target_stride_unique_count"] == _TARGET_STRIDE_COUNT
        and seeds["seed_count"] == _VM_SEED_COUNT
        and seeds["cross_seed_exact_normalised_match_rate"] == 0.0
        and seeds["within_seed_exact_normalised_match_rate"] == 0.0
        and seeds["dispatch_variant_unique_count"] == _DISPATCH_VARIANT_COUNT
        and seeds["opcode_assignment_unique_count"] == _OPCODE_ASSIGNMENT_COUNT
        and (tests, failures, errors, skipped) == (_VM_JUNIT_TEST_COUNT, 0, 0, 0)
        and all(
            hashlib.sha256(path.read_bytes()).hexdigest() == manifest["reports"][key]["sha256"]
            for key, path in (
                ("vm_adversarial", _VM_ADVERSARIAL),
                ("vm_adversarial_junit", _VM_JUNIT),
                ("vm_bytecode_grammar", _VM_GRAMMAR),
                ("vm_seed_diversity", _VM_SEEDS),
            )
        )
    )


def test_campaign_evidence_keeps_global_resistance_and_parity_gates_open() -> None:
    manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    paths = [
        _MANIFEST,
        _REPORT,
        _MATURITY,
        _VM_ADVERSARIAL,
        _VM_JUNIT,
        _VM_GRAMMAR,
        _VM_SEEDS,
        Path(__file__),
    ]
    relative_paths = {path.relative_to(_ROOT).as_posix() for path in paths}
    resistance = readiness["criteria"]["published_resistance_results"]

    expect(
        manifest["readiness_gates"] == {"cross_platform_parity": "open", "published_resistance_results": "open"}
        and readiness["criteria"]["cross_platform_parity"]["status"] == "complete"
        and resistance["status"] == "not-in-scope"
        and relative_paths.issubset(set(resistance["evidence"]))
    )
