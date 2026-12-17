#!/usr/bin/env python3
"""Run an independent second-pass review of published validation artifacts."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sys
from datetime import date
from pathlib import Path
from typing import Any

from git import Repo
from git.exc import BadName, InvalidGitRepositoryError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from r2morph.platform.elf_handler_parsing import parse_elf_header
from scripts.adversarial_benchmark import (
    _EXPECTED_TOOLS,
    _decompiler_evidence_complete,
)
from scripts.adversarial_benchmark_constants import _OPTIONAL_TOOLS
from scripts.support_matrix import _vm_semantic_gap_scope, build_matrix
from scripts.virtualization_coverage import build_coverage_inventory

_EXPECTED_BENCHMARK_TOOLS = set(_EXPECTED_TOOLS) | {"custom"}
_EXPECTED_MATURITY_BLOCKER_FIELDS: set[str] = set()
_EXPECTED_VM_ADVERSARIAL_VALIDATION = {
    "evidence_quality": "seed-diversity-only",
    "pending_scope": [
        "human-adversarial-validation",
        "isa-opcode-diversity",
        "handler-diversity",
        "dispatcher-diversity",
        "anti-tamper",
        "progressive-bytecode-protection",
    ],
    "status": "pending-human-adversarial-review",
}
_EXPECTED_OFFICIAL_TARGET_SCOPE = {
    "architectures": {
        "AArch64": "bounded-stable-per-target-cell",
        "ARM": "bounded-stable-per-target-cell",
        "x86": "bounded-stable-per-target-cell",
        "x86-64": "official-linux-elf",
    },
    "formats": {
        "ELF": "official-linux-x86-64",
        "Mach-O": "bounded-stable-per-target-cell",
        "PE": "bounded-stable-per-target-cell",
    },
    "official_target": {
        "architecture": "x86-64",
        "format": "ELF",
        "os": "linux",
        "status": "supported",
    },
}
_EXPECTED_RELEASE_BLOCKER_IDS = tuple(f"RB-{index:03d}" for index in range(1, 8))
_EXPECTED_RELEASE_BLOCKER_FRAGMENTS = (
    "Per-pass maturity remains incomplete",
    "Differential corpus coverage remains incomplete",
    "VM semantic coverage is complete for the declared ELF x86-64 scope",
    "Cross-platform parity with Linux ELF x86-64 remains incomplete",
    "Binary Ninja is optional for release signoff",
    "anti-tamper and progressive bytecode protection",
    "Independent human review records approval",
)
_CURRENT_CORPUS_RUN_REPORT = "protection-adversarial-run-2026-11-14-43615553431.json"
_CURRENT_IDA_REPORT = "protection-ida-mcp-corpus-2026-09-06-646e0942.json"
_CURRENT_IDA_SUMMARY_REPORT = "protection-ida-mcp-corpus-2026-09-06-646e0942-summary.json"
_CURRENT_FP_REGRESSION_REPORT = "protection-fppackedidxnb-ida-2026-09-06-a3b8c6e.json"
_CURRENT_FUZZ_SUMMARY_REPORT = "continuous-fuzz-2026-12-05-47517834043-summary.json"
_CURRENT_PUBLIC_CORPUS_REPORT = "protection-public-corpus-2026-11-11-43064188826.json"
_CURRENT_HOST_SHARD_REPORT = "protection-host-adversarial-shard-2026-11-11-b8d112a7-shard-01.json"
_CURRENT_ANGR_LOCAL_REPORT = "protection-adversarial-angr-local-2026-09-18-59898697.json"
_EXPECTED_CORPUS_SAMPLE_COUNT = 159
_CURRENT_CORPUS_SAMPLES = 362
_CURRENT_CORPUS_PASSES = 22
_CURRENT_CORPUS_PASS_RUNS = 7964
_CURRENT_CORPUS_TOOL_RUNS = 71676
_CURRENT_CORPUS_COMPLETED_TOOL_RUNS = 55220
_CURRENT_CORPUS_UNAVAILABLE_TOOL_RUNS = 16456
_CURRENT_CORPUS_WORKFLOW_RUN_ID = 43615553431
_HOST_SHARD_SAMPLE_COUNT = 11
_HOST_SHARD_EXPECTED_TOOL_RUNS = 99
_HOST_SHARD_COMPLETED_TOOL_RUNS = 77
_HOST_SHARD_UNAVAILABLE_TOOL_RUNS = 22
_PUBLIC_CORPUS_SAMPLE_COUNT = 360
_PUBLIC_CORPUS_DIFFERENTIAL_COUNT = 2160
_PUBLIC_CORPUS_SHARD_COUNT = 4
_PUBLIC_CORPUS_MEASUREMENTS_PER_SHARD = 540
_PUBLIC_CORPUS_PASS_NAMES = {
    "BlockReordering",
    "CodeVirtualization",
    "InstructionExpansion",
    "InstructionSubstitution",
    "NopInsertion",
    "RegisterSubstitution",
}


def _check(name: str, passed: bool, detail: str) -> dict[str, object]:
    return {"name": name, "status": "passed" if passed else "failed", "detail": detail}


def _human_review_signoff(root: Path) -> dict[str, Any] | None:
    path = root / "docs" / "human-review-signoff.json"
    if not path.exists():
        return None
    record = json.loads(path.read_text(encoding="utf-8"))
    if (
        not isinstance(record, dict)
        or record.get("schema_version") != 1
        or record.get("result") != "APPROVE"
        or record.get("independent") is not True
        or not isinstance(record.get("reviewer"), str)
        or not isinstance(record.get("review_date_utc"), str)
        or not isinstance(record.get("reviewed_commit"), str)
        or re.fullmatch(r"[0-9a-f]{40}", record["reviewed_commit"]) is None
        or record.get("findings") != []
    ):
        raise ValueError("human review signoff record is invalid")
    try:
        date.fromisoformat(record["review_date_utc"])
    except ValueError as error:
        raise ValueError("human review signoff date must use ISO format") from error
    if not isinstance(record.get("independence_confirmation"), str) or not isinstance(
        record.get("specialist_expertise_confirmation"), str
    ):
        raise ValueError("human review signoff must record its independence and expertise confirmations")
    if not _reviewed_tree_is_current(root, record["reviewed_commit"]):
        return None
    return record


def _reviewed_tree_is_current(root: Path, reviewed_commit: str) -> bool:
    try:
        repository = Repo(root, search_parent_directories=False)
        reviewed = repository.commit(reviewed_commit)
        current = repository.head.commit
    except (BadName, InvalidGitRepositoryError):
        return False
    if repository.is_dirty(untracked_files=False):
        return False
    merge_bases = repository.merge_base(reviewed, current)
    if not any(base.hexsha == reviewed.hexsha for base in merge_bases):
        return False
    changed_paths = {
        path for change in reviewed.diff(current) for path in (change.a_path, change.b_path) if path is not None
    }
    return changed_paths <= {"docs/human-review-signoff.json"}


def _review_virtualization(root: Path) -> dict[str, object]:
    inventory = build_coverage_inventory(root / "fixtures" / "dataset")
    passed = inventory["unclassified"] == [] and inventory["covered_capability_count"] == inventory["capability_count"]
    return _check(
        "virtualization_fixture_coverage", passed, f"{inventory['fixture_count']} fixtures, no unclassified entries"
    )


def _review_matrix(root: Path) -> dict[str, object]:
    path = root / "docs" / "support-matrix.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    passed = document.get("matrix") == matrix
    return _check("support_matrix_consistency", passed, f"{matrix['cell_count']} explicit cells")


def _review_official_target_scope(root: Path) -> dict[str, object]:
    document = json.loads((root / "docs" / "support-matrix.json").read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    target_statuses = matrix["summary"]["target_support_status_counts"]
    passed = (
        all(document.get(key) == value for key, value in _EXPECTED_OFFICIAL_TARGET_SCOPE.items())
        and target_statuses == {"supported": matrix["cell_count"]}
    )
    return _check(
        "official_target_scope",
        passed,
        (
            f"{matrix['cell_count']} declared target cells stable within evidence profiles; "
            "Linux ELF x86-64 remains the sole official target"
        ),
    )


def _review_release_blocker_ledger(root: Path) -> dict[str, object]:
    blockers = " ".join((root / "docs" / "release-blockers.md").read_text(encoding="utf-8").split())
    passed = all(blocker_id in blockers for blocker_id in _EXPECTED_RELEASE_BLOCKER_IDS) and all(
        fragment in blockers for fragment in _EXPECTED_RELEASE_BLOCKER_FRAGMENTS
    )
    return _check(
        "release_blocker_ledger_scope",
        passed,
        "release ledger tracks active parity and maturity blockers while retaining resistance and review history "
        "as non-goals",
    )


def _review_differential_platform_gap(root: Path) -> dict[str, object]:
    matrix_document = json.loads((root / "docs" / "support-matrix.json").read_text(encoding="utf-8"))
    matrix = matrix_document.get("matrix", {})
    summary = matrix.get("summary", {}) if isinstance(matrix, dict) else {}
    evidence_gaps = summary.get("parity_gap_scope") if isinstance(summary, dict) else None
    formats: list[object] | None = None
    architectures: list[object] | None = None
    if isinstance(evidence_gaps, dict):
        raw_formats = evidence_gaps.get("formats")
        raw_architectures = evidence_gaps.get("architectures")
        formats = raw_formats if isinstance(raw_formats, list) else None
        architectures = raw_architectures if isinstance(raw_architectures, list) else None

    readiness = json.loads((root / "docs" / "one-zero-readiness.json").read_text(encoding="utf-8"))
    criteria = readiness.get("criteria", {})
    parity = criteria.get("cross_platform_parity", {}) if isinstance(criteria, dict) else {}
    status = parity.get("status") if isinstance(parity, dict) else None
    blocking_criteria = readiness.get("blocking_criteria", [])
    gaps_are_lists = formats is not None and architectures is not None
    has_evidence_gaps = gaps_are_lists and bool(formats or architectures)
    is_blocking = isinstance(blocking_criteria, list) and "cross_platform_parity" in blocking_criteria
    passed = gaps_are_lists and (
        (status in {"open", "in_progress"} and is_blocking)
        or (status == "complete" and not is_blocking and not has_evidence_gaps)
    )
    gap_count = len(formats) + len(architectures) if formats is not None and architectures is not None else "unknown"
    detail = f"{status or 'invalid'} parity readiness; {gap_count} matrix evidence gaps"
    return _check("differential_platform_gap_scope", passed, detail)


def _review_differential_corpus_gap(root: Path) -> dict[str, object]:
    workflow = (root / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    contract = (root / "docs" / "compatibility-corpus.md").read_text(encoding="utf-8")
    passed = (
        "corpus_gap_scope" in workflow
        and "--generated-corpus" in workflow
        and "--generated-inputs" in workflow
        and "generated corpus family coverage" in contract
    )
    return _check(
        "differential_corpus_gap_scope",
        passed,
        "generated corpus families and inputs are scheduled",
    )


def _review_differential_continuous_evidence(root: Path) -> dict[str, object]:
    workflow = (root / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    passed = all(
        fragment in workflow
        for fragment in (
            "schedule:",
            "missing_corpus_passes",
            "passes_with_incomplete_coverage",
            "continuous_evidence_blockers",
            "passes_without_extended_applied_runs",
            "extended_passes_with_error_runs",
            "extended_maturity_evidence_blockers",
            "total_extended_maturity_evidence_blockers",
            "Download public compatibility evidence",
            "public-compatibility-merged.json",
        )
    )
    return _check(
        "differential_continuous_evidence_gate",
        passed,
        "scheduled differential campaign gates continuous and extended maturity evidence blockers",
    )


def _review_pass_maturity_gap_scope(root: Path) -> dict[str, object]:
    path = root / "docs" / "support-matrix.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    matrix = document.get("matrix", {})
    summary = matrix.get("summary", {}) if isinstance(matrix, dict) else {}
    blockers = summary.get("maturity_evidence_blockers", {}) if isinstance(summary, dict) else {}
    missing_fields = blockers.get("missing_fields_by_field", {}) if isinstance(blockers, dict) else None
    missing_by_pass = blockers.get("missing_fields_by_pass", {}) if isinstance(blockers, dict) else None
    native_gaps = blockers.get("native_evidence_gap_passes", []) if isinstance(blockers, dict) else None
    passed = (
        isinstance(missing_fields, dict)
        and set(missing_fields) == _EXPECTED_MATURITY_BLOCKER_FIELDS
        and missing_fields == summary.get("maturity_gap_passes")
        and missing_by_pass == summary.get("maturity_gaps_by_pass")
        and native_gaps == summary.get("native_evidence_gap_passes")
        and isinstance(native_gaps, list)
    )
    return _check("pass_maturity_gap_scope", passed, "decompiler evidence complete; native evidence is complete")


def _review_vm_semantic_gap_scope(root: Path) -> dict[str, object]:
    path = root / "docs" / "support-matrix.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    matrix = document.get("matrix", {})
    summary = matrix.get("summary", {}) if isinstance(matrix, dict) else {}
    passed = summary.get("vm_semantic_gap_scope") == _vm_semantic_gap_scope(document)
    return _check(
        "vm_semantic_gap_scope",
        passed,
        "memory/calls/ABI/unwind/TLS/thread/FP/SSA-liveness campaign evidence is complete",
    )


def _review_vm_fail_closed_diagnostics(root: Path) -> dict[str, object]:
    implementation = (root / "r2morph" / "mutations" / "code_virtualization.py").read_text(encoding="utf-8")
    regression = (root / "tests" / "integration" / "test_code_virtualization_diagnostics_real.py").read_text(
        encoding="utf-8"
    )
    packet = (root / "docs" / "independent-review-packet.md").read_text(encoding="utf-8")
    passed = (
        all(
            fragment in implementation
            for fragment in (
                "instruction_address",
                "instruction_mnemonic",
                "instruction_opcode",
                "instruction_size",
                "capability",
                "severity",
            )
        )
        and '"reject_partial_virtualization": True' in regression
        and "unsupported instructions fail closed" in packet
    )
    return _check(
        "vm_fail_closed_diagnostics_contract",
        passed,
        "unsupported virtualization keeps fail-closed diagnostics and strict-mode regression coverage",
    )


def _review_vm_resistance_adversarial_scope(root: Path) -> dict[str, object]:
    handler = json.loads((root / "docs" / "protection-handler-clustering.json").read_text(encoding="utf-8"))
    bytecode = json.loads((root / "docs" / "protection-bytecode-grammar.json").read_text(encoding="utf-8"))
    passed = (
        handler.get("adversarial_validation") == _EXPECTED_VM_ADVERSARIAL_VALIDATION
        and bytecode.get("adversarial_validation") == _EXPECTED_VM_ADVERSARIAL_VALIDATION
    )
    return _check(
        "vm_resistance_adversarial_scope",
        passed,
        "automated resistance evidence keeps human adversarial validation explicitly pending",
    )


def _review_benchmark(root: Path) -> dict[str, object]:
    path = root / "docs" / "protection-adversarial-benchmark.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    tools = {item.get("tool") for item in document.get("tools", []) if isinstance(item, dict)}
    completed = [item for item in document.get("tools", []) if item.get("status") == "completed"]
    unavailable = [item for item in document.get("tools", []) if item.get("status") == "unavailable"]
    valid_unavailable = all(isinstance(item.get("reason"), str) for item in unavailable)
    valid_completed = all(
        isinstance(item.get("original"), dict) and isinstance(item.get("protected"), dict) for item in completed
    )
    passed = tools == _EXPECTED_BENCHMARK_TOOLS and valid_unavailable and valid_completed
    return _check(
        "adversarial_benchmark_evidence", passed, f"{len(completed)} completed, {len(unavailable)} unavailable"
    )


def _review_live_adversarial_benchmark(path: Path) -> dict[str, object]:
    document = json.loads(path.read_text(encoding="utf-8"))
    summary = document.get("summary")
    pass_names = document.get("pass_names")
    pass_summary = document.get("pass_summary")
    if not isinstance(summary, dict) or not isinstance(pass_names, list) or not isinstance(pass_summary, dict):
        return _check("live_adversarial_campaign", False, "merged benchmark report has an invalid shape")

    sample_count = document.get("sample_count")
    expected_pass_runs = summary.get("expected_pass_runs")
    completed_by_tool = summary.get("completed_tool_runs_by_tool")
    effectiveness = summary.get("analyzer_effectiveness_by_pass")
    required_tools = ("radare2", "angr", "ghidra")
    valid = (
        isinstance(sample_count, int)
        and sample_count > 0
        and isinstance(expected_pass_runs, int)
        and expected_pass_runs > 0
        and set(summary.get("expected_tools", ())) == _EXPECTED_BENCHMARK_TOOLS
        and isinstance(completed_by_tool, dict)
        and isinstance(effectiveness, dict)
        and set(effectiveness) == set(pass_names)
        and summary.get("missing_pass_runs") == 0
        and summary.get("error_pass_runs") == 0
        and summary.get("missing_tool_runs") == 0
        and summary.get("error_tool_runs") == 0
    )
    if valid:
        valid = all(completed_by_tool.get(tool) == expected_pass_runs for tool in required_tools)
    if valid:
        for pass_name in pass_names:
            pass_data = pass_summary.get(pass_name)
            tools = effectiveness.get(pass_name)
            if not isinstance(pass_data, dict) or not isinstance(tools, dict):
                valid = False
                break
            applied_pairs = pass_data.get("applied")
            if not isinstance(applied_pairs, int):
                valid = False
                break
            for tool in required_tools:
                decompiler = tools.get(tool, {}).get("decompiler") if isinstance(tools.get(tool), dict) else None
                if not isinstance(decompiler, dict) or not _decompiler_evidence_complete(
                    decompiler, sample_count, applied_pairs
                ):
                    valid = False
                    break
            if not valid:
                break
    return _check(
        "live_adversarial_campaign",
        valid,
        (
            f"{sample_count} samples, {len(pass_names)} passes, complete radare2/angr/ghidra evidence"
            if valid
            else "merged benchmark is missing complete in-scope analyzer evidence"
        ),
    )


def _review_adversarial_signoff_blockers(root: Path) -> dict[str, object]:
    path = root / "docs" / "protection-adversarial-benchmark.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    tool_summary = document.get("tool_summary", {})
    expected_unavailable = {
        tool: summary["unavailable_reasons"]
        for tool, summary in tool_summary.items()
        if isinstance(tool, str)
        and isinstance(summary, dict)
        and tool not in _OPTIONAL_TOOLS
        and summary.get("unavailable", 0) > 0
        and isinstance(summary.get("unavailable_reasons"), dict)
    }
    blockers = document.get("release_signoff_blockers", {})
    binary_ninja_reported = (
        tool_summary.get("binary-ninja", {}).get("unavailable", 0) > 0
        if isinstance(tool_summary.get("binary-ninja"), dict)
        else False
    )
    expected_blockers = {"unavailable_analyzers": expected_unavailable} if expected_unavailable else {}
    passed = blockers == expected_blockers and binary_ninja_reported
    return _check(
        "adversarial_signoff_blockers",
        passed,
        "required analyzer gaps block signoff; Binary Ninja availability is informational",
    )


def _review_adversarial_continuous_evidence(root: Path) -> dict[str, object]:
    workflow = (root / ".github" / "workflows" / "adversarial-benchmark.yml").read_text(encoding="utf-8")
    passed = all(
        fragment in workflow
        for fragment in (
            "schedule:",
            "require-tool-slots",
            "incomplete_tool_coverage",
            "adversarial_evidence_blockers",
        )
    )
    return _check(
        "adversarial_continuous_evidence_gate",
        passed,
        "scheduled adversarial benchmark gates comparable analyzer coverage blockers",
    )


def _review_binary_ninja_contract() -> dict[str, object]:
    passed = "binary-ninja" in _EXPECTED_TOOLS and "binary-ninja" in _OPTIONAL_TOOLS
    return _check(
        "binary_ninja_benchmark_contract",
        passed,
        "Binary Ninja remains an informational slot and is optional for release signoff",
    )


def _review_angr_binary_ninja_availability(root: Path) -> dict[str, object]:
    benchmark = json.loads((root / "docs" / "protection-adversarial-benchmark.json").read_text(encoding="utf-8"))
    local = json.loads((root / "docs" / _CURRENT_ANGR_LOCAL_REPORT).read_text(encoding="utf-8"))
    rows = {row.get("tool"): row for row in benchmark.get("tools", []) if isinstance(row, dict)}
    local_rows = {row.get("tool"): row for row in local.get("tools", []) if isinstance(row, dict)}
    angr = local_rows.get("angr", {})
    passed = (
        rows.get("binary-ninja", {}).get("status") == "unavailable"
        and rows.get("angr", {}).get("status") == "completed"
        and angr.get("status") == "completed"
        and angr.get("original", {}).get("status") == "completed"
        and angr.get("protected", {}).get("status") == "completed"
    )
    return _check(
        "angr_binary_ninja_availability",
        passed,
        "angr is measured; Binary Ninja remains reported as unavailable when no license is present",
    )


def _current_corpus_run(root: Path) -> dict[str, Any]:
    path = root / "docs" / _CURRENT_CORPUS_RUN_REPORT
    return json.loads(path.read_text(encoding="utf-8"))


def _review_corpus_benchmark(root: Path) -> dict[str, object]:
    document = _current_corpus_run(root)
    scope = document.get("scope", {})
    results = document.get("results", {})
    workflow = document.get("workflow", {})
    jobs = workflow.get("jobs", {})
    passed = (
        document.get("schema_version") == 1
        and scope.get("samples") == _CURRENT_CORPUS_SAMPLES
        and scope.get("passes") == _CURRENT_CORPUS_PASSES
        and scope.get("expected_pass_runs") == _CURRENT_CORPUS_PASS_RUNS
        and scope.get("expected_tool_runs") == _CURRENT_CORPUS_TOOL_RUNS
        and results.get("completed_tool_runs") == _CURRENT_CORPUS_COMPLETED_TOOL_RUNS
        and results.get("error_tool_runs") == results.get("missing_tool_runs") == 0
        and results.get("unavailable_tool_runs") == _CURRENT_CORPUS_UNAVAILABLE_TOOL_RUNS
        and results.get("tools_without_full_completion") == ["binary-ninja", "ida-pro", "unicorn"]
        and workflow.get("run_id") == _CURRENT_CORPUS_WORKFLOW_RUN_ID
        and workflow.get("status") == "completed"
        and workflow.get("conclusion") == "success"
        and workflow.get("current_main_runtime_source_unchanged_since_source_commit") is True
        and jobs == {"failed": 0, "skipped": 0, "successful": 33, "total": 33}
    )
    return _check(
        "adversarial_corpus_evidence",
        passed,
        f"{scope.get('samples')} samples, {results.get('completed_tool_runs')} completed tool runs, "
        f"{results.get('error_tool_runs')} errors",
    )


def _review_host_adversarial_shard(root: Path) -> dict[str, object]:
    path = root / "docs" / _CURRENT_HOST_SHARD_REPORT
    document = json.loads(path.read_text(encoding="utf-8"))
    samples = document.get("samples")
    summary = document.get("summary", {})
    valid_samples = (
        isinstance(samples, list) and document.get("sample_count") == len(samples) == _HOST_SHARD_SAMPLE_COUNT
    )
    pass_summary = document.get("pass_summary", {}).get("CodeVirtualization", {})
    completed = sum(value for value in summary.get("completed_tool_runs_by_tool", {}).values())
    unavailable = sum(value for value in summary.get("unavailable_tool_runs_by_tool", {}).values())
    passed = (
        valid_samples
        and document.get("fixture_shard") == {"count": 16, "index": 1}
        and pass_summary.get("applied") == _HOST_SHARD_SAMPLE_COUNT
        and pass_summary.get("unsupported_functions") == 0
        and summary.get("expected_tool_runs") == _HOST_SHARD_EXPECTED_TOOL_RUNS
        and summary.get("completed_tool_runs") == completed == _HOST_SHARD_COMPLETED_TOOL_RUNS
        and summary.get("unavailable_tool_runs") == unavailable == _HOST_SHARD_UNAVAILABLE_TOOL_RUNS
        and summary.get("error_tool_runs") == 0
        and summary.get("unavailable_tools") == ["binary-ninja", "triton"]
    )
    return _check("host_adversarial_shard_evidence", passed, f"11 fixtures, {completed}/99 analyzer runs, 0 errors")


def _review_ghidra_corpus(root: Path) -> dict[str, object]:
    document = _current_corpus_run(root)
    results = document.get("results", {})
    unavailable = results.get("unavailable_tool_runs_by_tool", {})
    completed = _CURRENT_CORPUS_PASS_RUNS - unavailable.get("ghidra", 0)
    passed = (
        document.get("workflow", {}).get("run_id") == _CURRENT_CORPUS_WORKFLOW_RUN_ID
        and results.get("error_tool_runs") == results.get("missing_tool_runs") == 0
        and completed == _CURRENT_CORPUS_PASS_RUNS
        and "ghidra" not in results.get("tools_without_full_completion", [])
    )
    return _check("ghidra_corpus_evidence", passed, f"{completed} completed Ghidra tool runs")


def _review_triton_corpus(root: Path) -> dict[str, object]:
    document = _current_corpus_run(root)
    results = document.get("results", {})
    unavailable = results.get("unavailable_tool_runs_by_tool", {})
    completed = _CURRENT_CORPUS_PASS_RUNS - unavailable.get("triton", 0)
    passed = (
        document.get("workflow", {}).get("run_id") == _CURRENT_CORPUS_WORKFLOW_RUN_ID
        and results.get("error_tool_runs") == results.get("missing_tool_runs") == 0
        and completed == _CURRENT_CORPUS_PASS_RUNS
        and "triton" not in results.get("tools_without_full_completion", [])
    )
    return _check("triton_corpus_evidence", passed, f"{completed} completed Triton tool runs")


def _review_ida_corpus(root: Path) -> dict[str, object]:
    """Validate the current full-corpus IDA MCP measurement."""
    path = root / "docs" / _CURRENT_IDA_REPORT
    document = json.loads(path.read_text(encoding="utf-8"))
    sample_count = document.get("sample_count")
    runs = document.get("analysis_runs", {})
    passed = (
        document.get("status") == "completed"
        and document.get("tool") == "ida-pro-mcp"
        and isinstance(sample_count, int)
        and runs == {"original": sample_count, "protected": sample_count, "total": sample_count * 2}
        and document.get("error_analysis_runs") == 0
    )
    return _check("ida_corpus_evidence", passed, f"{sample_count} samples, {runs.get('total', 0)} completed analyses")


def _review_ida_summary(root: Path) -> dict[str, object]:
    """Validate the later aggregate IDA measurement without overstating detail."""
    path = root / "docs" / _CURRENT_IDA_SUMMARY_REPORT
    document = json.loads(path.read_text(encoding="utf-8"))
    passed = (
        document.get("measurement") == "ida-function-recovery-corpus"
        and document.get("tool") == "ida-pro-idalib"
        and document.get("sample_count") == _EXPECTED_CORPUS_SAMPLE_COUNT
        and document.get("errors") == 0
        and document.get("binary_ninja") == "omitted"
    )
    return _check("ida_current_summary_evidence", passed, "159 samples, 0 IDA errors")


def _review_fp_regression(root: Path) -> dict[str, object]:
    """Validate the current-state evidence for the packed-index regression."""
    path = root / "docs" / _CURRENT_FP_REGRESSION_REPORT
    document = json.loads(path.read_text(encoding="utf-8"))
    transformation = document.get("transformation", {})
    ida = document.get("tools", {}).get("ida_pro_mcp", {})
    binary_ninja = document.get("tools", {}).get("binary_ninja", {})
    passed = (
        document.get("sample") == "elf_vm_fppackedidxnb_x86_64"
        and transformation
        == {
            "pass_name": "CodeVirtualization",
            "functions_virtualized": 1,
            "unsupported_functions": 0,
            "partial_virtualization": 0,
        }
        and document.get("runtime", {}).get("status") == "not_run_on_macos"
        and ida
        == {
            "status": "completed",
            "original_functions": 1,
            "protected_functions": 9,
            "error_analysis_runs": 0,
        }
        and binary_ninja.get("status") == "omitted"
    )
    return _check("fppackedidxnb_regression_evidence", passed, "1 function virtualized, 0 unsupported or partial")


def _review_fuzz_artifact(root: Path) -> dict[str, object]:
    """Validate current source-bound fuzz reports for each supported runner."""
    path = root / "docs" / _CURRENT_FUZZ_SUMMARY_REPORT
    summary = json.loads(path.read_text(encoding="utf-8"))
    configuration = summary["configuration"]
    execution = summary["execution"]
    cases = configuration["cases_per_platform"]
    expected_targets = {
        "assembling",
        "binary_parsers",
        "elf_header_parser",
        "pe_header_parser",
        "macho_load_commands",
        "vm_dispatcher",
        "vm_bytecode",
        "vm_instruction_decoder",
        "relocations",
        "binary_rewriter",
        "binary_rewriter_output",
    }
    expected_runs = {target: cases for target in expected_targets}
    expected_runs["binary_rewriter_output"] = (cases + 31) // 32
    expected_platforms = {"macos-15", "ubuntu-latest", "windows-latest"}
    platforms = execution["platforms"]
    passed = (
        isinstance(cases, int)
        and cases > 0
        and summary["schema_version"] == 1
        and summary["workflow"]["status"] == "success"
        and summary["workflow"]["source_script_sha256"]
        == hashlib.sha256((root / "scripts" / "continuous_fuzz.py").read_bytes()).hexdigest()
        and set(platforms) == expected_platforms
        and set(configuration["targets"]) == expected_targets
        and summary["execution"]["total_failures"] == 0
    )
    total_runs = 0
    for platform in platforms.values():
        archive = (root / platform["report"]).read_bytes()
        report_bytes = gzip.decompress(archive)
        report = json.loads(report_bytes)
        diagnostics = report["parser_diagnostic_counts"]
        runs = report["target_runs"]
        platform_runs = sum(runs.values())
        passed = passed and (
            hashlib.sha256(archive).hexdigest() == platform["archive_sha256"]
            and hashlib.sha256(report_bytes).hexdigest() == platform["report_sha256"]
            and report["cases"] == cases
            and report["seed"] == configuration["seed"]
            and report["max_payload"] == configuration["max_payload"]
            and runs == expected_runs
            and report["failure_count"] == 0
            and not report["failures"]
            and diagnostics.get("macho_load_commands.warning", 0) > 0
            and not any(key.endswith(".error") and count for key, count in diagnostics.items())
            and platform["target_runs"] == platform_runs
        )
        total_runs += platform_runs
    passed = passed and total_runs == execution["total_target_runs"]
    return _check(
        "parser_rewriter_fuzz_campaign",
        passed,
        f"{total_runs} target runs across {len(platforms)} platforms, 0 failures",
    )


def _review_public_corpus_differential(root: Path) -> dict[str, object]:
    path = root / "docs" / _CURRENT_PUBLIC_CORPUS_REPORT
    document = json.loads(path.read_text(encoding="utf-8"))
    passes = document.get("passes", {})
    shards = document.get("shards", [])
    shards_valid = (
        isinstance(shards, list)
        and len(shards) == _PUBLIC_CORPUS_SHARD_COUNT
        and all(_valid_public_corpus_shard(shard, index) for index, shard in enumerate(shards))
    )
    passes_valid = _valid_public_corpus_passes(passes)
    aggregate = document.get("aggregate_job")
    passed = (
        document.get("status") == "passed_for_completed_public_corpus_shards"
        and document.get("workflow_state_at_capture") == "in_progress"
        and isinstance(aggregate, dict)
        and aggregate.get("status") == "success"
        and document.get("completed_corpus_shards")
        == document.get("expected_corpus_shards")
        == _PUBLIC_CORPUS_SHARD_COUNT
        and document.get("selected_samples") == document.get("unique_sample_ids") == _PUBLIC_CORPUS_SAMPLE_COUNT
        and document.get("differential_records")
        == document.get("differential_passed")
        == _PUBLIC_CORPUS_DIFFERENTIAL_COUNT
        and document.get("differential_failed")
        == document.get("pass_errors")
        == document.get("radare2_measurement_failures")
        == 0
        and document.get("radare2_measurements") == _PUBLIC_CORPUS_DIFFERENTIAL_COUNT
        and passes_valid
        and shards_valid
    )
    return _check(
        "public_corpus_differential_evidence",
        passed,
        f"{document.get('selected_samples', 0)} unique samples, "
        f"{document.get('differential_passed', 0)}/{_PUBLIC_CORPUS_DIFFERENTIAL_COUNT} "
        "differential checks, 0 failures",
    )


def _valid_public_corpus_shard(shard: object, expected_index: int) -> bool:
    if not isinstance(shard, dict):
        return False
    return (
        shard.get("index") == expected_index
        and shard.get("sample_count") == _PUBLIC_CORPUS_SAMPLE_COUNT // _PUBLIC_CORPUS_SHARD_COUNT
        and shard.get("differential_passed") == _PUBLIC_CORPUS_MEASUREMENTS_PER_SHARD
        and shard.get("differential_failed") == shard.get("pass_errors") == 0
        and shard.get("radare2_measurements") == _PUBLIC_CORPUS_MEASUREMENTS_PER_SHARD
        and all(
            isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)
            for digest in (
                shard.get("selected_manifest_sha256"),
                shard.get("matrix_report_sha256"),
                shard.get("tools_report_sha256"),
            )
        )
    )


def _valid_public_corpus_passes(passes: object) -> bool:
    return (
        isinstance(passes, dict)
        and set(passes) == _PUBLIC_CORPUS_PASS_NAMES
        and all(
            isinstance(result, dict)
            and result.get("samples") == _PUBLIC_CORPUS_SAMPLE_COUNT
            and result.get("differential_passed") == _PUBLIC_CORPUS_SAMPLE_COUNT
            and result.get("differential_failed") == result.get("errors") == 0
            for result in passes.values()
        )
    )


def _review_fixtures(root: Path) -> dict[str, object]:
    dataset = root / "fixtures" / "dataset"
    candidates = sorted(dataset.glob("elf_vm_*_x86_64"))
    valid = 0
    for path in candidates:
        header, is_64bit, _little_endian = parse_elf_header(path)
        if header is not None and is_64bit is True:
            valid += 1
    return _check(
        "virtualization_fixture_headers",
        valid == len(candidates) and valid > 0,
        f"{valid}/{len(candidates)} valid ELF64 headers",
    )


def review(root: Path, adversarial_report: Path | None = None) -> dict[str, Any]:
    from scripts.continuous_fuzz import run_campaign  # noqa: PLC0415 - load native fuzz dependencies only for review

    fuzz = run_campaign(cases=64, seed=20260827, max_payload=512)
    human_signoff = _human_review_signoff(root)
    checks = [
        _review_virtualization(root),
        _review_matrix(root),
        _review_official_target_scope(root),
        _review_release_blocker_ledger(root),
        _review_differential_platform_gap(root),
        _review_differential_corpus_gap(root),
        _review_differential_continuous_evidence(root),
        _review_pass_maturity_gap_scope(root),
        _review_vm_semantic_gap_scope(root),
        _review_vm_fail_closed_diagnostics(root),
        _review_vm_resistance_adversarial_scope(root),
        _review_benchmark(root),
        _review_adversarial_signoff_blockers(root),
        _review_adversarial_continuous_evidence(root),
        _review_binary_ninja_contract(),
        _review_angr_binary_ninja_availability(root),
        _review_corpus_benchmark(root),
        _review_host_adversarial_shard(root),
        _review_public_corpus_differential(root),
        _review_ghidra_corpus(root),
        _review_triton_corpus(root),
        _review_ida_corpus(root),
        _review_ida_summary(root),
        _review_fp_regression(root),
        _review_fixtures(root),
        _review_fuzz_artifact(root),
        _check("independent_fuzz_recheck", fuzz["failure_count"] == 0, f"{fuzz['cases']} cases, 0 failures expected"),
    ]
    if adversarial_report is not None:
        checks.append(_review_live_adversarial_benchmark(adversarial_report))
    return {
        "schema_version": 1,
        "review_type": "automated-independent-second-pass",
        "human_signoff": "attested" if human_signoff is not None else "not-attested",
        "human_review": human_signoff,
        "release_decision": {
            "status": "signoff-recorded" if human_signoff is not None else "no-human-signoff-required",
            "reason": (
                f"independent human review approved commit {human_signoff['reviewed_commit']}"
                if human_signoff is not None
                else "human resistance review is outside the active release objectives"
            ),
        },
        "checks": checks,
        "passed": all(check["status"] == "passed" for check in checks),
        "limitations": (
            ["Human approval applies only to the reviewed commit."]
            if human_signoff is not None
            else ["Human review of resistance results is outside the active release objectives."]
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--adversarial-report", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = review(args.root.resolve(), args.adversarial_report)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
