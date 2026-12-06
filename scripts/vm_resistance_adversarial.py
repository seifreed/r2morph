#!/usr/bin/env python3
"""Run bounded automated adversarial checks for diversified VM builds.

The report is evidence for automated regression gates only.  It deliberately
keeps human adversarial review as a separate, pending release decision.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import platform
import shutil
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import cast

# Keep direct CLI execution equivalent to importing this module from the repo.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from r2morph.adapters.process import ProcessTimeoutError, run_process
from r2morph.core import randomness
from r2morph.core.binary import Binary
from r2morph.mutations.base import MutationRecord
from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from r2morph.mutations.code_virtualization_engine_codegen import _interpreter_asm
from r2morph.mutations.code_virtualization_engine_common import build_vm_scheme
from scripts.protection_bytecode_grammar import measure as measure_grammar
from scripts.protection_handler_clustering import measure as measure_handlers
from tests.integration.elf_emulator import emulate_exit_code


def _build_generated_corpus(output_dir: Path) -> list[Path]:
    module = importlib.import_module("scripts.protection_maturity_baseline")
    builder = cast(Callable[[Path], list[Path]], module.__dict__["build_generated_corpus"])
    return builder(output_dir)


_DEFAULT_SEED = 20260915
_DEFAULT_COUNT = 10
_MIN_SEEDS = 2
_MAX_SEEDS = 32
_TRAMPOLINE_SIZE = 5
_JMP_REL32_OPCODE = 0xE9
_TAMPER_OFFSETS = (0x10, 0x18, 0x20, 0x28, 0x30, 0x40, 0x50, 0x60)
_NATIVE_EXECUTION_TIMEOUT_SECONDS = 5
_ADVERSARIAL_RECOVERY_TIMEOUT_SECONDS = 120
_ADVERSARIAL_RECOVERY_SCRIPT = Path(__file__).with_name("protection_adversary.py")
_GENERATED_RESISTANCE_FIXTURE_NAMES = (
    "generated_calls_gcc-o0",
    "generated_cpp_gxx-o2",
    "generated_memory_gcc-o2",
    "generated_threads_gcc-o2",
    "generated_xlat_gcc-o2",
)
_HUMAN_REVIEW = {
    "status": "pending-human-adversarial-review",
    "evidence_quality": "automated-adversarial-smoke",
    "pending_scope": [
        "human-adversarial-validation",
        "isa-opcode-diversity",
        "handler-diversity",
        "dispatcher-diversity",
        "anti-tamper",
        "progressive-bytecode-protection",
    ],
}


def _select_generated_resistance_fixtures(paths: Sequence[Path]) -> tuple[Path, ...]:
    """Select a stable cross-family subset from the generated corpus."""
    by_name = {path.name: path for path in paths}
    missing = [name for name in _GENERATED_RESISTANCE_FIXTURE_NAMES if name not in by_name]
    if missing:
        raise ValueError(f"generated resistance corpus is missing fixtures: {missing}")
    return tuple(by_name[name] for name in _GENERATED_RESISTANCE_FIXTURE_NAMES)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _resolve_segment_offset(binary: Binary, address: int) -> int | None:
    """Resolve an injected address through ELF load-segment geometry."""
    segments = binary.r2.cmdj("iSSj") or []
    for segment in segments:
        vaddr = segment.get("vaddr")
        paddr = segment.get("paddr")
        size = segment.get("size") or segment.get("vsize") or 0
        if not all(isinstance(value, int) for value in (vaddr, paddr, size)):
            continue
        if "x" not in str(segment.get("perm", "")) or not vaddr <= address < vaddr + size:
            continue
        return int(paddr) + address - int(vaddr)
    return None


def _vm_entry_locations(binary: Binary, records: Sequence[MutationRecord]) -> tuple[dict[str, int], ...]:
    """Map recorded VM trampolines to the injected blob's file offsets."""
    locations: list[dict[str, int]] = []
    for record in records:
        if record.mutation_kind != "code_virtualization":
            continue
        mutated = bytes.fromhex(record.mutated_bytes)
        if len(mutated) < _TRAMPOLINE_SIZE or mutated[0] != _JMP_REL32_OPCODE:
            continue
        target_vaddr = (
            record.start_address + _TRAMPOLINE_SIZE + int.from_bytes(mutated[1:_TRAMPOLINE_SIZE], "little", signed=True)
        )
        file_offset = _resolve_segment_offset(binary, target_vaddr)
        bytecode_size = record.metadata.get("bytecode_size")
        if file_offset is None or not isinstance(bytecode_size, int) or bytecode_size <= 0:
            continue
        locations.append({"offset": file_offset, "size": bytecode_size})
    return tuple(locations)


def _virtualize_fixture(source: Path, destination: Path, seed: int, depth: int | None = None) -> dict[str, object]:
    shutil.copyfile(source, destination)
    destination.chmod(0o700)
    config: dict[str, object] = {"probability": 1.0, "seed": seed}
    if depth is not None:
        config["vm_nesting_depth"] = depth
    with Binary(destination, writable=True) as binary:
        virtualization_pass = CodeVirtualizationPass(config=config)
        stats = virtualization_pass.apply(binary)
        binary.save()
        binary.reload()
        records = virtualization_pass.get_records()
        stats["vm_entries"] = _vm_entry_locations(binary, records)
        stats["nested_vm_regions"] = _nested_region_count(records)
    return stats


def _native_execution(path: Path) -> dict[str, object]:
    """Run an ELF probe when the host can execute the fixture natively."""
    if platform.system() != "Linux":
        return {"status": "unavailable", "reason": "native ELF execution requires Linux"}
    try:
        result = run_process([path], timeout=_NATIVE_EXECUTION_TIMEOUT_SECONDS)
    except (OSError, ProcessTimeoutError) as error:
        return {"status": "error", "error_type": type(error).__name__}
    return {"status": "completed", "return_code": result.returncode}


def _observed_exit_code(path: Path) -> int | None:
    """Use emulation first and native execution for dynamic ELF fixtures."""
    try:
        emulated = emulate_exit_code(path)
    except Exception:  # A tampered instruction can fault before the exit syscall.
        emulated = None
    if emulated is not None:
        return emulated
    native = _native_execution(path)
    return_code = native.get("return_code")
    return return_code if native.get("status") == "completed" and isinstance(return_code, int) else None


def _probe_diverged(original_exit: int | None, tampered_exit: int | None, native_diverged: bool | None) -> bool | None:
    """Prefer a complete emulator observation and otherwise use native execution."""
    if original_exit is not None and tampered_exit is not None:
        return tampered_exit != original_exit
    return native_diverged


def _tamper_evidence_status(probes: Sequence[Mapping[str, object]]) -> str:
    outcomes = [probe.get("diverged") for probe in probes]
    if all(isinstance(outcome, bool) for outcome in outcomes):
        return "completed"
    if all(outcome is None for outcome in outcomes):
        return "unavailable"
    return "partial"


def _native_baseline_status(native_original: Mapping[str, object], observed_exit: int | None) -> str:
    """Classify whether native tamper probes have a usable baseline."""
    if native_original.get("status") != "completed":
        return "unavailable"
    if observed_exit is not None and native_original.get("return_code") != observed_exit:
        return "invalid-baseline"
    return "completed"


def _adversarial_recovery_probe(path: Path) -> dict[str, object]:
    """Run the bounded recovery adversary and retain only summary metrics."""
    try:
        result = run_process(
            [sys.executable, _ADVERSARIAL_RECOVERY_SCRIPT, path, "--limit", "3"],
            timeout=_ADVERSARIAL_RECOVERY_TIMEOUT_SECONDS,
        )
    except (OSError, ProcessTimeoutError) as error:
        return {"status": "error", "error_type": type(error).__name__}
    if result.returncode != 0:
        return {"status": "error", "return_code": result.returncode}
    try:
        report = json.loads(result.stdout_text)
    except json.JSONDecodeError:
        return {"status": "error", "error_type": "invalid-json"}
    if not isinstance(report, dict):
        return {"status": "error", "error_type": "invalid-report"}
    results = report.get("results")
    dynamic = report.get("dynamic_recovery")
    if not isinstance(results, list) or not isinstance(dynamic, dict):
        raise ValueError("adversarial recovery probe returned an incomplete report")
    classifications = [
        row.get("classification")
        for row in results
        if isinstance(row, dict) and isinstance(row.get("classification"), str)
    ]
    return {
        "status": "completed",
        "functions_examined": len(results),
        "vm_candidate_count": sum(classification != "no_vm_candidate" for classification in classifications),
        "unsupported_indirect_dispatch_count": sum(
            classification == "unsupported_indirect_dispatch" for classification in classifications
        ),
        "dynamic_recovery": dynamic.get("recovered") is True,
        "state_encoding_detected": dynamic.get("state_encoding_detected") is True,
        "correlated_dispatch_count": dynamic.get("correlated_dispatch_count", 0),
    }


def _required_bytecode_size(stats: dict[str, object]) -> int:
    value = stats.get("total_bytecode_bytes")
    if not isinstance(value, int):
        raise ValueError("virtualization report is missing total_bytecode_bytes")
    return value


def _nested_region_count(records: Sequence[MutationRecord]) -> int:
    return sum(
        1
        for record in records
        if record.mutation_kind == "code_virtualization" and record.metadata.get("nested_vm") is True
    )


def _required_nested_region_count(stats: dict[str, object]) -> int:
    value = stats.get("nested_vm_regions", 0)
    if not isinstance(value, int):
        raise ValueError("virtualization report has an invalid nested VM count")
    return value


def _seed_campaign(source: Path, workdir: Path, first_seed: int, count: int) -> dict[str, object]:
    baseline = _observed_exit_code(source)
    builds: list[dict[str, object]] = []
    for seed in range(first_seed, first_seed + count):
        output = workdir / f"seed-{seed}"
        stats = _virtualize_fixture(source, output, seed)
        builds.append(
            {
                "seed": seed,
                "sha256": _sha256(output),
                "exit_code": _observed_exit_code(output),
                "functions_virtualized": stats.get("functions_virtualized", 0),
                "bytecode_bytes": stats.get("total_bytecode_bytes", 0),
                "unsupported_functions": stats.get("unsupported_functions_total", 0),
                "partial_virtualization": stats.get("partial_virtualization_total", 0),
            }
        )
    return {
        "baseline_exit_code": baseline,
        "builds": builds,
        "distinct_artifacts": len({row["sha256"] for row in builds}) == count,
        "semantic_parity": all(row["exit_code"] == baseline for row in builds),
        "all_functions_virtualized": all(row["functions_virtualized"] == 1 for row in builds),
        "no_unsupported_functions": all(row["unsupported_functions"] == 0 for row in builds),
        "no_partial_virtualization": all(row["partial_virtualization"] == 0 for row in builds),
    }


def _tamper_probe(source: Path, workdir: Path, seed: int, depth: int | None = None) -> dict[str, object]:
    protected = workdir / ("nested-protected" if depth is not None else "protected")
    tampered_prefix = "nested-tampered" if depth is not None else "tampered"
    stats = _virtualize_fixture(source, protected, seed, depth)
    original_exit = _observed_exit_code(protected)
    native_original = _native_execution(protected)
    native_baseline_status = _native_baseline_status(native_original, original_exit)
    adversarial_recovery = _adversarial_recovery_probe(protected)
    data = bytearray(protected.read_bytes())
    vm_entries = stats.get("vm_entries")
    if not isinstance(vm_entries, tuple) or not vm_entries:
        raise ValueError("virtualized fixture does not expose a recorded VM entry")
    valid_vm_entries: list[tuple[int, int]] = []
    for entry in vm_entries:
        if not isinstance(entry, dict):
            continue
        vm_entry = entry.get("offset")
        vm_size = entry.get("size")
        if (
            isinstance(vm_entry, int)
            and isinstance(vm_size, int)
            and vm_size > max(_TAMPER_OFFSETS)
            and all(vm_entry + offset < len(data) for offset in _TAMPER_OFFSETS)
        ):
            valid_vm_entries.append((vm_entry, vm_size))
    if not valid_vm_entries:
        raise ValueError("virtualized fixture does not expose a bounded VM entry")
    probes: list[dict[str, object]] = []
    for offset in _TAMPER_OFFSETS:
        tampered = workdir / f"{tampered_prefix}-{offset:x}"
        candidate = bytearray(data)
        for vm_entry, _vm_size in valid_vm_entries:
            candidate[vm_entry + offset] ^= 0xFF
        tampered.write_bytes(candidate)
        tampered.chmod(0o700)
        tampered_exit = _observed_exit_code(tampered)
        native_tampered = _native_execution(tampered)
        native_diverged = (
            None
            if native_baseline_status != "completed"
            else (
                native_tampered.get("status") != "completed"
                or native_tampered.get("return_code") != native_original.get("return_code")
            )
        )
        probes.append(
            {
                "offset": offset,
                "tampered_exit_code": tampered_exit,
                "diverged": _probe_diverged(original_exit, tampered_exit, native_diverged),
                "native": native_tampered,
                "native_diverged": native_diverged,
            }
        )
    first_probe = probes[0]
    return {
        "seed": seed,
        "depth": depth or 1,
        "functions_virtualized": stats.get("functions_virtualized", 0),
        "vm_entry_count": len(valid_vm_entries),
        "original_exit_code": original_exit,
        "tampered_exit_code": first_probe["tampered_exit_code"],
        "tamper_diverged": first_probe["diverged"],
        "tamper_probe_count": len(probes),
        "tamper_probes": probes,
        "tamper_evidence_status": _tamper_evidence_status(probes),
        "all_tamper_probes_diverged": all(probe["diverged"] is True for probe in probes),
        "native_baseline_status": native_baseline_status,
        "native_original": native_original,
        "native_execution_available": native_original.get("status") == "completed",
        "adversarial_recovery": adversarial_recovery,
        "all_native_tamper_probes_diverged": native_baseline_status == "completed"
        and all(probe["native_diverged"] is True for probe in probes),
    }


def _dispatcher_digests(first_seed: int, count: int) -> list[str]:
    return [
        hashlib.sha256(
            _interpreter_asm(0, build_vm_scheme(randomness.Random(seed)), has_fp=True).encode("ascii")
        ).hexdigest()
        for seed in range(first_seed, first_seed + count)
    ]


def _opcode_assignment_report(first_seed: int, count: int) -> dict[str, object]:
    rows: list[dict[str, object]] = []
    for seed in range(first_seed, first_seed + count):
        scheme = build_vm_scheme(randomness.Random(seed))
        assignments = [(key[0], key[1], key[2], tuple(indices)) for key, indices in sorted(scheme.dup.items())]
        digest = hashlib.sha256(repr(assignments).encode("ascii")).hexdigest()
        multiplicities = [len(indices) for _key, indices in sorted(scheme.dup.items())]
        rows.append(
            {
                "seed": seed,
                "opcode_count": sum(multiplicities),
                "operation_key_count": len(assignments),
                "minimum_multiplicity": min(multiplicities),
                "maximum_multiplicity": max(multiplicities),
                "assignment_digest": digest,
            }
        )
    digests = [str(row["assignment_digest"]) for row in rows]
    return {
        "seeds": rows,
        "assignment_unique_count": len(set(digests)),
        "all_assignments_unique": len(set(digests)) == count,
    }


def _progressive_growth_status(depth_1_nested_regions: int, depth_2_nested_regions: int) -> str:
    if depth_1_nested_regions == depth_2_nested_regions == 0:
        return "not-exercised"
    return "observed" if depth_2_nested_regions > depth_1_nested_regions else "failed"


def measure(source: Path, first_seed: int = _DEFAULT_SEED, count: int = _DEFAULT_COUNT) -> dict[str, object]:
    """Measure seed diversity, tamper response, and progressive VM growth."""
    if count < _MIN_SEEDS or count > _MAX_SEEDS:
        raise ValueError(f"count must be between {_MIN_SEEDS} and {_MAX_SEEDS}")
    if not source.is_file():
        raise FileNotFoundError(source)
    with tempfile.TemporaryDirectory(prefix="r2morph-vm-resistance-") as directory:
        workdir = Path(directory)
        campaign = _seed_campaign(source, workdir, first_seed, count)
        tamper = _tamper_probe(source, workdir, first_seed)
        nested_tamper = _tamper_probe(source, workdir, first_seed, depth=2)
        shallow = workdir / "depth-1"
        deep = workdir / "depth-2"
        shallow_stats = _virtualize_fixture(source, shallow, first_seed, depth=1)
        deep_stats = _virtualize_fixture(source, deep, first_seed, depth=2)
        depth_1_nested_regions = _required_nested_region_count(shallow_stats)
        depth_2_nested_regions = _required_nested_region_count(deep_stats)
        growth_observed = depth_2_nested_regions > depth_1_nested_regions
        progressive = {
            "depth_1_bytes": shallow.stat().st_size,
            "depth_2_bytes": deep.stat().st_size,
            "depth_1_bytecode_bytes": _required_bytecode_size(shallow_stats),
            "depth_2_bytecode_bytes": _required_bytecode_size(deep_stats),
            "depth_1_nested_regions": depth_1_nested_regions,
            "depth_2_nested_regions": depth_2_nested_regions,
            "growth_observed": growth_observed,
            "growth_status": _progressive_growth_status(depth_1_nested_regions, depth_2_nested_regions),
            "bytecode_size_growth_observed": (
                _required_bytecode_size(deep_stats) > _required_bytecode_size(shallow_stats)
            ),
            "depth_1_exit_code": _observed_exit_code(shallow),
            "depth_2_exit_code": _observed_exit_code(deep),
            "baseline_exit_code": campaign["baseline_exit_code"],
        }
    dispatcher_digests = _dispatcher_digests(first_seed, count)
    return {
        "schema_version": 1,
        "fixture": source.name,
        "first_seed": first_seed,
        "seed_count": count,
        "seed_campaign": campaign,
        "opcode_and_dispatcher_diversity": {
            "dispatcher_unique_count": len(set(dispatcher_digests)),
            "dispatcher_digests": dispatcher_digests,
            "opcode_assignment": _opcode_assignment_report(first_seed, count),
            "handler_report": measure_handlers(first_seed, count),
            "bytecode_grammar_report": measure_grammar(first_seed, count),
        },
        "anti_tamper": {"single_layer": tamper, "nested": nested_tamper},
        "progressive_bytecode": progressive,
        "automated_validation": {
            "status": "completed",
            "evidence_quality": "automated-adversarial-smoke",
            "checks": [
                "semantic-parity-across-seeds",
                "distinct-build-artifacts",
                "opcode-assignment-diversity",
                "handler-and-dispatcher-diversity",
                "single-layer-anti-tamper",
                "nested-anti-tamper",
                "progressive-bytecode-growth",
            ],
        },
        "human_adversarial_review": _HUMAN_REVIEW,
    }


def _corpus_validation_flags(report: dict[str, object]) -> tuple[bool, bool, bool, bool, bool, bool, bool]:
    campaign = report.get("seed_campaign")
    tamper = report.get("anti_tamper")
    progressive = report.get("progressive_bytecode")
    diversity = report.get("opcode_and_dispatcher_diversity")
    if (
        not isinstance(campaign, dict)
        or not isinstance(tamper, dict)
        or not isinstance(progressive, dict)
        or not isinstance(diversity, dict)
    ):
        raise ValueError("VM resistance report is missing validation sections")
    tamper_diverged = all(
        isinstance(layer_report := tamper.get(layer), dict) and layer_report.get("all_tamper_probes_diverged") is True
        for layer in ("single_layer", "nested")
    )
    opcode = diversity.get("opcode_assignment")
    handlers = diversity.get("handler_report")
    grammar = diversity.get("bytecode_grammar_report")
    if not isinstance(opcode, dict) or not isinstance(handlers, dict) or not isinstance(grammar, dict):
        raise ValueError("VM resistance report is missing diversity sections")
    depth_1_nested_regions = progressive.get("depth_1_nested_regions")
    depth_2_nested_regions = progressive.get("depth_2_nested_regions")
    if not isinstance(depth_1_nested_regions, int) or not isinstance(depth_2_nested_regions, int):
        raise ValueError("VM resistance report is missing progressive nesting counts")
    expected_growth_status = _progressive_growth_status(depth_1_nested_regions, depth_2_nested_regions)
    if progressive.get("growth_status") != expected_growth_status:
        raise ValueError("VM resistance report has an inconsistent progressive growth status")
    adversarial_probe_passed = all(
        isinstance(layer_report := tamper.get(layer), dict)
        and isinstance(probe := layer_report.get("adversarial_recovery"), dict)
        and probe.get("status") == "completed"
        for layer in ("single_layer", "nested")
    )
    return (
        campaign.get("semantic_parity") is True,
        tamper_diverged,
        diversity.get("dispatcher_unique_count") == report.get("seed_count"),
        opcode.get("all_assignments_unique") is True,
        handlers.get("cross_seed_has_exact_normalised_matches") is False
        and handlers.get("cross_seed_largest_normalised_cluster") == 1
        and handlers.get("within_seed_has_exact_normalised_matches") is False
        and handlers.get("within_seed_largest_normalised_cluster") == 1,
        grammar.get("target_stride_diverse") is True and grammar.get("seeds_without_target_handlers") == 0,
        adversarial_probe_passed,
    )


def measure_corpus(
    sources: Sequence[Path],
    first_seed: int = _DEFAULT_SEED,
    count: int = _DEFAULT_COUNT,
) -> dict[str, object]:
    """Measure resistance invariants across several real VM fixture shapes."""
    if not sources:
        raise ValueError("at least one VM fixture is required")
    reports = [measure(source, first_seed, count) for source in sources]
    seed_builds: list[dict[str, object]] = []
    for report in reports:
        campaign = report.get("seed_campaign")
        if not isinstance(campaign, dict) or not isinstance(builds := campaign.get("builds"), list):
            raise ValueError("VM resistance report is missing seed builds")
        seed_builds.extend(build for build in builds if isinstance(build, dict))
    artifact_hashes = [digest for build in seed_builds if isinstance(digest := build.get("sha256"), str)]
    validation_flags = [_corpus_validation_flags(report) for report in reports]
    progressive_reports = [
        cast(dict[str, object], report["progressive_bytecode"])
        for report in reports
        if isinstance(report.get("progressive_bytecode"), dict)
    ]
    progressive_growth_supported_fixture_count = sum(
        isinstance(progressive.get("depth_2_nested_regions"), int) and progressive.get("depth_2_nested_regions", 0) > 0
        for progressive in progressive_reports
    )
    progressive_growth_exercised_fixture_count = sum(
        progressive.get("growth_status") != "not-exercised" for progressive in progressive_reports
    )
    progressive_growth_not_exercised_fixture_count = sum(
        progressive.get("growth_status") == "not-exercised" for progressive in progressive_reports
    )
    progressive_growth_failed_fixture_count = sum(
        progressive.get("growth_status") == "failed" for progressive in progressive_reports
    )
    tamper_statuses: set[str] = set()
    for report in reports:
        anti_tamper = report.get("anti_tamper")
        if not isinstance(anti_tamper, dict):
            continue
        for layer in anti_tamper.values():
            status = layer.get("tamper_evidence_status") if isinstance(layer, dict) else None
            if isinstance(status, str):
                tamper_statuses.add(status)
    return {
        "schema_version": 1,
        "fixture_count": len(reports),
        "fixtures": reports,
        "first_seed": first_seed,
        "seed_count": count,
        "cross_fixture_distinct_artifacts": len(set(artifact_hashes)) == len(artifact_hashes),
        "semantic_parity": all(flags[0] for flags in validation_flags),
        "all_tamper_probes_diverged": all(flags[1] for flags in validation_flags),
        "tamper_evidence_status": tamper_statuses.pop() if len(tamper_statuses) == 1 else "partial",
        "progressive_growth_observed": progressive_growth_supported_fixture_count > 0
        and progressive_growth_failed_fixture_count == 0
        and all(flags[2] for flags in validation_flags),
        "progressive_growth_supported_fixture_count": progressive_growth_supported_fixture_count,
        "progressive_growth_exercised_fixture_count": progressive_growth_exercised_fixture_count,
        "progressive_growth_not_exercised_fixture_count": progressive_growth_not_exercised_fixture_count,
        "progressive_growth_failed_fixture_count": progressive_growth_failed_fixture_count,
        "dispatcher_diversity_observed": all(flags[2] for flags in validation_flags),
        "opcode_assignment_diversity_observed": all(flags[3] for flags in validation_flags),
        "handler_diversity_observed": all(flags[4] for flags in validation_flags),
        "bytecode_grammar_diversity_observed": all(flags[5] for flags in validation_flags),
        "adversarial_recovery_probe_observed": all(flags[6] for flags in validation_flags),
        "automated_validation": {
            "status": "completed",
            "evidence_quality": "automated-adversarial-smoke",
            "checks": [
                "semantic-parity-across-fixtures-and-seeds",
                "cross-fixture-artifact-diversity",
                "opcode-assignment-diversity",
                "dispatcher-diversity",
                "handler-diversity",
                "bytecode-grammar-diversity",
                "single-and-nested-anti-tamper",
                "progressive-bytecode-growth",
                "bounded-adversarial-recovery-probe",
            ],
        },
        "human_adversarial_review": _HUMAN_REVIEW,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", type=Path, action="append", required=True)
    parser.add_argument("--generated-corpus", action="store_true")
    parser.add_argument("--first-seed", type=int, default=_DEFAULT_SEED)
    parser.add_argument("--count", type=int, default=_DEFAULT_COUNT)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="r2morph-vm-resistance-sources-") as directory:
        sources = list(args.fixture)
        if args.generated_corpus:
            sources.extend(_select_generated_resistance_fixtures(_build_generated_corpus(Path(directory))))
        result = (
            measure(sources[0], args.first_seed, args.count)
            if len(sources) == 1
            else measure_corpus(sources, args.first_seed, args.count)
        )
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")


if __name__ == "__main__":
    main()
