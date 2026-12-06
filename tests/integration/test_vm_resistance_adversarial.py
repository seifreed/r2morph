"""Real automated adversarial evidence for diversified VM builds."""

import sys
from pathlib import Path
from typing import cast

from scripts.vm_resistance_adversarial import (
    _DEFAULT_COUNT,
    _GENERATED_RESISTANCE_FIXTURE_NAMES,
    _progressive_growth_status,
    _select_generated_resistance_fixtures,
    measure,
    measure_corpus,
)
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "dataset" / "elf_vm_shift_x86_64"
_EXPECTED_SEED_COUNT = 4
_EXPECTED_DEFAULT_SEED_COUNT = 10
_EXPECTED_TAMPER_PROBE_COUNT = 8
_EXPECTED_CORPUS_FIXTURE_COUNT = 4
_DATASET = Path(__file__).resolve().parents[2] / "fixtures" / "dataset"
_CORPUS_FIXTURES = (
    _DATASET / "elf_vm_bigimm_x86_64",
    _DATASET / "elf_vm_memwidth_x86_64",
    _DATASET / "elf_vm_simdint_x86_64",
)


def test_vm_resistance_default_campaign_matches_release_contract() -> None:
    expect(_DEFAULT_COUNT == _EXPECTED_DEFAULT_SEED_COUNT)


def test_vm_resistance_generated_fixture_selection_preserves_declared_families(tmp_path: Path) -> None:
    paths = tuple(tmp_path / name for name in _GENERATED_RESISTANCE_FIXTURE_NAMES)

    expect(_select_generated_resistance_fixtures(paths) == paths)


def test_vm_resistance_progressive_growth_distinguishes_unexercised_and_regressed() -> None:
    expect(
        _progressive_growth_status(0, 0) == "not-exercised"
        and _progressive_growth_status(0, 1) == "observed"
        and _progressive_growth_status(1, 0) == "failed"
        and _progressive_growth_status(1, 1) == "failed"
    )


def test_vm_resistance_measurement_records_automated_adversarial_contract() -> None:
    report = measure(_FIXTURE, first_seed=20260915, count=4)
    campaign = cast(dict[str, object], report["seed_campaign"])
    diversity = cast(dict[str, object], report["opcode_and_dispatcher_diversity"])
    opcode_assignment = cast(dict[str, object], diversity["opcode_assignment"])
    progressive = cast(dict[str, object], report["progressive_bytecode"])
    tamper = cast(dict[str, object], report["anti_tamper"])
    validation = cast(dict[str, object], report["automated_validation"])
    human_review = cast(dict[str, object], report["human_adversarial_review"])
    handler_report = cast(dict[str, object], diversity["handler_report"])
    grammar_report = cast(dict[str, object], diversity["bytecode_grammar_report"])
    single_layer = cast(dict[str, object], tamper["single_layer"])
    nested = cast(dict[str, object], tamper["nested"])
    single_adversary = cast(dict[str, object], single_layer["adversarial_recovery"])
    nested_adversary = cast(dict[str, object], nested["adversarial_recovery"])
    native_available = sys.platform.startswith("linux")
    expected_tamper_status = "completed" if native_available else "unavailable"
    expected_tamper_diverged = True if native_available else None

    expect(
        validation["status"] == "completed"
        and campaign["semantic_parity"] is True
        and campaign["distinct_artifacts"] is True
        and diversity["dispatcher_unique_count"] == _EXPECTED_SEED_COUNT
        and opcode_assignment["assignment_unique_count"] == _EXPECTED_SEED_COUNT
        and opcode_assignment["all_assignments_unique"] is True
        and handler_report["cross_seed_has_exact_normalised_matches"] is False
        and grammar_report["target_stride_diverse"] is True
        and single_layer["tamper_diverged"] is expected_tamper_diverged
        and nested["tamper_diverged"] is expected_tamper_diverged
        and single_layer["tamper_evidence_status"] == expected_tamper_status
        and nested["tamper_evidence_status"] == expected_tamper_status
        and single_layer["all_tamper_probes_diverged"] is native_available
        and nested["all_tamper_probes_diverged"] is native_available
        and single_adversary["status"] == "completed"
        and nested_adversary["status"] == "completed"
        and (single_layer["native_execution_available"] is native_available)
        and single_layer["tamper_probe_count"] == nested["tamper_probe_count"] == _EXPECTED_TAMPER_PROBE_COUNT
        and progressive["growth_observed"] is True
        and progressive["growth_status"] == "observed"
        and progressive["depth_1_exit_code"] == progressive["baseline_exit_code"]
        and progressive["depth_2_exit_code"] == progressive["baseline_exit_code"]
        and human_review["status"] == "pending-human-adversarial-review"
    )

    if sys.platform.startswith("linux"):
        expect(single_layer["all_native_tamper_probes_diverged"] is True)
        expect(nested["all_native_tamper_probes_diverged"] is True)


def test_vm_resistance_corpus_requires_diversity_across_real_fixtures() -> None:
    report = measure_corpus((_FIXTURE, *_CORPUS_FIXTURES), first_seed=20260915, count=3)
    native_available = sys.platform.startswith("linux")
    expected_tamper_status = "completed" if native_available else "unavailable"
    fixtures = cast(list[dict[str, object]], report["fixtures"])
    progressive = [cast(dict[str, object], fixture["progressive_bytecode"]) for fixture in fixtures]
    supported_count = sum(item["depth_2_nested_regions"] > 0 for item in progressive)
    exercised_count = sum(item["growth_status"] != "not-exercised" for item in progressive)
    not_exercised_count = sum(item["growth_status"] == "not-exercised" for item in progressive)
    failed_count = sum(item["growth_status"] == "failed" for item in progressive)

    expect(
        report["fixture_count"] == _EXPECTED_CORPUS_FIXTURE_COUNT
        and report["automated_validation"]["status"] == "completed"
        and report["semantic_parity"] is True
        and report["cross_fixture_distinct_artifacts"] is True
        and report["tamper_evidence_status"] == expected_tamper_status
        and report["all_tamper_probes_diverged"] is native_available
        and report["progressive_growth_observed"] is True
        and supported_count > 0
        and exercised_count > 0
        and not_exercised_count > 0
        and failed_count == 0
        and report["progressive_growth_supported_fixture_count"] == supported_count
        and report["progressive_growth_exercised_fixture_count"] == exercised_count
        and report["progressive_growth_not_exercised_fixture_count"] == not_exercised_count
        and report["progressive_growth_failed_fixture_count"] == failed_count
        and all(
            item["growth_status"]
            == _progressive_growth_status(
                cast(int, item["depth_1_nested_regions"]),
                cast(int, item["depth_2_nested_regions"]),
            )
            for item in progressive
        )
        and report["dispatcher_diversity_observed"] is True
        and report["opcode_assignment_diversity_observed"] is True
        and report["handler_diversity_observed"] is True
        and report["bytecode_grammar_diversity_observed"] is True
        and report["adversarial_recovery_probe_observed"] is True
        and report["human_adversarial_review"]["status"] == "pending-human-adversarial-review"
    )
