"""Regression coverage for handler similarity measurement."""

from __future__ import annotations

import json
from pathlib import Path

from scripts.protection_handler_clustering import measure
from tests.utils.assertions import expect

_REPORT = Path(__file__).resolve().parents[2] / "docs" / "protection-handler-clustering.json"
_MATURITY_DOC = Path(__file__).resolve().parents[2] / "docs" / "protection-maturity.md"
_EXPECTED_SCHEMA_VERSION = 3
_EXPECTED_NEAREST_COMPARISONS = 510
_EXPECTED_ABOVE_THRESHOLD = 55
_EXPECTED_ABOVE_THRESHOLD_PERCENT = 10.784313725490197
_EXPECTED_OPCODE_ASSIGNMENT_COUNT = 3
_EXPECTED_DISPATCH_VARIANT_COUNT = 2
_EXPECTED_ADVERSARIAL_STATUS = "pending-human-adversarial-review"


def test_measure_handler_clustering_records_cross_seed_similarity() -> None:
    result = measure(20260820, 3)

    expect(
        result["schema_version"] == _EXPECTED_SCHEMA_VERSION
        and result["cross_seed_exact_normalised_matches"] == 0
        and result["cross_seed_has_exact_normalised_matches"] is False
        and result["within_seed_exact_normalised_matches"] == 0
        and result["within_seed_has_exact_normalised_matches"] is False
        and result["cross_seed_nearest_similarity_comparisons"] == _EXPECTED_NEAREST_COMPARISONS
        and result["opcode_assignment_unique_count"] == _EXPECTED_OPCODE_ASSIGNMENT_COUNT
        and result["dispatch_variant_values"] == [1, 3]
        and result["dispatch_variant_unique_count"] == _EXPECTED_DISPATCH_VARIANT_COUNT
        and result["cross_seed_nearest_similarity_above_threshold"] == _EXPECTED_ABOVE_THRESHOLD
        and result["cross_seed_nearest_similarity_above_threshold_percent"] == _EXPECTED_ABOVE_THRESHOLD_PERCENT
        and result["adversarial_validation"]["status"] == _EXPECTED_ADVERSARIAL_STATUS
        and result["adversarial_validation"]["evidence_quality"] == "seed-diversity-only"
        and "human-adversarial-validation" in result["adversarial_validation"]["pending_scope"]
        and not (result["cross_seed_nearest_similarity_mean"] <= 0.0)
    )


def test_measure_handler_clustering_duplicate_opcodes_have_no_within_seed_matches() -> None:
    result = measure(20260855, 1)

    expect(
        result["cross_seed_exact_normalised_matches"] == 0
        and result["within_seed_exact_normalised_matches"] == 0
        and result["within_seed_largest_normalised_cluster"] == 1
    )


def test_fp_conversion_handlers_diverge_for_known_cross_seed_pair() -> None:
    result = measure(20260828, 10)

    expect(result["cross_seed_exact_normalised_matches"] == 0)


def test_handler_clustering_report_matches_current_measurement() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))

    expect(report == measure(20260820, 10))


def test_handler_clustering_maturity_doc_matches_report() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    document = _MATURITY_DOC.read_text(encoding="utf-8")

    expect(
        f"normalized nearest similarity mean `{report['cross_seed_nearest_similarity_mean']:.3f}`" in document
        and (
            f"`{report['cross_seed_nearest_similarity_above_threshold']:,}` of "
            f"`{report['cross_seed_nearest_similarity_comparisons']:,}` comparisons"
        )
        in document
        and (f"exact normalized cross-seed matches `{report['cross_seed_exact_normalised_matches']}`" in document)
        and (f"within-seed matches `{report['within_seed_exact_normalised_matches']}`" in document)
        and f"{report['opcode_assignment_unique_count']}/{report['seed_count']} opcode assignments differ" in document
        and "all four dispatcher shapes occur" in document
    )
