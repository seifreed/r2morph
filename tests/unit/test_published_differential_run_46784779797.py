"""Pin the December 2026 source-bound differential campaign and its limits."""

from __future__ import annotations

import gzip
import hashlib
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_MANIFEST_PATH = _ROOT / "docs/differential-run-2026-12-02-46784779797.json"
_TEST_PATH = "tests/unit/test_published_differential_run_46784779797.py"
_RUN_ID = 46784779797
_SOURCE_COMMIT = "7096f07cbf32e7c491d36360fcfa13162e1ffd5c"
_CI_COMMIT = "f79ad63a03d32b915ee26ff30ec44b82cd7f689d"
_COMPOSITION_CASES = 46
_PUBLIC_SAMPLES = 370
_STATIC_RECOVERY_ROWS = 2220
_VM_CASES = 1005
_VM_SEEDS = 3
_VM_CAPABILITIES = 9
_PLATFORM_COUNT = 6
_PLATFORM_CASES = 81


def _load_report(manifest: dict[str, Any], key: str) -> dict[str, Any]:
    entry = manifest[key]
    compressed = (_ROOT / entry["path"]).read_bytes()
    expect(hashlib.sha256(compressed).hexdigest() == entry["sha256"])
    return json.loads(gzip.decompress(compressed))


def _totals(report: dict[str, Any]) -> dict[str, int]:
    rows = list(report["summary"].values())
    return {
        "pass_count": len(rows),
        "classified_seed_runs": sum(row["complete_evidence_runs"] for row in rows),
        "applied_runs": sum(row["applied_runs"] for row in rows),
        "omitted_runs": sum(row["omitted_runs"] for row in rows),
        "error_runs": sum(row["error_runs"] for row in rows),
        "failed_seed_runs": sum(row["failed_seed_runs"] for row in rows),
    }


def test_manifest_pins_completed_differential_evidence() -> None:
    manifest = json.loads(_MANIFEST_PATH.read_text(encoding="utf-8"))
    core = _load_report(manifest, "core_differential")
    extended = _load_report(manifest, "extended_differential")
    maturity = _load_report(manifest, "maturity_evidence")

    expect(
        manifest["run_id"] == _RUN_ID
        and manifest["run_attempt"] == 1
        and manifest["source_commit"] == _SOURCE_COMMIT
        and manifest["conclusion"] == "success"
        and manifest["jobs"] == {"total": 86, "passed": 86, "failed": 0, "cancelled": 0}
        and manifest["ci_validation"]["source_commit"] == _CI_COMMIT
        and manifest["ci_validation"]["jobs"] == {"total": 19, "passed": 19, "failed": 0, "cancelled": 0}
        and manifest["source_tree_hashes"]
        == {
            "r2morph": "54b5c7eb2cdcf56a684757f0147a539dec05ab87",
            "scripts": "fe2cc00ebdb2682aa3b50583f63e3e50c5acc372",
        }
        and _totals(core)
        == {
            "pass_count": 10,
            "classified_seed_runs": 10860,
            "applied_runs": 3480,
            "omitted_runs": 7380,
            "error_runs": 0,
            "failed_seed_runs": 0,
        }
        and _totals(extended)
        == {
            "pass_count": 12,
            "classified_seed_runs": 13032,
            "applied_runs": 3406,
            "omitted_runs": 9626,
            "error_runs": 0,
            "failed_seed_runs": 0,
        }
        and maturity["summary"]["blocker_totals"]
        == {
            "affected_instructions": 0,
            "behavioral_false_positive": 0,
            "composition": 0,
            "decompiler": 22,
            "performance": 0,
        }
        and manifest["composition"]["case_count"] == _COMPOSITION_CASES
        and manifest["composition"]["failed_cases"]
        == manifest["composition"]["error_cases"]
        == manifest["composition"]["skipped_cases"]
        == 0
    )


def test_vm_public_corpus_and_platform_reports_preserve_scope() -> None:
    manifest = json.loads(_MANIFEST_PATH.read_text(encoding="utf-8"))
    public = _load_report(manifest, "public_compatibility")
    vm = _load_report(manifest, "vm_semantic")
    contracts = _load_report(manifest, "vm_regression_contracts")
    platform_entry = manifest["platform_preview"]
    platform_bytes = (_ROOT / platform_entry["path"]).read_bytes()
    platform = json.loads(platform_bytes)
    readiness = json.loads((_ROOT / "docs/one-zero-readiness.json").read_text(encoding="utf-8"))

    expect(
        hashlib.sha256(platform_bytes).hexdigest() == platform_entry["sha256"]
        and public["matrix"]["built_samples"] == public["matrix"]["passed_samples"] == _PUBLIC_SAMPLES
        and public["matrix"]["failed_samples"] == 0
        and public["static_recovery"]["measured_samples"] == _STATIC_RECOVERY_ROWS
        and public["static_recovery"]["failed_samples"] == 0
        and public["static_recovery"]["analyzer"] == "radare2"
        and all(runner["status"] == "omitted" for runner in public["static_recovery"]["optional_runners"].values())
        and vm["status"] == "passed"
        and vm["passed_count"] == vm["qemu_summary"]["completed_pairs"] == _VM_CASES
        and vm["failed_count"] == vm["qemu_summary"]["divergent_pairs"] == vm["qemu_summary"]["missing_pairs"] == 0
        and vm["seed_count"] == _VM_SEEDS
        and len(contracts["capabilities"]) == _VM_CAPABILITIES
        and all(item["status"] == "regression-covered" for item in contracts["capabilities"].values())
        and platform["summary"]
        == {
            "complete_platforms": _PLATFORM_COUNT,
            "incomplete_platforms": [],
            "platform_count": _PLATFORM_COUNT,
            "status": "complete",
        }
        and platform_entry["case_count"] == platform_entry["passed_cases"] == _PLATFORM_CASES
        and platform_entry["failed_cases"] == platform_entry["error_cases"] == platform_entry["skipped_cases"] == 0
        and sum(item["case_count"] for item in platform["platforms"].values()) == _PLATFORM_CASES
        and all(
            item["failure_count"] == item["error_count"] == item["skipped_count"] == 0
            and not item["missing_required_cases"]
            for item in platform["platforms"].values()
        )
    )

    composition = manifest["composition"]
    xml_bytes = (_ROOT / composition["path"]).read_bytes()
    expect(hashlib.sha256(xml_bytes).hexdigest() == composition["sha256"])
    suite = ET.fromstring(xml_bytes).find(".//testsuite")  # noqa: S314
    expect(suite is not None and suite.attrib["tests"] == str(_COMPOSITION_CASES) and suite.attrib["failures"] == "0")

    criteria = readiness["criteria"]
    manifest_path = _MANIFEST_PATH.relative_to(_ROOT).as_posix()
    expect(
        criteria["cross_platform_parity"]["status"] == "complete"
        and criteria["all_named_adversarial_analyzers"]["status"] == "complete"
        and criteria["published_resistance_results"]["status"] == "not-in-scope"
        and all(
            manifest_path in criteria[key]["evidence"] and _TEST_PATH in criteria[key]["evidence"]
            for key in ("cross_platform_parity", "all_named_adversarial_analyzers", "published_resistance_results")
        )
    )


def test_github_artifact_archives_are_pinned_by_digest() -> None:
    manifest = json.loads(_MANIFEST_PATH.read_text(encoding="utf-8"))
    archives = {entry["id"]: entry["digest"] for entry in manifest["artifact_archives"]}
    expect(
        archives
        == {
            15563774345: "sha256:22434342ba80ca6c13759cb2b5f805b9b40df845ac79e2ebfb67e0942bd0b983",
            15562942500: "sha256:2ae3ade4716b1c89e63737a18a50ef4533ad0bb43cb39ebc2c25177908b47286",
            15564181128: "sha256:bf5512b3fa57316c275d0b9bad059fbd490cd3abac3a66779864b59a02f65b86",
            15562814621: "sha256:d7b506046b52554d95258c673e8ef8bd4f63f6d0885fb078b87f57a722931b5c",
            15564088375: "sha256:f4b72c36bdb7aeb3e491203585287b2806c0e97cdf0ea5cb11e01ead41b8c55e",
            15563131467: "sha256:29da28e1d590c2ba5ea5e6ac8b3586eb55ccc21ccc3e5ba82f7663b0fcf7ef19",
            15563360645: "sha256:35bac5129ea3ec3dcee90812345f375c773b5bcc69b94436c30d09c9111bb9f9",
            15562655361: "sha256:8f28cf192a78ec5df5a90b9e6996fb14ef4ce1551c2c0b994d6a6e5158313a29",
            15564036767: "sha256:9c67e1b470fc34a84042a112a52077cd3ae60ce1962059e6d75c1e4883b1fa53",
        }
    )
