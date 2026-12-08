"""Pin the exact-source differential platform evidence for run 47604409770."""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/platform-differential-run-2026-12-06-47604409770.json"
_SUMMARY = _ROOT / "docs/platform-evidence-summary-47604409770.json.gz"
_READINESS = _ROOT / "docs/one-zero-readiness.json"
_RUN_ID = 47604409770
_ARTIFACT_ID = 15969686151
_CASE_COUNT = 146
_PLATFORM_COUNT = 6
_ELF_X86_32_CASE_COUNT = 24
_WINDOWS_PE_CASE_COUNT = 46
_MACOS_X86_64_CASE_COUNT = 20
_ELF_X86_32_CASES = {
    "test_elf_x86_32_short_jump_patching_preserves_flags_and_exit_code",
    "test_elf_x86_32_stack_strings_preserves_exit_code",
    "test_elf_x86_32_api_hashing_preserves_real_plt_import_observables",
    "test_elf_x86_32_import_obfuscation_preserves_real_plt_import_observables",
    "test_elf_x86_32_function_outlining_preserves_execution",
    "test_elf_x86_32_polymorphic_engine_preserves_execution",
}
_WINDOWS_API_HASHING_CASES = {
    "test_api_hashing_pe_x86_64_preserves_native_execution",
    "test_api_hashing_pe_x86_preserves_native_execution",
}
_MACOS_IMPORT_CASE = "test_macho_x86_64_import_obfuscation_preserves_rosetta_observables"


def test_platform_manifest_binds_run_to_exact_source_and_artifact() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    summary_bytes = gzip.decompress(_SUMMARY.read_bytes())
    summary = json.loads(summary_bytes)

    expect(
        report["run_id"] == _RUN_ID
        and report["source_commit"] == "8f6d1e89872f697a4a44b9067c759ee2839edd9b"
        and report["conclusion"] == "success"
        and report["jobs"] == {"total": 86, "passed": 86, "failed": 0, "cancelled": 0}
        and report["aggregate_artifact"]["id"] == _ARTIFACT_ID
        and report["aggregate_artifact"]["sha256"] == "744473e41f160561513fe8fff209f8b7aea9be127e3f6f8560b450d2453b23ab"
        and hashlib.sha256(summary_bytes).hexdigest() == report["summary_sha256"]
        and report["summary_sha256"] == "8d318b474cb25c0bbe1ebf2cadf45fb62ad6da9c789fb28da3e46bff71516dc4"
        and summary["summary"]
        == {"complete_platforms": 6, "incomplete_platforms": [], "platform_count": 6, "status": "complete"}
    )


def test_platform_aggregate_covers_the_pinned_cases_without_failures() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    summary = json.loads(gzip.decompress(_SUMMARY.read_bytes()))
    elf_x86_32 = summary["platforms"]["elf-x86-32"]
    windows_pe = summary["platforms"]["windows-pe"]
    macos_x86_64 = summary["platforms"]["macos-x86-64"]

    expect(
        report["case_count"] == _CASE_COUNT
        and report["platform_count"] == report["complete_platform_count"] == _PLATFORM_COUNT
        and report["failure_count"] == report["error_count"] == report["skipped_count"] == 0
        and all(row["status"] == "complete" for row in summary["platforms"].values())
        and elf_x86_32["case_count"] == _ELF_X86_32_CASE_COUNT
        and _ELF_X86_32_CASES.issubset(elf_x86_32["required_cases"])
        and elf_x86_32["missing_required_cases"] == []
        and windows_pe["case_count"] == _WINDOWS_PE_CASE_COUNT
        and _WINDOWS_API_HASHING_CASES.issubset(windows_pe["required_cases"])
        and windows_pe["missing_required_cases"] == []
        and macos_x86_64["case_count"] == _MACOS_X86_64_CASE_COUNT
        and _MACOS_IMPORT_CASE in macos_x86_64["required_cases"]
        and macos_x86_64["missing_required_cases"] == []
    )


def test_bounded_platform_evidence_keeps_global_readiness_open() -> None:
    report = json.loads(_REPORT.read_text(encoding="utf-8"))
    readiness = json.loads(_READINESS.read_text(encoding="utf-8"))
    evidence_path = _REPORT.relative_to(_ROOT).as_posix()
    test_path = Path(__file__).relative_to(_ROOT).as_posix()

    expect(
        report["readiness_gates"] == {"cross_platform_parity": "open", "published_resistance_results": "open"}
        and readiness["criteria"]["cross_platform_parity"]["status"] == "complete"
        and readiness["criteria"]["published_resistance_results"]["status"] == "not-in-scope"
        and evidence_path in readiness["criteria"]["cross_platform_parity"]["evidence"]
        and test_path in readiness["criteria"]["cross_platform_parity"]["evidence"]
    )
