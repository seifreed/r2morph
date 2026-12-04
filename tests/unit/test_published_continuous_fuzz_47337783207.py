from __future__ import annotations

import gzip
import json
from hashlib import sha256
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).parents[2]
_SUMMARY_PATH = _ROOT / "docs" / "continuous-fuzz-2026-12-04-47337783207-summary.json"
_EXPECTED_SOURCE_COMMIT = "04319bdb0538b346f4d39d9fb40d9ea614ec1614"
_EXPECTED_SOURCE_SCRIPT_SHA256 = "63b320087dc0acf6fd8bb87c3db8c7b6e4f9359391f45585879a9d6822d50f7c"
_EXPECTED_TOTAL_TARGET_RUNS = 150_471
_EXPECTED_TARGETS = {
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


def test_published_continuous_fuzz_reports_are_hash_bound_and_complete() -> None:
    summary = json.loads(_SUMMARY_PATH.read_text(encoding="utf-8"))
    workflow = summary["workflow"]
    execution = summary["execution"]
    cases = summary["configuration"]["cases_per_platform"]
    expected_runs = {target: cases for target in _EXPECTED_TARGETS}
    expected_runs["binary_rewriter_output"] = (cases + 31) // 32

    expect(workflow["status"] == "success")
    expect(workflow["source_commit"] == _EXPECTED_SOURCE_COMMIT)
    expect(workflow["source_script_sha256"] == _EXPECTED_SOURCE_SCRIPT_SHA256)
    expect(summary["configuration"]["targets"] == sorted(_EXPECTED_TARGETS))
    total_runs = 0
    total_failures = 0
    for platform in execution["platforms"].values():
        archive = (_ROOT / platform["report"]).read_bytes()
        raw_report = gzip.decompress(archive)
        expect(sha256(archive).hexdigest() == platform["archive_sha256"])
        report = json.loads(raw_report)
        expect(sha256(raw_report).hexdigest() == platform["report_sha256"])
        expect(report["cases"] == cases and report["seed"] == summary["configuration"]["seed"])
        expect(report["max_payload"] == summary["configuration"]["max_payload"])
        expect(report["target_runs"] == expected_runs)
        expect(report["failure_count"] == 0 and not report["failures"])
        target_runs = sum(report["target_runs"].values())
        expect(platform["target_runs"] == target_runs)
        total_runs += target_runs
        total_failures += report["failure_count"]

    expect(execution["total_target_runs"] == total_runs == _EXPECTED_TOTAL_TARGET_RUNS)
    expect(execution["total_failures"] == total_failures == 0)
