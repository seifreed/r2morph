from __future__ import annotations

import gzip
import json
from hashlib import sha256
from pathlib import Path

from scripts.independent_review import _review_fuzz_artifact
from tests.utils.assertions import expect

_ROOT = Path(__file__).parents[2]
_SUMMARY = _ROOT / "docs/continuous-fuzz-2026-12-05-47517834043-summary.json"
_RUN_ID = 47517834043
_SOURCE_COMMIT = "151500003708ba8be391c782530b38c3807afd54"
_SCRIPT_SHA256 = "63b320087dc0acf6fd8bb87c3db8c7b6e4f9359391f45585879a9d6822d50f7c"
_CASES = 5_000
_SEED = 20260827
_MAX_PAYLOAD = 4_096
_PLATFORMS = {"macos-15", "ubuntu-latest", "windows-latest"}
_TARGETS = {
    "assembling",
    "binary_parsers",
    "binary_rewriter",
    "binary_rewriter_output",
    "elf_header_parser",
    "macho_load_commands",
    "pe_header_parser",
    "relocations",
    "vm_bytecode",
    "vm_dispatcher",
    "vm_instruction_decoder",
}
_TOTAL_TARGET_RUNS = 150_471


def test_published_current_main_fuzz_reports_are_complete_and_hash_bound() -> None:
    summary = json.loads(_SUMMARY.read_text(encoding="utf-8"))
    workflow = summary["workflow"]
    configuration = summary["configuration"]
    execution = summary["execution"]
    expected_runs = {target: _CASES for target in _TARGETS}
    expected_runs["binary_rewriter_output"] = (_CASES + 31) // 32

    expect(
        workflow["run_id"] == _RUN_ID
        and workflow["status"] == "success"
        and workflow["source_commit"] == _SOURCE_COMMIT
        and workflow["source_script_sha256"] == _SCRIPT_SHA256
        and sha256((_ROOT / "scripts/continuous_fuzz.py").read_bytes()).hexdigest() == _SCRIPT_SHA256
        and configuration["cases_per_platform"] == _CASES
        and configuration["seed"] == _SEED
        and configuration["max_payload"] == _MAX_PAYLOAD
        and set(configuration["targets"]) == _TARGETS
        and set(execution["platforms"]) == _PLATFORMS
    )

    total_runs = 0
    for platform in execution["platforms"].values():
        archive = (_ROOT / platform["report"]).read_bytes()
        report_bytes = gzip.decompress(archive)
        report = json.loads(report_bytes)
        target_runs = sum(report["target_runs"].values())
        expect(
            sha256(archive).hexdigest() == platform["archive_sha256"]
            and sha256(report_bytes).hexdigest() == platform["report_sha256"]
            and report["cases"] == _CASES
            and report["seed"] == _SEED
            and report["max_payload"] == _MAX_PAYLOAD
            and report["target_runs"] == expected_runs
            and report["failure_count"] == 0
            and not report["failures"]
            and report["parser_diagnostic_counts"] == {"macho_load_commands.warning": 103}
            and platform["target_runs"] == target_runs
            and platform["failure_count"] == 0
        )
        total_runs += target_runs

    expect(execution["total_target_runs"] == total_runs == _TOTAL_TARGET_RUNS)
    expect(execution["total_failures"] == 0)
    expect("does not prove semantic equivalence" in summary["scope_note"])
    expect(_review_fuzz_artifact(_ROOT)["status"] == "passed")
