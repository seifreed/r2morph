"""Integrity contract for the published Mach-O DataFlowMutation preview."""

import json
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_MANIFEST = _ROOT / "docs/protection-platform-macho-x86-64-data-flow-2026-12-03-47033979860.json"
_RUN_ID = 47033979860
_SUITE_CASES = 13


def test_published_macho_data_flow_preview_is_hash_pinned() -> None:
    report = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    expected_hashes = {
        ".github/workflows/ci.yml": "366d1ae1c4ce512b6edae9ca8c82bce026b11e82cb1b4697997601c70093c1a8",
        "tests/integration/test_macho_x86_64_native.py": (
            "99e1f0df6353a559a1406d4b6a039b3b7804693612ab7f8ade3e330ddd727e33"
        ),
    }
    matrix = json.loads((_ROOT / "docs/support-matrix.json").read_text(encoding="utf-8"))
    readiness = json.loads((_ROOT / "docs/one-zero-readiness.json").read_text(encoding="utf-8"))
    data_flow = next(row for row in matrix["passes"] if row["name"] == "data-flow-mutation")
    cell = next(
        row for row in data_flow["evidence_cells"] if row["format"] == "Mach-O" and row["architecture"] == "x86-64"
    )

    expect(
        report["schema_version"] == 1
        and report["measurement"] == "native_macho_x86_64_data_flow_mutation_preview"
        and report["source_commit"] == "731de22b444bfebe7ba38ba7b61b9de810fdfd36"
        and report["run_id"] == _RUN_ID
        and report["test_case"] == "test_macho_x86_64_data_flow_mutation_preserves_native_observables"
        and report["workflow_step"] == "Run cross-platform package smoke tests"
        and report["source_hashes"] == expected_hashes
        and {job["python"] for job in report["jobs"]} == {"3.12", "3.13", "3.14"}
        and all(
            job["conclusion"] == job["step_conclusion"] == job["test_conclusion"] == "success" for job in report["jobs"]
        )
        and all(job["suite_cases"] == _SUITE_CASES for job in report["jobs"])
        and "tests/integration/test_macho_x86_64_native.py::"
        "test_macho_x86_64_data_flow_mutation_preserves_native_observables"
        in cell["evidence"]
        and "docs/protection-platform-macho-x86-64-data-flow-2026-12-03-47033979860.json"
        in readiness["criteria"]["cross_platform_parity"]["evidence"]
        and "tests/unit/test_published_platform_macho_data_flow_47033979860.py"
        in readiness["criteria"]["cross_platform_parity"]["evidence"]
        and any("does not establish general Mach-O" in text for text in report["scope"]["limitations"])
    )
