"""Integrity contract for the published Mach-O AntiDisassembly preview."""

import hashlib
import json
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_MANIFEST = _ROOT / "docs/protection-platform-macho-x86-64-anti-disassembly-2026-12-03-47024898215.json"
_RUN_ID = 47024898215


def test_published_macho_anti_disassembly_preview_is_hash_pinned() -> None:
    report = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    expected_hashes = {
        ".github/workflows/ci.yml": "366d1ae1c4ce512b6edae9ca8c82bce026b11e82cb1b4697997601c70093c1a8",
        "tests/integration/test_macho_x86_64_native.py": (
            "6e3653c0d8f6d20ace46f71c0358aff1389ddcad0cb6018c8a5163887c9fb135"
        ),
    }
    matrix = json.loads((_ROOT / "docs/support-matrix.json").read_text(encoding="utf-8"))
    readiness = json.loads((_ROOT / "docs/one-zero-readiness.json").read_text(encoding="utf-8"))
    anti_disassembly = next(row for row in matrix["passes"] if row["name"] == "anti-disassembly")
    cell = next(
        row
        for row in anti_disassembly["evidence_cells"]
        if row["format"] == "Mach-O" and row["architecture"] == "x86-64"
    )

    expect(
        report["schema_version"] == 1
        and report["measurement"] == "native_macho_x86_64_anti_disassembly_preview"
        and report["source_commit"] == "cd643ae665d40cfd9a16a1a727ded0faa434cdf2"
        and report["run_id"] == _RUN_ID
        and report["test_case"] == "test_macho_x86_64_anti_disassembly_preserves_native_observables"
        and report["workflow_step"] == "Run cross-platform package smoke tests"
        and report["source_hashes"] == expected_hashes
        and all(
            hashlib.sha256((_ROOT / path).read_bytes()).hexdigest() == digest
            for path, digest in expected_hashes.items()
        )
        and {job["python"] for job in report["jobs"]} == {"3.12", "3.13", "3.14"}
        and all(job["conclusion"] == job["step_conclusion"] == "success" for job in report["jobs"])
        and "tests/integration/test_macho_x86_64_native.py::"
        "test_macho_x86_64_anti_disassembly_preserves_native_observables" in cell["evidence"]
        and "docs/protection-platform-macho-x86-64-anti-disassembly-2026-12-03-47024898215.json"
        in readiness["criteria"]["cross_platform_parity"]["evidence"]
        and any("no JUnit artifact" in limitation for limitation in report["scope"]["limitations"])
    )
