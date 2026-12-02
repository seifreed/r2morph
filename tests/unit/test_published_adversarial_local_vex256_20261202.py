"""Contract for the bounded local VEX.256 analyzer replay evidence."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT_PATH = _ROOT / "docs/protection-adversarial-local-vex256-2026-12-02.json"
_FIXTURE = _ROOT / "fixtures/dataset/elf_vm_vex256_unpack_x86_64"
_SOURCE_COMMIT = "3750a8dd486743a8a92ca233612c9b777d703642"
_EXPECTED_FIXTURE_SHA256 = "6f57550090c95edc0a5a12109fe21ef045f981dc047d7359fcd0237a6c988e53"
_EXPECTED_EXIT_CODE = 42
_EXPECTED_PASS_ROWS = 22
_EXPECTED_TOOL_ROWS = 44


def test_published_local_vex256_replay_is_hash_bound_and_complete_for_its_scope() -> None:
    report = json.loads(_REPORT_PATH.read_text(encoding="utf-8"))
    tool_rows = report["tools"]
    passes = report["passes"]
    by_tool = {tool: [row for row in tool_rows if row["tool"] == tool] for tool in ("ida-pro", "unicorn")}

    expect(
        report["source_commit"] == _SOURCE_COMMIT
        and report["original"] == _FIXTURE.name
        and report["original_sha256"] == _EXPECTED_FIXTURE_SHA256
        and hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _EXPECTED_FIXTURE_SHA256
        and len(tool_rows) == _EXPECTED_TOOL_ROWS
        and all(len(rows) == _EXPECTED_PASS_ROWS for rows in by_tool.values())
        and all(row["status"] == "completed" for row in tool_rows)
        and all(
            pair["status"] == "completed" and pair["exit_code"] == _EXPECTED_EXIT_CODE
            for row in by_tool["unicorn"]
            for pair in (row["original"], row["protected"])
        )
        and Counter(row["status"] for row in tool_rows) == {"completed": _EXPECTED_TOOL_ROWS}
        and Counter(row["status"] for row in passes) == {"no-op": 20, "omitted": 1, "applied": 1},
        "published local VEX.256 analyzer replay no longer matches its measured scope",
    )
