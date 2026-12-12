from __future__ import annotations

from typing import Any

from r2morph.mutations.control_flow_flattening_strategies import nop_run_has_no_interior_references
from tests.utils.assertions import expect


class _FakeR2:
    def __init__(self, references: dict[int, list[dict[str, Any]] | None] | None = None) -> None:
        self.references = references or {}
        self.queried: list[int] = []

    def cmdj(self, command: str) -> list[dict[str, Any]] | None:
        address = int(command.rsplit(" ", 1)[1], 0)
        self.queried.append(address)
        return self.references.get(address, [])


class _FakeBinary:
    def __init__(self, r2: _FakeR2) -> None:
        self.r2 = r2


def test_nop_run_xref_check_scans_every_interior_byte() -> None:
    r2 = _FakeR2()

    expect(nop_run_has_no_interior_references(_FakeBinary(r2), 0x1000, 8))
    expect(r2.queried == list(range(0x1001, 0x1008)))


def test_nop_run_xref_check_rejects_an_interior_target() -> None:
    r2 = _FakeR2({0x1004: [{"from": 0x2000, "type": "CODE"}]})

    expect(not nop_run_has_no_interior_references(_FakeBinary(r2), 0x1000, 8))


def test_nop_run_xref_check_fails_closed_when_xrefs_are_unavailable() -> None:
    r2 = _FakeR2({0x1001: None})

    expect(not nop_run_has_no_interior_references(_FakeBinary(r2), 0x1000, 8))


def test_nop_run_xref_check_skips_runs_over_the_scan_limit() -> None:
    r2 = _FakeR2()

    expect(not nop_run_has_no_interior_references(_FakeBinary(r2), 0x1000, 65))
    expect(not r2.queried)
