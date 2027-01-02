"""Bound the oracle's target memory before allocating or walking large ranges."""

from types import SimpleNamespace

import pytest

from scripts import protection_maturity_baseline
from tests.integration import elf_emulator
from tests.utils.assertions import expect


@pytest.mark.parametrize("already_mapped", [False, True])
def test_memory_budget_rejection_does_not_allocate_pages(monkeypatch, already_mapped):
    monkeypatch.setattr(elf_emulator, "_MAX_EMULATED_MEMORY_BYTES", elf_emulator._PAGE_SIZE)
    calls = []
    emulator = SimpleNamespace(mem_map=lambda start, size: calls.append((start, size)))
    mapped = {0x1000} if already_mapped else set()
    before = mapped.copy()
    length = elf_emulator._PAGE_SIZE if already_mapped else elf_emulator._PAGE_SIZE * 2

    with pytest.raises(elf_emulator.EmulationMemoryLimitError, match="memory budget"):
        elf_emulator._map_pages(emulator, mapped, 0x2000, length)

    expect(not calls and mapped == before)


def test_mapping_an_existing_page_does_not_consume_the_budget(monkeypatch):
    monkeypatch.setattr(elf_emulator, "_MAX_EMULATED_MEMORY_BYTES", elf_emulator._PAGE_SIZE)
    calls = []
    emulator = SimpleNamespace(mem_map=lambda start, size: calls.append((start, size)))
    mapped = {0x1000}

    elf_emulator._map_pages(emulator, mapped, 0x1001, 1)

    expect(not calls and mapped == {0x1000})


def test_huge_mapping_is_rejected_before_walking_pages():
    calls = []
    emulator = SimpleNamespace(mem_map=lambda start, size: calls.append((start, size)))
    with pytest.raises(elf_emulator.EmulationMemoryLimitError):
        elf_emulator._map_pages(emulator, set(), 0, 1 << 64)
    expect(not calls)


def test_adjacent_missing_pages_are_mapped_together_without_remapping_existing_pages():
    calls = []
    emulator = SimpleNamespace(mem_map=lambda start, size: calls.append((start, size)))
    mapped = {0x3000}

    elf_emulator._map_pages(emulator, mapped, 0x1001, 0x4000)

    expect(calls == [(0x1000, 0x2000), (0x4000, 0x2000)])
    expect(mapped == {0x1000, 0x2000, 0x3000, 0x4000, 0x5000})


def test_failed_mapping_is_not_recorded_as_success():
    def reject_mapping(_start, _size):
        raise RuntimeError("mapping rejected")

    mapped = {0x3000}
    with pytest.raises(RuntimeError, match="mapping rejected"):
        elf_emulator._map_pages(SimpleNamespace(mem_map=reject_mapping), mapped, 0x1001, 0x4000)
    expect(mapped == {0x3000})


def test_memory_limit_remains_an_explicit_baseline_emulator_error(monkeypatch, tmp_path):
    def reject_emulation(*_args, **_kwargs):
        raise elf_emulator.EmulationMemoryLimitError("mapping exceeds emulator memory budget")

    monkeypatch.setattr(protection_maturity_baseline, "emulate_exit_code", reject_emulation)
    binary = tmp_path / "fixture"
    binary.write_bytes(b"fixture")
    result = protection_maturity_baseline._semantic_artifacts(binary)
    expect(result["status"] == "error")
    expect(result["error_type"] == "EmulationMemoryLimitError")
