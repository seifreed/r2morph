"""Behavioral and rollback tests for the real ELF x86-64 dispatcher rewrite."""

from __future__ import annotations

import struct
from dataclasses import replace
from typing import Any

import pytest

from r2morph.analysis.cfg import BasicBlock, BlockType, ControlFlowGraph, EdgeType
from r2morph.mutations import full_cff_patching
from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.mutations.full_cff import DispatcherBlock
from r2morph.mutations.full_cff_patching import PatchFunctionRequest, patch_function_blocks
from r2morph.relocations.cave_finder import CodeCave
from tests.utils.assertions import expect

_ENTRY = 0x1000
_ENTRY_BRANCH = 0x1003
_FALLTHROUGH = 0x1005
_TAKEN = 0x1020
_CAVE = 0x3000
_IMAGE_BASE = 0x1000
_IMAGE_SIZE = 0x4000
_STOP = 0x800000
_STACK = 0x700000
_CAVE_CAPACITY = 0x1000
_TEST_RBX = 0x12345678
_TEST_R11 = 0x87654321
_EXPECTED_BLOCKS_FLATTENED = 3
_EXPECTED_MUTATION_RECORDS = 2
_EXPECTED_ZERO_BRANCH_VALUE = 1
_EXPECTED_NONZERO_BRANCH_VALUE = 0
_EXPECTED_FALLTHROUGH_RETURN_VALUE = 42
_EXPECTED_FALLTHROUGH_BLOCK_COUNT = 2
_ENTRY_FLAGS_ZERO_SET = 0x42
_ENTRY_FLAGS_ZERO_CLEAR = 0x02


class _Record:
    def __init__(self, data: dict[str, Any]) -> None:
        self.data = data

    def to_dict(self) -> dict[str, Any]:
        return self.data


class _R2:
    def __init__(self) -> None:
        self.relocations: list[dict[str, int]] = []

    def cmdj(self, command: str) -> list[dict[str, int]]:
        if command == "irj":
            return self.relocations
        if command == f"axtj @ {_TAKEN}":
            return [{"from": _ENTRY_BRANCH}]
        return []


class _Binary:
    def __init__(self) -> None:
        self.memory = bytearray(b"\x90" * _IMAGE_SIZE)
        self.r2 = _R2()
        self.write_count = 0
        self.fail_write_address: int | None = None
        self.fail_rollback = False
        self.failed_once = False
        self.sections = [{"name": ".text", "vaddr": _IMAGE_BASE, "size": _IMAGE_SIZE, "perm": "r-x"}]
        self.instructions = [
            {"offset": _ENTRY, "size": 3, "type": "cmp", "disasm": "cmp edi, 0"},
            {"offset": _ENTRY_BRANCH, "size": 2, "type": "cjmp", "disasm": "je 0x1020", "jump": _TAKEN},
            {"offset": _FALLTHROUGH, "size": 5, "type": "mov", "disasm": "mov eax, 0"},
            {"offset": _FALLTHROUGH + 5, "size": 3, "type": "setcc", "disasm": "sete al"},
            {"offset": _FALLTHROUGH + 8, "size": 1, "type": "ret", "disasm": "ret"},
            {"offset": _TAKEN, "size": 5, "type": "mov", "disasm": "mov eax, 0"},
            {"offset": _TAKEN + 5, "size": 3, "type": "setcc", "disasm": "sete al"},
            {"offset": _TAKEN + 8, "size": 1, "type": "ret", "disasm": "ret"},
        ]
        self._write_initial(_ENTRY, bytes.fromhex("83ff00741b"))
        body = bytes.fromhex("b8000000000f94c0c3")
        self._write_initial(_FALLTHROUGH, body)
        self._write_initial(_TAKEN, body)
        self.basic_blocks = [
            {"addr": _ENTRY, "size": 5, "jump": _TAKEN, "fail": _FALLTHROUGH},
            {"addr": _FALLTHROUGH, "size": 9},
            {"addr": _TAKEN, "size": 9},
        ]

    def _offset(self, address: int) -> int:
        return address - _IMAGE_BASE

    def _write_initial(self, address: int, data: bytes) -> None:
        offset = self._offset(address)
        self.memory[offset : offset + len(data)] = data

    def get_arch_info(self) -> dict[str, Any]:
        return {"format": "ELF64", "arch": "x86_64", "bits": 64}

    def get_sections(self) -> list[dict[str, Any]]:
        return self.sections

    def get_function_disasm(self, _address: int) -> list[dict[str, Any]]:
        return self.instructions

    def get_arch_family(self) -> tuple[str, int]:
        return ("x86", 64)

    def get_functions(self) -> list[dict[str, Any]]:
        return [{"offset": _ENTRY, "size": 0x100, "name": "sym.target"}]

    def get_basic_blocks(self, _address: int) -> list[dict[str, Any]]:
        return self.basic_blocks

    def is_analyzed(self) -> bool:
        return True

    def read_bytes(self, address: int, size: int) -> bytes:
        offset = self._offset(address)
        return bytes(self.memory[offset : offset + size])

    def write_bytes(self, address: int, data: bytes) -> bool:
        self.write_count += 1
        if address == self.fail_write_address:
            if self.fail_rollback and self.failed_once:
                return False
            if not self.failed_once:
                self.failed_once = True
                return False
        self._write_initial(address, data)
        return True


def _cfg() -> ControlFlowGraph:
    cfg = ControlFlowGraph(function_address=_ENTRY, function_name="target")
    entry = BasicBlock(
        address=_ENTRY,
        size=5,
        instructions=[
            {"offset": _ENTRY, "size": 3, "type": "cmp", "disasm": "cmp edi, 0"},
            {"offset": _ENTRY_BRANCH, "size": 2, "type": "cjmp", "disasm": "je 0x1020", "jump": _TAKEN},
        ],
        successors=[_TAKEN, _FALLTHROUGH],
        block_type=BlockType.CONDITIONAL,
    )
    entry.edge_types = {_TAKEN: EdgeType.CONDITIONAL_TRUE, _FALLTHROUGH: EdgeType.CONDITIONAL_FALSE}
    fallthrough = BasicBlock(
        address=_FALLTHROUGH,
        size=9,
        instructions=[],
        block_type=BlockType.RETURN,
    )
    taken = BasicBlock(address=_TAKEN, size=9, instructions=[], block_type=BlockType.RETURN)
    cfg.add_block(entry)
    cfg.add_block(fallthrough)
    cfg.add_block(taken)
    return cfg


class _CaveInjector:
    def __init__(self, _binary: _Binary, min_cave_size: int) -> None:
        self.min_cave_size = min_cave_size

    def find_executable_caves(self, min_size: int) -> list[CodeCave]:
        return (
            [CodeCave(address=_CAVE, size=_CAVE_CAPACITY, section=".text", is_executable=True)]
            if min_size <= _CAVE_CAPACITY
            else []
        )


def _request(binary: _Binary, records: list[_Record], validation_manager: Any | None = None) -> PatchFunctionRequest:
    return PatchFunctionRequest(
        binary=binary,
        cfg=_cfg(),
        dispatcher_blocks=[
            DispatcherBlock(state_value=0, block_address=_ENTRY, block_size=5),
            DispatcherBlock(state_value=1, block_address=_FALLTHROUGH, block_size=9, is_exit=True),
            DispatcherBlock(state_value=2, block_address=_TAKEN, block_size=9, is_exit=True),
        ],
        dispatcher_addr=0,
        validation_manager=validation_manager,
        create_mutation_checkpoint=lambda _label: None,
        record_mutation=lambda **details: records.append(_Record(details)),
        session=None,
        records=records,
        rollback_policy="skip-invalid-pass",
    )


def _run_with_unicorn(binary: _Binary, argument: int, eflags: int | None = None) -> int:
    unicorn = pytest.importorskip("unicorn")
    x86_const = pytest.importorskip("unicorn.x86_const")
    machine = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    machine.mem_map(_IMAGE_BASE, _IMAGE_SIZE)
    machine.mem_write(_IMAGE_BASE, bytes(binary.memory))
    machine.mem_map(_STACK, 0x1000)
    machine.mem_write(_STACK + 0x800, struct.pack("<Q", _STOP))
    machine.reg_write(x86_const.UC_X86_REG_RSP, _STACK + 0x800)
    machine.reg_write(x86_const.UC_X86_REG_RDI, argument)
    machine.reg_write(x86_const.UC_X86_REG_RBX, _TEST_RBX)
    machine.reg_write(x86_const.UC_X86_REG_R11, _TEST_R11)
    if eflags is not None:
        machine.reg_write(x86_const.UC_X86_REG_EFLAGS, eflags)
    machine.emu_start(_ENTRY, _STOP, count=10_000)
    expect(machine.reg_read(x86_const.UC_X86_REG_RBX) == _TEST_RBX)
    expect(machine.reg_read(x86_const.UC_X86_REG_R11) == _TEST_R11)
    return machine.reg_read(x86_const.UC_X86_REG_EAX)


def test_dispatcher_executes_original_blocks_and_preserves_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)
    binary = _Binary()
    records: list[_Record] = []

    flattened = patch_function_blocks(_request(binary, records))

    expect(flattened == _EXPECTED_BLOCKS_FLATTENED)
    expect(len(records) == _EXPECTED_MUTATION_RECORDS)
    expect(_run_with_unicorn(binary, 0) == _EXPECTED_ZERO_BRANCH_VALUE)
    expect(_run_with_unicorn(binary, 1) == _EXPECTED_NONZERO_BRANCH_VALUE)


def test_dispatcher_executes_terminal_fallthrough_block(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)
    binary = _Binary()
    binary.instructions = [
        {"offset": _ENTRY, "size": 5, "type": "mov", "disasm": "mov eax, 42"},
        {"offset": _TAKEN, "size": 1, "type": "ret", "disasm": "ret"},
    ]
    binary.r2.cmdj = lambda _command: []
    binary._write_initial(_ENTRY, b"\xb8" + _EXPECTED_FALLTHROUGH_RETURN_VALUE.to_bytes(4, "little"))
    binary._write_initial(_TAKEN, b"\xc3")
    cfg = ControlFlowGraph(function_address=_ENTRY, function_name="fallthrough")
    entry = BasicBlock(
        address=_ENTRY,
        size=5,
        instructions=binary.instructions[:1],
        successors=[_TAKEN],
        block_type=BlockType.NORMAL,
    )
    terminal = BasicBlock(
        address=_TAKEN,
        size=1,
        instructions=binary.instructions[1:],
        block_type=BlockType.RETURN,
    )
    cfg.add_block(entry)
    cfg.add_block(terminal)
    request = replace(_request(binary, []), cfg=cfg)

    result = patch_function_blocks(request)

    expect(result == _EXPECTED_FALLTHROUGH_BLOCK_COUNT)
    expect(_run_with_unicorn(binary, 0) == _EXPECTED_FALLTHROUGH_RETURN_VALUE)


def test_dispatcher_preserves_entry_flags_before_first_block(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)
    binary = _Binary()
    binary.instructions = [
        {"offset": _ENTRY, "size": 3, "type": "setcc", "disasm": "sete al"},
        {"offset": _ENTRY + 3, "size": 3, "type": "movzx", "disasm": "movzx eax, al"},
        {"offset": _ENTRY + 6, "size": 1, "type": "ret", "disasm": "ret"},
    ]
    binary.r2.cmdj = lambda _command: []
    binary._write_initial(_ENTRY, bytes.fromhex("0f94c00fb6c0c3"))
    cfg = ControlFlowGraph(function_address=_ENTRY, function_name="entry_flags")
    cfg.add_block(
        BasicBlock(
            address=_ENTRY,
            size=7,
            instructions=binary.instructions,
            block_type=BlockType.RETURN,
        )
    )

    result = patch_function_blocks(replace(_request(binary, []), cfg=cfg))

    expect(result == 1)
    expect(_run_with_unicorn(binary, 0, _ENTRY_FLAGS_ZERO_SET) == 1)
    expect(_run_with_unicorn(binary, 0, _ENTRY_FLAGS_ZERO_CLEAR) == 0)


def test_dispatcher_rejects_endbr64_entry_without_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)
    binary = _Binary()
    binary._write_initial(_ENTRY, bytes.fromhex("f30f1efa"))
    before = bytes(binary.memory)
    records: list[_Record] = []

    result = patch_function_blocks(_request(binary, records))

    expect(result == 0)
    expect(binary.memory == before)
    expect(records == [])


def test_dispatcher_rejects_relocations_in_moved_instructions_without_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)
    binary = _Binary()
    binary.r2.relocations = [{"vaddr": _ENTRY + 1}]
    before = bytes(binary.memory)
    records: list[_Record] = []

    result = patch_function_blocks(_request(binary, records))

    expect(result == 0)
    expect(binary.memory == before)
    expect(records == [])


def test_dispatcher_allows_unwind_frames_outside_moved_ranges(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)

    class _Reader:
        read_error = None

        def __init__(self, _binary: _Binary) -> None:
            pass

        def read_exception_frames(self) -> dict[int, Any]:
            return {0x6000: type("Frame", (), {"function_start": 0x6000, "function_end": 0x6100})()}

    monkeypatch.setattr(full_cff_patching, "ExceptionInfoReader", _Reader)
    binary = _Binary()
    binary.sections.append({"name": ".eh_frame", "vaddr": 0x7000, "size": 1, "perm": "r--"})

    result = patch_function_blocks(_request(binary, []))

    expect(result == _EXPECTED_BLOCKS_FLATTENED)


@pytest.mark.parametrize("frame_range", [(_ENTRY, _TAKEN + 9), (_CAVE - 1, _CAVE + 1)])
def test_dispatcher_rejects_unwind_frames_overlapping_moved_ranges(
    monkeypatch: pytest.MonkeyPatch,
    frame_range: tuple[int, int],
) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)

    class _Reader:
        read_error = None

        def __init__(self, _binary: _Binary) -> None:
            pass

        def read_exception_frames(self) -> dict[int, Any]:
            start, end = frame_range
            return {start: type("Frame", (), {"function_start": start, "function_end": end})()}

    monkeypatch.setattr(full_cff_patching, "ExceptionInfoReader", _Reader)
    binary = _Binary()
    binary.sections.append({"name": ".eh_frame", "vaddr": 0x7000, "size": 1, "perm": "r--"})
    original = bytes(binary.memory)

    result = patch_function_blocks(_request(binary, []))

    expect(result == 0)
    expect(binary.write_count == 0)
    expect(bytes(binary.memory) == original)


def test_dispatcher_fails_closed_when_unwind_metadata_cannot_be_parsed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)

    class _Reader:
        read_error = "malformed .eh_frame"

        def __init__(self, _binary: _Binary) -> None:
            pass

        def read_exception_frames(self) -> dict[int, Any]:
            return {}

    monkeypatch.setattr(full_cff_patching, "ExceptionInfoReader", _Reader)
    binary = _Binary()
    binary.sections.append({"name": ".eh_frame", "vaddr": 0x7000, "size": 1, "perm": "r--"})
    original = bytes(binary.memory)

    result = patch_function_blocks(_request(binary, []))

    expect(result == 0)
    expect(binary.write_count == 0)
    expect(bytes(binary.memory) == original)


def test_control_flow_flattening_pass_uses_the_real_dispatcher_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)
    binary = _Binary()
    mutation_pass = ControlFlowFlatteningPass(
        {"probability": 1.0, "max_functions_to_flatten": 1, "min_blocks_required": 3}
    )

    result = mutation_pass.apply(binary)

    expect(result["functions_mutated"] == 1)
    expect(result["jump_obfuscations"] == _EXPECTED_BLOCKS_FLATTENED)
    expect(len(mutation_pass.get_records()) == _EXPECTED_MUTATION_RECORDS)
    expect(_run_with_unicorn(binary, 0) == _EXPECTED_ZERO_BRANCH_VALUE)
    expect(_run_with_unicorn(binary, 1) == _EXPECTED_NONZERO_BRANCH_VALUE)


def test_dispatcher_rejects_external_reference_into_a_moved_block(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)
    binary = _Binary()
    binary.r2.cmdj = lambda command: [{"from": 0x9999}] if command == f"axtj @ {_TAKEN}" else []
    original = bytes(binary.memory)

    result = patch_function_blocks(_request(binary, []))

    expect(result == 0)
    expect(binary.write_count == 0)
    expect(bytes(binary.memory) == original)


@pytest.mark.parametrize("register", ["r11b", "%r10w", "%rsp"])
def test_dispatcher_rejects_dispatch_register_aliases(
    monkeypatch: pytest.MonkeyPatch,
    register: str,
) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)
    binary = _Binary()
    binary.instructions[0]["disasm"] = f"mov {register}, al"
    original = bytes(binary.memory)

    result = patch_function_blocks(_request(binary, []))

    expect(result == 0)
    expect(binary.write_count == 0)
    expect(bytes(binary.memory) == original)


def test_dispatcher_rejects_absolute_reference_to_moved_instruction(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)
    binary = _Binary()
    binary.instructions[0]["disasm"] = f"mov eax, 0x{_TAKEN + 1:x}"
    original = bytes(binary.memory)

    result = patch_function_blocks(_request(binary, []))

    expect(result == 0)
    expect(binary.write_count == 0)
    expect(bytes(binary.memory) == original)


def test_dispatcher_rejects_prefixed_implicit_memory_instruction(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)
    binary = _Binary()
    binary.instructions[0]["disasm"] = "rep movsb"
    original = bytes(binary.memory)

    result = patch_function_blocks(_request(binary, []))

    expect(result == 0)
    expect(binary.write_count == 0)
    expect(bytes(binary.memory) == original)


def test_dispatcher_write_failure_restores_cave_and_entry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)
    binary = _Binary()
    binary.fail_write_address = _ENTRY
    original = bytes(binary.memory)

    result = patch_function_blocks(_request(binary, []))

    expect(result == 0)
    expect(bytes(binary.memory) == original)


def test_dispatcher_unverifiable_rollback_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(full_cff_patching, "CodeCaveInjector", _CaveInjector)
    binary = _Binary()
    binary.fail_write_address = _ENTRY
    binary.fail_rollback = True

    with pytest.raises(MutationRollbackError, match="rollback could not verify"):
        patch_function_blocks(_request(binary, []))
