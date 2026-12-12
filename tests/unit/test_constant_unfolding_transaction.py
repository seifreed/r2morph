"""Fault-injection coverage for standalone constant-unfolding writes."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.mutations.constant_unfolding_helpers import UnfoldMutation, unfold_one
from tests.utils.assertions import expect

_BASE = 0x1000
_MUTATED_READ_COUNT = 2
_ORIGINAL = b"\xb8\x2a\x00\x00\x00"
_REPLACEMENT = b"\x31\xc0"


class _Binary:
    """Mutable byte buffer with controllable write, assembly, and fill faults."""

    def __init__(
        self,
        *,
        write_mode: str | None = None,
        nop_fill_mode: str | None = None,
        assembly: dict[str, bytes] | None = None,
        corrupt_readback: bool = False,
        rollback_fails: bool = False,
    ) -> None:
        self.buffer = bytearray(_ORIGINAL)
        self.write_mode = write_mode
        self.nop_fill_mode = nop_fill_mode
        self.assembly = assembly or {}
        self.corrupt_readback = corrupt_readback
        self.rollback_fails = rollback_fails
        self.read_count = 0
        self.write_count = 0
        self.reload_called = False

    def assemble(self, instruction: str, _address: int) -> bytes:
        return self.assembly.get(instruction, _REPLACEMENT)

    def get_arch_info(self) -> dict[str, object]:
        return {"arch": "x86_64", "bits": 64}

    def read_bytes(self, address: int, size: int) -> bytes:
        expect(address == _BASE, f"unexpected read address {address:#x}")
        self.read_count += 1
        if self.corrupt_readback and self.read_count == _MUTATED_READ_COUNT:
            return b"\x00" * size
        return bytes(self.buffer[:size])

    def write_bytes(self, address: int, data: bytes) -> bool:
        expect(address == _BASE, f"unexpected write address {address:#x}")
        self.write_count += 1
        if self.write_count == 1 and self.write_mode == "partial-false":
            self.buffer[:1] = data[:1]
            return False
        if self.write_count == 1 and self.write_mode == "partial-true":
            self.buffer[:1] = data[:1]
            return True
        if self.write_count > 1 and self.rollback_fails:
            return False
        self.buffer[: len(data)] = data
        return True

    def nop_fill(self, address: int, size: int) -> bool:
        expect(address >= _BASE, f"unexpected NOP address {address:#x}")
        start = address - _BASE
        if self.nop_fill_mode == "partial-false":
            self.buffer[start : start + 1] = b"\x90"
            return False
        padding = b"\xcc" * size if self.nop_fill_mode == "corrupt-true" else b"\x90" * size
        self.buffer[start : start + size] = padding
        return True

    def reload(self) -> None:
        self.reload_called = True


def _mutation(instructions: tuple[str, ...] = ("xor eax, eax",)) -> UnfoldMutation:
    return UnfoldMutation(
        function_address=_BASE,
        address=_BASE,
        original_size=len(_ORIGINAL),
        original_disassembly="mov eax, 42",
        instructions=instructions,
        baseline={},
    )


def _apply(binary: _Binary, instructions: tuple[str, ...] = ("xor eax, eax",)) -> tuple[bool, ConstantUnfoldingPass]:
    pass_ = ConstantUnfoldingPass()
    return pass_._apply_single_unfold(binary, _mutation(instructions)), pass_


@pytest.mark.parametrize("write_mode", ["partial-false", "partial-true"])
def test_partial_or_unverified_write_restores_exact_original(write_mode: str) -> None:
    binary = _Binary(write_mode=write_mode)

    applied, pass_ = _apply(binary)

    expect(not applied)
    expect(bytes(binary.buffer) == _ORIGINAL)
    expect(pass_.get_records() == [])


def test_failed_nop_fill_restores_bytes_without_a_session_checkpoint() -> None:
    binary = _Binary(nop_fill_mode="partial-false")

    applied, pass_ = _apply(binary)

    expect(not applied)
    expect(bytes(binary.buffer) == _ORIGINAL)
    expect(pass_.get_records() == [])


def test_readback_mismatch_restores_bytes_and_does_not_record() -> None:
    binary = _Binary(corrupt_readback=True)

    applied, pass_ = _apply(binary)

    expect(not applied)
    expect(bytes(binary.buffer) == _ORIGINAL)
    expect(pass_.get_records() == [])


def test_unexpected_nop_padding_readback_restores_bytes_and_does_not_record() -> None:
    binary = _Binary(nop_fill_mode="corrupt-true")

    applied, pass_ = _apply(binary)

    expect(not applied)
    expect(bytes(binary.buffer) == _ORIGINAL)
    expect(pass_.get_records() == [])


def test_any_unassembled_instruction_rejects_the_whole_sequence_before_write() -> None:
    binary = _Binary(assembly={"xor eax, eax": _REPLACEMENT, "inc eax": b""})

    applied, pass_ = _apply(binary, ("xor eax, eax", "inc eax"))

    expect(not applied)
    expect(binary.write_count == 0)
    expect(bytes(binary.buffer) == _ORIGINAL)
    expect(pass_.get_records() == [])


@pytest.mark.parametrize("passed", [False, True])
def test_validator_rejection_or_acceptance_without_session(passed: bool) -> None:
    binary = _Binary()
    pass_ = ConstantUnfoldingPass()
    pass_._validation_manager = SimpleNamespace(
        validate_mutation=lambda _binary, _record: SimpleNamespace(passed=passed)
    )

    applied = pass_._apply_single_unfold(binary, _mutation())

    expect(applied is passed)
    if passed:
        expect(bytes(binary.buffer) != _ORIGINAL)
        expect(len(pass_.get_records()) == 1)
    else:
        expect(bytes(binary.buffer) == _ORIGINAL)
        expect(pass_.get_records() == [])


def test_validator_exception_without_session_restores_bytes_then_reraises() -> None:
    binary = _Binary()

    def fail_validation(_binary: object, _record: dict[str, object]) -> object:
        raise ValueError("validator failed")

    pass_ = ConstantUnfoldingPass()
    pass_._validation_manager = SimpleNamespace(validate_mutation=fail_validation)

    with pytest.raises(ValueError, match="validator failed"):
        pass_._apply_single_unfold(binary, _mutation())

    expect(bytes(binary.buffer) == _ORIGINAL)
    expect(pass_.get_records() == [])


def test_unverifiable_rollback_raises_fatal_mutation_error() -> None:
    binary = _Binary(write_mode="partial-false", rollback_fails=True)
    pass_ = ConstantUnfoldingPass()

    with pytest.raises(MutationRollbackError):
        pass_._apply_single_unfold(binary, _mutation())

    expect(pass_.get_records() == [])


@pytest.mark.parametrize(
    ("register", "bits", "expected"),
    [("x4", 64, "orr x4, xzr, 1"), ("w4", 32, "orr w4, wzr, 1")],
)
def test_aarch64_one_uses_matching_width_zero_register(register: str, bits: int, expected: str) -> None:
    expect(unfold_one(register, bits, binary=None, base_addr=_BASE) == [expected])


def test_try_unfold_instruction_rethrows_unverifiable_rollback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pass_ = ConstantUnfoldingPass()
    monkeypatch.setattr(pass_, "_match_unfold_pattern", lambda *_args: (["xor eax, eax"], False))
    monkeypatch.setattr(pass_, "_calculate_sequence_size", lambda *_args: len(_REPLACEMENT))

    def fail_write(_binary: object, _mutation: UnfoldMutation) -> bool:
        raise MutationRollbackError("rollback could not be verified")

    monkeypatch.setattr(pass_, "_apply_single_unfold", fail_write)
    insn = {"addr": _BASE, "size": len(_ORIGINAL), "disasm": "mov eax, 42"}

    with pytest.raises(MutationRollbackError):
        pass_._try_unfold_instruction(_Binary(), {"addr": _BASE}, insn, 64)
