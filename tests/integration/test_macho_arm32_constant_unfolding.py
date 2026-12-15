"""Bounded structural and emulated evidence for ARM32 constant unfolding."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_instruction_expansion.o"
_FIXTURE_SHA256 = "59eb2ddf61c45cf392a0639964170f918844117f64bfe07e894c98a5c671e1ae"
_ARCHITECTURE = ("arm", 32, "MACH0", "v7")
_FUNCTION_SIZE = 32
_FUNCTION_INSTRUCTION_COUNT = 8
_EXECUTED_INSTRUCTION_COUNT = 7  # Stop before bx lr; this is not a native return test.
_UNFOLDED_INSTRUCTION_OFFSET = 12
_INITIAL_CPSR = 0xA0000010
_EXPECTED_R0 = 42
_EXPECTED_R1 = 2
_EXPECTED_R2 = 0
_EXPECTED_R3 = 1
_ORIGINAL_INSTRUCTION = bytes.fromhex("0020a0e3")
_UNFOLDED_INSTRUCTION = bytes.fromhex("022022e0")


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _emulate_function_body(code: bytes, cpsr: int = _INITIAL_CPSR) -> tuple[int, int, int, int, int]:
    base = 0x1000
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, code)
    emulator.reg_write(UC_ARM_REG_CPSR, cpsr)
    emulator.emu_start(base, base + 0x800, count=_EXECUTED_INSTRUCTION_COUNT)
    return (
        emulator.reg_read(UC_ARM_REG_R0),
        emulator.reg_read(UC_ARM_REG_R1),
        emulator.reg_read(UC_ARM_REG_R2),
        emulator.reg_read(UC_ARM_REG_R3),
        emulator.reg_read(UC_ARM_REG_CPSR),
    )


def _prepare_function(binary: Binary) -> tuple[dict[str, Any], dict[str, Any]]:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    # radare2 does not discover functions in this relocatable object without a symbol table.
    binary.r2.cmd(f"af @ {text['vaddr']}")
    binary._functions_cache = None
    functions = binary.get_functions()
    expect(len(functions) == 1, f"expected one fixture function, got {functions!r}")
    return text, functions[0]


def _configured_pass(probability: float = 1.0) -> ConstantUnfoldingPass:
    return ConstantUnfoldingPass(
        {
            "probability": probability,
            "max_unfolds_per_function": 10,
            "max_sequence_length": 10,
            "size_limit": 3.0,
            "seed": 7,
        }
    )


def _pin_zero_candidate(
    mutation_pass: ConstantUnfoldingPass,
    binary: Binary,
    function: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> dict[str, Any]:
    selected = mutation_pass._select_candidates(binary, [function])
    candidates = [insn for _selected_function, instructions in selected for insn in instructions]
    all_disassembly = [insn.get("disasm", "") for insn in candidates]
    candidates = [insn for insn in candidates if insn.get("disasm", "").lower() in {"mov r2, 0", "mov r2, 0x0"}]
    expect(
        len(candidates) == 1,
        f"fixture did not expose one r2 zero move: {candidates!r}; disassembly={all_disassembly!r}",
    )
    candidate = dict(candidates[0])
    monkeypatch.setattr(mutation_pass, "_select_candidates", lambda _binary, _functions: [(function, [candidate])])
    return candidate


@pytest.mark.integration
def test_macho_arm32_constant_unfolding_mutates_one_object_instruction(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        _, function = _prepare_function(binary)
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        functions = [function]
        mutation_pass = ConstantUnfoldingPass(
            {
                "probability": 1.0,
                "max_unfolds_per_function": 1,
                "max_sequence_length": 10,
                "size_limit": 3.0,
                "seed": 7,
            }
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    instruction_file_offset = text_start + _UNFOLDED_INSTRUCTION_OFFSET
    expected_offsets = {instruction_file_offset, instruction_file_offset + 2, instruction_file_offset + 3}
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_instruction = reopened.read_bytes(text_address + _UNFOLDED_INSTRUCTION_OFFSET, 4)
        reopened_disassembly = reopened.r2.cmdj(f"pdj {_FUNCTION_INSTRUCTION_COUNT} @ {text_address}")
        unfolded_disasm = reopened_disassembly[3]["disasm"]

    original_code = original[text_start : text_start + text["size"]]
    mutated_code = mutated[text_start : text_start + text["size"]]
    nzcv_states = tuple((nzcv << 28) | 0x10 for nzcv in range(16))
    emulation_results = [
        (_emulate_function_body(original_code, cpsr), _emulate_function_body(mutated_code, cpsr))
        for cpsr in nzcv_states
    ]
    checks = {
        "pinned ARMv7 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O ARMv7 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one exact-width constant unfold": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["constants_unfolded"] == 1
        and result["size_increase"] == 0
        and len(functions) == 1
        and functions[0]["size"] == _FUNCTION_SIZE
        and len(records) == 1
        and records[0]["original_disasm"] == "mov r2, 0"
        and records[0]["mutated_disasm"] == "eor r2, r2, r2"
        and records[0]["original_bytes"] == _ORIGINAL_INSTRUCTION.hex()
        and records[0]["mutated_bytes"] == _UNFOLDED_INSTRUCTION.hex(),
        "exact four-byte instruction encoding": original[instruction_file_offset : instruction_file_offset + 4]
        == _ORIGINAL_INSTRUCTION
        and mutated_instruction == _UNFOLDED_INSTRUCTION
        and unfolded_disasm == "eor r2, r2, r2",
        "only the candidate instruction changed": changed_offsets == expected_offsets,
        "Mach-O header and file size preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "Unicorn body observables preserved for all NZCV states": all(
            before == after == (_EXPECTED_R0, _EXPECTED_R1, _EXPECTED_R2, _EXPECTED_R3, cpsr)
            for (before, after), cpsr in zip(emulation_results, nzcv_states, strict=True)
        ),
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_macho_arm32_constant_unfolding_probability_zero_is_full_object_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        _text, _function = _prepare_function(binary)
        original_write = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = _configured_pass(probability=0.0)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == result["constants_unfolded"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained constant-unfolding records")
    expect(not writes, f"probability=0 attempted Mach-O ARM32 writes: {writes!r}")
    expect(target.read_bytes() == original, "probability=0 changed the full Mach-O ARM32 object")


@pytest.mark.integration
def test_macho_arm32_constant_unfolding_partial_write_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    partial_writes: list[bytes] = []
    mutation_pass = _configured_pass()

    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        candidate = _pin_zero_candidate(mutation_pass, binary, function, monkeypatch)
        address = int(candidate["addr"])
        original_instruction = binary.read_bytes(address, int(candidate["size"]))
        original_write = binary.write_bytes

        def fail_after_partial_write(write_address: int, data: bytes) -> bool:
            if not partial_writes and write_address == address and data != original_instruction:
                partial_writes.append(bytes(data[:2]))
                expect(original_write(write_address, data[:2]), "could not inject partial Mach-O ARM32 write")
                return False
            return original_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_after_partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes and partial_writes[0], "fixture did not reach a partial replacement write")
    expect(result["mutations_applied"] == 0, f"partial constant unfold was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained records")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the full Mach-O ARM32 object")


@pytest.mark.integration
def test_macho_arm32_constant_unfolding_validation_rejection_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validations: list[dict[str, Any]] = []
    mutation_pass = _configured_pass()

    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        _pin_zero_candidate(mutation_pass, binary, function, monkeypatch)
        mutation_pass._validation_manager = SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: (validations.append(record) or SimpleNamespace(passed=False)),
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(len(validations) == 1, f"expected one validator invocation: {validations!r}")
    expect(result["mutations_applied"] == 0, f"validator-rejected unfold was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained mutation records")
    expect(target.read_bytes() == original_image, "validator rejection changed the full Mach-O ARM32 object")


@pytest.mark.integration
def test_macho_arm32_constant_unfolding_validation_exception_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validations: list[dict[str, Any]] = []
    mutation_pass = _configured_pass()

    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        _pin_zero_candidate(mutation_pass, binary, function, monkeypatch)

        def fail_validation(_binary: Binary, record: dict[str, Any]) -> Any:
            validations.append(record)
            raise RuntimeError("injected Mach-O ARM32 validation failure")

        mutation_pass._validation_manager = SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=fail_validation,
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(len(validations) == 1, f"expected one validator invocation: {validations!r}")
    expect(result["mutations_applied"] == 0, f"validator exception was counted as a mutation: {result!r}")
    expect(not mutation_pass.get_records(), "validator exception retained mutation records")
    expect(target.read_bytes() == original_image, "validator exception changed the full Mach-O ARM32 object")


@pytest.mark.integration
@pytest.mark.parametrize(
    ("header_offset", "header_value"),
    ((4, 7), (8, 3)),
    ids=("wrong-cpu-type", "wrong-cpu-subtype"),
)
def test_macho_arm32_constant_unfolding_rejects_header_architecture_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    header_offset: int,
    header_value: int,
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        _prepare_function(binary)
        expected_architecture = binary.get_arch_info()
        original_write = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return original_write(address, data)

        corrupted_image = bytearray(original_image)
        corrupted_image[header_offset : header_offset + 4] = header_value.to_bytes(4, "little")
        target.write_bytes(corrupted_image)
        monkeypatch.setattr(binary, "get_arch_info", lambda: expected_architecture)
        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)

    expect(result["mutations_applied"] == 0 and result.get("reason") == "Mach-O CPU header mismatch", result)
    expect(not mutation_pass.get_records(), "mismatched ARM32 CPU header retained mutation records")
    expect(not writes, f"mismatched ARM32 CPU header attempted writes: {writes!r}")
    expect(target.read_bytes() == bytes(corrupted_image), "header mismatch changed the Mach-O ARM32 object")
