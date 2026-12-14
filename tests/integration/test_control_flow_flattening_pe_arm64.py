from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X30

from r2morph.core.binary import Binary
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.platform.pe_handler import PEHandler
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_control_flow_flattening.exe"
_FIXTURE_SHA256 = "36e6070240173c586b2eea2fca1bb084de4ea79a5ebc023d70f21dd8545cae66"
_ARM64_BITS = 64
_PAGE_SIZE = 0x1000


def _configured_pass(probability: float = 1.0) -> ControlFlowFlatteningPass:
    return ControlFlowFlatteningPass(
        {"probability": probability, "opaque_predicate_density": 1, "max_functions_to_flatten": 1, "seed": 31}
    )


def _run_arm64_function(code: bytes, address: int, value: int) -> int:
    page = address & ~(_PAGE_SIZE - 1)
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(address, code)
    stop = page + 3 * _PAGE_SIZE
    emulator.reg_write(UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE)
    emulator.reg_write(UC_ARM64_REG_X30, stop)
    emulator.reg_write(UC_ARM64_REG_X0, value)
    emulator.emu_start(address, stop, count=256)
    expect(emulator.reg_read(UC_ARM64_REG_PC) == stop)
    return emulator.reg_read(UC_ARM64_REG_X0)


@pytest.mark.integration
def test_pe_arm64_control_flow_flattening_preserves_function_semantics(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_file = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address = int(function.get("addr", function.get("offset", 0)))
        size = int(function["size"])
        original_function = binary.read_bytes(address, size)
        before = [_run_arm64_function(original_function, address, value) for value in (0, 1)]

        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)
        mutated_function = binary.read_bytes(address, size)
        after = [_run_arm64_function(mutated_function, address, value) for value in (0, 1)]

        text = next(section for section in binary.get_sections() if section["name"] == ".text")
        support = mutation_pass.get_support()

    mutated_file = target.read_bytes()
    text_start = int(text["paddr"])
    text_end = text_start + int(text["size"])
    changed_offsets = [
        index for index, (old, new) in enumerate(zip(original_file, mutated_file, strict=True)) if old != new
    ]
    checks = {
        "fixture digest": hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256,
        "PE32+ ARM64 target": architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS,
        "declared PE ARM64 support": support.supports("PE", "arm64"),
        "actual CFF mutation": result["jump_obfuscations"] == 1 and mutated_function != original_function,
        "changes confined to .text": bool(changed_offsets)
        and all(text_start <= offset < text_end for offset in changed_offsets),
        "image layout preserved": len(original_file) == len(mutated_file)
        and original_file[:text_start] == mutated_file[:text_start],
        "function behavior preserved": before == after == [0xFFFFFFFF, 2],
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_pe_arm64_control_flow_flattening_probability_zero_preserves_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _configured_pass(probability=0.0)
        result = mutation_pass.apply(binary)

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained PE ARM64 CFF records")
    expect(target.read_bytes() == original, "probability=0 changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_control_flow_flattening_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    handler = PEHandler(target)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "original PE ARM64 image is invalid")
    original = target.read_bytes()
    write_state: dict[str, Any] = {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        real_read = binary.read_bytes
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state and real_read(address, len(data)) != data:
                original_bytes = real_read(address, len(data))
                first_changed = next(
                    index
                    for index, (before, after) in enumerate(zip(original_bytes, data, strict=True))
                    if before != after
                )
                partial_length = first_changed + 1
                expect(partial_length < len(data), "PE ARM64 CFF write has no partial-write range")
                write_state.update(address=address, size=len(data), partial_length=partial_length)
                expect(real_write(address, data[:partial_length]), "could not inject partial PE ARM64 CFF write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)

    expect(write_state.get("size", 0) > 1, "PE ARM64 CFF did not reach the injected partial write")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained PE ARM64 CFF records")
    expect(target.read_bytes() == original, "partial-write rollback changed the complete PE ARM64 image")
    expect(handler.validate_integrity()[0], "partial-write rollback left the PE ARM64 image invalid")


@pytest.mark.integration
def test_pe_arm64_control_flow_flattening_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    session = MorphSession(tmp_path / "pe-arm64-cff-validation-rejection")
    target = session.start(_FIXTURE)
    validations: list[dict[str, Any]] = []
    mutation_pass = _configured_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)

    expect(validations, "PE ARM64 CFF did not reach mutation validation")
    expect(result["mutations_applied"] == 0 and result["validation_status"] == "rejected", result)
    expect(not mutation_pass.get_records(), "validation rejection retained PE ARM64 CFF records")
    expect(target.read_bytes() == original, "validation rejection changed the complete PE ARM64 image")
    expect(session.cleanup(), "PE ARM64 CFF validation session cleanup failed")


@pytest.mark.integration
def test_pe_arm64_control_flow_flattening_validator_exception_restores_full_image(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    session = MorphSession(tmp_path / "pe-arm64-cff-validation-exception")
    target = session.start(_FIXTURE)
    mutation_pass = _configured_pass()

    def fail_validation(_binary: Any, _record: dict[str, Any]) -> Any:
        raise OSError("injected validation failure")

    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=fail_validation,
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(OSError, match="injected validation failure"):
            mutation_pass.apply(binary)

    expect(mutation_pass._validation_status == "failed", "validator exception status was not recorded")
    expect(not mutation_pass.get_records(), "validator exception retained PE ARM64 CFF records")
    expect(target.read_bytes() == original, "validator exception changed the complete PE ARM64 image")
    expect(session.cleanup(), "PE ARM64 CFF validator-exception session cleanup failed")
