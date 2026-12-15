"""Bounded PE32+ ARM64 self-modifying-code runtime evidence with Unicorn."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn.arm64_const as arm64_regs
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, UC_PROT_ALL, UC_PROT_EXEC, UC_PROT_READ, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_NZCV,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X30,
)

from r2morph.core.binary import Binary
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "self_modifying_code_pe_arm64.exe"
_FIXTURE_SHA256 = "2635e5d53972dcbd3eb4f014fc2c83c81d48b07d05a70360cc1149498797c0c4"
_PREFERRED_BASE = 0x140000000
_IMAGE_SIZE = 0x6000
_TARGET_RVA = 0x1004
_ENTRY_RVA = 0x1000
_CAVE_RVA = 0x1024
_PAGE_SIZE = 0x1000
_FUNCTION_SIZE = 20
_PAGE_EXECUTE_READ = 0x20
_PAGE_EXECUTE_READWRITE = 0x40
_CURRENT_PROCESS = 0xFFFFFFFFFFFFFFFF
_STACK_BASE = 0x70000000
_SENTINEL = 0x80000000
_VIRTUAL_PROTECT = 0x60000000
_FLUSH_CACHE = 0x60000100


def _image_sections(image: bytes, sections: list[dict[str, int | str]], base: int) -> Uc:
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(base, _IMAGE_SIZE, UC_PROT_ALL)
    for section in sections:
        file_offset = int(section["paddr"])
        address = base + int(section["vaddr"])
        size = min(int(section["size"]), len(image) - file_offset)
        emulator.mem_write(address, image[file_offset : file_offset + size])
    emulator.mem_map(_STACK_BASE, 0x10000, UC_PROT_ALL)
    emulator.mem_map(_VIRTUAL_PROTECT, 0x1000, UC_PROT_ALL)
    emulator.reg_write(UC_ARM64_REG_SP, _STACK_BASE + 0x8000)
    emulator.reg_write(UC_ARM64_REG_X30, _SENTINEL)
    return emulator


def _run_target(
    image: bytes,
    sections: list[dict[str, int | str]],
    *,
    base: int,
    imports: tuple[int, int, int, int],
) -> tuple[Uc, list[tuple[int, ...]], bytes, tuple[int, ...]]:
    emulator = _image_sections(image, sections, base)
    _image_base, _image_size, virtual_protect_iat, flush_iat = imports
    emulator.mem_write(base + virtual_protect_iat - _PREFERRED_BASE, _VIRTUAL_PROTECT.to_bytes(8, "little"))
    emulator.mem_write(base + flush_iat - _PREFERRED_BASE, _FLUSH_CACHE.to_bytes(8, "little"))
    calls: list[tuple[int, ...]] = []
    target = base + _TARGET_RVA

    def api_hook(uc: Uc, address: int, _size: int, _data: object) -> None:
        return_address = uc.reg_read(UC_ARM64_REG_X30)
        if address == _VIRTUAL_PROTECT:
            page = uc.reg_read(UC_ARM64_REG_X0)
            size = uc.reg_read(UC_ARM64_REG_X1)
            protection = uc.reg_read(UC_ARM64_REG_X2)
            old_protection_ptr = uc.reg_read(UC_ARM64_REG_X3)
            calls.append((address, page, protection, size))
            expect(
                size == _FUNCTION_SIZE,
                f"VirtualProtect call={len(calls)} page={page:#x} size={size:#x} prot={protection:#x}",
            )
            uc.mem_write(
                old_protection_ptr,
                (_PAGE_EXECUTE_READ if len(calls) == 1 else _PAGE_EXECUTE_READWRITE).to_bytes(4, "little"),
            )
            uc.mem_protect(
                page,
                _PAGE_SIZE,
                UC_PROT_ALL if protection == _PAGE_EXECUTE_READWRITE else UC_PROT_READ | UC_PROT_EXEC,
            )
            uc.reg_write(UC_ARM64_REG_X0, 1)
        elif address == _FLUSH_CACHE:
            process = uc.reg_read(UC_ARM64_REG_X0)
            cache_target = uc.reg_read(UC_ARM64_REG_X1)
            cache_size = uc.reg_read(UC_ARM64_REG_X2)
            calls.append((address, cache_target, cache_size))
            expect(process == _CURRENT_PROCESS)
            expect(cache_target == target)
            uc.reg_write(UC_ARM64_REG_X0, 1)
        else:
            expect(False, f"unexpected API call at 0x{address:x}")
        # Model ABI-permitted volatile register/vector clobbers.
        for register in range(1, 18):
            uc.reg_write(getattr(arm64_regs, f"UC_ARM64_REG_X{register}"), 0xBAD00000 + register)
        for register in (*range(8), *range(16, 32)):
            vector = int.from_bytes(bytes([register + 1]) * 16, "little")
            uc.reg_write(getattr(arm64_regs, f"UC_ARM64_REG_Q{register}"), vector)
        uc.reg_write(UC_ARM64_REG_X30, return_address)
        uc.reg_write(UC_ARM64_REG_PC, return_address)

    emulator.hook_add(UC_HOOK_CODE, api_hook, begin=_VIRTUAL_PROTECT, end=_VIRTUAL_PROTECT)
    emulator.hook_add(UC_HOOK_CODE, api_hook, begin=_FLUSH_CACHE, end=_FLUSH_CACHE)
    emulator.reg_write(UC_ARM64_REG_X0, 7)
    emulator.reg_write(UC_ARM64_REG_X1, 0x55)
    emulator.reg_write(UC_ARM64_REG_X2, 0xA)
    emulator.reg_write(UC_ARM64_REG_NZCV, 0xA0000000)
    for register in range(32):
        vector = int.from_bytes(bytes([0x80 + register]) * 16, "little")
        emulator.reg_write(getattr(arm64_regs, f"UC_ARM64_REG_Q{register}"), vector)
    before_function = emulator.mem_read(target, _FUNCTION_SIZE)
    emulator.emu_start(target, _SENTINEL, count=20000)
    after_function = bytes(emulator.mem_read(target, _FUNCTION_SIZE))
    state = (
        tuple(emulator.reg_read(getattr(arm64_regs, f"UC_ARM64_REG_X{register}")) for register in range(31))
        + tuple(emulator.reg_read(getattr(arm64_regs, f"UC_ARM64_REG_Q{register}")) for register in range(32))
        + tuple(
            emulator.reg_read(register)
            for register in (
                UC_ARM64_REG_SP,
                UC_ARM64_REG_NZCV,
                arm64_regs.UC_ARM64_REG_FPCR,
                arm64_regs.UC_ARM64_REG_FPSR,
            )
        )
    )
    return emulator, calls, bytes(before_function) + after_function, state


def _prepare_pe_arm64_fixture(binary: Binary) -> tuple[int, list[dict[str, int | str]], tuple[int, int, int, int]]:
    binary.analyze("aaa")
    image_info = binary.r2.cmdj("ij") or {}
    analysis_base = int((image_info.get("bin") or {}).get("baddr", 0))
    target_address = analysis_base + _TARGET_RVA
    if not any(item["addr"] == target_address for item in binary.get_functions()):
        # radare2 6.2.6 on Linux does not discover this unreachable leaf
        # after the adjacent one-instruction entrypoint returns.
        binary.r2.cmd(f"af- {analysis_base + _ENTRY_RVA:#x}")
        binary.r2.cmd(f"af @ {target_address:#x}")
        binary.analyze("aaa")
    expect(
        any(item["addr"] == target_address and item["size"] == _FUNCTION_SIZE for item in binary.get_functions()),
        f"radare2 did not register the synthetic target at {target_address:#x}",
    )
    sections = [{**section, "vaddr": int(section["vaddr"]) - analysis_base} for section in binary.get_sections()]
    imports = PEHandler(binary.path).get_arm64_self_modifying_code_imports()
    expect(imports is not None, "expected the verified VirtualProtect/FlushInstructionCache imports")
    return analysis_base, sections, imports


@pytest.mark.integration
def test_pe_arm64_self_modifying_code_executes_equivalently_at_preferred_and_rebased_bases(tmp_path: Path) -> None:
    original_bytes = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_bytes).hexdigest() == _FIXTURE_SHA256, "PE ARM64 SMC fixture changed")
    mutated = tmp_path / "self_modifying_code_pe_arm64.exe"
    shutil.copy2(_FIXTURE, mutated)

    with Binary(mutated, writable=True) as binary:
        analysis_base, sections, imports = _prepare_pe_arm64_fixture(binary)
        target_address = analysis_base + _TARGET_RVA
        before = bytes(binary.read_bytes(target_address, _FUNCTION_SIZE))
        result = SelfModifyingCodePass({"probability": 1.0, "seed": 13, "max_functions": 1}).apply(binary)
        binary.save()

    after_bytes = mutated.read_bytes()
    expect(result["functions_encrypted"] == 1, f"transformation result={result}")
    expect(after_bytes != original_bytes and after_bytes[_TARGET_RVA + 4 : _TARGET_RVA + 20] != before[4:])

    original_runs = []
    mutated_runs = []
    for runtime_base in (_PREFERRED_BASE, 0x180000000):
        original_emu, original_calls, _, original_state = _run_target(
            original_bytes, sections, base=runtime_base, imports=imports
        )
        mutated_emu, mutated_calls, target_bytes, mutated_state = _run_target(
            after_bytes, sections, base=runtime_base, imports=imports
        )
        output_registers = (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_SP, UC_ARM64_REG_NZCV)
        original_result = tuple(original_emu.reg_read(reg) for reg in output_registers)
        mutated_result = tuple(mutated_emu.reg_read(reg) for reg in output_registers)
        expect(
            mutated_result == original_result,
            f"runtime base=0x{runtime_base:x}: {mutated_result} != {original_result}",
        )
        expect(
            mutated_calls
            == [
                (_VIRTUAL_PROTECT, runtime_base + 0x1000, _PAGE_EXECUTE_READWRITE, _FUNCTION_SIZE),
                (_VIRTUAL_PROTECT, runtime_base + 0x1000, _PAGE_EXECUTE_READ, _FUNCTION_SIZE),
                (_FLUSH_CACHE, runtime_base + _TARGET_RVA, _FUNCTION_SIZE),
            ],
            f"API calls={mutated_calls}",
        )
        expect(
            original_calls == [] and target_bytes[_FUNCTION_SIZE:] == before,
            "original bytes must match and target must decrypt in place",
        )
        expect(mutated_state == original_state, "mutation must preserve caller architectural state")
        target_page = runtime_base + 0x1000
        target_permissions = next(
            permissions for start, end, permissions in mutated_emu.mem_regions() if start <= target_page <= end
        )
        expect(target_permissions == UC_PROT_READ | UC_PROT_EXEC, f"target page permissions={target_permissions:#x}")
        expect(mutated_emu.mem_read(runtime_base + 0x1000, 1) == original_emu.mem_read(runtime_base + 0x1000, 1))
        original_runs.append(original_result)
        mutated_runs.append(mutated_result)
    expect(original_runs == mutated_runs, "preferred and rebased execution results diverged")


@pytest.mark.integration
def test_pe_arm64_self_modifying_code_rejects_missing_imports_without_writes(tmp_path: Path) -> None:
    mutated = tmp_path / "self_modifying_code_pe_arm64_no_flush.exe"
    image = bytearray(_FIXTURE.read_bytes())
    image[0:2] = b"MZ"
    shutil.copy2(_FIXTURE, mutated)
    # Rename the imported symbol so the required pair fails closed.
    import_name = image.find(b"FlushInstructionCache\0")
    expect(import_name >= 0, "fixture should contain the import name")
    image[import_name] = ord("X")
    mutated.write_bytes(image)
    before = mutated.read_bytes()
    with Binary(mutated, writable=True) as binary:
        binary.analyze("aaa")
        result = SelfModifyingCodePass({"probability": 1.0, "seed": 13}).apply(binary)
        binary.save()
    expect(result["functions_encrypted"] == 0, f"rejected image result={result}")
    expect(mutated.read_bytes() == before, "rejected PE machine must remain byte-identical")


def test_pe_arm64_runtime_info_accepts_a_verified_radare2_rebased_address_domain() -> None:
    preferred_base = _PREFERRED_BASE
    analysis_base = 0x180000000
    handler = PEHandler(_FIXTURE)
    pe_sections = handler.get_sections()
    r2_sections = [
        {
            "name": section["name"],
            "vaddr": analysis_base + int(section["virtual_address"]),
            "size": int(section["raw_size"]),
            "vsize": int(section["virtual_size"]),
        }
        for section in pe_sections
    ]
    image_info = {
        "core": {"format": "pe64"},
        "bin": {"arch": "arm", "bits": 64, "class": "PE32+", "baddr": analysis_base},
    }

    class FakeR2:
        @staticmethod
        def cmdj(command: str) -> dict[str, object]:
            expect(command == "ij", command)
            return image_info

    class FakeBinary:
        path = _FIXTURE
        r2 = FakeR2()

        @staticmethod
        def get_sections() -> list[dict[str, int | str]]:
            return r2_sections

    runtime = SelfModifyingCodePass._pe_arm64_runtime_info(FakeBinary())
    imports = handler.get_arm64_self_modifying_code_imports()
    expect(imports is not None, "fixture should expose the verified ARM64 API imports")
    expect(
        runtime == (*imports, analysis_base),
        f"preferred={preferred_base:#x}, expected analysis base={analysis_base:#x}, got {runtime}",
    )
    image_base, image_size, virtual_protect_iat, flush_iat = imports
    original_function = _FIXTURE.read_bytes()[_TARGET_RVA : _TARGET_RVA + _FUNCTION_SIZE]
    stub_args = {
        "func_size": _FUNCTION_SIZE,
        "key_byte": 0x5A,
        "saved_prologue": original_function[:4],
        "image_base": image_base,
        "image_size": image_size,
        "virtual_protect_iat": virtual_protect_iat,
        "flush_instruction_cache_iat": flush_iat,
    }
    preferred_stub = SelfModifyingCodePass._build_xor_decrypt_stub_pe_arm64(
        _CAVE_RVA, _TARGET_RVA, address_base=0, **stub_args
    )
    rebased_stub = SelfModifyingCodePass._build_xor_decrypt_stub_pe_arm64(
        analysis_base + _CAVE_RVA,
        analysis_base + _TARGET_RVA,
        address_base=analysis_base,
        **stub_args,
    )
    expect(
        preferred_stub is not None and rebased_stub == preferred_stub,
        "rebasing changed the position-independent stub",
    )


@pytest.mark.integration
def test_pe_arm64_self_modifying_code_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    mutated = tmp_path / _FIXTURE.name
    shutil.copy2(_FIXTURE, mutated)
    original_image = mutated.read_bytes()

    with Binary(mutated, writable=True) as binary:
        _prepare_pe_arm64_fixture(binary)
        mutation_pass = SelfModifyingCodePass({"probability": 0.0, "seed": 13, "max_functions": 1})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(
        result["functions_encrypted"] == 0 and not records and mutated.read_bytes() == original_image,
        "zero probability must not write bytes or create self-modifying-code records",
    )


@pytest.mark.integration
def test_pe_arm64_self_modifying_code_rejects_unverified_analysis_base_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mutated = tmp_path / _FIXTURE.name
    shutil.copy2(_FIXTURE, mutated)
    original_image = mutated.read_bytes()

    with Binary(mutated, writable=True) as binary:
        _prepare_pe_arm64_fixture(binary)
        command_json = binary.r2.cmdj

        def inconsistent_base(command: str) -> object:
            result = command_json(command)
            if command != "ij" or not isinstance(result, dict):
                return result
            altered = dict(result)
            altered_bin = dict(altered.get("bin") or {})
            altered_bin["baddr"] = int(altered_bin.get("baddr", 0)) + 0x100000
            altered["bin"] = altered_bin
            return altered

        monkeypatch.setattr(binary.r2, "cmdj", inconsistent_base)
        mutation_pass = SelfModifyingCodePass({"probability": 1.0, "seed": 13, "max_functions": 1})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(
        result["functions_encrypted"] == 0 and not records and mutated.read_bytes() == original_image,
        "unverified PE/radare2 address bias must be rejected without modifying the image",
    )


@pytest.mark.integration
@pytest.mark.parametrize("write_stage", ["decryptor cave", "encrypted body", "entry branch"])
def test_pe_arm64_self_modifying_code_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, write_stage: str
) -> None:
    mutated = tmp_path / _FIXTURE.name
    shutil.copy2(_FIXTURE, mutated)
    original_image = mutated.read_bytes()
    injected_addresses: list[int] = []

    with Binary(mutated, writable=True) as binary:
        analysis_base, _sections, _imports = _prepare_pe_arm64_fixture(binary)
        function_address = analysis_base + _TARGET_RVA
        stage_addresses = {
            "decryptor cave": analysis_base + _CAVE_RVA,
            "encrypted body": function_address + 4,
            "entry branch": function_address,
        }
        failure_address = stage_addresses[write_stage]
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if address == failure_address and not injected_addresses:
                injected_addresses.append(address)
                expect(len(data) > 1, f"expected multi-byte {write_stage} write")
                partial_size = max(1, len(data) // 2)
                expect(write_bytes(address, data[:partial_size]), f"could not inject partial {write_stage} write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = SelfModifyingCodePass({"probability": 1.0, "seed": 13, "max_functions": 1})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(injected_addresses, f"PE ARM64 SMC did not attempt the injected {write_stage} write")
    expect(
        result["functions_encrypted"] == 0 and not records and mutated.read_bytes() == original_image,
        f"partial {write_stage} write must restore the complete PE image and discard mutation records",
    )


@pytest.mark.integration
def test_pe_arm64_self_modifying_code_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    mutated = tmp_path / _FIXTURE.name
    shutil.copy2(_FIXTURE, mutated)
    original_image = mutated.read_bytes()
    validation_records: list[dict[str, Any]] = []

    def reject_mutation(_binary: Binary, record: dict[str, Any]) -> SimpleNamespace:
        validation_records.append(record)
        return SimpleNamespace(passed=False)

    with Binary(mutated, writable=True) as binary:
        _prepare_pe_arm64_fixture(binary)
        mutation_pass = SelfModifyingCodePass({"probability": 1.0, "seed": 13, "max_functions": 1})
        mutation_pass.bind_runtime(validation_manager=SimpleNamespace(validate_mutation=reject_mutation))
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(
        result["functions_encrypted"] == 0
        and len(validation_records) == 1
        and not records
        and mutated.read_bytes() == original_image,
        "validation rejection must restore the complete PE image and discard the provisional record",
    )


@pytest.mark.integration
def test_pe_arm64_self_modifying_code_validation_exception_restores_full_image(tmp_path: Path) -> None:
    mutated = tmp_path / _FIXTURE.name
    shutil.copy2(_FIXTURE, mutated)
    original_image = mutated.read_bytes()
    validation_records: list[dict[str, Any]] = []
    validation_error = RuntimeError("injected PE ARM64 validation failure")

    def fail_validation(_binary: Binary, record: dict[str, Any]) -> None:
        validation_records.append(record)
        raise validation_error

    with Binary(mutated, writable=True) as binary:
        _prepare_pe_arm64_fixture(binary)
        mutation_pass = SelfModifyingCodePass({"probability": 1.0, "seed": 13, "max_functions": 1})
        mutation_pass.bind_runtime(validation_manager=SimpleNamespace(validate_mutation=fail_validation))
        with pytest.raises(RuntimeError) as raised:
            mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(
        raised.value is validation_error
        and len(validation_records) == 1
        and not records
        and mutated.read_bytes() == original_image,
        "validation exception must propagate unchanged after restoring the complete PE image",
    )
