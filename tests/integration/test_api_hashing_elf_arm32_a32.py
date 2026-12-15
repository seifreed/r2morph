"""Bounded ELF32 ARM/A32 API hashing proof; PLT calls are emulator-hooked, not dynamically resolved."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R7,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.api_hashing import APIHashingPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "api_hashing_elf_arm32_a32.s"
_EXPORTS = Path(__file__).resolve().parents[1] / "fixtures" / "api_hashing_elf_arm32_exports.s"
_IMAGE_BASE = 0
_STACK_BASE = 0x700000
_PAGE = 0x1000
_ELF_ARM_MACHINE = 40
_ELF32_PH_SIZE = 32
_A32_WORD_SIZE = 4
_HEX_ENCODED_WORD_SIZE = 8
_JUMP_SLOT = 22
_IMPORT_COUNT = 2
_LINUX_EXIT_SYSCALL = 1
_SVC_INTERRUPT = 2
_EXPECTED_EXIT = 42
_PUTS_ARGUMENTS = (7, 0, 0, 0)
_WRITE_ARGUMENTS = (11, 22, 33, 44)
_API_HASHES = {name: APIHashingPass({"api_list": [name]})._hash_api(name) for name in ("puts", "write")}


def _build_fixture(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang is required for the ELF ARM32 API hashing fixture")
    binary = tmp_path / "api_hashing_elf_arm32.so"
    library = tmp_path / "libapi_fixture.so"
    run_command(
        [
            clang,
            "--target=arm-linux-gnueabihf",
            "-fuse-ld=lld",
            "-nostdlib",
            "-shared",
            "-Wl,-soname,libapi_fixture.so",
            "-x",
            "assembler",
            "-o",
            library,
            _EXPORTS,
        ],
        check=True,
        text=True,
        timeout=30,
    )
    run_command(
        [
            clang,
            "--target=arm-linux-gnueabihf",
            "-fuse-ld=lld",
            "-nostdlib",
            "-no-pie",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            binary,
            _SOURCE,
            "-L",
            tmp_path,
            "-lapi_fixture",
        ],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _build_pie_fixture(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang is required for the ELF ARM32 PIE rejection fixture")
    binary = tmp_path / "api_hashing_elf_arm32_pie.so"
    run_command(
        [
            clang,
            "--target=arm-linux-gnueabihf",
            "-fuse-ld=lld",
            "-nostdlib",
            "-shared",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            binary,
            _SOURCE,
        ],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _emulate(path: Path) -> tuple[int, tuple[tuple[str, tuple[int, ...], int], ...]]:
    raw = path.read_bytes()
    if raw[:6] != b"\x7fELF\x01\x01" or struct.unpack_from("<H", raw, 18)[0] != _ELF_ARM_MACHINE:
        raise AssertionError("fixture must be little-endian ELF32 ARM")
    phoff = struct.unpack_from("<I", raw, 28)[0]
    phentsize, phnum = struct.unpack_from("<HH", raw, 42)
    if phentsize != _ELF32_PH_SIZE or phoff + phentsize * phnum > len(raw):
        raise AssertionError("fixture has invalid ELF32 program headers")
    emulator = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN)
    mapped: set[int] = set()
    load_addresses: list[int] = []
    for index in range(phnum):
        p_type, p_offset, vaddr, _, filesz, memsz, _flags, _align = struct.unpack_from(
            "<IIIIIIII", raw, phoff + index * phentsize
        )
        if p_type != 1:
            continue
        load_addresses.append(vaddr)
        if p_offset + filesz > len(raw) or filesz > memsz:
            raise AssertionError("fixture contains an invalid PT_LOAD bound")
        start = (vaddr + _IMAGE_BASE) & ~(_PAGE - 1)
        end = (vaddr + _IMAGE_BASE + max(memsz, 1) + _PAGE - 1) & ~(_PAGE - 1)
        for page in range(start, end, _PAGE):
            if page not in mapped:
                emulator.mem_map(page, _PAGE)
                mapped.add(page)
        emulator.mem_write(vaddr + _IMAGE_BASE, raw[p_offset : p_offset + filesz])
    emulator.mem_map(_STACK_BASE, _PAGE)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + _PAGE - 16)
    entry = struct.unpack_from("<I", raw, 24)[0] + _IMAGE_BASE

    with Binary(path) as binary:
        address_bias = APIHashingPass._elf_arm32_address_bias(binary)
        if address_bias is None:
            raise AssertionError("could not resolve radare2 ARM32 address domain")
        imports = {item["name"]: _IMAGE_BASE + address_bias + item["plt"] for item in binary.r2.cmdj("iij") or []}
    calls: list[tuple[str, tuple[int, ...], int]] = []
    exit_codes: list[int] = []

    def handle_code(machine: Any, address: int, _size: int, _data: Any) -> None:
        for name, plt in imports.items():
            if address == plt:
                args = tuple(
                    int(machine.reg_read(reg)) for reg in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
                )
                marker = int(machine.reg_read(UC_ARM_REG_R12))
                calls.append((name, args, marker))
                machine.reg_write(UC_ARM_REG_R0, 9 if name == "puts" else 10)
                machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))
                return

    def handle_interrupt(machine: Any, interrupt: int, _data: Any) -> None:
        if interrupt == _SVC_INTERRUPT and machine.reg_read(UC_ARM_REG_R7) == _LINUX_EXIT_SYSCALL:
            exit_codes.append(int(machine.reg_read(UC_ARM_REG_R0)))
            machine.emu_stop()

    emulator.hook_add(unicorn.UC_HOOK_CODE, handle_code)
    emulator.hook_add(unicorn.UC_HOOK_INTR, handle_interrupt)
    emulator.emu_start(entry, 0, count=10_000)
    if not exit_codes:
        raise AssertionError(
            "ELF ARM32 fixture did not exit after its PLT calls: "
            f"calls={calls!r}, pc=0x{emulator.reg_read(UC_ARM_REG_PC):x}"
        )
    return exit_codes[0], tuple(calls)


@pytest.mark.integration
def test_elf_arm32_a32_hash_dispatch_preserves_import_calls_and_arguments(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    original_image = path.read_bytes()
    before = _emulate(path)
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = APIHashingPass({"api_list": ["puts", "write"]})
        imports = mutation._find_imports(binary)
        relocations = [item for item in binary.r2.cmdj("irj") or [] if item.get("name") in {"puts", "write"}]
        result = mutation.apply(binary)
        records = [record.to_dict() for record in mutation.get_records()]
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        binary.save()
    mutated_image = path.read_bytes()
    after = _emulate(path)
    expect(len(imports) == _IMPORT_COUNT, f"unexpected filtered imports: {imports!r}")
    expect(
        len(relocations) == _IMPORT_COUNT and all(item.get("ntype") == _JUMP_SLOT for item in relocations),
        f"invalid ARM JUMP_SLOT metadata: {relocations!r}",
    )
    expect(
        result["imports_hashed"] == _IMPORT_COUNT and result["architecture"] == "elf-arm32-a32-dispatch",
        f"mutation not applied: {result!r}",
    )
    expect(before[0] == after[0] == _EXPECTED_EXIT, f"program return changed: {before!r} -> {after!r}")
    expect(
        [(name, args) for name, args, _marker in before[1]]
        == [(name, args) for name, args, _marker in after[1]]
        == [("puts", _PUTS_ARGUMENTS), ("write", _WRITE_ARGUMENTS)],
        f"call behavior changed: {before!r} -> {after!r}",
    )
    expect(
        [item[2] for item in after[1]] == [_API_HASHES["puts"], _API_HASHES["write"]],
        f"hashes not visible at the hooked PLT entries: {after!r}",
    )
    expect(
        after[1][0][1][0] == _PUTS_ARGUMENTS[0] and after[1][1][1] == _WRITE_ARGUMENTS,
        f"A32 call arguments changed: {after!r}",
    )
    expect(len(records) == 1, f"expected one verified dispatcher mutation record: {records!r}")
    record = records[0]
    patched_sites = record.get("metadata", {}).get("patched_call_sites", [])
    expect(
        [item.get("import") for item in patched_sites] == ["puts", "write"]
        and all(
            len(item.get("original_bytes", "")) == _HEX_ENCODED_WORD_SIZE
            and len(item.get("patched_bytes", "")) == _HEX_ENCODED_WORD_SIZE
            and item.get("original_bytes") != item.get("patched_bytes")
            for item in patched_sites
        ),
        f"record lacks the call-site write details: {record!r}",
    )
    allowed_file_offsets = set(
        range(
            int(text["paddr"]) + int(record["start_address"]) - int(text["vaddr"]),
            int(text["paddr"]) + int(record["start_address"]) - int(text["vaddr"]) + len(record["mutated_bytes"]) // 2,
        )
    )
    for site in patched_sites:
        site_address = int(site["address"], 16)
        site_offset = int(text["paddr"]) + site_address - int(text["vaddr"])
        allowed_file_offsets.update(range(site_offset, site_offset + 4))
    changed_offsets = {
        offset
        for offset, (original_byte, mutated_byte) in enumerate(zip(original_image, mutated_image, strict=True))
        if original_byte != mutated_byte
    }
    expect(
        bool(changed_offsets) and changed_offsets <= allowed_file_offsets,
        "mutation changed bytes outside its recorded cave/call sites",
    )


@pytest.mark.integration
def test_elf_arm32_a32_empty_api_selection_is_a_full_image_noop(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    original_image = path.read_bytes()
    before = _emulate(path)

    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = APIHashingPass({"api_list": []})
        result = mutation.apply(binary)
        binary.save()

    expect(path.read_bytes() == original_image, "empty API selection changed the ELF image")
    expect(result["imports_hashed"] == 0, f"empty API selection unexpectedly hashed imports: {result!r}")
    expect(mutation.get_records() == [], "empty API selection produced mutation records")
    expect(_emulate(path) == before, "empty API selection changed emulated A32 behavior")


@pytest.mark.integration
@pytest.mark.parametrize("validator_behavior", ["reject", "raise"])
def test_elf_arm32_a32_validation_failure_restores_dispatch_transaction(
    tmp_path: Path, validator_behavior: str
) -> None:
    path = _build_fixture(tmp_path)
    original_image = path.read_bytes()
    before = _emulate(path)
    validated_records: list[dict[str, Any]] = []

    def validate(_binary: Any, record: dict[str, Any]) -> Any:
        validated_records.append(record)
        if validator_behavior == "raise":
            raise RuntimeError("synthetic API dispatch validator failure")
        return SimpleNamespace(passed=False)

    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = APIHashingPass({"api_list": ["puts", "write"]})
        mutation.bind_runtime(validation_manager=SimpleNamespace(validate_mutation=validate))
        if validator_behavior == "raise":
            with pytest.raises(RuntimeError, match="synthetic API dispatch validator failure"):
                mutation.apply(binary)
        else:
            result = mutation.apply(binary)
            expect(result["imports_hashed"] == 0, f"rejected dispatch was reported as applied: {result!r}")
        expect(mutation.get_records() == [], "failed API dispatch left mutation records")

    expect(len(validated_records) == 1, f"expected one whole-dispatch validation: {validated_records!r}")
    expect(path.read_bytes() == original_image, "validation failure changed the complete ELF image")
    expect(_emulate(path) == before, "validation failure changed emulated A32 behavior")


@pytest.mark.integration
def test_elf_arm32_rejects_non_jump_slot_imports_without_writes(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    with Binary(path) as binary:
        relplt = next(section for section in binary.r2.cmdj("iSj") or [] if section.get("name") == ".rel.plt")
    original = path.read_bytes()
    offset = int(relplt["paddr"])
    info = struct.unpack_from("<I", original, offset + 4)[0]
    path.write_bytes(
        original[: offset + 4] + struct.pack("<I", (info & ~0xFF) | (_JUMP_SLOT - 1)) + original[offset + 8 :]
    )
    before = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = APIHashingPass({"api_list": ["puts", "write"]}).apply(binary)
        binary.save()
    expect(result["imports_hashed"] == 0, f"unsupported relocation was mutated: {result!r}")
    expect(path.read_bytes() == before, "unsupported relocation changed the input ELF")


@pytest.mark.integration
def test_elf_arm32_rejects_plt_entry_that_targets_a_different_got_slot(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    with Binary(path) as binary:
        sections = binary.r2.cmdj("iSj") or []
        plt_section = next(section for section in sections if section.get("name") == ".plt")
        puts_import = next(item for item in binary.r2.cmdj("iij") or [] if item.get("name") == "puts")
        plt_offset = int(plt_section["paddr"]) + int(puts_import["plt"]) - int(plt_section["vaddr"])
    original = path.read_bytes()
    third_instruction_offset = plt_offset + 2 * _A32_WORD_SIZE
    instruction = struct.unpack_from("<I", original, third_instruction_offset)[0]
    displacement = instruction & 0xFFF
    expect(displacement >= _A32_WORD_SIZE, "fixture PLT displacement cannot be perturbed safely")
    corrupted = (instruction & ~0xFFF) | (displacement - _A32_WORD_SIZE)
    path.write_bytes(
        original[:third_instruction_offset]
        + struct.pack("<I", corrupted)
        + original[third_instruction_offset + _A32_WORD_SIZE :]
    )
    before = path.read_bytes()

    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = APIHashingPass({"api_list": ["puts", "write"]})
        imports = mutation._find_imports(binary)
        result = mutation.apply(binary)
        binary.save()

    expect("puts" not in {item["name"] for item in imports}, f"bad puts PLT slot was accepted: {imports!r}")
    expect(result["imports_hashed"] == 0, f"malformed PLT unexpectedly satisfied the dispatcher: {result!r}")
    expect(path.read_bytes() == before, "PLT/GOT mismatch changed the input ELF")


@pytest.mark.integration
def test_elf_arm32_rejects_position_independent_images_without_writes(tmp_path: Path) -> None:
    path = _build_pie_fixture(tmp_path)
    before = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = APIHashingPass({"api_list": ["puts", "write"]})
        expect(not mutation._is_elf_arm32(binary), "PIE fixture unexpectedly accepted as fixed-base ET_EXEC")
        expect(mutation._find_imports(binary) == [], "unsupported PIE imports reached generic mutation logic")
        result = mutation.apply(binary)
        binary.save()
    expect(result.get("reason") == "unsupported ELF32 ARM file type or load bias", f"PIE not rejected: {result!r}")
    expect(path.read_bytes() == before, "unsupported ELF PIE mutation changed the input")


@pytest.mark.integration
def test_elf_arm32_resolves_radare2_address_bias_from_text_mapping(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    with Binary(path) as binary:
        binary.analyze("aaa")
        address_bias = APIHashingPass._elf_arm32_address_bias(binary)
        sections = binary.get_sections()
        text = next(section for section in sections if section.get("name") == ".text")
    expect(address_bias is not None, "could not resolve the ELF ARM32 radare2 address domain")
    preferred_text = int(text["vaddr"]) + int(address_bias)
    segments = APIHashingPass._elf_arm32_load_segments(binary)
    expect(
        any(
            start <= preferred_text and preferred_text + int(text["size"]) <= end and flags & 1
            for start, end, flags in segments
        ),
        f"text address plus radare2 bias did not resolve to an executable PT_LOAD: {text!r}, bias={address_bias!r}",
    )


@pytest.mark.integration
def test_elf_arm32_import_bounds_accepts_relative_and_preferred_radare2_addresses(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    with Binary(path) as binary:
        binary.analyze("aaa")
        imports = {item["name"]: item for item in binary.r2.cmdj("iij") or []}
        relocations = {item["name"]: item for item in binary.r2.cmdj("irj") or []}
        sections = binary.get_sections()
        address_bias = APIHashingPass._elf_arm32_address_bias(binary)
        expect(address_bias is not None, "could not resolve the ELF ARM32 radare2 address domain")
        if address_bias is None:
            return
        name = "puts"
        expect(
            APIHashingPass._elf_arm32_import_in_bounds(binary, int(imports[name]["plt"]), relocations[name]),
            "relative radare2 import addresses were rejected",
        )
        preferred_sections = [
            (
                {**section, "vaddr": int(section.get("vaddr", 0)) + int(address_bias)}
                if int(section.get("vaddr", 0))
                else section
            )
            for section in sections
        ]
        preferred_binary = SimpleNamespace(
            path=path,
            get_sections=lambda: preferred_sections,
            read_bytes=lambda address, size: binary.read_bytes(address - int(address_bias), size),
        )
        preferred_relocation = {**relocations[name], "vaddr": int(relocations[name]["vaddr"]) + int(address_bias)}
        expect(
            APIHashingPass._elf_arm32_address_bias(preferred_binary) == 0
            and APIHashingPass._elf_arm32_import_in_bounds(
                preferred_binary,
                int(imports[name]["plt"]) + int(address_bias),
                preferred_relocation,
            ),
            "preferred-VA radare2 import addresses were rejected",
        )


@pytest.mark.integration
@pytest.mark.parametrize("failure_target", ["cave", "callsite"])
@pytest.mark.parametrize("rollback_fails", [False, True])
def test_elf_arm32_partial_write_rolls_back_or_aborts_save(
    tmp_path: Path, failure_target: str, rollback_fails: bool
) -> None:
    path = _build_fixture(tmp_path)
    before = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = APIHashingPass({"api_list": ["puts", "write"]})
        imports = mutation._find_imports(binary)
        puts_xrefs, _ = mutation._find_import_xrefs(binary, next(item for item in imports if item["name"] == "puts"))
        puts_site = puts_xrefs[0]["from"]
        blob_size = len(imports) * 40 + 8
        cave = mutation._find_elf_arm32_caves(binary, blob_size)[0].address
        target_address = cave if failure_target == "cave" else puts_site
        target_size = blob_size if failure_target == "cave" else 4
        target_original = binary.read_bytes(target_address, target_size)
        original_write_bytes = binary.write_bytes
        partial_failure_injected = False

        def injected_write_failure(address: int, data: bytes) -> bool:
            nonlocal partial_failure_injected
            if address == target_address and data != target_original and not partial_failure_injected:
                partial_failure_injected = True
                original_write_bytes(address, data[: max(1, len(data) // 2)])
                return False
            if rollback_fails and partial_failure_injected and address == target_address:
                return False
            return original_write_bytes(address, data)

        binary.write_bytes = injected_write_failure  # type: ignore[method-assign]
        if rollback_fails:
            with pytest.raises(RuntimeError, match="rollback failed"):
                mutation.apply(binary)
        else:
            result = mutation.apply(binary)
            expect(result["imports_hashed"] == 0, f"failed {failure_target} patch was reported as success: {result!r}")
            binary.save()
        expect(partial_failure_injected, f"{failure_target} write did not hit the partial-write injector")
    if rollback_fails:
        expect(
            path.read_bytes() != before,
            "injected unrecoverable partial write did not leave evidence for the abort path",
        )
    else:
        expect(path.read_bytes() == before, "verified ELF ARM32 rollback changed the saved input")
