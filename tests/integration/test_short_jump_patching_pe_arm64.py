"""Bounded PE ARM64 conditional-branch widening verified with Unicorn."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "short_jump_patching_pe_arm64.exe"
_FIXTURE_SHA256 = "1d094b0f69fe4e52be56201d2da5f33aabd592644558aed40ec4358800660171"
_ARM64_BITS = 64
_PATCH_BYTES = 8
_BRANCH_COUNT = 4
_PAGE_SIZE = 0x1000
_MAX_NORMAL_PROCESS_EXIT = 0xC0000000
_PE32_PLUS_MAGIC = 0x20B
_MAX_RVA = 0xFFFFFFFF


def _require_native_windows_arm64() -> None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        pytest.skip("requires the dedicated native Windows ARM64 runner")
    expect(platform.system() == "Windows" and os.environ.get("R2MORPH_RUNNER_ARCH") == "ARM64")


def _run_native(path: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run([str(path)], capture_output=True, timeout=10, check=False)  # noqa: S603


def _set_entrypoint_va(image: bytearray, virtual_address: int) -> None:
    pe_header_offset = struct.unpack_from("<I", image, 0x3C)[0]
    optional_header_offset = pe_header_offset + 24
    expect(
        struct.unpack_from("<H", image, optional_header_offset)[0] == _PE32_PLUS_MAGIC,
        "native ARM64 fixture must use the PE32+ optional header",
    )
    image_base = struct.unpack_from("<Q", image, optional_header_offset + 24)[0]
    entrypoint_rva = virtual_address - image_base if virtual_address >= image_base else virtual_address
    expect(0 < entrypoint_rva <= _MAX_RVA, "native ARM64 wrapper VA is outside the PE image")
    struct.pack_into("<I", image, optional_header_offset + 16, entrypoint_rva)


def _install_native_input_wrapper(target: Path, input_value: int) -> None:
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        entry = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        wrapper = next(function for function in binary.get_functions() if "no_slack" in function.get("name", ""))
        entry_address = int(entry["addr"])
        wrapper_address = int(wrapper["addr"])
        initialize = binary.assemble(f"mov x0, #{input_value}", wrapper_address)
        branch = binary.assemble(f"b 0x{entry_address:x}", wrapper_address + _PATCH_BYTES // 2)
        expect(
            initialize is not None
            and len(initialize) == _PATCH_BYTES // 2
            and branch is not None
            and len(branch) == _PATCH_BYTES // 2,
            "could not assemble deterministic native ARM64 entry wrapper",
        )
        expect(binary.write_bytes(wrapper_address, initialize + branch), "could not install native ARM64 entry wrapper")
        binary.save()

    image = bytearray(target.read_bytes())
    _set_entrypoint_va(image, wrapper_address)
    target.write_bytes(image)
    handler = PEHandler(target)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "native ARM64 wrapper damaged PE integrity")


@pytest.mark.integration
def test_pe_arm64_native_wrapper_encodes_entrypoint_as_rva() -> None:
    image = bytearray(_FIXTURE.read_bytes())
    pe_header_offset = struct.unpack_from("<I", image, 0x3C)[0]
    image_base = struct.unpack_from("<Q", image, pe_header_offset + 24 + 24)[0]
    wrapper_rva = 0x1234

    _set_entrypoint_va(image, image_base + wrapper_rva)

    actual_entrypoint_rva = struct.unpack_from("<I", image, pe_header_offset + 24 + 16)[0]
    expect(actual_entrypoint_rva == wrapper_rva, f"incorrect PE ARM64 entrypoint RVA: {actual_entrypoint_rva:#x}")

    image = bytearray(_FIXTURE.read_bytes())
    _set_entrypoint_va(image, wrapper_rva)
    actual_entrypoint_rva = struct.unpack_from("<I", image, pe_header_offset + 24 + 16)[0]
    expect(actual_entrypoint_rva == wrapper_rva, "an already-relative r2 address was changed")


def _run(code: bytes, address: int, value: int) -> tuple[int, ...]:
    page = address & ~(_PAGE_SIZE - 1)
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(address, code)
    stop = page + 3 * _PAGE_SIZE
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x101 + index)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, stop)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, 0x90000000)
    emulator.emu_start(address, stop, count=128)
    expect(emulator.reg_read(arm64_const.UC_ARM64_REG_PC) == stop)
    return tuple(
        [emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31)]
        + [emulator.reg_read(arm64_const.UC_ARM64_REG_SP), emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV)]
    )


@pytest.mark.integration
def test_pe_arm64_short_jump_patching_preserves_conditional_branch_semantics(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_file = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        entry = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        no_slack = next(function for function in binary.get_functions() if "no_slack" in function.get("name", ""))
        address = int(entry.get("addr", entry.get("offset", 0)))
        no_slack_address = int(no_slack.get("addr", no_slack.get("offset", 0)))
        original_code = binary.read_bytes(address, int(entry["size"]))
        branch_instructions = [
            instruction
            for instruction in binary.get_function_disasm(address)
            if instruction.get("opcode", "").split(maxsplit=1)[0] in {"cbz", "cbnz", "tbz", "tbnz"}
        ]
        no_slack_before = binary.read_bytes(no_slack_address, 8)
        before = [_run(original_code, address, value) for value in (0, 1, 8, 24)]

        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)
        mutated_code = binary.read_bytes(address, int(entry["size"]))
        no_slack_after = binary.read_bytes(no_slack_address, 8)
        after = [_run(mutated_code, address, value) for value in (0, 1, 8, 24)]
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        support = mutation_pass.get_support()
        records = mutation_pass.get_records()

    mutated_file = target.read_bytes()
    text_start = int(text["paddr"])
    text_end = text_start + int(text["size"])
    changed_offsets = {
        index for index, (old, new) in enumerate(zip(original_file, mutated_file, strict=True)) if old != new
    }
    patched_addresses = {int(record.start_address) for record in records}
    expected_file_spans = {text_start + branch_address - int(text["vaddr"]) for branch_address in patched_addresses}
    checks = {
        "fixture digest": hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256,
        "PE32+ ARM64 target": architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS,
        "declared PE ARM64 support": support.supports("PE", "arm64"),
        "fixture conditional branches require no relocations": len(branch_instructions) == _BRANCH_COUNT
        and all(instruction.get("reloc") is False for instruction in branch_instructions),
        "four bounded branch mutations": result["total_patched"] == _BRANCH_COUNT
        and len(records) == _BRANCH_COUNT
        and {record.original_disasm.split()[0] for record in records} == {"cbz", "cbnz", "tbz", "tbnz"},
        "replacement uses an inverted condition and wide B": all(
            len(bytes.fromhex(record.mutated_bytes)) == _PATCH_BYTES
            and int.from_bytes(bytes.fromhex(record.mutated_bytes)[:4], "little") & (1 << 24)
            != int.from_bytes(bytes.fromhex(record.original_bytes), "little") & (1 << 24)
            for record in records
        ),
        "all tested machine state is preserved": before == after and [state[0] for state in after] == [7, 13, 17, 19],
        "branch without adjacent NOP slack is rejected unchanged": no_slack_before == no_slack_after,
        "writes stay inside the four branch-plus-NOP spans": bool(changed_offsets)
        and all(
            any(start <= offset < start + _PATCH_BYTES for start in expected_file_spans) for offset in changed_offsets
        )
        and all(text_start <= offset < text_end for offset in changed_offsets),
        "PE layout preserved": len(original_file) == len(mutated_file)
        and original_file[:text_start] == mutated_file[:text_start],
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_pe_arm64_short_jump_patching_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    mutation_pass = ShortJumpPatchingPass({"probability": 0.0, "seed": 1337})

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)

    expect(result["total_patched"] == 0, f"probability=0 patched the PE ARM64 image: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained PE ARM64 mutation records")
    expect(target.read_bytes() == original_image, "probability=0 changed the full PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_short_jump_patching_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    handler = PEHandler(target)
    expect(handler.fix_checksum(), "could not normalize PE ARM64 fixture checksum")
    original_image = target.read_bytes()
    failed_addresses: set[int] = set()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        entry = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        patch_addresses = {
            int(instruction["addr"])
            for instruction in binary.get_function_disasm(int(entry["addr"]))
            if instruction.get("opcode", "").split(maxsplit=1)[0] in {"cbz", "cbnz", "tbz", "tbnz"}
        }
        expect(len(patch_addresses) == _BRANCH_COUNT, "fixture did not expose all four conditional branches")
        original_spans = {address: binary.read_bytes(address, _PATCH_BYTES) for address in patch_addresses}
        monkeypatch.setattr(binary, "get_functions", lambda: [entry])
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if address in original_spans and data != original_spans[address]:
                failed_addresses.add(address)
                expect(original_write(address, data[:1]), "could not inject the partial PE ARM64 write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)

    expect(failed_addresses == patch_addresses, "not all PE ARM64 short-jump writes were fault-injected")
    expect(result["total_patched"] == 0, f"partial PE ARM64 write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial PE ARM64 write retained mutation records")
    expect(target.read_bytes() == original_image, "partial PE ARM64 write did not restore the full image")
    expect(PEHandler(target).validate_integrity()[0], "partial-write rollback damaged PE ARM64 integrity")


@pytest.mark.integration
def test_pe_arm64_short_jump_patching_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    handler = PEHandler(target)
    expect(handler.fix_checksum(), "could not normalize PE ARM64 fixture checksum")
    original_image = target.read_bytes()
    validations: list[dict[str, object]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        entry = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        binary.get_functions = lambda: [entry]
        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 1337})
        mutation_pass._validation_manager = SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: (validations.append(record) or SimpleNamespace(passed=False)),
        )
        result = mutation_pass.apply(binary)

    expect(validations, "validator did not inspect a PE ARM64 short-jump mutation")
    expect(result["total_patched"] == 0, f"validator-rejected PE ARM64 mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained PE ARM64 mutation records")
    expect(target.read_bytes() == original_image, "validator rejection did not restore the full PE ARM64 image")
    expect(PEHandler(target).validate_integrity()[0], "validator rollback damaged PE ARM64 integrity")


@pytest.mark.integration
@pytest.mark.parametrize(
    ("input_value", "expected_result"),
    ((0, 7), (1, 13), (8, 17), (24, 19)),
    ids=("zero", "one", "bit3", "bits3and4"),
)
def test_pe_arm64_short_jump_patching_preserves_native_result(
    tmp_path: Path, input_value: int, expected_result: int
) -> None:
    _require_native_windows_arm64()
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / f"{input_value}_{_FIXTURE.name}"
    shutil.copyfile(_FIXTURE, target)
    _install_native_input_wrapper(target, input_value)
    handler = PEHandler(target)
    original = _run_native(target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    expect(len(records) == _BRANCH_COUNT and result["total_patched"] == _BRANCH_COUNT, result)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE ARM64 fixture is invalid")
    mutated = _run_native(target)
    expect(
        original.returncode == mutated.returncode == expected_result
        and 0 <= original.returncode < _MAX_NORMAL_PROCESS_EXIT
        and original.stdout == mutated.stdout
        and original.stderr == mutated.stderr,
        {
            "input_value": input_value,
            "original": (original.returncode, original.stdout, original.stderr),
            "mutated": (mutated.returncode, mutated.stdout, mutated.stderr),
        },
    )
