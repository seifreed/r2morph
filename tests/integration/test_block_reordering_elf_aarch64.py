from __future__ import annotations

import hashlib
import platform
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.block_reordering import BlockReorderingPass, _elf_arm64_text_range_if_safe
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures"
_FIXTURE = _FIXTURE_DIR / "block_reordering_elf_aarch64"
_FIXTURE_SHA256 = "618507191f2833a0dea0d3f7ac105e51be23bc328a2b18acb54d26c564b4eb56"
_CODE = 0x1000
_STOP = 0x4000
_PAGE = 0x1000
_SIZE = 32
_PT_GNU_STACK = 0x6474E551
_PT_GNU_EH_FRAME = 0x6474E550


def _require_native_linux_arm64() -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"aarch64", "arm64"}:
        pytest.skip("native ELF AArch64 execution requires a Linux ARM64 runner")


def _build_native_block_reordering_elf(tmp_path: Path) -> Path:
    compiler = shutil.which("clang") or shutil.which("cc")
    if compiler is None:
        raise RuntimeError("Clang or a native AArch64 compiler is required for the ELF block-reordering fixture")
    source = tmp_path / "block_reordering_native_aarch64.S"
    source.write_text(
        ".text\n"
        ".globl _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    mov w0, #0\n"
        "    bl reorder_leaf\n"
        "    cmp w0, #34\n"
        "    b.ne fail\n"
        "    mov w0, #1\n"
        "    bl reorder_leaf\n"
        "    cmp w0, #18\n"
        "    b.ne fail\n"
        "    mov w0, #0xffff\n"
        "    movk w0, #0x7fff, lsl #16\n"
        "    bl reorder_leaf\n"
        "    mov w1, #0x10\n"
        "    movk w1, #0x8000, lsl #16\n"
        "    cmp w0, w1\n"
        "    b.ne fail\n"
        "    movn w0, #0\n"
        "    bl reorder_leaf\n"
        "    cmp w0, #16\n"
        "    b.ne fail\n"
        "    mov w0, #42\n"
        "    b exit\n"
        "fail:\n"
        "    mov w0, #99\n"
        "exit:\n"
        "    mov x8, #93\n"
        "    svc #0\n"
        ".size _start, .-_start\n"
        ".globl reorder_leaf\n"
        ".type reorder_leaf,%function\n"
        ".p2align 2\n"
        "reorder_leaf:\n"
        "    cmp w0, #0\n"
        "    b.eq Lzero\n"
        "    mov w1, #0x11\n"
        "    b Ljoin\n"
        "Lzero:\n"
        "    mov w1, #0x22\n"
        "    b Ljoin\n"
        "Ljoin:\n"
        "    add w0, w0, w1\n"
        "    ret\n"
        ".size reorder_leaf, .-reorder_leaf\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "block_reordering_native_aarch64"
    target_flags = ["-fuse-ld=lld"]
    if platform.system() == "Darwin":
        target_flags.insert(0, "--target=aarch64-linux-gnu")
    run_command(
        [
            compiler,
            *target_flags,
            "-nostdlib",
            "-static",
            "-Wl,--build-id=none",
            "-Wl,--no-eh-frame-hdr",
            "-Wl,-z,max-page-size=0x1000",
            "-Wl,-Ttext=0x201000",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            binary_path,
            source,
        ],
        check=True,
        text=True,
    )
    return binary_path


def _assert_safe_native_fixture(binary: Binary) -> None:
    text_range = _elf_arm64_text_range_if_safe(binary)
    if text_range is None:
        readelf = shutil.which("readelf") or shutil.which("llvm-readelf")
        diagnostics = "unavailable"
        if readelf is not None:
            result = run_command([readelf, "-lSW", binary.path], text=True)
            diagnostics = result.stdout
        expect(
            text_range is not None,
            f"Native ELF AArch64 fixture failed its fixed-image preflight: {binary.path}\n"
            f"ELF headers and sections:\n{diagnostics}",
        )


def _run_arm64_function(code: bytes, value: int, nzcv: int) -> tuple[object, ...]:
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(_CODE, 3 * _PAGE)
    emulator.mem_write(_CODE, code)
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x1000 + index * 0x101)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, _STOP)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _CODE + 3 * _PAGE - 16)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPCR, 0x01000000)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPSR, 0x00000008)
    for index in range(32):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), (1 << (index % 127)) | index)
    emulator.emu_start(_CODE, _STOP, count=256)
    result = (
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31)),
        emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
        emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
        emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPCR),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPSR),
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_Q{index}")) for index in range(32)),
    )
    emulator.emu_stop()
    return result


@pytest.mark.integration
def test_elf_aarch64_block_reordering_preserves_full_emulated_state(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_file = target.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        functions = binary.get_functions()
        expect(functions and functions[0]["size"] == _SIZE)
        address = int(functions[0]["addr"])
        original = binary.read_bytes(address, _SIZE)
        before_states = [
            _run_arm64_function(original, value, flags)
            for value in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
            for flags in (0, 0xF0000000)
        ]
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        mutated = binary.read_bytes(address, _SIZE)
        after_states = [
            _run_arm64_function(mutated, value, flags)
            for value in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
            for flags in (0, 0xF0000000)
        ]
        expect(mutation_pass.get_support().supports("ELF", "arm64"))
        expect(result["mutations_applied"] == 1 and mutated != original, result)
        expect(before_states == after_states, "ELF AArch64 reordering changed machine state")
        expect([state[0][0] for state in after_states[::2]] == [0x22, 0x12, 0x80000010, 0x10])
    changed = {
        index
        for index, (before, after) in enumerate(zip(original_file, target.read_bytes(), strict=True))
        if before != after
    }
    expect(changed and changed <= set(range(4096, 4096 + _SIZE)), changed)


@pytest.mark.integration
def test_elf_aarch64_block_reordering_preserves_native_execution(tmp_path: Path) -> None:
    _require_native_linux_arm64()

    target = _build_native_block_reordering_elf(tmp_path)
    original_image = target.read_bytes()
    original = run_command([target], text=True, timeout=30)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        _assert_safe_native_fixture(binary)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 10, "seed": 1}).apply(binary)
    mutated_image = target.read_bytes()
    mutated = run_command([target], text=True, timeout=30)

    expect(result["mutations_applied"] > 0, f"ELF AArch64 block reordering made no change: {result!r}")
    expect(mutated_image != original_image, "ELF AArch64 block reordering did not alter the image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF AArch64 block reordering changed native process outcomes",
    )


@pytest.mark.integration
def test_elf_aarch64_block_reordering_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_native_linux_arm64()

    target = _build_native_block_reordering_elf(tmp_path)
    original_image = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        _assert_safe_native_fixture(binary)
        result = BlockReorderingPass({"probability": 0.0, "max_functions": 10, "seed": 1}).apply(binary)

    expect(result["mutations_applied"] == 0, f"probability=0 reordered ELF AArch64 blocks: {result!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed the ELF AArch64 image")


@pytest.mark.integration
def test_elf_aarch64_block_reordering_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_linux_arm64()

    target = _build_native_block_reordering_elf(tmp_path)
    original_image = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        _assert_safe_native_fixture(binary)
        write_bytes = binary.write_bytes
        failed_once = False

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal failed_once
            if not failed_once:
                failed_once = True
                return bool(write_bytes(address, data[: max(1, len(data) // 2)])) and False
            return bool(write_bytes(address, data))

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 10, "seed": 1}).apply(binary)

    expect(failed_once, "ELF AArch64 BlockReordering did not exercise a partial write")
    expect(result["mutations_applied"] == 0, f"partial ELF AArch64 reorder was counted: {result!r}")
    expect(target.read_bytes() == original_image, "partial ELF AArch64 reorder changed the full image")


@pytest.mark.integration
def test_elf_aarch64_block_reordering_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    _require_native_linux_arm64()

    original_path = _build_native_block_reordering_elf(tmp_path)
    original_image = original_path.read_bytes()
    original = run_command([original_path], text=True, timeout=30)
    session = MorphSession(tmp_path / "elf-aarch64-block-reordering-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 10, "seed": 1})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aaa")
        _assert_safe_native_fixture(binary)
        result = mutation_pass.apply(binary)
        binary.save()

    rejected = run_command([working_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 0, f"rejected ELF AArch64 reorder was counted: {result!r}")
    expect(validation_calls, "ELF AArch64 block reordering did not reach mutation validation")
    expect(not mutation_pass.get_records(), "validation rejection retained ELF AArch64 reorder records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full ELF AArch64 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (rejected.returncode, rejected.stdout, rejected.stderr)
        == (42, "", ""),
        "validation rejection changed native ELF AArch64 execution",
    )
    expect(session.cleanup(), "ELF AArch64 BlockReordering validation session cleanup failed")


@pytest.mark.integration
def test_elf_aarch64_partial_write_failure_restores_original_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = binary.get_functions()[0]
        address = int(function["addr"])
        original = binary.read_bytes(address, _SIZE)
        real_write = binary.write_bytes
        failed_once = False

        def partial_write(address_to_write: int, data: bytes) -> bool:
            nonlocal failed_once
            if address_to_write == address and data != original and not failed_once:
                failed_once = True
                expect(real_write(address_to_write, data[:16]))
                return False
            return real_write(address_to_write, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        expect(failed_once)
        expect(result["mutations_applied"] == 0, result)
        expect(binary.read_bytes(address, _SIZE) == original)
    expect(target.read_bytes() == before)


@pytest.mark.parametrize("unsafe_kind", ("dynamic", "relocation", "unwind", "page_alias", "alignment"))
@pytest.mark.integration
def test_elf_aarch64_unsafe_metadata_is_rejected_without_writes(unsafe_kind: str, tmp_path: Path) -> None:
    image = bytearray(_FIXTURE.read_bytes())
    if unsafe_kind == "dynamic":
        program_offset = struct.unpack_from("<Q", image, 32)[0]
        program_size, program_count = struct.unpack_from("<HH", image, 54)
        load_header = next(
            program_offset + index * program_size
            for index in range(program_count)
            if struct.unpack_from("<I", image, program_offset + index * program_size)[0] == 1
        )
        struct.pack_into("<I", image, load_header, 2)
    elif unsafe_kind == "relocation":
        section_offset = struct.unpack_from("<Q", image, 40)[0]
        section_size, section_count = struct.unpack_from("<HH", image, 58)
        comment_header = next(
            section_offset + index * section_size
            for index in range(section_count)
            if struct.unpack_from("<I", image, section_offset + index * section_size + 4)[0] == 1
            and struct.unpack_from("<Q", image, section_offset + index * section_size + 32)[0] > 0
            and index > 1
        )
        struct.pack_into("<I", image, comment_header + 4, 4)  # SHT_RELA
    elif unsafe_kind == "unwind":
        program_offset = struct.unpack_from("<Q", image, 32)[0]
        program_size, program_count = struct.unpack_from("<HH", image, 54)
        header = next(
            program_offset + index * program_size
            for index in range(program_count)
            if struct.unpack_from("<I", image, program_offset + index * program_size)[0] == _PT_GNU_STACK
        )
        struct.pack_into("<I", image, header, _PT_GNU_EH_FRAME)
    else:
        program_offset = struct.unpack_from("<Q", image, 32)[0]
        program_size, program_count = struct.unpack_from("<HH", image, 54)
        stack_header = next(
            program_offset + index * program_size
            for index in range(program_count)
            if struct.unpack_from("<I", image, program_offset + index * program_size)[0] == _PT_GNU_STACK
        )
        text_offset = 4096
        text_address = 0x11000
        if unsafe_kind == "page_alias":
            struct.pack_into(
                "<IIQQQQQQ",
                image,
                stack_header,
                1,
                5,
                (text_offset & ~0xFFF) + 0xCC,
                (text_address & ~0xFFF) + 0x100000 + 0xCC,
                0,
                1,
                1,
                0x1000,
            )
        else:
            load_header = next(
                program_offset + index * program_size
                for index in range(program_count)
                if struct.unpack_from("<I", image, program_offset + index * program_size)[0] == 1
            )
            struct.pack_into("<Q", image, load_header + 48, 3)
    target = tmp_path / _FIXTURE.name
    target.write_bytes(image)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        expect(_elf_arm64_text_range_if_safe(binary) is None)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        expect(result["mutations_applied"] == 0, result)
    expect(target.read_bytes() == before, f"unsafe {unsafe_kind} ELF was modified")
