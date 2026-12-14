# ruff: noqa: I001, S101
"""Generated PE/Mach-O ARM64 target-contract and execution checks.

These integration tests require clang, the LLVM linkers, radare2, r2pipe, and
Unicorn. They skip cleanly when one of those optional native tools is absent.
"""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("r2pipe")
pytest.importorskip("unicorn")
import r2pipe
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_NZCV,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X29,
)

from r2morph.mutations.code_virtualization_aarch64_target import (
    build_and_install_candidate,
    find_complete_leaf_candidate,
    predict_cave,
    validate_target_image,
)
from r2morph.mutations.code_virtualization_aarch64 import build_vm_blob
from r2morph.core.binary import Binary
from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from r2morph.session import MorphSession
from r2morph.validation.manager_models import ValidationOutcome

_ROOT = Path(__file__).resolve().parents[2]
_SOURCE = _ROOT / "tests" / "fixtures" / "code_virtualization_arm64_leaf.s"
_RETURN_VALUE = 0x56781234 + 0x20 - 3
_ENTRY = 0x100000
_EXIT = 0x300000
_MACHO_LC_SYMTAB = 0x2
_MACHO_LC_CODE_SIGNATURE = 0x1D


class _R2Proxy:
    def __init__(self, process: Any, owner: _R2Binary) -> None:
        self._process = process
        self._owner = owner

    def cmd(self, command: str) -> str:
        return self._process.cmd(command)

    def cmdj(self, command: str) -> Any:
        if command == "axlj" and self._owner.references_override is not None:
            return self._owner.references_override
        return self._process.cmdj(command)

    def quit(self) -> None:
        self._process.quit()


class _R2Binary:
    """Small integration adapter exposing the methods used by the target API."""

    def __init__(
        self,
        path: Path,
        *,
        fail_entry_write: bool = False,
        references_override: list[dict[str, int]] | None = None,
    ) -> None:
        self.path = path
        process = r2pipe.open(str(path), flags=["-w"])
        self.references_override = references_override
        self.r2 = _R2Proxy(process, self)
        self.r2.cmd("aaa")
        info = self.r2.cmdj("ij")["bin"]
        self.arch_info = {
            "format": info["class"],
            "arch": info["arch"],
            "bits": info["bits"],
            "machine": info["machine"],
        }
        self.entry_address = int((self.r2.cmdj("aflj") or [])[0]["addr"])
        self.fail_entry_write = fail_entry_write
        self._did_fail = False

    def close(self) -> None:
        self.r2.quit()

    def get_arch_info(self) -> dict[str, Any]:
        return self.arch_info

    def analyze(self, level: str = "aaa") -> None:
        self.r2.cmd(level)

    def get_functions(self) -> list[dict[str, Any]]:
        return self.r2.cmdj("aflj") or []

    def read_bytes(self, address: int, size: int) -> bytes:
        value = self.r2.cmd(f"p8 {size} @ 0x{address:x}").strip()
        return bytes.fromhex(value) if value else b""

    def write_bytes(self, address: int, data: bytes) -> bool:
        if self.fail_entry_write and address == self.entry_address and not self._did_fail:
            self._did_fail = True
            return False
        self.r2.cmd(f"wx {data.hex()} @ 0x{address:x}")
        return self.read_bytes(address, len(data)) == data


def _r2_diagnostics(binary: Any) -> str:
    """Capture analyzer outputs when the ARM64 target parser rejects an image."""
    result: dict[str, Any] = {"arch_info": binary.get_arch_info()}
    for command in ("ij", "iSj", "aflj", "axlj"):
        try:
            result[command] = binary.r2.cmdj(command)
        except Exception as error:
            result[command] = f"<command failed: {type(error).__name__}: {error}>"
    functions = result.get("aflj")
    entry = getattr(binary, "entry_address", None)
    if entry is None and isinstance(functions, list) and functions:
        entry = functions[0].get("addr") if isinstance(functions[0], dict) else None
    if entry is not None:
        result["entry_address"] = entry
        try:
            result["entry_bytes"] = binary.read_bytes(int(entry), 24).hex()
        except Exception as error:
            result["entry_readback"] = f"<read failed: {type(error).__name__}: {error}>"
    r2 = shutil.which("r2")
    if r2 is not None:
        try:
            version = subprocess.run([r2, "-v"], capture_output=True, text=True, check=False, timeout=5)  # noqa: S603
            result["r2_version"] = version.stdout.splitlines()[:3]
        except OSError as error:
            result["r2_version"] = f"<version failed: {type(error).__name__}: {error}>"
    return json.dumps(result, sort_keys=True, default=str)


class _PEAddressDomainBinary:
    """Present one PE fixture through a chosen, verified radare2 address bias."""

    def __init__(self, path: Path, *, r2_base: int, section_bias: int) -> None:
        self.path = path
        self.r2_base = r2_base
        self.section_bias = section_bias
        self.r2 = self
        data = path.read_bytes()
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        _, section_count, _, _, _, optional_size, _ = struct.unpack_from("<HHIIIHH", data, pe_offset + 4)
        optional_offset = pe_offset + 24
        section_table = optional_offset + optional_size
        self.sections: list[dict[str, Any]] = []
        self.text_mapping: tuple[int, int, int] | None = None
        for index in range(section_count):
            section_offset = section_table + index * 40
            name = data[section_offset : section_offset + 8].split(b"\0", 1)[0].decode("ascii")
            _, address, raw_size, file_offset = struct.unpack_from("<IIII", data, section_offset + 8)
            self.sections.append(
                {
                    "name": name,
                    "vaddr": address + section_bias,
                    "paddr": file_offset,
                    "size": raw_size,
                }
            )
            if name == ".text":
                self.text_mapping = (address, raw_size, file_offset)
        self.arch_info = {"format": "PE32+", "arch": "arm", "bits": 64, "machine": "ARM64"}

    def get_arch_info(self) -> dict[str, Any]:
        return self.arch_info

    def cmdj(self, command: str) -> Any:
        if command == "ij":
            return {"bin": {"baddr": self.r2_base}}
        if command == "iSj":
            return self.sections
        raise AssertionError(f"unexpected radare2 command: {command}")

    def read_bytes(self, address: int, size: int) -> bytes:
        if self.text_mapping is None:
            return b""
        text_rva, raw_size, file_offset = self.text_mapping
        relative_address = address - self.section_bias
        if relative_address != text_rva or size > raw_size:
            return b""
        with self.path.open("rb") as stream:
            stream.seek(file_offset)
            return stream.read(size)


def test_pe_arm64_image_normalizes_rva_and_preferred_va_to_the_verified_radare2_domain(
    arm64_images: dict[str, Path],
) -> None:
    source = arm64_images["PE"]
    data = source.read_bytes()
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    optional_offset = pe_offset + 24
    image_base = struct.unpack_from("<Q", data, optional_offset + 24)[0]
    section_count = struct.unpack_from("<H", data, pe_offset + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    section_table = optional_offset + optional_size
    text_rva = next(
        struct.unpack_from("<I", data, section_table + index * 40 + 12)[0]
        for index in range(section_count)
        if data[section_table + index * 40 : section_table + index * 40 + 8].split(b"\0", 1)[0] == b".text"
    )
    rva_image = validate_target_image(_PEAddressDomainBinary(source, r2_base=0, section_bias=0))
    preferred_va_image = validate_target_image(
        _PEAddressDomainBinary(source, r2_base=image_base, section_bias=image_base)
    )

    assert rva_image is not None
    assert preferred_va_image is not None
    assert rva_image.text_address == text_rva
    assert preferred_va_image.text_address == image_base + rva_image.text_address
    assert preferred_va_image.text_bytes == rva_image.text_bytes
    assert preferred_va_image.relocation_sites == frozenset(site + image_base for site in rva_image.relocation_sites)


@pytest.mark.parametrize(
    "mismatch_kind",
    ["va-with-zero-base", "rva-with-preferred-base", "unverified-base"],
    ids=["va-with-zero-base", "rva-with-preferred-base", "unverified-base"],
)
def test_pe_arm64_rejects_analyzer_address_bias_not_proven_by_image_base(
    arm64_images: dict[str, Path], mismatch_kind: str
) -> None:
    data = arm64_images["PE"].read_bytes()
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    image_base = struct.unpack_from("<Q", data, pe_offset + 24 + 24)[0]
    address_pairs = {
        "va-with-zero-base": (0, image_base),
        "rva-with-preferred-base": (image_base, 0),
        "unverified-base": (image_base + 0x1000, image_base + 0x1000),
    }
    r2_base, section_bias = address_pairs[mismatch_kind]
    binary = _PEAddressDomainBinary(arm64_images["PE"], r2_base=r2_base, section_bias=section_bias)

    assert validate_target_image(binary) is None


@pytest.fixture(scope="module")
def arm64_images(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    clang = shutil.which("clang")
    macho_linker = _find_llvm_tool("ld64.lld")
    pe_linker = _find_llvm_tool("lld-link")
    r2 = shutil.which("r2")
    missing = [
        name
        for name, executable in (
            ("clang", clang),
            ("ld64.lld", macho_linker),
            ("lld-link", pe_linker),
            ("radare2 (r2)", r2),
        )
        if executable is None
    ]
    if missing:
        pytest.skip(f"missing executables required for generated ARM64 loader fixtures: {', '.join(missing)}")
    assert clang is not None and macho_linker is not None and pe_linker is not None and r2 is not None
    build = tmp_path_factory.mktemp("aarch64-targets")
    macho_object = build / "arm64.o"
    pe_object = build / "arm64.obj"
    macho = build / "arm64-macho"
    pe = build / "arm64-pe.exe"
    commands = (
        [clang, "-target", "arm64-apple-macos11", "-c", str(_SOURCE), "-o", str(macho_object)],
        [
            macho_linker,
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11.0",
            "11.0",
            "-no_adhoc_codesign",
            "-e",
            "cv_arm64_leaf",
            "-o",
            str(macho),
            str(macho_object),
        ],
        [clang, "-target", "aarch64-pc-windows-msvc", "-c", str(_SOURCE), "-o", str(pe_object)],
        [pe_linker, "/entry:cv_arm64_leaf", "/subsystem:console", "/nodefaultlib", f"/out:{pe}", str(pe_object)],
    )
    for command in commands:
        subprocess.run(command, check=True, capture_output=True, text=True)  # noqa: S603
    return {"Mach-O": macho, "PE": pe}


def _find_llvm_tool(name: str) -> str | None:
    executable = shutil.which(name)
    if executable is not None:
        return executable
    return next(
        (versioned for major in range(50, 9, -1) if (versioned := shutil.which(f"{name}-{major}")) is not None),
        None,
    )


def _emulate(text: bytes, entry_offset: int, base: int = _ENTRY) -> tuple[int, int, int, int, int]:
    emu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emu.mem_map(base, 0x4000)
    emu.mem_map(_EXIT, 0x1000)
    emu.mem_write(base, text)
    entry = base + entry_offset
    emu.reg_write(UC_ARM64_REG_X0, 0xA5A51357)
    emu.reg_write(UC_ARM64_REG_SP, base + 0x3FF0)
    emu.reg_write(UC_ARM64_REG_LR, _EXIT)
    emu.reg_write(UC_ARM64_REG_NZCV, 0x60000000)
    for register, value in ((UC_ARM64_REG_X19, 0x1919), (UC_ARM64_REG_X20, 0x2020), (UC_ARM64_REG_X29, 0x2929)):
        emu.reg_write(register, value)
    emu.emu_start(entry, _EXIT, count=2000)
    return (
        emu.reg_read(UC_ARM64_REG_X0),
        emu.reg_read(UC_ARM64_REG_NZCV),
        emu.reg_read(UC_ARM64_REG_SP),
        emu.reg_read(UC_ARM64_REG_X19),
        emu.reg_read(UC_ARM64_REG_X20) ^ emu.reg_read(UC_ARM64_REG_X29),
    )


@pytest.mark.parametrize("format_name", ["PE", "Mach-O"])
def test_generated_arm64_loader_candidate_installs_and_executes(
    arm64_images: dict[str, Path], format_name: str, tmp_path: Path
) -> None:
    copied = tmp_path / arm64_images[format_name].name
    copied.write_bytes(arm64_images[format_name].read_bytes())
    binary = _R2Binary(copied)
    try:
        image = validate_target_image(binary)
        assert image is not None, _r2_diagnostics(binary)
        if format_name == "PE":
            assert image.relocation_sites
        entry = binary.entry_address
        candidate = find_complete_leaf_candidate(binary, entry)
        assert candidate is not None, _r2_diagnostics(binary)
        assert find_complete_leaf_candidate(binary, entry + 4) is None
        original_text = image.text_bytes
        before = _emulate(original_text, entry - image.text_address)
        assert before[0] == _RETURN_VALUE

        installed = build_and_install_candidate(binary, candidate)
        assert installed is not None
        mutated_image = validate_target_image(binary)
        assert mutated_image is not None
        for slide in (_ENTRY, 0x500000):
            before_at_slide = _emulate(original_text, entry - image.text_address, slide)
            after_at_slide = _emulate(mutated_image.text_bytes, entry - mutated_image.text_address, slide)
            assert after_at_slide == before_at_slide
        assert binary.read_bytes(candidate.entry, 4) == installed.trampoline[:4]
        assert binary.read_bytes(installed.cave, len(installed.blob)) == installed.blob
    finally:
        binary.close()


@pytest.mark.parametrize("format_name", ["PE", "Mach-O"])
def test_public_pass_virtualizes_generated_arm64_leaf(
    arm64_images: dict[str, Path], format_name: str, tmp_path: Path
) -> None:
    copied = tmp_path / arm64_images[format_name].name
    copied.write_bytes(arm64_images[format_name].read_bytes())
    with Binary(copied, writable=True) as binary:
        binary.analyze("aaa")
        image = validate_target_image(binary)
        assert image is not None, _r2_diagnostics(binary)
        entry = int(binary.r2.cmdj("aflj")[0]["addr"])
        before = _emulate(image.text_bytes, entry - image.text_address)
        mutation_pass = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31})
        result = mutation_pass.run(binary)
        assert result["functions_virtualized"] == 1
        assert result["mutations_applied"] == 1
        assert result["mutations"][0]["metadata"]["architecture"] == "aarch64"
        mutated_image = validate_target_image(binary)
        assert mutated_image is not None, _r2_diagnostics(binary)
        after = _emulate(mutated_image.text_bytes, entry - mutated_image.text_address)
        assert after == before


@pytest.mark.parametrize("format_name", ["PE", "Mach-O"])
def test_public_pass_validator_rejection_restores_arm64_entry_and_cave(
    arm64_images: dict[str, Path], format_name: str, tmp_path: Path
) -> None:
    source = arm64_images[format_name]
    original_image = source.read_bytes()
    session = MorphSession(tmp_path / "session")
    working_path = session.start(source)

    class RejectValidation:
        def validate_mutation(self, _binary: Any, _record: dict[str, Any]) -> ValidationOutcome:
            return ValidationOutcome(validator_type="test", passed=False, scope="mutation")

    with Binary(working_path, writable=True) as binary:
        mutation_pass = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31})
        mutation_pass.bind_runtime(
            validation_manager=RejectValidation(),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.run(binary)
        assert result["functions_virtualized"] == 0
        assert result["mutations_applied"] == 0
        binary.save()
    assert working_path.read_bytes() == original_image


@pytest.mark.parametrize("format_name", ["PE", "Mach-O"])
def test_arm64_cave_with_incoming_reference_is_rejected(
    arm64_images: dict[str, Path], format_name: str, tmp_path: Path
) -> None:
    copied = tmp_path / arm64_images[format_name].name
    copied.write_bytes(arm64_images[format_name].read_bytes())
    binary = _R2Binary(copied)
    try:
        entry = binary.entry_address
        candidate = find_complete_leaf_candidate(binary, entry)
        assert candidate is not None, _r2_diagnostics(binary)
        binary.references_override = []
        blob = build_vm_blob(list(candidate.ops), candidate.entry, candidate.continuation)
        cave = predict_cave(binary, candidate, len(blob))
        assert cave is not None
    finally:
        binary.close()
    referenced = _R2Binary(copied, references_override=[{"from": entry, "to": cave[0]}])
    try:
        candidate = find_complete_leaf_candidate(referenced, entry)
        assert candidate is not None
        assert build_and_install_candidate(referenced, candidate) is None
    finally:
        referenced.close()


@pytest.mark.parametrize(
    "directory_index,value",
    [
        (3, (0x1000, 8)),  # exception/unwind records
        (4, (0x2000, 0x100)),  # Authenticode certificate table
    ],
)
def test_pe_arm64_rejects_unwind_and_signed_images(
    arm64_images: dict[str, Path], tmp_path: Path, directory_index: int, value: tuple[int, int]
) -> None:
    source = arm64_images["PE"].read_bytes()
    mutated = bytearray(source)
    pe_offset = struct.unpack_from("<I", mutated, 0x3C)[0]
    optional_offset = pe_offset + 24
    struct.pack_into("<II", mutated, optional_offset + 112 + directory_index * 8, *value)
    target = tmp_path / "rejected-arm64.exe"
    target.write_bytes(mutated)
    binary = _R2Binary(target)
    try:
        assert validate_target_image(binary) is None
    finally:
        binary.close()


def test_pe_arm64_rejects_missing_dynamic_base(arm64_images: dict[str, Path], tmp_path: Path) -> None:
    source = bytearray(arm64_images["PE"].read_bytes())
    pe_offset = struct.unpack_from("<I", source, 0x3C)[0]
    optional_offset = pe_offset + 24
    dll_characteristics = struct.unpack_from("<H", source, optional_offset + 70)[0]
    struct.pack_into("<H", source, optional_offset + 70, dll_characteristics & ~0x0040)
    target = tmp_path / "fixed-base-arm64.exe"
    target.write_bytes(source)
    binary = _R2Binary(target)
    try:
        assert validate_target_image(binary) is None
    finally:
        binary.close()


def test_macho_arm64_rejects_non_pie_and_code_signature(arm64_images: dict[str, Path], tmp_path: Path) -> None:
    source = arm64_images["Mach-O"].read_bytes()
    no_pie = bytearray(source)
    flags = struct.unpack_from("<I", no_pie, 24)[0]
    struct.pack_into("<I", no_pie, 24, flags & ~0x00200000)
    non_pie_path = tmp_path / "non-pie-arm64"
    non_pie_path.write_bytes(no_pie)
    non_pie = _R2Binary(non_pie_path)
    try:
        assert validate_target_image(non_pie) is None
    finally:
        non_pie.close()

    signed = bytearray(source)
    command_count = struct.unpack_from("<I", signed, 16)[0]
    cursor = 32
    for _ in range(command_count):
        command, command_size = struct.unpack_from("<II", signed, cursor)
        if command == _MACHO_LC_SYMTAB:
            struct.pack_into("<I", signed, cursor, _MACHO_LC_CODE_SIGNATURE)
            break
        cursor += command_size
    signed_path = tmp_path / "signed-arm64"
    signed_path.write_bytes(signed)
    signed_binary = _R2Binary(signed_path)
    try:
        assert validate_target_image(signed_binary) is None
    finally:
        signed_binary.close()


@pytest.mark.parametrize("format_name", ["PE", "Mach-O"])
def test_arm64_entry_write_failure_restores_cave_and_function(
    arm64_images: dict[str, Path], format_name: str, tmp_path: Path
) -> None:
    copied = tmp_path / arm64_images[format_name].name
    copied.write_bytes(arm64_images[format_name].read_bytes())
    binary = _R2Binary(copied, fail_entry_write=True)
    try:
        image = validate_target_image(binary)
        assert image is not None, _r2_diagnostics(binary)
        entry = binary.entry_address
        candidate = find_complete_leaf_candidate(binary, entry)
        assert candidate is not None, _r2_diagnostics(binary)
        original_text = image.text_bytes
        assert build_and_install_candidate(binary, candidate) is None
        restored = validate_target_image(binary)
        assert restored is not None, _r2_diagnostics(binary)
        assert restored.text_bytes == original_text
        assert binary.read_bytes(candidate.entry, len(candidate.original_bytes)) == candidate.original_bytes
    finally:
        binary.close()


@pytest.mark.parametrize("format_name", ["PE", "Mach-O"])
def test_public_pass_probability_zero_is_a_full_image_noop(
    arm64_images: dict[str, Path], format_name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = arm64_images[format_name]
    copied = tmp_path / source.name
    copied.write_bytes(source.read_bytes())
    original_image = copied.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(copied, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        result = CodeVirtualizationPass(config={"probability": 0.0, "seed": 31}).run(binary)
        assert result["functions_virtualized"] == 0
        assert result["mutations_applied"] == 0
        assert not result["mutations"]
        binary.save()

    assert not writes
    assert copied.read_bytes() == original_image


@pytest.mark.parametrize("format_name", ["PE", "Mach-O"])
def test_public_pass_entry_write_failure_restores_full_image(
    arm64_images: dict[str, Path], format_name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = arm64_images[format_name]
    copied = tmp_path / source.name
    copied.write_bytes(source.read_bytes())
    original_image = copied.read_bytes()
    failed = False

    with Binary(copied, writable=True) as binary:
        binary.analyze("aaa")
        entry = int(binary.r2.cmdj("aflj")[0]["addr"])
        original_entry = binary.read_bytes(entry, 4)
        write_bytes = binary.write_bytes

        def fail_entry_once(address: int, data: bytes) -> bool:
            nonlocal failed
            if address == entry and data != original_entry and not failed:
                failed = True
                assert write_bytes(address, data[:2])
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_entry_once)
        mutation_pass = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31})
        result = mutation_pass.run(binary)
        assert failed
        assert result["functions_virtualized"] == 0
        assert result["mutations_applied"] == 0
        assert not mutation_pass.get_records()
        binary.save()

    assert copied.read_bytes() == original_image


@pytest.mark.parametrize("format_name", ["PE", "Mach-O"])
def test_public_pass_validator_exception_restores_full_image(
    arm64_images: dict[str, Path], format_name: str, tmp_path: Path
) -> None:
    source = arm64_images[format_name]
    original_image = source.read_bytes()
    session = MorphSession(tmp_path / "session")
    working_path = session.start(source)

    def fail_validation(_binary: Any, _record: dict[str, Any]) -> None:
        raise OSError("injected validation failure")

    with Binary(working_path, writable=True) as binary:
        mutation_pass = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(validate_mutation=fail_validation),
            session=session,
            checkpoint_per_mutation=True,
        )
        with pytest.raises(OSError, match="injected validation failure"):
            mutation_pass.run(binary)
        assert not mutation_pass.get_records()
        binary.save()

    assert working_path.read_bytes() == original_image
