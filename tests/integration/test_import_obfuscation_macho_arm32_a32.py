"""Bounded Unicorn parity evidence for Mach-O ARMv7/A32 import obfuscation.

The fixture has synthetic LC_DYSYMTAB metadata. Unicorn models the already
resolved lazy pointer and imported function; this does not exercise dyld or
native Mach-O execution. The original puts symbol and import stub remain in
the image; only direct BL sites are redirected through an added A32 B stub.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn import arm_const

from r2morph.core.binary import Binary
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "import_obfuscation_macho_arm32"
_CPU_TYPE_OFFSET = 4
_CPU_SUBTYPE_OFFSET = 8
_IMAGE_BASE = 0x1000
_PUTS_STUB_ADDRESS = 0x440
_CALL_SITE = 0x404
_IMPORT_TARGET = 0x3000
_STACK_BASE = 0x400000
_STOP_ADDRESS = 0x5000
_IMPORT_RESULT = 42
_UNCONDITIONAL_A32_B_HIGH_BYTE = 0xEA


class _FailPartialFirstWrite:
    def __init__(self, binary: Binary) -> None:
        self._binary = binary
        self._failed = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._binary, name)

    def write_bytes(self, address: int, data: bytes) -> bool:
        if not self._failed:
            self._failed = True
            expect(self._binary.write_bytes(address, data[:2]), "could not inject partial A32 cave write")
            return False
        return self._binary.write_bytes(address, data)


class _FailPartialCallWrite:
    def __init__(self, binary: Binary, call_site: int) -> None:
        self._binary = binary
        self._call_site = call_site
        self._failed = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._binary, name)

    def write_bytes(self, address: int, data: bytes) -> bool:
        if address == self._call_site and not self._failed:
            self._failed = True
            expect(self._binary.write_bytes(address, data[:2]), "could not inject partial A32 call write")
            return False
        return self._binary.write_bytes(address, data)


def _emulate_import_call(image: bytes, sections: list[dict[str, Any]]) -> tuple[int, int, int, int, int]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)  # type: ignore[attr-defined, no-untyped-call]
    emulator.mem_map(_IMAGE_BASE, 0x3000, unicorn.UC_PROT_ALL)
    for section in sections:
        if section["name"].endswith(("__text", "__stubs", "__la_symbol_ptr")):
            start = int(section["paddr"])
            # The fixed fixture maps each segment at preferred_base + file offset.
            # Derive emulated addresses from file mappings so R2 may report either
            # section-relative offsets or preferred VAs.
            address = _IMAGE_BASE + start
            emulator.mem_write(address, image[start : start + int(section["size"])])
    # Model dyld's resolved lazy pointer and imported function with an emulator
    # hook; the synthetic fixture has no native dyld binding.
    emulator.mem_write(_IMAGE_BASE + 0x1000, _IMPORT_TARGET.to_bytes(4, "little"))
    stack_pointer = _STACK_BASE + 0x800
    emulator.mem_map(_STACK_BASE, 0x1000, unicorn.UC_PROT_ALL)
    emulator.mem_write(stack_pointer, _STOP_ADDRESS.to_bytes(4, "little"))
    emulator.reg_write(arm_const.UC_ARM_REG_CPSR, 0x10)
    emulator.reg_write(arm_const.UC_ARM_REG_SP, stack_pointer)
    emulator.reg_write(arm_const.UC_ARM_REG_LR, _STOP_ADDRESS)
    hook_calls: list[int] = []

    def imported_function(uc: Any, address: int, _size: int, _data: Any) -> None:
        hook_calls.append(address)
        uc.reg_write(arm_const.UC_ARM_REG_R0, _IMPORT_RESULT)
        uc.reg_write(arm_const.UC_ARM_REG_PC, uc.reg_read(arm_const.UC_ARM_REG_LR))

    emulator.hook_add(unicorn.UC_HOOK_CODE, imported_function, begin=_IMPORT_TARGET, end=_IMPORT_TARGET)
    emulator.emu_start(_IMAGE_BASE + 0x400, _STOP_ADDRESS, count=64)
    return (
        emulator.reg_read(arm_const.UC_ARM_REG_R0),
        emulator.reg_read(arm_const.UC_ARM_REG_SP),
        emulator.reg_read(arm_const.UC_ARM_REG_LR),
        emulator.reg_read(arm_const.UC_ARM_REG_PC),
        len(hook_calls),
    )


def test_arm32_macho_executable_check_reads_header_from_file_not_r2_address_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target) as binary:
        binary.analyze("aaa")
        monkeypatch.setattr(binary, "read_bytes", lambda _address, _size: b"")

        expect(ImportTableObfuscationPass._is_arm32_macho_executable(binary))


def test_synthetic_macho_armv7_a32_import_obfuscation_preserves_call_semantics(tmp_path: Path, request: Any) -> None:
    request.node.user_properties.append(
        (
            "evidence_scope",
            "Synthetic Mach-O ARMv7 import metadata plus Unicorn lazy-pointer hook; no dyld or native execution.",
        )
    )
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        sections = binary.get_sections()
        imports = mutation_pass._get_imports_macho(binary)
        imported = next(item for item in imports if item["name"] == "puts")
        xrefs = mutation_pass._find_call_xrefs(binary, imported["address"])
        caves = mutation_pass._find_arm32_macho_caves(binary)
        expect(len(xrefs) == 1, f"expected one A32 BL to puts, got {xrefs!r}")
        expect(len(caves) == 1, f"expected one guarded A32 NOP cave, got {caves!r}")
        stub_section = next(section for section in sections if section["name"].endswith("__stubs"))
        expected_stub_address = int(stub_section["vaddr"]) + _PUTS_STUB_ADDRESS - int(stub_section["paddr"])
        expect(imported["address"] == expected_stub_address, f"unexpected puts stub: {imported!r}")
        call_site = int(xrefs[0]["from"])
        call_before = binary.read_bytes(call_site, 4)
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    protected = target.read_bytes()
    record = next(record for record in records if record["metadata"].get("import_name") == "puts")
    stub_address = int(record["metadata"]["stub_address"])
    with Binary(target, writable=False) as binary:
        binary.analyze("aaa")
        patched_call = binary.read_bytes(call_site, 4)
        jump_stub = binary.read_bytes(stub_address, 4)
        reopened_sections = binary.get_sections()
        reopened_imports = ImportTableObfuscationPass()._get_imports_macho(binary)

    call_word = int.from_bytes(patched_call, "little")
    stub_word = int.from_bytes(jump_stub, "little")
    call_target = ImportTableObfuscationPass._arm32_branch_target(call_site, call_word)
    stub_target = ImportTableObfuscationPass._arm32_branch_target(stub_address, stub_word)
    text_section = next(section for section in sections if section["name"].endswith("__text"))
    call_file_offset = int(text_section["paddr"]) + call_site - int(text_section["vaddr"])
    stub_file_offset = int(text_section["paddr"]) + stub_address - int(text_section["vaddr"])
    allowed_offsets = set(range(call_file_offset, call_file_offset + 4)) | set(
        range(stub_file_offset, stub_file_offset + 4)
    )
    changed_offsets = {
        offset for offset, (before, after) in enumerate(zip(original, protected, strict=True)) if before != after
    }
    support = mutation_pass.get_support()
    checks = {
        "radare2 recognizes the synthetic ARMv7 Mach-O puts import": (
            architecture["format"],
            architecture["arch"],
            architecture["bits"],
            architecture["machine"],
        )
        == ("MACH0", "arm", 32, "v7")
        and len(imports) == 1
        and imported["address"] == expected_stub_address,
        "executable A32 Mach-O is declared as a supported target": support.supports("Mach-O", "arm"),
        "one direct BL is redirected through a real unconditional A32 B stub": (
            result["imports_obfuscated"] == 1
            and result["call_sites_patched"] == 1
            and len(records) == 1
            and patched_call != call_before
            and call_target == stub_address
            and stub_word >> 24 == _UNCONDITIONAL_A32_B_HIGH_BYTE
            and stub_target == imported["address"]
            and any(item["name"] == "puts" and item["address"] == _PUTS_STUB_ADDRESS for item in reopened_imports),
        ),
        "only the 4-byte A32 trampoline and BL were modified": bool(changed_offsets)
        and changed_offsets <= allowed_offsets,
        "Unicorn observes the same imported result, stack, LR, PC and call count": (
            _emulate_import_call(original, sections)
            == _emulate_import_call(protected, reopened_sections)
            == (_IMPORT_RESULT, _STACK_BASE + 0x800, _IMAGE_BASE + _CALL_SITE + 4, _STOP_ADDRESS, 1)
        ),
        "Mach-O slice, header and file layout remain unchanged": (
            len(original) == len(protected) and original[:32] == protected[:32] and original[12:16] == protected[12:16]
        ),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "record": record})


def test_arm32_import_call_is_verified_when_radare2_omits_xref(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass()
        imported = next(item for item in mutation_pass._get_imports_macho(binary) if item["name"] == "puts")
        text_section = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        expected_call_site = int(text_section["vaddr"]) + _CALL_SITE - 0x400
        cmdj = binary.r2.cmdj

        def omit_xrefs(command: str) -> Any:
            if command.startswith("axtj @"):
                return []
            return cmdj(command)

        monkeypatch.setattr(binary.r2, "cmdj", omit_xrefs)

        xrefs = mutation_pass._find_call_xrefs(binary, imported["address"])

    expect(len(xrefs) == 1 and xrefs[0]["from"] == expected_call_site)
    expect(xrefs[0]["_import_target"] == imported["address"])


@pytest.mark.integration
def test_macho_arm32_import_obfuscation_rejects_unguarded_cave_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        cave = ImportTableObfuscationPass()._find_arm32_macho_caves(binary)[0]
        expect(
            binary.write_bytes(cave.address - 4, bytes.fromhex("00f020e3")),
            "failed to remove A32 cave guard",
        )
        binary.save()
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207}).apply(binary)
        binary.save()

    expect(result["imports_obfuscated"] == 0, f"unguarded A32 cave was unexpectedly used: {result!r}")
    expect(target.read_bytes() == before, "rejected Mach-O image was modified")


@pytest.mark.integration
def test_macho_arm32_import_obfuscation_rejects_non_execute_mach_o_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    image = bytearray(_FIXTURE.read_bytes())
    image[12:16] = (1).to_bytes(4, "little")  # MH_OBJECT, unsupported by this pass.
    target.write_bytes(image)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        result = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207}).apply(binary)
        binary.save()

    expect(
        result["skipped"] and result["reason"] == "unsupported architecture",
        f"MH_OBJECT was not rejected: {result!r}",
    )
    expect(target.read_bytes() == before, "unsupported Mach-O file type was modified")


@pytest.mark.integration
@pytest.mark.parametrize(
    ("header_offset", "header_value"),
    [(_CPU_TYPE_OFFSET, 7), (_CPU_SUBTYPE_OFFSET, 6)],
    ids=["wrong-cpu-type", "wrong-cpu-subtype"],
)
def test_macho_arm32_import_obfuscation_rejects_cpu_header_mismatch_without_writes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    header_offset: int,
    header_value: int,
) -> None:
    target = tmp_path / _FIXTURE.name
    image = bytearray(_FIXTURE.read_bytes())
    image[header_offset : header_offset + 4] = header_value.to_bytes(
        4, "little", signed=header_offset == _CPU_TYPE_OFFSET
    )
    target.write_bytes(image)
    before = target.read_bytes()
    monkeypatch.setattr(ImportTableObfuscationPass, "_is_arm32_macho", staticmethod(lambda _binary: True))

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207}).apply(binary)
        binary.save()

    expect(result.get("skipped") and result.get("reason") == "unsupported architecture", f"{result!r}")
    expect(target.read_bytes() == before, "mismatched A32 Mach-O CPU header was modified")


@pytest.mark.integration
def test_macho_arm32_import_obfuscation_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    mutation_pass = ImportTableObfuscationPass({"probability": 0.0, "max_imports": 1})
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["imports_obfuscated"] == 0 and not mutation_pass.get_records())
    expect(target.read_bytes() == original, "probability=0 changed the ARM32 Mach-O image")


@pytest.mark.integration
def test_macho_arm32_import_obfuscation_fails_closed_when_xref_metadata_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1})
    monkeypatch.setattr(mutation_pass, "_has_incoming_references", lambda *_args: None)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["imports_obfuscated"] == 0, f"unknown xref metadata was accepted: {result!r}")
    expect(target.read_bytes() == original, "fail-closed ARM32 cave discovery changed the image")


@pytest.mark.integration
@pytest.mark.parametrize("response", [{"invalid": True}, [None]], ids=["object", "invalid-entry"])
def test_macho_arm32_import_obfuscation_fails_closed_on_malformed_disassembly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, response: Any
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        cmdj = binary.r2.cmdj

        def malformed_disassembly(command: str) -> Any:
            return response if command.startswith("pdj ") else cmdj(command)

        monkeypatch.setattr(binary.r2, "cmdj", malformed_disassembly)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result.get("imports_obfuscated") == 0 and not mutation_pass.get_records(), f"{result!r}")
    expect(target.read_bytes() == original, "malformed A32 disassembly response changed the image")


@pytest.mark.integration
@pytest.mark.parametrize("failure", ["stub", "call"])
def test_macho_arm32_import_obfuscation_rolls_back_partial_writes(tmp_path: Path, failure: str) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        proxy: Any = _FailPartialFirstWrite(binary)
        if failure == "call":
            imported = next(item for item in mutation_pass._get_imports_macho(binary) if item["name"] == "puts")
            xrefs = mutation_pass._find_call_xrefs(binary, imported["address"])
            expect(len(xrefs) == 1, f"expected one A32 call-site: {xrefs!r}")
            proxy = _FailPartialCallWrite(binary, xrefs[0]["from"])
        result = mutation_pass.apply(proxy)
        binary.save()
    expect(result["imports_obfuscated"] == 0 and not mutation_pass.get_records(), f"{result!r}")
    expect(target.read_bytes() == original, f"partial {failure} write changed the full ARM32 image")


@pytest.mark.integration
@pytest.mark.parametrize("validation", ["reject", "raise"])
def test_macho_arm32_import_obfuscation_validation_failure_rolls_back(tmp_path: Path, validation: str) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    validation_error = RuntimeError("injected ARM32 validation failure")
    calls: list[dict[str, Any]] = []

    def validate(_binary: Binary, record: dict[str, Any]) -> Any:
        calls.append(record)
        if validation == "raise":
            raise validation_error
        return SimpleNamespace(passed=False)

    mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(capture_structural_baseline=lambda *_args: {}, validate_mutation=validate)
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        if validation == "raise":
            with pytest.raises(RuntimeError) as raised:
                mutation_pass.apply(binary)
            expect(raised.value is validation_error, "validation exception identity was not preserved")
        else:
            result = mutation_pass.apply(binary)
            expect(result["imports_obfuscated"] == 0, f"rejected mutation was counted: {result!r}")
        binary.save()
    expect(calls and not mutation_pass.get_records(), "validation did not run or retained a failed record")
    expect(target.read_bytes() == original, f"validation {validation} did not restore the full ARM32 image")
