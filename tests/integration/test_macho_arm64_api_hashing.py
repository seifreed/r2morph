"""Bounded native Mach-O AArch64 API hashing evidence."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.platform.codesign import CodeSigner
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect
from tests.utils.process import run_command

_API_COUNT = 2
_ARM64_INSTRUCTION_SIZE = 4
_ARM64_BRANCH_MASK = 0xFC000000
_ARM64_B = 0x14000000
_ARM64_BL = 0x94000000
_CALLSITE_WRITE_ATTEMPT_AFTER_CAVE = 2
_PARTIAL_ARM64_CALL_BYTES = 2


def _build_macho(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native ARM64 Mach-O API hashing test")
    source = tmp_path / "macho_arm64_api_hashing.c"
    source.write_text(
        "#include <stdlib.h>\n"
        '__asm__(".section __TEXT,__text,regular,pure_instructions\\n"'
        '        ".p2align 2\\n"'
        '        ".globl _api_hashing_cave\\n"'
        '        "_api_hashing_cave:\\n"'
        '        "b 1f\\n"'
        '        ".rept 32\\n nop\\n .endr\\n"'
        '        "1: ret\\n");\n'
        "int main(void) { void *p = malloc(16); free(p); return p == 0; }\n",
        encoding="ascii",
    )
    binary = tmp_path / "macho_arm64_api_hashing"
    run_command(
        [clang, "-arch", "arm64", "-O0", "-fno-inline", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _execute(binary: Path) -> tuple[int, str, str]:
    result = run_command([binary], capture_output=True, check=False, text=True, timeout=30)
    return result.returncode, result.stdout, result.stderr


@pytest.mark.integration
def test_macho_arm64_api_hashing_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O execution requires an Apple Silicon macOS host")

    original = _build_macho(tmp_path)
    protected = tmp_path / "macho_arm64_api_hashing_mutated"
    shutil.copy2(original, protected)
    original_bytes = original.read_bytes()
    original_result = _execute(original)
    api_hashing = APIHashingPass({"api_list": ["malloc", "free"]})
    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        result = api_hashing.apply(binary)
        sections = binary.get_sections()
        binary.save()

    mutated_bytes = protected.read_bytes()
    text = next(section for section in sections if section["name"].endswith("__text"))
    text_start = text["paddr"]
    text_end = text_start + text["size"]
    changed_offsets = {
        offset
        for offset, (before, after) in enumerate(zip(original_bytes, mutated_bytes, strict=False))
        if before != after
    }
    call_sites = [
        int(site["address"], 16)
        for record in api_hashing.get_records()
        for site in record.metadata["patched_call_sites"]
    ]
    mutations_in_text = all(
        text["vaddr"] <= record.start_address < record.end_address <= text["vaddr"] + text["size"]
        for record in api_hashing.get_records()
    ) and all(
        text["vaddr"] <= address < address + _ARM64_INSTRUCTION_SIZE <= text["vaddr"] + text["size"]
        for address in call_sites
    )
    signed = CodeSigner().sign(protected, adhoc=True)
    mutated_result = _execute(protected)

    checks = {
        "two real imports were hashed": result["imports_hashed"] == _API_COUNT and len(call_sites) == _API_COUNT,
        "call sites and trampolines changed only inside __text": bool(changed_offsets)
        and all(text_start <= offset < text_end for offset in changed_offsets)
        and mutations_in_text,
        "mutated Mach-O ad-hoc signature verifies": signed and CodeSigner().verify(protected),
        "native output, stderr, and exit status are preserved": original_result == mutated_result == (0, "", ""),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "call_sites": call_sites})


@pytest.mark.integration
def test_macho_arm64_api_hashing_rejects_non_call_reference_without_changes(tmp_path: Path) -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O inspection requires an Apple Silicon macOS host")

    binary_path = _build_macho(tmp_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        imports = APIHashingPass({"api_list": ["malloc"]})._find_imports(binary)
        imported = next(imp for imp in imports if imp["name"] == "malloc")
        xrefs, _ = APIHashingPass._find_import_xrefs(binary, imported)
        call_sites = [xref for xref in xrefs if xref.get("type") == "CALL"]
        expect(len(call_sites) == 1, f"expected one real malloc call site, got {xrefs!r}")
        call_site = call_sites[0]["from"]
        original_call = binary.read_bytes(call_site, _ARM64_INSTRUCTION_SIZE)
        instruction = int.from_bytes(original_call, "little")
        expect(
            instruction & _ARM64_BRANCH_MASK == _ARM64_BL,
            f"expected BL at 0x{call_site:x}, got {original_call.hex()}",
        )
        invalid_reference = (_ARM64_B | (instruction & 0x03FFFFFF)).to_bytes(4, "little")
        expect(binary.write_bytes(call_site, invalid_reference), "failed to seed a non-call reference")
        binary.save()

    unmodified_input = binary_path.read_bytes()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = APIHashingPass({"api_list": ["malloc"]}).apply(binary)
        binary.save()

    expect(result["imports_hashed"] == 0, f"non-call reference was unexpectedly patched: {result!r}")
    expect(binary_path.read_bytes() == unmodified_input, "rejected API hashing changed the binary")


@pytest.mark.integration
def test_macho_arm64_api_hashing_with_empty_api_list_is_full_image_noop(tmp_path: Path) -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O inspection requires an Apple Silicon macOS host")

    binary_path = _build_macho(tmp_path)
    before = binary_path.read_bytes()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = APIHashingPass({"api_list": []}).apply(binary)
        binary.save()

    expect(result["imports_hashed"] == 0, result)
    expect(binary_path.read_bytes() == before, "empty API list changed the Mach-O image")


@pytest.mark.integration
def test_macho_arm64_api_hashing_partial_callsite_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O rollback proof requires an Apple Silicon macOS host")

    binary_path = _build_macho(tmp_path)
    before = binary_path.read_bytes()
    attempts: list[int] = []
    original_result = _execute(binary_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def partial_callsite_write(address: int, data: bytes) -> bool:
            if data != binary.read_bytes(address, len(data)):
                attempts.append(address)
                if len(attempts) == _CALLSITE_WRITE_ATTEMPT_AFTER_CAVE:
                    write_bytes(address, data[:_PARTIAL_ARM64_CALL_BYTES])
                    return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_callsite_write)
        mutation_pass = APIHashingPass({"api_list": ["malloc"]})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        len(attempts) >= _CALLSITE_WRITE_ATTEMPT_AFTER_CAVE,
        f"API hashing did not reach a call-site write: {attempts!r}",
    )
    expect(result["imports_hashed"] == 0, result)
    expect(not mutation_pass.get_records(), mutation_pass.get_records())
    expect(binary_path.read_bytes() == before, "partial API call-site write left modified image bytes")
    expect(_execute(binary_path) == original_result == (0, "", ""))


@pytest.mark.integration
def test_macho_arm64_api_hashing_partial_trampoline_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O rollback proof requires an Apple Silicon macOS host")

    binary_path = _build_macho(tmp_path)
    before = binary_path.read_bytes()
    attempts: list[int] = []
    original_result = _execute(binary_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def partial_trampoline_write(address: int, data: bytes) -> bool:
            if data != binary.read_bytes(address, len(data)):
                attempts.append(address)
                if len(attempts) == 1:
                    write_bytes(address, data[:_PARTIAL_ARM64_CALL_BYTES])
                    return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_trampoline_write)
        mutation_pass = APIHashingPass({"api_list": ["malloc"]})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(attempts, "API hashing did not attempt a trampoline write")
    expect(result["imports_hashed"] == 0, result)
    expect(not mutation_pass.get_records(), mutation_pass.get_records())
    expect(binary_path.read_bytes() == before, "partial API trampoline write left modified image bytes")
    expect(_execute(binary_path) == original_result == (0, "", ""))


@pytest.mark.integration
def test_macho_arm64_api_hashing_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O rollback proof requires an Apple Silicon macOS host")

    binary_path = _build_macho(tmp_path)
    before = binary_path.read_bytes()
    original_result = _execute(binary_path)

    class RejectValidation:
        @staticmethod
        def validate_mutation(_binary: Binary, _mutation: dict[str, object]) -> ValidationOutcome:
            return ValidationOutcome(validator_type="test-rejection", passed=False, scope="mutation")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = APIHashingPass({"api_list": ["malloc"]})
        mutation_pass.bind_runtime(validation_manager=RejectValidation())
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["imports_hashed"] == 0, result)
    expect(not mutation_pass.get_records(), mutation_pass.get_records())
    expect(binary_path.read_bytes() == before, "validation rejection left API hashing writes in the image")
    expect(_execute(binary_path) == original_result == (0, "", ""))
