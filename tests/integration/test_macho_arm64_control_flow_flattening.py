"""Native Mach-O evidence for the bounded AArch64 CFF NOP-sled strategy."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.platform.codesign import CodeSigner
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect
from tests.utils.process import run_command

pytestmark = pytest.mark.skipif(
    platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"},
    reason="native ARM64 Mach-O CFF tests require Apple Silicon macOS",
)

_TRANSFORM_ASSEMBLY = """\
.text
.globl _transform
.p2align 2
_transform:
    cmp x0, #0
    b.eq Lzero
    add x0, x0, #1
    b Lend
Lzero:
    sub x0, x0, #1
Lend:
    .rept 8
    nop
    .endr
    ret
"""


def _build_macho(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native ARM64 Mach-O integration test")

    assembly = tmp_path / "macho_arm64_cff.s"
    source = tmp_path / "macho_arm64_cff.c"
    binary = tmp_path / "macho_arm64_cff"
    assembly.write_text(_TRANSFORM_ASSEMBLY, encoding="ascii")
    source.write_text(
        "#include <stdio.h>\n"
        "long transform(long value);\n"
        'int main(void) { printf("%ld %ld\\n", transform(0), transform(1)); return 0; }\n',
        encoding="ascii",
    )
    run_command(
        [clang, "-arch", "arm64", "-O0", "-o", binary, source, assembly],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _execute(binary: Path) -> tuple[int, str, str]:
    result = run_command([binary], capture_output=True, check=False, text=True, timeout=30)
    return result.returncode, result.stdout, result.stderr


@pytest.mark.integration
def test_macho_arm64_cff_nop_sled_preserves_native_observables(tmp_path: Path) -> None:
    original = _build_macho(tmp_path)
    protected = tmp_path / "macho_arm64_cff_mutated"
    shutil.copy2(original, protected)
    original_bytes = original.read_bytes()

    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        transform = next(
            function
            for function in binary.get_functions()
            if function.get("name", "").removeprefix("sym.").removeprefix("_") == "transform"
        )
        sections = binary.get_sections()
        text = next(section for section in sections if section.get("name", "").endswith("__text"))
        function_address = int(transform.get("offset", transform.get("addr", 0)))
        function_size = int(transform["size"])
        text_address = int(text["vaddr"])
        text_file_offset = int(text["paddr"])
        text_size = int(text["size"])

        result = ControlFlowFlatteningPass(
            {
                "probability": 1.0,
                "opaque_predicate_density": 1,
                "max_functions_to_flatten": 32,
                "seed": 20261206,
            }
        ).apply(binary)
        binary.save()

    mutated_bytes = protected.read_bytes()
    changed_offsets = {
        index
        for index, (before, after) in enumerate(zip(original_bytes, mutated_bytes, strict=False))
        if before != after
    }
    function_file_start = text_file_offset + function_address - text_address
    function_file_end = function_file_start + function_size
    text_file_end = text_file_offset + text_size
    signed = CodeSigner().sign(protected, adhoc=True)
    original_result, mutated_result = _execute(original), _execute(protected)

    checks = {
        "CFF applied a real AArch64 branch-over mutation": result["jump_obfuscations"] > 0
        and original_bytes != mutated_bytes,
        "changed bytes stay inside transform and Mach-O __text": bool(changed_offsets)
        and all(function_file_start <= offset < function_file_end for offset in changed_offsets)
        and all(text_file_offset <= offset < text_file_end for offset in changed_offsets),
        "mutated Mach-O is ad-hoc signed and verifies": signed and CodeSigner().verify(protected),
        "native output, stderr, and exit status are preserved": original_result == mutated_result == (0, "-1 2\n", ""),
    }
    expect(
        all(checks.values()),
        {
            "checks": checks,
            "result": result,
            "function": transform,
            "function_file_range": (function_file_start, function_file_end),
            "text_file_range": (text_file_offset, text_file_end),
            "changed_offsets": sorted(changed_offsets),
            "signed": signed,
            "original": original_result,
            "mutated": mutated_result,
        },
    )


def _copy_native_fixture(tmp_path: Path) -> tuple[Path, bytes]:
    original = _build_macho(tmp_path)
    target = tmp_path / "macho_arm64_cff_transaction_fixture"
    shutil.copy2(original, target)
    return target, target.read_bytes()


def _configured_pass(probability: float = 1.0) -> ControlFlowFlatteningPass:
    return ControlFlowFlatteningPass(
        {
            "probability": probability,
            "opaque_predicate_density": 1,
            "max_functions_to_flatten": 32,
            "seed": 20261206,
        }
    )


@pytest.mark.integration
def test_macho_arm64_cff_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target, original = _copy_native_fixture(tmp_path)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _configured_pass(probability=0.0)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and result["jump_obfuscations"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero Mach-O ARM64 CFF retained records")
    expect(target.read_bytes() == original, "probability-zero CFF changed the full Mach-O image")


@pytest.mark.integration
def test_macho_arm64_cff_partial_write_restores_full_image(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target, original = _copy_native_fixture(tmp_path)
    write_state: dict[str, int] = {}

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
                expect(partial_length < len(data), "Mach-O ARM64 CFF write has no partial-write range")
                write_state.update(address=address, size=len(data))
                expect(real_write(address, data[:partial_length]), "could not inject partial Mach-O ARM64 CFF write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_state.get("size", 0) > 1, "Mach-O ARM64 CFF did not reach injected partial write")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "partial CFF write changed the full Mach-O image")


@pytest.mark.integration
def test_macho_arm64_cff_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target, original = _copy_native_fixture(tmp_path)
    validations: list[dict[str, Any]] = []

    class RejectValidation:
        @staticmethod
        def capture_structural_baseline(*_args: Any) -> dict[str, Any]:
            return {}

        @staticmethod
        def validate_mutation(_binary: Binary, record: dict[str, Any]) -> ValidationOutcome:
            validations.append(record)
            return ValidationOutcome(validator_type="test-rejection", passed=False, scope="mutation")

    mutation_pass = _configured_pass()
    mutation_pass.bind_runtime(validation_manager=RejectValidation())
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not inspect the Mach-O ARM64 CFF mutation")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validation rejection changed the full Mach-O image")


@pytest.mark.integration
def test_macho_arm64_cff_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target, original = _copy_native_fixture(tmp_path)
    validations: list[dict[str, Any]] = []

    def fail_validation(_binary: Binary, record: dict[str, Any]) -> ValidationOutcome:
        validations.append(record)
        raise RuntimeError("injected Mach-O ARM64 CFF validation failure")

    mutation_pass = _configured_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=fail_validation,
        )
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(RuntimeError, match="injected Mach-O ARM64 CFF validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator was not called for the Mach-O ARM64 CFF mutation")
    expect(not mutation_pass.get_records(), "validator exception retained Mach-O ARM64 CFF records")
    expect(target.read_bytes() == original, "validation exception changed the full Mach-O image")
