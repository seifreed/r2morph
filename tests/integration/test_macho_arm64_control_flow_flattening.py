"""Native Mach-O evidence for the bounded AArch64 CFF NOP-sled strategy."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.platform.codesign import CodeSigner
from tests.utils.assertions import expect
from tests.utils.process import run_command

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
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O execution requires an Apple Silicon macOS host")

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
