"""ELF x86-64 regression coverage for string-section selection."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_ANCHOR = b"ANCHOR_STRING_ELF64"
_MERGED = b"TARGET_STRING_ELF64"
_EXPECTED_STRINGS = 2


def _build_elf_x86_64(tmp_path: Path) -> Path:
    compiler = shutil.which("clang")
    if compiler is None:
        pytest.skip("ELF x86-64 StringObfuscation fixture requires clang")

    source = tmp_path / "string_obfuscation_elf_x86_64.s"
    source.write_text(
        '.section .text,"ax",@progbits\n'
        ".globl _start\n"
        "_start:\n"
        "    mov $60, %rax\n"
        "    xor %rdi, %rdi\n"
        "    syscall\n"
        '.section .rodata,"a",@progbits\n'
        '    .asciz "ANCHOR_STRING_ELF64"\n'
        '.section .rodata.str1.1,"aMS",@progbits,1\n'
        '    .asciz "TARGET_STRING_ELF64"\n',
        encoding="ascii",
    )
    linker_script = tmp_path / "layout.ld"
    linker_script.write_text(
        "ENTRY(_start)\n"
        "PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(4); }\n"
        "SECTIONS {\n"
        "  . = 0x400000 + SIZEOF_HEADERS;\n"
        "  .text : { *(.text) } :text\n"
        "  .rodata : { *(.rodata) } :data\n"
        "  .rodata.str1.1 : { *(.rodata.str1.1) } :data\n"
        "}\n",
        encoding="ascii",
    )
    binary = tmp_path / "string_obfuscation_elf_x86_64"
    command = [
        compiler,
        "--target=x86_64-linux-gnu",
        "-nostdlib",
        "-static",
        "-fuse-ld=lld",
        f"-Wl,-T,{linker_script}",
        "-Wl,--build-id=none",
        "-x",
        "assembler",
        "-o",
        binary,
        source,
    ]
    run_command(command, check=True, text=True)
    return binary


@pytest.mark.integration
@pytest.mark.skipif(platform.system() == "Windows", reason="ELF fixture requires an ELF-capable host")
def test_elf_x86_64_string_obfuscation_includes_rodata_string_sections(tmp_path: Path) -> None:
    binary_path = _build_elf_x86_64(tmp_path)
    before_bytes = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        sections = binary.get_sections()
        section_names = {section.get("name") for section in sections}
        result = StringObfuscationPass({"probability": 1.0, "encoding": "rot13", "max_strings_per_section": 1}).apply(
            binary
        )

    after_bytes = binary_path.read_bytes()
    checks = {
        "fixture keeps a distinct mergeable-string section": ".rodata.str1.1" in section_names,
        "both unreferenced strings are transformed": result["strings_obfuscated"] == _EXPECTED_STRINGS,
        "both original literals are hidden": _ANCHOR not in after_bytes and _MERGED not in after_bytes,
        "binary was mutated": before_bytes != after_bytes,
    }
    expect(all(checks.values()), {"checks": checks, "result": result})
