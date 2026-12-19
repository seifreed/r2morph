from __future__ import annotations

import platform
import shutil
import sys
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from tests.utils.assertions import expect
from tests.utils.process import run_command


def test_register_substitution_preserves_sysv_multi_register_return(tmp_path: Path) -> None:
    if sys.platform != "linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native SysV x86-64 ELF execution requires Linux x86-64")
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("C compiler not available")

    source = tmp_path / "multi_return.c"
    assembly = tmp_path / "multi_return.s"
    binary_path = tmp_path / "multi_return"
    source.write_text(
        "typedef struct { unsigned long low, high; } Pair;\n"
        "extern Pair make_pair(void);\n"
        "Pair (*volatile make_pair_ptr)(void) = make_pair;\n"
        "int main(void) { Pair p = make_pair_ptr(); "
        "return p.low == 0x1234UL && p.high == 0x20dUL ? 0 : 7; }\n"
    )
    assembly.write_text(
        ".text\n"
        ".globl make_pair\n"
        ".type make_pair,@function\n"
        "make_pair:\n"
        "  mov $0x1234, %eax\n"
        "  mov $0x20d, %edx\n"
        "  ret\n"
        ".size make_pair, .-make_pair\n"
        '.section .note.GNU-stack,"",@progbits\n'
    )
    run_command(
        [compiler, "-O0", "-fno-pie", "-no-pie", str(source), str(assembly), "-o", str(binary_path)],
        check=True,
        text=True,
    )
    baseline = run_command([binary_path], timeout=30)
    expect(baseline.returncode == 0, f"unexpected baseline result: {baseline!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        return_function = next(
            function
            for function in binary.get_functions()
            if any(
                "edx, 0x20d" in instruction.get("disasm", "").lower()
                for instruction in binary.get_function_disasm(function["addr"])
            )
        )
        mutation = RegisterSubstitutionPass({"probability": 1.0, "seed": 20261217})
        result = mutation.apply(binary)
        binary.save()

    transformed = run_command([binary_path], timeout=30)
    expect(result["total_functions"] > 0, f"no functions were analyzed: {result!r}")
    expect(
        not any(record.function_address == return_function["addr"] for record in mutation.get_records()),
        "substituted an ABI-visible secondary return register",
    )
    expect(
        (transformed.returncode, transformed.stdout, transformed.stderr)
        == (baseline.returncode, baseline.stdout, baseline.stderr),
        f"multi-register return changed: baseline={baseline!r}, transformed={transformed!r}",
    )
