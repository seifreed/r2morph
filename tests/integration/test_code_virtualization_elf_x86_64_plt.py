"""Exercise PLT filtering through a compiled ELF and the public VM pass."""

from __future__ import annotations

import importlib.util
import platform
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.utils.assertions import expect

if importlib.util.find_spec("r2pipe") is None:
    pytest.skip("r2pipe not installed", allow_module_level=True)

from r2morph.core.binary import Binary
from r2morph.mutations.code_virtualization import CodeVirtualizationPass

_SOURCE = """
#include <stdio.h>

__attribute__((noinline)) static int application_work(int value) {
    volatile int adjusted = value + 19;
    return adjusted * 2;
}

int main(int argc, char **argv) {
    (void)argv;
    puts("application");
    return application_work(argc);
}
"""


def _build_dynamic_elf(path: Path) -> Path:
    compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("a C compiler is required for the ELF PLT regression")
    source = path.with_suffix(".c")
    source.write_text(_SOURCE)
    result = subprocess.run(  # noqa: S603
        [compiler, "-O0", "-fno-inline", "-fPIE", "-pie", "-Wl,--build-id=none", "-o", str(path), str(source)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    expect(result.returncode == 0, f"failed to build PLT fixture: {result.stderr}")
    return path


def _run(path: Path) -> tuple[int, bytes, bytes]:
    result = subprocess.run([str(path)], capture_output=True, timeout=10, check=False)  # noqa: S603
    return result.returncode, result.stdout, result.stderr


@pytest.mark.integration
@pytest.mark.skipif(
    platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"},
    reason="native ELF x86-64 PLT semantics require Linux x86-64",
)
def test_real_elf_virtualization_preserves_semantics_and_skips_plt(tmp_path: Path) -> None:
    original = _build_dynamic_elf(tmp_path / "plt_fixture")
    mutated = tmp_path / "plt_fixture.mutated"
    shutil.copy2(original, mutated)
    before = _run(original)

    binary = Binary(str(mutated), writable=True)
    binary.open()
    try:
        binary.analyze("aaa")
        functions = binary.get_functions()
        plt_sections = [
            section
            for section in binary.get_sections()
            if ".plt" in str(section.get("name", "")).lower() and "x" in str(section.get("perm", ""))
        ]
        expect(plt_sections, "compiled ELF fixture did not expose an executable PLT section")
        plt_ranges = [
            (
                int(section.get("vaddr", section.get("addr", 0))),
                int(section.get("vsize", section.get("size", 0))),
            )
            for section in plt_sections
        ]
        plt_functions = [
            function
            for function in functions
            if any(start <= int(function.get("addr", -1)) < start + size for start, size in plt_ranges)
        ]
        expect(plt_functions, "radare2 did not lift any PLT function from the compiled fixture")

        mutation_pass = CodeVirtualizationPass({"probability": 1.0, "seed": 31})
        result = mutation_pass.run(binary)
        expect(result["functions_virtualized"] >= 1, f"application functions were not virtualized: {result!r}")
        expect(
            all(
                not any(start <= record.function_address < start + size for start, size in plt_ranges)
                for record in mutation_pass.get_records()
            ),
            "CodeVirtualization selected a lifted PLT thunk",
        )
        binary.save()
    finally:
        binary.close()

    expect(_run(mutated) == before, "virtualizing the real PLT-linked ELF changed its native behavior")
