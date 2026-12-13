"""Transactional checks for native PE short-jump patching."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect
from tests.utils.process import run_command


def _toolchain(architecture: str) -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler_name = "x86_64-w64-mingw32-gcc" if architecture == "x86-64" else "i686-w64-mingw32-gcc"
    compiler = shutil.which(compiler_name)
    if compiler is None and is_windows:
        compiler = shutil.which("gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a PE compiler and native Windows or Wine runtime are required")
    return compiler, runtime


def _build_fixture(directory: Path, architecture: str) -> tuple[Path, str | None]:
    compiler, runtime = _toolchain(architecture)
    source = directory / f"short_jump_{architecture.replace('-', '_')}.c"
    zero_register = "ecx" if architecture == "x86" else "rcx"
    zero_jump = "jecxz" if architecture == "x86" else "jrcxz"
    source.write_text(
        "__attribute__((noinline)) int check_flags(void) {\n"
        "  unsigned int result;\n"
        "  __asm__ volatile(\n"
        f'      "xor %%{zero_register}, %%{zero_register}\\n\\t"\n'
        '      "mov $0, %%eax\\n\\t"\n'
        '      "cmp $1, %%eax\\n\\t"\n'
        f'      "{zero_jump} 1f\\n\\t"\n'
        '      ".rept 8\\n\\tnop\\n\\t.endr\\n\\t"\n'
        '      "1:\\n\\t"\n'
        '      "setnz %%al\\n\\t"\n'
        '      "movzbl %%al, %%eax\\n\\t"\n'
        '      : "=a"(result) : : "cc");\n'
        "  return (int)result;\n"
        "}\n"
        "int main(void) { return check_flags() != 1; }\n",
        encoding="ascii",
    )
    target = directory / f"short_jump_{architecture.replace('-', '_')}.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", target, source], check=True, timeout=30)
    return target, runtime


def _execute(path: Path, runtime: str | None):
    command = [str(path)] if runtime is None else [runtime, str(path)]
    return run_command(command, timeout=30)


def _target_function(binary: Binary) -> dict[str, Any]:
    matches = [function for function in binary.get_functions() if "check_flags" in str(function.get("name", ""))]
    expect(len(matches) == 1, f"expected one check_flags function, found {matches!r}")
    return matches[0]


@pytest.mark.integration
@pytest.mark.parametrize("architecture", ("x86", "x86-64"))
def test_pe_short_jump_patching_probability_zero_is_full_image_noop(tmp_path: Path, architecture: str) -> None:
    target, runtime = _build_fixture(tmp_path, architecture)
    original_image = target.read_bytes()
    original = _execute(target, runtime)
    expect(original.returncode == 0, f"original PE {architecture} fixture failed: {original!r}")

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = ShortJumpPatchingPass({"probability": 0.0, "seed": 1337}).apply(binary)

    expect(result["total_patched"] == 0, f"probability=0 patched PE {architecture}: {result!r}")
    expect(target.read_bytes() == original_image, f"probability=0 changed PE {architecture} bytes")
    unchanged = _execute(target, runtime)
    expect((unchanged.returncode, unchanged.stdout) == (original.returncode, original.stdout))


@pytest.mark.integration
@pytest.mark.parametrize("architecture", ("x86", "x86-64"))
def test_pe_short_jump_patching_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, architecture: str
) -> None:
    target, runtime = _build_fixture(tmp_path, architecture)
    original_image = target.read_bytes()
    original = _execute(target, runtime)
    expect(original.returncode == 0, f"original PE {architecture} fixture failed: {original!r}")
    write_state: dict[str, int] = {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = _target_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state:
                write_state["address"] = address
                expect(original_write(address, data[:1]), f"could not inject partial PE {architecture} write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)

    expect(write_state, f"PE {architecture} fixture did not reach a short-jump write")
    expect(result["total_patched"] == 0, f"partial PE {architecture} short-jump write was counted: {result!r}")
    expect(not mutation_pass.get_records(), f"partial PE {architecture} write retained mutation records")
    expect(target.read_bytes() == original_image, f"partial PE {architecture} write did not restore the full image")
    handler = PEHandler(target)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], f"PE {architecture} rollback damaged integrity")
    restored = _execute(target, runtime)
    expect((restored.returncode, restored.stdout) == (original.returncode, original.stdout))
