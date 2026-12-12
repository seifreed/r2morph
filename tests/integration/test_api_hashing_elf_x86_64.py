"""Native ABI evidence for ELF x86-64 APIHashing."""

from __future__ import annotations

import os
import platform
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.api_hashing import APIHashingPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_CALLSITE_WRITE_ATTEMPT = 2


def _build_fixture(tmp_path: Path, compiler: str) -> Path:
    library_source = tmp_path / "printf_probe.S"
    library_source.write_text(
        ".text\n"
        ".globl printf\n"
        ".type printf,@function\n"
        "printf:\n"
        "    movzbl %al, %eax\n"
        "    ret\n"
        ".size printf, .-printf\n",
        encoding="ascii",
    )
    library = tmp_path / "libprintf_probe.so"
    run_command(
        [compiler, "-shared", "-fPIC", "-nostdlib", "-o", library, library_source],
        check=True,
        text=True,
        timeout=30,
    )

    source = tmp_path / "api_hashing_elf_x86_64.c"
    source.write_text(
        "#include <stdio.h>\n"
        '__attribute__((noinline)) int probe(void) { return printf("%.1f", 3.5); }\n'
        '__asm__(".text\\n.globl api_hashing_cave\\n.type api_hashing_cave,@function\\n'
        'api_hashing_cave:\\n jmp 1f\\n .rept 64\\n nop\\n .endr\\n1: ret\\n");\n'
        "int main(void) { return probe() == 1 ? 0 : 1; }\n",
        encoding="ascii",
    )
    executable = tmp_path / "api_hashing_elf_x86_64"
    run_command(
        [
            compiler,
            "-O0",
            "-fno-pie",
            "-no-pie",
            str(source),
            str(library),
            "-Wl,-rpath,$ORIGIN",
            "-o",
            executable,
        ],
        check=True,
        text=True,
        timeout=30,
    )
    return executable


@pytest.mark.integration
def test_elf_x86_64_api_hashing_preserves_variadic_rax_argument(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("APIHashing ELF x86-64 ABI proof requires native Linux x86-64")
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("APIHashing ELF x86-64 proof requires a C/assembler toolchain")

    executable = _build_fixture(tmp_path, compiler)
    original_bytes = executable.read_bytes()
    environment = os.environ.copy()
    environment["LD_LIBRARY_PATH"] = os.pathsep.join(
        value for value in (str(tmp_path), environment.get("LD_LIBRARY_PATH", "")) if value
    )
    original = run_command([executable], env=environment, text=True, timeout=30)
    expect(original.returncode == 0, f"ELF ABI probe failed before mutation: {original!r}")

    with Binary(executable, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = APIHashingPass({"api_list": ["printf"]})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    mutated = run_command([executable], env=environment, text=True, timeout=30)
    expect(result["imports_hashed"] == 1, f"ELF x86-64 printf import was not hashed: {result!r}")
    expect(result["resolver"] == "runtime_hash_dispatch", f"ELF x86-64 did not use runtime dispatch: {result!r}")
    expect(
        len(records) == 1 and "runtime hash dispatch" in records[0]["mutated_disasm"],
        f"ELF x86-64 did not record its runtime hash resolver: {records!r}",
    )
    expect(
        b"\x45\x3b\x1a" in bytes.fromhex(records[0]["mutated_bytes"]),
        "ELF x86-64 dispatcher did not compare the runtime hash table",
    )
    expect(
        executable.read_bytes() != original_bytes,
        "ELF x86-64 APIHashing reported success without changing the executable",
    )
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (0, "", ""),
        f"ELF x86-64 APIHashing changed native result or SysV variadic AL: {original=}, {mutated=}, {result=}",
    )


@pytest.mark.integration
def test_elf_x86_64_api_hashing_restores_dispatcher_after_callsite_write_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("APIHashing ELF x86-64 rollback proof requires native Linux x86-64")
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("APIHashing ELF x86-64 proof requires a C toolchain")

    executable = _build_fixture(tmp_path, compiler)
    original_bytes = executable.read_bytes()
    environment = os.environ.copy()
    environment["LD_LIBRARY_PATH"] = os.pathsep.join(
        value for value in (str(tmp_path), environment.get("LD_LIBRARY_PATH", "")) if value
    )
    original = run_command([executable], env=environment, text=True, timeout=30)
    expect(original.returncode == 0, f"ELF API-hashing fixture failed before mutation: {original!r}")

    with Binary(executable, writable=True) as binary:
        binary.analyze("aaa")
        real_write_bytes = binary.write_bytes
        write_attempts: list[tuple[int, int]] = []
        rejected_callsite_write = False

        def partially_reject_callsite_write(address: int, payload: bytes) -> bool:
            nonlocal rejected_callsite_write
            write_attempts.append((address, len(payload)))
            if len(write_attempts) == _CALLSITE_WRITE_ATTEMPT and not rejected_callsite_write:
                rejected_callsite_write = True
                if payload:
                    real_write_bytes(address, payload[:1])
                return False
            return real_write_bytes(address, payload)

        monkeypatch.setattr(binary, "write_bytes", partially_reject_callsite_write)
        mutation_pass = APIHashingPass({"api_list": ["printf"]})
        result = mutation_pass.apply(binary)
        binary.save()

    after = run_command([executable], env=environment, text=True, timeout=30)
    expect(rejected_callsite_write, f"ELF APIHashing did not reach the call-site write: {write_attempts!r}")
    expect(result["imports_hashed"] == 0, f"APIHashing accepted a partially rejected call-site write: {result!r}")
    expect(
        not mutation_pass.get_records(),
        f"APIHashing kept a record for a rolled-back dispatch: {mutation_pass.get_records()!r}",
    )
    expect(
        executable.read_bytes() == original_bytes,
        "APIHashing rollback left the dispatcher or call site modified",
    )
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (after.returncode, after.stdout, after.stderr)
        == (0, "", ""),
        f"APIHashing rollback changed the executable result: {original=}, {after=}, {result=}",
    )
