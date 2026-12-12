"""Native runtime checks for the self-modifying code decryptors."""

from __future__ import annotations

import platform
import select
import shutil
import subprocess
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from r2morph.platform.pe_handler import PEHandler
from tests.conftest import _compile_elf_x86_64_binary
from tests.utils.assertions import expect
from tests.utils.process import run_command

_ELF_X86_64_SOURCE = """
.text
.globl _start
.type _start,@function
_start:
    call compute
    movl %eax, %edi
    movl $60, %eax
    syscall
.size _start, .-_start
.type compute,@function
compute:
    movl $40, %eax
    addl $2, %eax
    movl %eax, %ecx
    addl $0, %ecx
    movl %ecx, %eax
    ret
.size compute, .-compute
.section .cave,"ax",@progbits
.space 512, 0x90
"""
_ELF_X86_64_PERMISSION_SOURCE = """
.text
.globl _start
.type _start,@function
_start:
    call compute
    movl $1, %eax
    movl $1, %edi
    leaq ready_message(%rip), %rsi
    movl $6, %edx
    syscall
    movl $34, %eax
    syscall
    movl $60, %eax
    xorl %edi, %edi
    syscall
.size _start, .-_start
.type compute,@function
compute:
    movl $40, %eax
    addl $2, %eax
    movl %eax, %ecx
    addl $0, %ecx
    movl %ecx, %eax
    ret
.size compute, .-compute
.section .cave,"ax",@progbits
.space 512, 0x90
.section .rodata
ready_message:
    .ascii "READY\\n"
"""

_PE_X86_SOURCE = """
#include <windows.h>
#include <stdint.h>

__asm__(".section .text\\n.Lself_modifying_code_cave:\\n.rept 4096\\n nop\\n.endr\\n.text\\n");

__attribute__((noinline, naked)) int encrypted_target(int value) {
    __asm__ volatile(
        "pushl %ebp\\n"
        "movl %esp, %ebp\\n"
        "nop\\n"
        "nop\\n"
        "movl 8(%ebp), %eax\\n"
        "addl $14, %eax\\n"
        "nop\\n"
        "nop\\n"
        "nop\\n"
        "nop\\n"
        "popl %ebp\\n"
        "ret\\n"
    );
}

int main(void) {
    DWORD probe_old_protection = 0;
    DWORD probe_restored_protection = 0;
    LPVOID target_page = (LPVOID)((uintptr_t)encrypted_target & ~(uintptr_t)0xfff);
    if (!VirtualProtect(target_page, 17, PAGE_EXECUTE_READWRITE, &probe_old_protection)) return 50;
    if (!VirtualProtect(target_page, 17, probe_old_protection, &probe_restored_protection)) return 51;
    DWORD old_protection = 0;
    MEMORY_BASIC_INFORMATION before_page = {0};
    MEMORY_BASIC_INFORMATION after_page = {0};
    VirtualQuery((LPCVOID)encrypted_target, &before_page, sizeof(before_page));
    SetLastError(0x1234);
    int result = encrypted_target(28);
    DWORD last_error = GetLastError();
    VirtualQuery((LPCVOID)encrypted_target, &after_page, sizeof(after_page));
    VirtualProtect(&old_protection, sizeof(old_protection), PAGE_READWRITE, &old_protection);
    return result == 42 && last_error == 0x1234 && before_page.Protect == after_page.Protect ? 42 : 43;
}
"""
_PE_X64_SOURCE = """
#include <windows.h>
#include <stdint.h>

__asm__(".section .text\\n.Lself_modifying_code_cave:\\n.rept 4096\\n nop\\n.endr\\n.text\\n");

__attribute__((noinline, naked)) int encrypted_target(int value) {
    __asm__ volatile(
        "movl %ecx, %eax\\n"
        "addl $14, %eax\\n"
        ".rept 20\\n"
        "nop\\n"
        ".endr\\n"
        "ret\\n"
    );
}

int main(void) {
    DWORD probe_old_protection = 0;
    DWORD probe_restored_protection = 0;
    LPVOID target_page = (LPVOID)((uintptr_t)encrypted_target & ~(uintptr_t)0xfff);
    if (!VirtualProtect(target_page, 31, PAGE_EXECUTE_READWRITE, &probe_old_protection)) return 50;
    if (!VirtualProtect(target_page, 31, probe_old_protection, &probe_restored_protection)) return 51;
    MEMORY_BASIC_INFORMATION before_page = {0};
    MEMORY_BASIC_INFORMATION after_page = {0};
    VirtualQuery((LPCVOID)encrypted_target, &before_page, sizeof(before_page));
    SetLastError(0x1234);
    int result = encrypted_target(28);
    DWORD last_error = GetLastError();
    VirtualQuery((LPCVOID)encrypted_target, &after_page, sizeof(after_page));
    return result == 42 && last_error == 0x1234 && before_page.Protect == after_page.Protect ? 42 : 43;
}
"""
_EXPECTED_PE_RESULT = 42
_MAX_PE32_ADDRESS = (1 << 32) - 1


def _pe_x86_toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("i686-w64-mingw32-gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a 32-bit PE compiler and a native Windows or Wine runtime are required")
    return compiler, runtime


def _compile_pe_x86(tmp_path: Path, name: str, *linker_flags: str) -> Path:
    compiler, _runtime = _pe_x86_toolchain()
    source_path = tmp_path / f"{name}.c"
    binary_path = tmp_path / f"{name}.exe"
    source_path.write_text(_PE_X86_SOURCE, encoding="ascii")
    run_command(
        [
            compiler,
            "-O0",
            "-fno-stack-protector",
            *[f"-Wl,{flag}" for flag in linker_flags],
            str(source_path),
            "-o",
            str(binary_path),
        ],
        check=True,
    )
    return binary_path


def _pe_x64_toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("x86_64-w64-mingw32-gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a 64-bit PE compiler and a native Windows or Wine runtime are required")
    return compiler, runtime


def _compile_pe_x64(tmp_path: Path, name: str, *linker_flags: str) -> Path:
    compiler, _runtime = _pe_x64_toolchain()
    source_path = tmp_path / f"{name}.c"
    binary_path = tmp_path / f"{name}.exe"
    source_path.write_text(_PE_X64_SOURCE, encoding="ascii")
    run_command(
        [
            compiler,
            "-O0",
            "-fno-stack-protector",
            *[f"-Wl,{flag}" for flag in linker_flags],
            str(source_path),
            "-o",
            str(binary_path),
        ],
        check=True,
    )
    return binary_path


def _run_pe_x86(binary_path: Path, runtime: str | None):
    command = [str(binary_path)] if runtime is None else [runtime, str(binary_path)]
    return run_command(command, timeout=30)


def _run_pe_x64(binary_path: Path, runtime: str | None):
    command = [str(binary_path)] if runtime is None else [runtime, str(binary_path)]
    return run_command(command, timeout=30)


def test_elf_x86_64_self_modifying_code_preserves_native_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native Linux x86-64 is required to execute the mprotect syscall stub")

    binary_path = _compile_elf_x86_64_binary(tmp_path, "elf_x86_64_self_modifying", _ELF_X86_64_SOURCE)
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337}).apply(binary)

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["functions_encrypted"] == 1, f"ELF x86-64 function was not encrypted: {result!r}")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF x86-64 self-modifying-code stub changed native execution",
    )


@pytest.mark.integration
def test_elf_x86_64_self_modifying_code_restores_text_page_to_rx(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native Linux x86-64 is required to inspect the decrypted page permissions")

    binary_path = _compile_elf_x86_64_binary(tmp_path, "elf_x86_64_self_modifying_rx", _ELF_X86_64_PERMISSION_SOURCE)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        target = next(function for function in binary.get_functions() if function.get("name") == "sym.compute")
        target_address = int(target["addr"])
        mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)
    expect(result["functions_encrypted"] == 1, f"ELF x86-64 target was not encrypted: {result!r}")

    process = subprocess.Popen(  # noqa: S603 - executes only the local compiler-built fixture
        [binary_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    try:
        expect(process.stdout is not None, "the process did not expose a synchronization pipe")
        if process.stdout is None:
            return
        ready, _, _ = select.select([process.stdout], [], [], 5)
        expect(bool(ready), "the process did not finish decrypting the target in time")
        if not ready:
            return
        expect(process.stdout.readline() == "READY\n", "the decrypted target did not return to the entry point")

        permissions = None
        for line in Path(f"/proc/{process.pid}/maps").read_text(encoding="utf-8").splitlines():
            address_range, page_permissions, *_rest = line.split(maxsplit=2)
            start_text, end_text = address_range.split("-", maxsplit=1)
            if int(start_text, 16) <= target_address < int(end_text, 16):
                permissions = page_permissions
                break
        expect(permissions == "r-xp", f"decrypted code page must return to read/execute only, got {permissions!r}")
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        if process.stdout is not None:
            process.stdout.close()
        if process.stderr is not None:
            process.stderr.close()


def test_pe_x86_self_modifying_code_preserves_native_result(tmp_path: Path) -> None:
    _compiler, runtime = _pe_x86_toolchain()
    binary_path = _compile_pe_x86(
        tmp_path,
        "pe_x86_self_modifying",
        "--disable-dynamicbase",
        "--disable-reloc-section",
        "--image-base,0x400000",
    )
    runtime_info = PEHandler(binary_path).get_fixed_x86_virtual_protect_iat()
    original = _run_pe_x86(binary_path, runtime)

    mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        r2_image_base = (binary.r2.cmdj("ij") or {}).get("bin", {}).get("baddr")
        compute = next(
            function for function in binary.get_functions() if function.get("name") == "sym._encrypted_target"
        )
        result = mutation_pass.apply(binary)

    mutated = _run_pe_x86(binary_path, runtime)
    expect(result["functions_encrypted"] == 1, f"PE x86 function was not encrypted: {result!r}")
    expect(
        len(mutation_pass.get_records()) == 1 and mutation_pass.get_records()[0].function_address == compute["addr"],
        "PE x86 self-modifying code encrypted a function other than the fixture target",
    )
    expect(
        original.returncode == mutated.returncode == _EXPECTED_PE_RESULT,
        "PE x86 self-modifying-code stub changed native execution: "
        f"original={original!r}, mutated={mutated!r}, runtime={runtime_info!r}, "
        f"r2_baddr={r2_image_base!r}, target={compute['addr']:#x}, "
        f"record={mutation_pass.get_records()[0]!r}",
    )


def test_pe_x64_self_modifying_code_preserves_native_result_and_text_bounds(tmp_path: Path) -> None:
    _compiler, runtime = _pe_x64_toolchain()
    binary_path = _compile_pe_x64(
        tmp_path,
        "pe_x64_self_modifying",
        "--disable-dynamicbase",
        "--disable-reloc-section",
        "--image-base,0x140000000",
    )
    handler = PEHandler(binary_path)
    runtime_info = handler.get_fixed_x64_virtual_protect_iat()
    original = _run_pe_x64(binary_path, runtime)
    original_bytes = binary_path.read_bytes()
    original_sections = handler.get_sections()
    text_section = next(section for section in original_sections if section["name"] == ".text")
    mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        target = next(function for function in binary.get_functions() if function.get("name") == "sym.encrypted_target")
        result = mutation_pass.apply(binary)

    mutated_bytes = binary_path.read_bytes()
    mutated = _run_pe_x64(binary_path, runtime)
    changed_offsets = [
        index
        for index, (before, after) in enumerate(zip(original_bytes, mutated_bytes, strict=True))
        if before != after
    ]
    text_start = text_section["offset"]
    text_end = text_start + text_section["raw_size"]
    expect(
        runtime_info is not None and runtime_info[0] > _MAX_PE32_ADDRESS,
        f"PE32+ IAT was not parsed at 64 bits: {runtime_info!r}",
    )
    expect(result["functions_encrypted"] == 1, f"PE x64 function was not encrypted: {result!r}")
    record = mutation_pass.get_records()[0] if mutation_pass.get_records() else None
    cave_address = record.metadata["cave_address"] if record is not None else 0
    image_base = runtime_info[0] if runtime_info is not None else 0
    cave_rva = cave_address - image_base if image_base and cave_address >= image_base else cave_address
    expect(
        record is not None
        and record.function_address == target["addr"]
        and text_section["virtual_address"] <= cave_rva
        and cave_rva + record.metadata["stub_size"] <= text_section["virtual_address"] + text_section["virtual_size"],
        "PE x64 self-modifying code encrypted an unexpected function or failed to place the stub in a cave: "
        f"target={target!r}, records={mutation_pass.get_records()!r}, result={result!r}",
    )
    expect(
        len(original_bytes) == len(mutated_bytes)
        and changed_offsets
        and all(text_start <= offset < text_end for offset in changed_offsets)
        and PEHandler(binary_path).get_sections() == original_sections,
        "PE x64 self-modifying code changed bytes outside the existing .text section",
    )
    expect(
        original.returncode == mutated.returncode == _EXPECTED_PE_RESULT,
        "PE x64 decryptor changed the result, last-error state, or page protection: "
        f"original={original!r}, mutated={mutated!r}, runtime={runtime_info!r}, target={target!r}",
    )


@pytest.mark.parametrize(
    "linker_flags",
    [
        (),
        ("--disable-dynamicbase",),
    ],
    ids=("aslr-enabled", "relocations-present"),
)
def test_pe_x86_self_modifying_code_fails_closed_for_relocatable_images(
    tmp_path: Path,
    linker_flags: tuple[str, ...],
) -> None:
    binary_path = _compile_pe_x86(tmp_path, "pe_x86_relocatable", *linker_flags)
    original_bytes = binary_path.read_bytes()
    mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)

    expect(result["functions_encrypted"] == 0, f"relocatable PE x86 image was mutated: {result!r}")
    expect(not mutation_pass.get_records(), "relocatable PE x86 image produced a mutation record")
    expect(binary_path.read_bytes() == original_bytes, "relocatable PE x86 image was modified")


def test_pe_x86_self_modifying_code_fails_closed_without_verified_virtual_protect_import(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compiler, _runtime = _pe_x86_toolchain()
    source_path = tmp_path / "pe_x86_without_virtual_protect.c"
    binary_path = tmp_path / "pe_x86_without_virtual_protect.exe"
    source_path.write_text(
        "__attribute__((noinline)) int encrypted_target(int value) { "
        '__asm__ volatile("nop; nop; nop; nop; nop; nop; nop; nop"); return value + 14; }\n'
        "int main(void) { return encrypted_target(28) == 42 ? 42 : 43; }\n",
        encoding="ascii",
    )
    run_command(
        [
            compiler,
            "-O0",
            "-fno-stack-protector",
            "-Wl,--disable-dynamicbase",
            "-Wl,--disable-reloc-section",
            "-Wl,--image-base,0x400000",
            str(source_path),
            "-o",
            str(binary_path),
        ],
        check=True,
    )
    original_bytes = binary_path.read_bytes()
    mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
    monkeypatch.setattr(PEHandler, "get_fixed_x86_virtual_protect_iat", lambda _handler: None)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)

    expect(result["functions_encrypted"] == 0, f"PE without a verified VirtualProtect IAT was mutated: {result!r}")
    expect(not mutation_pass.get_records(), "PE without a verified VirtualProtect IAT produced a mutation record")
    expect(binary_path.read_bytes() == original_bytes, "PE without a verified VirtualProtect IAT was modified")


def test_self_modifying_code_fails_closed_for_relocatable_pe32_plus(tmp_path: Path) -> None:
    _compiler = shutil.which("x86_64-w64-mingw32-gcc")
    if _compiler is None:
        pytest.skip("a PE32+ compiler is required to validate the unsupported format guard")
    source_path = tmp_path / "pe_x64.c"
    binary_path = tmp_path / "pe_x64.exe"
    source_path.write_text(
        "#include <windows.h>\n"
        "int main(void) { DWORD old = 0; return VirtualProtect(&old, sizeof(old), "
        "PAGE_READWRITE, &old) ? 0 : 1; }\n",
        encoding="ascii",
    )
    run_command([_compiler, str(source_path), "-o", str(binary_path)], check=True)
    original_bytes = binary_path.read_bytes()
    mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)

    expect(
        result["functions_encrypted"] == 0,
        f"PE32+ image was mutated: {result!r}",
    )
    expect(not mutation_pass.get_records(), "PE32+ image produced a mutation record")
    expect(binary_path.read_bytes() == original_bytes, "PE32+ image was modified")


def test_pe_x86_self_modifying_code_requires_virtual_protect_iat(tmp_path: Path) -> None:
    compiler, _runtime = _pe_x86_toolchain()
    source_path = tmp_path / "pe_x86_without_virtual_protect.c"
    binary_path = tmp_path / "pe_x86_without_virtual_protect.exe"
    source_path.write_text(
        "int candidate(int value) { return value + 1; }\n" "int main(void) { return candidate(41); }\n",
        encoding="ascii",
    )
    run_command(
        [
            compiler,
            "-O0",
            "-Wl,--disable-dynamicbase",
            "-Wl,--disable-reloc-section",
            "-Wl,--image-base,0x400000",
            str(source_path),
            "-o",
            str(binary_path),
        ],
        check=True,
    )
    original_bytes = binary_path.read_bytes()
    mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)

    expect(result["functions_encrypted"] == 0, f"PE without VirtualProtect IAT was mutated: {result!r}")
    expect(not mutation_pass.get_records(), "PE without VirtualProtect IAT produced a mutation record")
    expect(binary_path.read_bytes() == original_bytes, "PE without VirtualProtect IAT was modified")
