"""Native Windows evidence for direct PE x86 export resolution by API hash."""

from __future__ import annotations

import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect
from tests.utils.process import run_command

_PARTIAL_STUB_WRITE_LENGTH = 3
_SUCCESS_EXIT_CODE = 42
_POISONED_EXIT_CODE = 99


def _toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("i686-w64-mingw32-gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a 32-bit PE compiler and a native Windows or Wine runtime are required")
    return compiler, runtime


def _run_pe(path: Path, runtime: str | None, *arguments: str) -> subprocess.CompletedProcess[Any]:
    command = [str(path), *arguments] if runtime is None else [runtime, str(path), *arguments]
    return run_command(command, timeout=30)


def _build_fixture(tmp_path: Path) -> tuple[Path, str | None]:
    compiler, runtime = _toolchain()
    source = tmp_path / "api_hashing_x86_direct_export.c"
    source.write_text(
        "#include <windows.h>\n"
        "#include <stdint.h>\n"
        "#include <string.h>\n"
        "static DWORD WINAPI poisoned_getpid(void) { return 0xdeadbeefU; }\n"
        '__asm__(".section .text$zz\\n.Lapi_hashing_cave:\\n'
        ' jmp 1f\\n.rept 4096\\n nop\\n.endr\\n1: ret\\n");\n'
        "__attribute__((naked, noinline)) static DWORD direct_getpid(void) {\n"
        '    __asm__ volatile("call *__imp__GetCurrentProcessId@0\\n\\tret");\n'
        "}\n"
        "static int poison_getpid_iat(void) {\n"
        "    BYTE *image = (BYTE *)GetModuleHandleA(NULL);\n"
        "    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)image;\n"
        "    IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(image + dos->e_lfanew);\n"
        "    IMAGE_DATA_DIRECTORY directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];\n"
        "    IMAGE_IMPORT_DESCRIPTOR *descriptor = (IMAGE_IMPORT_DESCRIPTOR *)(image + directory.VirtualAddress);\n"
        "    for (; descriptor->Name != 0; ++descriptor) {\n"
        "        DWORD names_rva = descriptor->OriginalFirstThunk != 0 ?\n"
        "                         descriptor->OriginalFirstThunk : descriptor->FirstThunk;\n"
        "        IMAGE_THUNK_DATA32 *names = (IMAGE_THUNK_DATA32 *)(image + names_rva);\n"
        "        IMAGE_THUNK_DATA32 *iat = (IMAGE_THUNK_DATA32 *)(image + descriptor->FirstThunk);\n"
        "        for (; names->u1.AddressOfData != 0; ++names, ++iat) {\n"
        "            if (IMAGE_SNAP_BY_ORDINAL32(names->u1.Ordinal)) continue;\n"
        "            IMAGE_IMPORT_BY_NAME *import = (IMAGE_IMPORT_BY_NAME *)(image + names->u1.AddressOfData);\n"
        '            if (strcmp((const char *)import->Name, "GetCurrentProcessId") == 0) {\n'
        "                DWORD old_protection = 0;\n"
        "                if (!VirtualProtect(&iat->u1.Function, sizeof(iat->u1.Function),\n"
        "                                    PAGE_READWRITE, &old_protection)) return 0;\n"
        "                iat->u1.Function = (DWORD)(uintptr_t)&poisoned_getpid;\n"
        "                DWORD ignored = 0;\n"
        "                VirtualProtect(&iat->u1.Function, sizeof(iat->u1.Function), old_protection, &ignored);\n"
        "                return 1;\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
        "int main(int argc, char **argv) {\n"
        "    DWORD expected = direct_getpid();\n"
        "    if (expected <= 1 || expected == 0xdeadbeefU) return 10;\n"
        '    if (argc > 1 && strcmp(argv[1], "poison") == 0) {\n'
        "        if (!poison_getpid_iat()) return 11;\n"
        "        return direct_getpid() == expected ? 42 : 99;\n"
        "    }\n"
        "    return 42;\n"
        "}\n",
        encoding="ascii",
    )
    path = tmp_path / "api_hashing_x86_direct_export.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(path), str(source)], check=True)
    original = _run_pe(path, runtime)
    expect(
        original.returncode == _SUCCESS_EXIT_CODE and original.stdout == b"",
        f"direct-export fixture failed before mutation: {original!r}",
    )
    poisoned_original = _run_pe(path, runtime, "poison")
    expect(
        poisoned_original.returncode == _POISONED_EXIT_CODE and poisoned_original.stdout == b"",
        "fixture did not prove the IAT poison changes the unmutated call result: "
        f"rc={poisoned_original.returncode}, stdout={poisoned_original.stdout!r}, "
        f"stderr={poisoned_original.stderr!r}",
    )
    return path, runtime


def _mutate(path: Path) -> tuple[APIHashingPass, dict[str, Any]]:
    mutation_pass = APIHashingPass(config={"api_list": ["GetCurrentProcessId"], "arch": "x86"})
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        imports = [item for item in mutation_pass._find_imports(binary) if item["name"] == "GetCurrentProcessId"]
        expect(len(imports) == 1, f"expected one GetCurrentProcessId import: {imports!r}")
        expect(imports[0].get("pe_fallback_verified") is True, f"fixture lacks verified fallback: {imports!r}")
        expect(imports[0].get("pe_fallback_is_iat") is True, f"fixture is not the IAT-fallback path: {imports!r}")
        result = mutation_pass.apply(binary)
        binary.save()
    handler = PEHandler(path)
    expect(handler.fix_checksum(), "failed to repair the PE checksum after API hashing")
    expect(handler.validate_integrity()[0], "PE integrity validation failed after API hashing")
    return mutation_pass, result


@pytest.mark.integration
def test_api_hashing_pe_x86_resolves_direct_kernel32_export_despite_poisoned_iat(tmp_path: Path) -> None:
    path, runtime = _build_fixture(tmp_path)
    mutation_pass, result = _mutate(path)
    expect(result.get("imports_hashed") == 1, f"GetCurrentProcessId was not hashed: {result!r}")
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one API-hash mutation record: {records!r}")
    call_sites = records[0].metadata.get("patched_call_sites", [])
    expect(call_sites, "direct export fixture produced no patched import callsite")
    expect(
        all(bytes.fromhex(site["original_bytes"]).startswith(b"\xff\x15") for site in call_sites),
        f"fixture did not patch the direct-IAT callsite: {call_sites!r}",
    )
    mutated = _run_pe(path, runtime, "poison")
    expect(
        mutated.returncode == _SUCCESS_EXIT_CODE and mutated.stdout == b"",
        "PE x86 resolver did not find the direct kernel32 export by hash after the IAT was poisoned: "
        f"rc={mutated.returncode}, stdout={mutated.stdout!r}, stderr={mutated.stderr!r}",
    )


@pytest.mark.integration
def test_api_hashing_pe_x86_direct_export_empty_api_list_is_full_image_noop(tmp_path: Path) -> None:
    path, runtime = _build_fixture(tmp_path)
    original_image = path.read_bytes()
    mutation_pass = APIHashingPass(config={"api_list": [], "arch": "x86"})
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result.get("imports_hashed") == 0, f"empty API list changed import count: {result!r}")
    expect(not mutation_pass.get_records(), "empty API list retained mutation records")
    expect(path.read_bytes() == original_image, "empty API list changed the full PE image")
    after = _run_pe(path, runtime)
    expect(
        after.returncode == _SUCCESS_EXIT_CODE and after.stdout == b"",
        f"no-op changed fixture execution: {after!r}",
    )


@pytest.mark.integration
def test_api_hashing_pe_x86_direct_export_partial_stub_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, runtime = _build_fixture(tmp_path)
    original_image = path.read_bytes()
    mutation_pass = APIHashingPass(config={"api_list": ["GetCurrentProcessId"], "arch": "x86"})
    partial_writes: list[tuple[int, bytes]] = []
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        original_write = binary.write_bytes
        injected = False

        def partial_stub_write(address: int, data: bytes) -> bool:
            nonlocal injected
            if not injected:
                injected = True
                before = binary.read_bytes(address, len(data))
                expect(len(data) > _PARTIAL_STUB_WRITE_LENGTH and data != before, "unexpected resolver-stub write")
                expect(
                    original_write(address, data[:_PARTIAL_STUB_WRITE_LENGTH]),
                    "could not inject a partial resolver-stub write",
                )
                partial_writes.append((address, bytes(data)))
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_stub_write)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(injected and partial_writes, "API hashing did not reach the injected stub write failure")
    expect(result.get("imports_hashed") == 0, f"failed mutation was counted: {result!r}")
    expect(not records, f"failed mutation retained records: {records!r}")
    expect(path.read_bytes() == original_image, "partial stub failure did not restore the full PE image")
    restored = _run_pe(path, runtime)
    expect(
        restored.returncode == _SUCCESS_EXIT_CODE and restored.stdout == b"",
        f"rollback changed execution: {restored!r}",
    )
