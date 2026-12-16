import platform
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.platform.pe_handler import PEHandler
from tests.integration.test_api_hashing_pe_x86_relative_jump_thunk import (
    verify_api_hashing_pe_x86_one_relative_jump_thunk_native_parity,
    verify_api_hashing_pe_x86_relative_jump_thunk_partial_stub_write_rolls_back,
    verify_api_hashing_pe_x86_relative_jump_thunk_unconfigured_is_full_image_noop,
)
from tests.integration.test_api_hashing_pe_x86_two_relative_jump_hops import (
    verify_api_hashing_pe_x86_two_relative_jump_hops_enforces_limit,
    verify_api_hashing_pe_x86_two_relative_jump_hops_fails_closed,
    verify_api_hashing_pe_x86_two_relative_jump_hops_native_parity,
    verify_api_hashing_pe_x86_two_relative_jump_hops_noop,
    verify_api_hashing_pe_x86_two_relative_jump_hops_rollback,
)
from tests.utils.assertions import expect
from tests.utils.process import run_command

_IMAGE_REL_BASED_ABSOLUTE = 0
_IMAGE_REL_BASED_HIGHLOW = 3
_RELOCATION_TYPE_SHIFT = 12
_PARTIAL_STUB_WRITE_LENGTH = 3


def _pe_x86_toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("i686-w64-mingw32-gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a 32-bit PE compiler and a native Windows or Wine runtime are required")
    return compiler, runtime


def _run_pe(binary_path: Path, runtime: str | None) -> subprocess.CompletedProcess[Any]:
    command = [str(binary_path)] if runtime is None else [runtime, str(binary_path)]
    return run_command(command, timeout=30)


def _build_api_hashing_pe_x86_direct_iat_fixture(
    tmp_path: Path,
    *,
    call_through_import_thunk: bool = False,
) -> tuple[Path, str | None, subprocess.CompletedProcess[Any]]:
    compiler, runtime = _pe_x86_toolchain()
    source = tmp_path / (
        "api_hashing_x86_import_thunk.c" if call_through_import_thunk else "api_hashing_x86_direct_iat.c"
    )
    call_instruction = (
        "call _GetCurrentProcessId@0" if call_through_import_thunk else "call *__imp__GetCurrentProcessId@0"
    )
    source.write_text(
        "#include <windows.h>\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        '__asm__(".section .text$zz\\n.Lapi_hashing_cave:\\n'
        ' jmp 1f\\n.rept 4096\\n nop\\n.endr\\n1: ret\\n");\n'
        "__attribute__((naked, noinline)) static DWORD direct_getpid(void) {\n"
        f'    __asm__ volatile("{call_instruction}\\n\\tret");\n'
        "}\n"
        "static LONG CALLBACK report_access_violation(PEXCEPTION_POINTERS error) {\n"
        "    if (error != NULL && error->ExceptionRecord != NULL && "
        "error->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {\n"
        "        ULONG_PTR *info = error->ExceptionRecord->ExceptionInformation;\n"
        '        fprintf(stderr, "access violation: exception=%p eip=%p operation=%llu address=%p '
        'eax=%p ebx=%p ecx=%p edx=%p esi=%p edi=%p ebp=%p esp=%p\\n", '
        "error->ExceptionRecord->ExceptionAddress, (void *)error->ContextRecord->Eip, "
        "(unsigned long long)info[0], (void *)info[1], (void *)error->ContextRecord->Eax, "
        "(void *)error->ContextRecord->Ebx, (void *)error->ContextRecord->Ecx, "
        "(void *)error->ContextRecord->Edx, (void *)error->ContextRecord->Esi, "
        "(void *)error->ContextRecord->Edi, (void *)error->ContextRecord->Ebp, "
        "(void *)error->ContextRecord->Esp);\n"
        "        fflush(stderr);\n"
        "    }\n"
        "    return EXCEPTION_CONTINUE_SEARCH;\n"
        "}\n"
        "static void report_import_target(void) {\n"
        '    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");\n'
        '    FARPROC expected = GetProcAddress(kernel32, "GetCurrentProcessId");\n'
        "    FARPROC imported = (FARPROC)GetCurrentProcessId;\n"
        "    DWORD peb_image = 0;\n"
        '    __asm__ volatile("movl %%fs:0x30, %%eax\\n\\tmovl 0x8(%%eax), %0" '
        ': "=r"(peb_image) : : "eax");\n'
        '    fprintf(stderr, "API target: expected=%p imported=%p image=%p peb=%p module=%p\\n", '
        "expected, imported, GetModuleHandleA(NULL), (void *)(ULONG_PTR)peb_image, kernel32);\n"
        "    BYTE *image = (BYTE *)GetModuleHandleA(NULL);\n"
        "    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)image;\n"
        "    IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(image + dos->e_lfanew);\n"
        "    IMAGE_DATA_DIRECTORY imports = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];\n"
        "    IMAGE_IMPORT_DESCRIPTOR *descriptor = (IMAGE_IMPORT_DESCRIPTOR *)(image + imports.VirtualAddress);\n"
        "    for (; descriptor->Name != 0; ++descriptor) {\n"
        "        DWORD names_rva = descriptor->OriginalFirstThunk != 0 ?\n"
        "                         descriptor->OriginalFirstThunk : descriptor->FirstThunk;\n"
        "        IMAGE_THUNK_DATA32 *names = (IMAGE_THUNK_DATA32 *)(image + names_rva);\n"
        "        IMAGE_THUNK_DATA32 *iat = (IMAGE_THUNK_DATA32 *)(image + descriptor->FirstThunk);\n"
        "        for (; names->u1.AddressOfData != 0; ++names, ++iat) {\n"
        "            if (IMAGE_SNAP_BY_ORDINAL32(names->u1.Ordinal)) continue;\n"
        "            IMAGE_IMPORT_BY_NAME *import = (IMAGE_IMPORT_BY_NAME *)(image + names->u1.AddressOfData);\n"
        '            if (strcmp((const char *)import->Name, "GetCurrentProcessId") == 0) {\n'
        '                fprintf(stderr, "IAT slot: address=%p value=%p\\n", &iat->u1.Function, '
        "(void *)(ULONG_PTR)iat->u1.Function);\n"
        "                return;\n"
        "            }\n"
        "        }\n"
        "    }\n"
        '    fprintf(stderr, "IAT slot: GetCurrentProcessId not found\\n");\n'
        "}\n"
        "int main(void) {\n"
        "    AddVectoredExceptionHandler(1, report_access_violation);\n"
        "    report_import_target();\n"
        "    return direct_getpid() != 0 ? 42 : 1;\n"
        "}\n",
        encoding="ascii",
    )
    binary_path = tmp_path / (
        "api_hashing_x86_import_thunk.exe" if call_through_import_thunk else "api_hashing_x86_direct_iat.exe"
    )
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)
    expect(
        (original.returncode, original.stdout) == (42, b""),
        "PE x86 direct-IAT fixture failed before mutation: "
        f"rc={original.returncode}, stdout={original.stdout!r}, stderr={original.stderr!r}",
    )
    import_target = re.search(
        rb"API target: expected=([0-9a-fA-F]+).*image=([0-9a-fA-F]+) peb=([0-9a-fA-F]+)", original.stderr
    )
    iat_target = re.search(rb"IAT slot: address=([0-9a-fA-F]+) value=([0-9a-fA-F]+)", original.stderr)
    expect(import_target is not None, f"fixture did not report the expected API target: {original.stderr!r}")
    expect(
        int(import_target.group(2), 16) == int(import_target.group(3), 16),
        f"PEB.ImageBaseAddress differs from GetModuleHandle(NULL): {original.stderr!r}",
    )
    expect(iat_target is not None, f"fixture did not report the direct IAT slot: {original.stderr!r}")
    expect(
        int(iat_target.group(2), 16) == int(import_target.group(1), 16),
        f"fixture IAT target differs from GetProcAddress: {original.stderr!r}",
    )
    return binary_path, runtime, original


@pytest.mark.integration
def test_api_hashing_pe_x86_resolves_unnamed_import_thunk(tmp_path: Path) -> None:
    binary_path, runtime, original = _build_api_hashing_pe_x86_direct_iat_fixture(
        tmp_path, call_through_import_thunk=True
    )
    api_hashing = APIHashingPass(config={"api_list": ["GetCurrentProcessId"], "arch": "x86"})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        imports = api_hashing._find_imports(binary)
        imported = next(item for item in imports if item["name"] == "GetCurrentProcessId")
        result = api_hashing.apply(binary)
        records = api_hashing.get_records()
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum(), "failed to repair the PE checksum after API hashing")
    expect(handler.validate_integrity()[0], "PE integrity validation failed after API hashing")
    mutated = _run_pe(binary_path, runtime)
    expect(
        imported["pe_fallback_verified"] is True
        and imported["pe_fallback_is_iat"] is False
        and len(imported["pe_verified_call_sites"]) == 1
        and imported["address"] == imported["xref_addresses"][0]
        and result["imports_hashed"] == 1
        and len(records) == 1
        and (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout) == (42, b""),
        f"PE x86 unnamed import thunk was not resolved safely: imported={imported!r}, result={result!r}, "
        f"records={records!r}, original={original.stderr!r}, mutated={mutated.stderr!r}",
    )
    verify_api_hashing_pe_x86_one_relative_jump_thunk_native_parity(tmp_path)
    verify_api_hashing_pe_x86_two_relative_jump_hops_native_parity(tmp_path)


@pytest.mark.integration
def test_api_hashing_pe_x86_direct_iat_fallback_preserves_native_execution(tmp_path: Path) -> None:
    binary_path, runtime, original = _build_api_hashing_pe_x86_direct_iat_fixture(tmp_path)
    api_hashing = APIHashingPass(config={"api_list": ["GetCurrentProcessId"], "arch": "x86"})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        imported = next(item for item in api_hashing._find_imports(binary) if item["name"] == "GetCurrentProcessId")
        imported_xrefs = APIHashingPass._find_import_xrefs(binary, imported)
        expect(
            imported.get("pe_fallback_verified") is True and imported.get("pe_fallback_is_iat") is True,
            f"fixture did not select the verified direct-IAT fallback: {imported!r}",
        )
        expect(imported_xrefs[0], f"verified direct-IAT callsite lookup failed: {imported_xrefs!r}")
        result = api_hashing.apply(binary)
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum(), "failed to repair the PE checksum after API hashing")
    expect(handler.validate_integrity()[0], "PE integrity validation failed after API hashing")
    mutated = _run_pe(binary_path, runtime)
    expect(
        result["imports_hashed"] == 1,
        f"PE x86 API hashing did not patch GetCurrentProcessId: {result!r}",
    )

    records = api_hashing.get_records()
    call_sites = [site for record in records for site in record.metadata["patched_call_sites"]]
    resolver_details = [
        {
            "start": hex(record.start_address),
            "bytes": record.mutated_bytes,
            "patched_call_sites": record.metadata.get("patched_call_sites", []),
        }
        for record in records
    ]
    expect(call_sites, "PE x86 API hashing emitted no patched call-site evidence")
    expect(
        all(bytes.fromhex(site["original_bytes"]).startswith(b"\xff\x15") for site in call_sites),
        f"fixture did not exercise a direct IAT call site: {call_sites!r}",
    )
    expect(
        all(
            "relocation_address" in site
            and int.from_bytes(bytes.fromhex(site["relocation_original_bytes"]), "little") >> _RELOCATION_TYPE_SHIFT
            == _IMAGE_REL_BASED_HIGHLOW
            and int.from_bytes(bytes.fromhex(site["relocation_patched_bytes"]), "little") >> _RELOCATION_TYPE_SHIFT
            == _IMAGE_REL_BASED_ABSOLUTE
            for site in call_sites
        ),
        f"PE x86 relative call retained a HIGHLOW relocation that would corrupt its displacement: {call_sites!r}",
    )
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        "PE x86 direct-IAT API hashing changed native execution: "
        f"original=(rc={original.returncode}, stdout={original.stdout!r}, stderr={original.stderr!r}); "
        f"mutated=(rc={mutated.returncode}, stdout={mutated.stdout!r}, stderr={mutated.stderr!r}); "
        f"resolver_details={resolver_details!r}",
    )


@pytest.mark.integration
def test_api_hashing_pe_x86_unconfigured_import_is_full_image_noop(tmp_path: Path) -> None:
    binary_path, runtime, original = _build_api_hashing_pe_x86_direct_iat_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    api_hashing = APIHashingPass(config={"api_list": [], "arch": "x86"})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = api_hashing.apply(binary)
        binary.save()

    after = _run_pe(binary_path, runtime)
    expect(result["imports_hashed"] == 0, f"API hashing mutated an unconfigured import: {result!r}")
    expect(not api_hashing.get_records(), "API hashing retained records for an unconfigured import")
    expect(binary_path.read_bytes() == original_image, "API hashing changed bytes when no APIs were configured")
    expect(
        (after.returncode, after.stdout) == (original.returncode, original.stdout),
        f"unconfigured API hashing changed native execution: {original=}, {after=}, {result=}",
    )
    verify_api_hashing_pe_x86_relative_jump_thunk_unconfigured_is_full_image_noop(tmp_path)
    verify_api_hashing_pe_x86_two_relative_jump_hops_noop(tmp_path)
    verify_api_hashing_pe_x86_two_relative_jump_hops_fails_closed()
    verify_api_hashing_pe_x86_two_relative_jump_hops_enforces_limit()


@pytest.mark.integration
def test_api_hashing_pe_x86_partial_stub_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime, original = _build_api_hashing_pe_x86_direct_iat_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    api_hashing = APIHashingPass(config={"api_list": ["GetCurrentProcessId"], "arch": "x86"})
    partial_writes: list[tuple[int, bytes]] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        original_write = binary.write_bytes
        injected = False

        def partial_stub_write(address: int, data: bytes) -> bool:
            nonlocal injected
            if not injected:
                injected = True
                original = binary.read_bytes(address, len(data))
                expect(
                    len(data) > _PARTIAL_STUB_WRITE_LENGTH and data != original,
                    f"unexpected resolver-stub payload: {data.hex()}",
                )
                expect(
                    original_write(address, data[:_PARTIAL_STUB_WRITE_LENGTH]),
                    "failure injection could not write the partial resolver-stub prefix",
                )
                expect(
                    binary.read_bytes(address, _PARTIAL_STUB_WRITE_LENGTH) == data[:_PARTIAL_STUB_WRITE_LENGTH]
                    and data[:_PARTIAL_STUB_WRITE_LENGTH] != original[:_PARTIAL_STUB_WRITE_LENGTH],
                    "failure injection did not leave changed resolver-stub bytes before rollback",
                )
                partial_writes.append((address, bytes(data)))
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_stub_write)
        result = api_hashing.apply(binary)
        records = api_hashing.get_records()
        binary.save()

    expect(bool(partial_writes) and injected, "API hashing did not reach its resolver-stub write")
    expect(result["imports_hashed"] == 0, f"API hashing counted a failed partial write: {result!r}")
    expect(not records, "API hashing retained records after a partial resolver-stub write")
    expect(
        binary_path.read_bytes() == original_image, "partial API hashing stub write did not restore the full PE image"
    )
    restored = _run_pe(binary_path, runtime)
    expect(
        (restored.returncode, restored.stdout) == (original.returncode, original.stdout),
        "partial API hashing stub rollback changed native execution: "
        f"original=(rc={original.returncode}, stdout={original.stdout!r}); "
        f"restored=(rc={restored.returncode}, stdout={restored.stdout!r}); {result=}",
    )
    verify_api_hashing_pe_x86_relative_jump_thunk_partial_stub_write_rolls_back(tmp_path, monkeypatch)
    verify_api_hashing_pe_x86_two_relative_jump_hops_rollback(tmp_path, monkeypatch)
