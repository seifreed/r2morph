"""Native Windows evidence for PE x86 forwarded exports via verified IAT fallback."""

from __future__ import annotations

import platform
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect
from tests.utils.process import run_command

_API_NAME = "r2morph_forwarded_api"
_SUCCESS_EXIT_CODE = 42
_PARTIAL_STUB_WRITE_LENGTH = 3


def _toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("i686-w64-mingw32-gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a 32-bit PE compiler and native Windows or Wine runtime are required")
    return compiler, runtime


def _run_pe(path: Path, runtime: str | None) -> subprocess.CompletedProcess[Any]:
    command = [str(path)] if runtime is None else [runtime, str(path)]
    return run_command(command, timeout=30)


def _verify_forwarder(dll_path: Path) -> None:
    objdump = shutil.which("i686-w64-mingw32-objdump") or shutil.which("objdump")
    expect(objdump is not None, "MinGW objdump is required to verify the forwarder fixture")
    metadata = run_command([objdump, "-p", str(dll_path)], text=True, check=True).stdout
    expect(
        "Forwarder RVA -- KERNEL32.GetCurrentProcessId" in metadata,
        f"fixture export is not a KERNEL32 forwarder: {metadata!r}",
    )
    expect(_API_NAME in metadata, f"forwarded API name is absent from the export table: {metadata!r}")


def _build_fixture(tmp_path: Path) -> tuple[Path, str | None]:
    compiler, runtime = _toolchain()
    definition = tmp_path / "forwarder.def"
    definition.write_text(
        "LIBRARY forwarder.dll\nEXPORTS\n    r2morph_forwarded_api=KERNEL32.GetCurrentProcessId\n",
        encoding="ascii",
    )
    import_library = tmp_path / "libforwarder.dll.a"
    dll_path = tmp_path / "forwarder.dll"
    run_command(
        [
            compiler,
            "-shared",
            "-o",
            str(dll_path),
            str(definition),
            f"-Wl,--out-implib,{import_library}",
        ],
        check=True,
    )
    _verify_forwarder(dll_path)

    source = tmp_path / "forwarded_export.c"
    source.write_text(
        "#include <windows.h>\n"
        "#include <stdint.h>\n"
        "__declspec(dllimport) DWORD WINAPI r2morph_forwarded_api(void);\n"
        '__asm__(".section .text$zz\\n.Lapi_hashing_cave:\\n'
        ' jmp 1f\\n.rept 4096\\n nop\\n.endr\\n1: ret\\n");\n'
        "__attribute__((naked, noinline)) static DWORD call_forwarded_api(void) {\n"
        '    __asm__ volatile("call *__imp__r2morph_forwarded_api\\n\\tret");\n'
        "}\n"
        "int main(void) {\n"
        "    DWORD value = call_forwarded_api();\n"
        "    return value != 0 ? 42 : 99;\n"
        "}\n",
        encoding="ascii",
    )
    path = tmp_path / "forwarded_export.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(path), str(source), str(import_library)], check=True)
    original = _run_pe(path, runtime)
    expect(
        original.returncode == _SUCCESS_EXIT_CODE and original.stdout == b"",
        "forwarded-export fixture failed before mutation: "
        f"rc={original.returncode}, stdout={original.stdout!r}, stderr={original.stderr!r}",
    )
    return path, runtime


def _apply(path: Path, api_list: list[str]) -> tuple[APIHashingPass, dict[str, Any], list[dict[str, Any]]]:
    mutation_pass = APIHashingPass(config={"api_list": api_list, "hash_algorithm": "ror13", "arch": "x86"})
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        imports = [item for item in mutation_pass._find_imports(binary) if item["name"].lower() == _API_NAME]
        if api_list:
            expect(len(imports) == 1, f"expected one forwarded import: {imports!r}")
            expect(imports[0].get("dll", "").lower() == "forwarder.dll", f"unexpected import module: {imports[0]!r}")
            expect(imports[0].get("pe_fallback_verified") is True, f"fallback thunk was not verified: {imports[0]!r}")
            expect(
                imports[0].get("pe_fallback_is_iat") is True,
                f"fixture did not use the direct-IAT fallback: {imports[0]!r}",
            )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()
    handler = PEHandler(path)
    if result.get("imports_hashed"):
        expect(handler.fix_checksum(), "failed to repair the PE checksum after API hashing")
        expect(handler.validate_integrity()[0], "PE integrity validation failed after API hashing")
    return mutation_pass, result, records


@pytest.mark.integration
def test_api_hashing_pe_x86_forwarded_export_uses_verified_iat_fallback(tmp_path: Path) -> None:
    path, runtime = _build_fixture(tmp_path)
    _, result, records = _apply(path, [_API_NAME])
    expect(result.get("imports_hashed") == 1, f"forwarded export was not hashed: {result!r}")
    expect(len(records) == 1, f"expected one forwarded API-hash record: {records!r}")
    call_sites = records[0].metadata.get("patched_call_sites", [])
    expect(call_sites, "forwarded-export fixture produced no patched callsite")
    expect(
        all(bytes.fromhex(site["original_bytes"]).startswith(b"\xff\x15") for site in call_sites),
        f"fixture did not use a direct-IAT callsite: {call_sites!r}",
    )
    mutated = _run_pe(path, runtime)
    expect(
        mutated.returncode == _SUCCESS_EXIT_CODE and mutated.stdout == b"",
        "PE x86 forwarded-export resolver changed the loader-resolved target: "
        f"rc={mutated.returncode}, stdout={mutated.stdout!r}, stderr={mutated.stderr!r}",
    )


@pytest.mark.integration
def test_api_hashing_pe_x86_forwarded_export_empty_api_list_is_full_image_noop(tmp_path: Path) -> None:
    path, runtime = _build_fixture(tmp_path)
    original_image = path.read_bytes()
    mutation_pass, result, records = _apply(path, [])
    expect(result.get("imports_hashed") == 0, f"empty API list changed import count: {result!r}")
    expect(not records and not mutation_pass.get_records(), "no-op retained API-hash records")
    expect(path.read_bytes() == original_image, "probability-zero API selection changed the full PE image")
    after = _run_pe(path, runtime)
    expect(
        after.returncode == _SUCCESS_EXIT_CODE and after.stdout == b"",
        f"no-op changed forwarded-export execution: {after!r}",
    )


@pytest.mark.integration
def test_api_hashing_pe_x86_forwarded_export_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, runtime = _build_fixture(tmp_path)
    original_image = path.read_bytes()
    mutation_pass = APIHashingPass(config={"api_list": [_API_NAME], "hash_algorithm": "ror13", "arch": "x86"})
    injected = False
    partial_writes: list[tuple[int, bytes]] = []
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        imports = [item for item in mutation_pass._find_imports(binary) if item["name"].lower() == _API_NAME]
        expect(len(imports) == 1, f"expected one forwarded import: {imports!r}")
        expect(imports[0].get("pe_fallback_is_iat") is True, f"fixture lacks direct-IAT fallback: {imports!r}")
        original_write = binary.write_bytes

        def partial_stub_write(address: int, data: bytes) -> bool:
            nonlocal injected
            if not injected:
                before = binary.read_bytes(address, len(data))
                if len(data) > _PARTIAL_STUB_WRITE_LENGTH and data != before:
                    injected = True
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

    expect(injected and partial_writes, "API hashing did not reach the injected resolver-stub failure")
    expect(result.get("imports_hashed") == 0, f"failed mutation was counted: {result!r}")
    expect(not records, f"failed mutation retained records: {records!r}")
    expect(path.read_bytes() == original_image, "partial stub failure did not restore the full PE image")
    restored = _run_pe(path, runtime)
    expect(
        restored.returncode == _SUCCESS_EXIT_CODE and restored.stdout == b"",
        f"rollback changed forwarded-export execution: {restored!r}",
    )


@pytest.mark.integration
def test_api_hashing_pe_x86_forwarded_export_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    path, _runtime = _build_fixture(tmp_path)
    original_image = path.read_bytes()
    mutation_pass = APIHashingPass(config={"api_list": [_API_NAME], "hash_algorithm": "ror13", "arch": "x86"})
    validations: list[dict[str, Any]] = []
    mutation_pass._validation_manager = SimpleNamespace(
        validate_mutation=lambda _binary, record: (validations.append(record) or SimpleNamespace(passed=False))
    )
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        imports = [item for item in mutation_pass._find_imports(binary) if item["name"].lower() == _API_NAME]
        expect(len(imports) == 1, f"expected one forwarded import: {imports!r}")
        expect(imports[0].get("pe_fallback_is_iat") is True, f"fixture lacks direct-IAT fallback: {imports!r}")
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(len(validations) == 1, f"validator should reject one forwarded-export mutation: {validations!r}")
    expect(result.get("imports_hashed") == 0, f"validator-rejected mutation was counted: {result!r}")
    expect(not records, f"validator rejection retained mutation records: {records!r}")
    expect(path.read_bytes() == original_image, "validator rejection did not restore the full PE image")
