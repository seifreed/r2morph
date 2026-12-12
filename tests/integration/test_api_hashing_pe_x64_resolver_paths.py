"""Native PE x86-64 API hashing resolver path checks."""

from __future__ import annotations

import importlib
import platform
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect
from tests.utils.process import run_command

_DIRECT_API = "r2morph_fixture_api"
_FORWARDED_API = "r2morph_forwarded_api"
_EXPECTED_SUCCESS = 42


def _pe_x64_toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("x86_64-w64-mingw32-gcc")
    if compiler is None and is_windows:
        compiler = shutil.which("gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a PE x86-64 compiler and native Windows or Wine runtime are required")
    return compiler, runtime


def _run_pe(binary_path: Path, runtime: str | None, *arguments: str) -> Any:
    command = [str(binary_path), *arguments] if runtime is None else [runtime, str(binary_path), *arguments]
    return run_command(command, text=True, timeout=30)


def _execution_observables(execution: Any, runtime: str | None) -> tuple[Any, ...]:
    result = (execution.returncode, execution.stdout)
    return result if runtime is not None else (*result, execution.stderr)


def _expected_observables(runtime: str | None, return_code: int = _EXPECTED_SUCCESS) -> tuple[Any, ...]:
    result = (return_code, "")
    return result if runtime is not None else (*result, "")


def _require_resolver_assembler() -> None:
    try:
        importlib.import_module("keystone")
    except ImportError as error:
        pytest.skip(f"PE API resolver assembly is unavailable in this environment: {error}")


def _add_code_cave(source: str) -> str:
    return (
        '__asm__(".section .text$zz\\n'
        ".Lr2morph_api_hashing_cave:\\n"
        ' jmp 1f\\n.rept 4096\\n nop\\n.endr\\n1: ret\\n");\n' + source
    )


def _build_direct_export_fixture(tmp_path: Path, compiler: str) -> tuple[Path, Path]:
    dll_source = tmp_path / "fixture_api.c"
    dll_source.write_text(
        "#include <stdint.h>\n"
        "__declspec(dllexport) unsigned long long r2morph_fixture_api("
        "unsigned long long a, unsigned long long b, unsigned long long c, "
        "unsigned long long d, unsigned long long e) {\n"
        "    return a + 3*b + 5*c + 7*d + 11*e;\n"
        "}\n",
        encoding="ascii",
    )
    dll_path = tmp_path / "fixture_api.dll"
    import_library = tmp_path / "libfixture_api.dll.a"
    run_command(
        [
            compiler,
            "-shared",
            "-O0",
            "-o",
            str(dll_path),
            str(dll_source),
            f"-Wl,--out-implib,{import_library}",
        ],
        check=True,
        text=True,
    )

    main_source = tmp_path / "direct_export_main.c"
    main_source.write_text(
        _add_code_cave(
            "#include <windows.h>\n"
            "typedef unsigned long long (*r2morph_fixture_api_fn)("
            "unsigned long long, unsigned long long, unsigned long long, "
            "unsigned long long, unsigned long long);\n"
            "__declspec(dllimport) unsigned long long r2morph_fixture_api("
            "unsigned long long, unsigned long long, unsigned long long, "
            "unsigned long long, unsigned long long);\n"
            "extern r2morph_fixture_api_fn __imp_r2morph_fixture_api;\n"
            "static unsigned long long poison_api(unsigned long long a, unsigned long long b, "
            "unsigned long long c, unsigned long long d, unsigned long long e) {\n"
            "    (void)a; (void)b; (void)c; (void)d; (void)e; return 0;\n"
            "}\n"
            "__attribute__((naked, noinline)) static unsigned long long call_fixture_api(void) {\n"
            "    __asm__ volatile(\n"
            '        "subq $40, %rsp\\n\\t"\n'
            '        "movq $5, 32(%rsp)\\n\\t"\n'
            '        "movl $1, %ecx\\n\\t"\n'
            '        "movl $2, %edx\\n\\t"\n'
            '        "movl $3, %r8d\\n\\t"\n'
            '        "movl $4, %r9d\\n\\t"\n'
            '        "call *__imp_r2morph_fixture_api(%rip)\\n\\t"\n'
            '        "addq $40, %rsp\\n\\t"\n'
            '        "ret\\n\\t");\n'
            "}\n"
            "int main(int argc, char **argv) {\n"
            "    if (argc > 1) {\n"
            "        DWORD old_protection = 0, ignored = 0;\n"
            "        if (!VirtualProtect(&__imp_r2morph_fixture_api, sizeof(__imp_r2morph_fixture_api), "
            "PAGE_READWRITE, &old_protection)) return 98;\n"
            "        __imp_r2morph_fixture_api = poison_api;\n"
            "        if (!VirtualProtect(&__imp_r2morph_fixture_api, sizeof(__imp_r2morph_fixture_api), "
            "old_protection, &ignored)) return 97;\n"
            "    }\n"
            "    return call_fixture_api() == 105 ? 42 : 99;\n"
            "}\n"
        ),
        encoding="ascii",
    )
    binary_path = tmp_path / "direct_export.exe"
    run_command(
        [compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(main_source), str(import_library)],
        check=True,
        text=True,
    )
    return binary_path, dll_path


def _build_forwarder_fixture(tmp_path: Path, compiler: str) -> tuple[Path, Path]:
    definition = tmp_path / "forwarder.def"
    definition.write_text(
        "LIBRARY forwarder.dll\n" "EXPORTS\n" "    r2morph_forwarded_api=KERNEL32.GetCurrentProcessId\n",
        encoding="ascii",
    )
    dll_path = tmp_path / "forwarder.dll"
    import_library = tmp_path / "libforwarder.dll.a"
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
        text=True,
    )

    main_source = tmp_path / "forwarder_main.c"
    main_source.write_text(
        _add_code_cave(
            "__declspec(dllimport) unsigned long r2morph_forwarded_api(void);\n"
            "__attribute__((naked, noinline)) static unsigned long call_forwarded_api(void) {\n"
            '    __asm__ volatile("subq $40, %rsp\\n\\t'
            "call *__imp_r2morph_forwarded_api(%rip)\\n\\t"
            'addq $40, %rsp\\n\\tret\\n\\t");\n'
            "}\n"
            "int main(void) {\n"
            "    return call_forwarded_api() != 0 ? 42 : 99;\n"
            "}\n"
        ),
        encoding="ascii",
    )
    binary_path = tmp_path / "forwarder_main.exe"
    run_command(
        [compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(main_source), str(import_library)],
        check=True,
        text=True,
    )
    return binary_path, dll_path


def _mutate(binary_path: Path, api_name: str) -> tuple[APIHashingPass, dict[str, Any]]:
    mutation_pass = APIHashingPass(config={"api_list": [api_name], "hash_algorithm": "ror13"})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        imports = [item for item in mutation_pass._find_imports(binary) if item["name"].lower() == api_name.lower()]
        expect(len(imports) == 1, f"expected one target import for {api_name}: {imports!r}")
        expect(
            imports[0].get("pe_fallback_verified") is True,
            f"target import lacks a verified fallback: {imports[0]!r}",
        )
        result = mutation_pass.apply(binary)
        binary.save()
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum(), "failed to repair the PE checksum after API hashing")
    expect(handler.validate_integrity()[0], "PE integrity validation failed after API hashing")
    return mutation_pass, result


def _expect_direct_iat_call_site(record: Any, api_name: str) -> None:
    call_sites = record.metadata.get("patched_call_sites", [])
    expect(call_sites, f"{api_name} produced no patched call-site evidence")
    expect(
        any(bytes.fromhex(site["original_bytes"]).startswith(b"\xff\x15") for site in call_sites),
        f"{api_name} fixture did not exercise a direct x64 IAT call: {call_sites!r}",
    )


@pytest.mark.integration
def test_api_hashing_pe_x64_resolves_direct_export_and_preserves_all_arguments(tmp_path: Path) -> None:
    _require_resolver_assembler()
    compiler, runtime = _pe_x64_toolchain()
    binary_path, dll_path = _build_direct_export_fixture(tmp_path, compiler)
    original = _run_pe(binary_path, runtime)
    expect(
        _execution_observables(original, runtime) == _expected_observables(runtime),
        f"direct-export fixture failed before mutation: {original!r}"[:1_000],
    )
    poisoned_original = _run_pe(binary_path, runtime, "poison-import-slot")
    expect(
        _execution_observables(poisoned_original, runtime) == _expected_observables(runtime, 99),
        f"fixture did not replace the IAT entry with a safe wrong-result function: {poisoned_original!r}"[:1_000],
    )

    mutation_pass, result = _mutate(binary_path, _DIRECT_API)
    expect(result["imports_hashed"] == 1, f"direct export was not hashed: {result!r}")
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one API-hash mutation record: {records!r}")
    _expect_direct_iat_call_site(records[0], _DIRECT_API)

    # Poison the original IAT target after the loader has populated it. A correct
    # direct export resolution must still call the DLL export by its name hash.
    mutated = _run_pe(binary_path, runtime, "poison-import-slot")
    expect(
        _execution_observables(mutated, runtime) == _expected_observables(runtime),
        "PE x64 API resolver fell back to the poisoned IAT or changed register/stack arguments: "
        f"{mutated!r}; imported DLL={dll_path.name}"[:1_000],
    )


@pytest.mark.integration
def test_api_hashing_pe_x64_forwarded_export_uses_verified_loader_fallback(tmp_path: Path) -> None:
    _require_resolver_assembler()
    compiler, runtime = _pe_x64_toolchain()
    binary_path, dll_path = _build_forwarder_fixture(tmp_path, compiler)
    original = _run_pe(binary_path, runtime)
    expect(
        _execution_observables(original, runtime) == _expected_observables(runtime),
        f"forwarded-export fixture failed before mutation: {original!r}"[:1_000],
    )

    mutation_pass, result = _mutate(binary_path, _FORWARDED_API)
    expect(result["imports_hashed"] == 1, f"forwarded export was not routed through API hashing: {result!r}")
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one forwarded API-hash mutation record: {records!r}")
    _expect_direct_iat_call_site(records[0], _FORWARDED_API)

    mutated = _run_pe(binary_path, runtime)
    expect(
        _execution_observables(mutated, runtime) == _expected_observables(runtime),
        "PE x64 forwarded export did not preserve the loader's resolved target: "
        f"{mutated!r}; imported DLL={dll_path.name}",
    )
