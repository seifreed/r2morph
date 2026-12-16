"""Native Windows evidence for PE x86 direct export hashing in a custom DLL."""

from __future__ import annotations

import platform
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.api_hashing import HASH_ALGORITHMS, APIHashingPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect
from tests.utils.process import run_command

_API_NAME = "r2morph_fixture_api"
_SUCCESS_EXIT_CODE = 42
_POISONED_EXIT_CODE = 99
_PARTIAL_STUB_WRITE_LENGTH = 3
_HASH_COLLISION_NAMES = {
    "crc32": ("r2m_b7ggd6mrop", "r2m_vmhrd0r1f1"),
    "djb2": ("r2m_alkyac80tj", "r2m_4pym47q3qq"),
    "fnv1a": ("r2m_d7j9i8dx7k", "r2m_4whrf465bo"),
    "ror13": ("r2m_tk4aey4487", "r2m_scxrm88q0s"),
    "ror7": ("r2m_7leyk4u4ud", "r2m_whfqcoe4v5"),
}


def _toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("i686-w64-mingw32-gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a 32-bit PE compiler and native Windows or Wine runtime are required")
    return compiler, runtime


def _run_pe(path: Path, runtime: str | None, *arguments: str) -> subprocess.CompletedProcess[Any]:
    command = [str(path), *arguments] if runtime is None else [runtime, str(path), *arguments]
    return run_command(command, timeout=30)


def _build_fixture(
    tmp_path: Path, *, api_name: str = _API_NAME, colliding_export_name: str | None = None
) -> tuple[Path, str | None]:
    compiler, runtime = _toolchain()
    dll_source = tmp_path / "fixture_api.c"
    api_definition = (
        f"__declspec(dllexport) uint32_t {api_name}(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e) {{\n"
        "    return a + 3*b + 5*c + 7*d + 11*e;\n"
        "}\n"
    )
    collision_definition = (
        f"__declspec(dllexport) uint32_t {colliding_export_name}(void) {{ return 777U; }}\n"
        if colliding_export_name
        else ""
    )
    dll_source.write_text("#include <stdint.h>\n" + api_definition + collision_definition, encoding="ascii")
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
    )

    source = tmp_path / "custom_direct_export.c"
    client_source = (
        "#include <windows.h>\n"
        "#include <stdint.h>\n"
        "#include <string.h>\n"
        "__declspec(dllimport) uint32_t r2morph_fixture_api(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);\n"
        '__asm__(".section .text$zz\\n.Lapi_hashing_cave:\\n'
        ' jmp 1f\\n.rept 4096\\n nop\\n.endr\\n1: ret\\n");\n'
        "static uint32_t poison_api(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e) {\n"
        "    (void)a; (void)b; (void)c; (void)d; (void)e; return 0xdeadbeefU;\n"
        "}\n"
        "__attribute__((naked, noinline)) static uint32_t call_fixture_api(void) {\n"
        '    __asm__ volatile("pushl $5\\n\\tpushl $4\\n\\tpushl $3\\n\\tpushl $2\\n\\tpushl $1\\n\\t'
        'call *__imp__r2morph_fixture_api\\n\\taddl $20, %esp\\n\\tret");\n'
        "}\n"
        "static int poison_api_iat(void) {\n"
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
        '            if (strcmp((const char *)import->Name, "r2morph_fixture_api") == 0) {\n'
        "                DWORD old_protection = 0;\n"
        "                if (!VirtualProtect(&iat->u1.Function, sizeof(iat->u1.Function),\n"
        "                                    PAGE_READWRITE, &old_protection)) return 0;\n"
        "                iat->u1.Function = (DWORD)(uintptr_t)&poison_api;\n"
        "                DWORD ignored = 0;\n"
        "                VirtualProtect(&iat->u1.Function, sizeof(iat->u1.Function), old_protection, &ignored);\n"
        "                return 1;\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
        "int main(int argc, char **argv) {\n"
        "    uint32_t expected = call_fixture_api();\n"
        "    if (expected != 105U) return 10;\n"
        '    if (argc > 1 && strcmp(argv[1], "poison") == 0) {\n'
        "        if (!poison_api_iat()) return 11;\n"
        "        return call_fixture_api() == expected ? 42 : 99;\n"
        "    }\n"
        "    return 42;\n"
        "}\n"
    )
    source.write_text(client_source.replace(_API_NAME, api_name), encoding="ascii")
    path = tmp_path / "custom_direct_export.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(path), str(source), str(import_library)], check=True)
    original = _run_pe(path, runtime)
    expect(
        original.returncode == _SUCCESS_EXIT_CODE and original.stdout == b"",
        "custom direct-export fixture failed before mutation: "
        f"rc={original.returncode}, stdout={original.stdout!r}, stderr={original.stderr!r}",
    )
    poisoned_original = _run_pe(path, runtime, "poison")
    expect(
        poisoned_original.returncode == _POISONED_EXIT_CODE and poisoned_original.stdout == b"",
        "fixture did not prove the poisoned IAT changes native output: "
        f"rc={poisoned_original.returncode}, stdout={poisoned_original.stdout!r}, stderr={poisoned_original.stderr!r}",
    )
    return path, runtime


def _apply(
    path: Path, api_list: list[str], algorithm: str = "ror13", *, api_name: str = _API_NAME
) -> tuple[APIHashingPass, dict[str, Any], list[Any]]:
    mutation_pass = APIHashingPass(config={"api_list": api_list, "hash_algorithm": algorithm, "arch": "x86"})
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        imports = [item for item in mutation_pass._find_imports(binary) if item["name"].lower() == api_name.lower()]
        if api_list:
            expect(len(imports) == 1, f"expected one custom DLL import: {imports!r}")
            expect(imports[0].get("dll", "").lower() == "fixture_api.dll", f"unexpected import module: {imports[0]!r}")
            expect(
                imports[0].get("pe_fallback_verified") is True, f"direct-IAT fallback was not verified: {imports[0]!r}"
            )
            expect(
                imports[0].get("pe_fallback_is_iat") is True, f"fixture did not use direct-IAT fallback: {imports[0]!r}"
            )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()
    handler = PEHandler(path)
    if result.get("imports_hashed"):
        expect(handler.fix_checksum(), "failed to repair the PE checksum after API hashing")
        expect(handler.validate_integrity()[0], "PE integrity validation failed after API hashing")
    return mutation_pass, result, records


def _assert_custom_direct_export_hash(path: Path, runtime: str | None, algorithm: str) -> None:
    _, result, records = _apply(path, [_API_NAME], algorithm)
    expect(result.get("imports_hashed") == 1, f"custom DLL export was not hashed: {result!r}")
    expect(result.get("hash_algorithm") == algorithm, f"wrong hash algorithm in result: {result!r}")
    expect(len(records) == 1, f"expected one custom DLL API-hash record: {records!r}")
    call_sites = records[0].metadata.get("patched_call_sites", [])
    expect(call_sites, "custom direct-export fixture produced no patched callsite")
    expect(
        all(bytes.fromhex(site["original_bytes"]).startswith(b"\xff\x15") for site in call_sites),
        f"fixture did not exercise a direct-IAT callsite: {call_sites!r}",
    )
    mutated = _run_pe(path, runtime, "poison")
    expect(
        mutated.returncode == _SUCCESS_EXIT_CODE and mutated.stdout == b"",
        "PE x86 resolver did not find the direct custom DLL export by hash or changed stack arguments: "
        f"rc={mutated.returncode}, stdout={mutated.stdout!r}, stderr={mutated.stderr!r}",
    )


@pytest.mark.integration
def test_api_hashing_pe_x86_resolves_custom_dll_export_by_hash_despite_poisoned_iat(tmp_path: Path) -> None:
    path, runtime = _build_fixture(tmp_path)
    _assert_custom_direct_export_hash(path, runtime, "ror13")


@pytest.mark.integration
@pytest.mark.parametrize("algorithm", sorted(HASH_ALGORITHMS))
def test_api_hashing_pe_x86_custom_dll_export_hash_algorithms(tmp_path: Path, algorithm: str) -> None:
    path, runtime = _build_fixture(tmp_path)
    _assert_custom_direct_export_hash(path, runtime, algorithm)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("algorithm", "collision_names"),
    sorted(_HASH_COLLISION_NAMES.items()),
    ids=sorted(_HASH_COLLISION_NAMES),
)
def test_api_hashing_pe_x86_hash_collision_falls_back_to_verified_iat(
    tmp_path: Path, algorithm: str, collision_names: tuple[str, str]
) -> None:
    api_name, colliding_export_name = collision_names
    expect(
        HASH_ALGORITHMS[algorithm](api_name) == HASH_ALGORITHMS[algorithm](colliding_export_name),
        f"{algorithm} collision fixture names must share the resolver hash",
    )
    path, runtime = _build_fixture(
        tmp_path,
        api_name=api_name,
        colliding_export_name=colliding_export_name,
    )
    expect(_run_pe(path, runtime).returncode == _SUCCESS_EXIT_CODE, "collision DLL changed original behavior")
    poisoned = _run_pe(path, runtime, "poison")
    expect(poisoned.returncode == _POISONED_EXIT_CODE, f"collision fixture did not poison its IAT: {poisoned!r}")

    _, result, records = _apply(path, [api_name], algorithm, api_name=api_name)
    expect(result.get("imports_hashed") == 1 and len(records) == 1, {"result": result, "records": records})

    direct = _run_pe(path, runtime)
    fallback = _run_pe(path, runtime, "poison")
    expect(direct.returncode == _SUCCESS_EXIT_CODE, f"colliding export resolver changed native behavior: {direct!r}")
    expect(
        fallback.returncode == _POISONED_EXIT_CODE,
        "ambiguous export hash must fail closed to the verified original IAT: "
        f"rc={fallback.returncode}, stdout={fallback.stdout!r}, stderr={fallback.stderr!r}",
    )


@pytest.mark.integration
def test_api_hashing_pe_x86_custom_export_empty_api_list_is_full_image_noop(tmp_path: Path) -> None:
    path, runtime = _build_fixture(tmp_path)
    original_image = path.read_bytes()
    mutation_pass, result, records = _apply(path, [])
    expect(result.get("imports_hashed") == 0, f"empty API list changed import count: {result!r}")
    expect(not records and not mutation_pass.get_records(), "no-op retained API-hash records")
    expect(path.read_bytes() == original_image, "empty API list changed the full PE image")
    after = _run_pe(path, runtime)
    expect(
        after.returncode == _SUCCESS_EXIT_CODE and after.stdout == b"",
        f"no-op changed custom export execution: {after!r}",
    )


@pytest.mark.integration
def test_api_hashing_pe_x86_custom_export_partial_stub_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, runtime = _build_fixture(tmp_path)
    original_image = path.read_bytes()
    mutation_pass = APIHashingPass(config={"api_list": [_API_NAME], "hash_algorithm": "ror13", "arch": "x86"})
    injected = False
    partial_writes: list[bytes] = []
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        imports = [item for item in mutation_pass._find_imports(binary) if item["name"].lower() == _API_NAME]
        expect(len(imports) == 1, f"expected one custom DLL import: {imports!r}")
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
                    partial_writes.append(bytes(data))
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
        f"rollback changed custom export execution: {restored!r}",
    )


@pytest.mark.integration
def test_api_hashing_pe_x86_custom_export_validator_rejection_restores_full_image(tmp_path: Path) -> None:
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
        expect(len(imports) == 1, f"expected one custom DLL import: {imports!r}")
        expect(imports[0].get("pe_fallback_is_iat") is True, f"fixture lacks direct-IAT fallback: {imports!r}")
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(len(validations) == 1, f"validator should reject one custom DLL mutation: {validations!r}")
    expect(result.get("imports_hashed") == 0, f"validator-rejected mutation was counted: {result!r}")
    expect(not records, f"validator rejection retained mutation records: {records!r}")
    expect(path.read_bytes() == original_image, "validator rejection did not restore the full PE image")
