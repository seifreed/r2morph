"""Evidence for a PE x86 import thunk with at most two E9 hops."""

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

_PARTIAL_WRITE_LENGTH = 3


def _toolchain() -> tuple[str, str | None]:
    compiler = shutil.which("i686-w64-mingw32-gcc")
    runtime = None if platform.system() == "Windows" else shutil.which("wine")
    if compiler is None or (runtime is None and platform.system() != "Windows"):
        pytest.skip("a 32-bit PE compiler and a native Windows or Wine runtime are required")
    return compiler, runtime


def _run(path: Path, runtime: str | None) -> subprocess.CompletedProcess[Any]:
    command = [str(path)] if runtime is None else [runtime, str(path)]
    return run_command(command, timeout=30)


def _fixture(tmp_path: Path) -> tuple[Path, str | None, subprocess.CompletedProcess[Any]]:
    compiler, runtime = _toolchain()
    source = tmp_path / "pe_x86_two_relative_jump_hops.c"
    source.write_text(
        "#include <windows.h>\n"
        '__asm__(".section .text$zz\\n.Lapi_hashing_cave:\\n jmp 1f\\n.rept 4096\\n nop\\n.endr\\n1: ret\\n");\n'
        "__attribute__((naked,noinline)) static DWORD outer(void) {\n"
        '    __asm__ volatile(".byte 0xe9\\n\\t.long _middle - . - 4\\n\\tret");\n'
        "}\n"
        "__attribute__((naked,noinline)) static DWORD middle(void) {\n"
        '    __asm__ volatile(".byte 0xe9\\n\\t.long _inner - . - 4\\n\\tret");\n'
        "}\n"
        "__attribute__((naked,noinline)) static DWORD inner(void) {\n"
        '    __asm__ volatile("jmp *__imp__GetCurrentProcessId@0\\n\\tret");\n'
        "}\n"
        "__attribute__((naked,noinline)) static DWORD caller(void) {\n"
        '    __asm__ volatile("call _outer\\n\\tret");\n'
        "}\n"
        "int main(void) { return caller() != 0 ? 42 : 1; }\n",
        encoding="ascii",
    )
    path = tmp_path / "pe_x86_two_relative_jump_hops.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(path), str(source)], check=True)
    original = _run(path, runtime)
    expect(
        (original.returncode, original.stdout) == (42, b""),
        f"two-hop relative-jump fixture failed before mutation: {original!r}",
    )
    return path, runtime, original


def verify_api_hashing_pe_x86_two_relative_jump_hops_native_parity(tmp_path: Path) -> None:
    path, runtime, original = _fixture(tmp_path)
    api_hashing = APIHashingPass(config={"api_list": ["GetCurrentProcessId"], "arch": "x86"})
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        imported = next(item for item in api_hashing._find_imports(binary) if item["name"] == "GetCurrentProcessId")
        result = api_hashing.apply(binary)
        records = api_hashing.get_records()
        binary.save()
    handler = PEHandler(path)
    expect(handler.fix_checksum(), "failed to repair PE checksum after two-hop thunk mutation")
    expect(handler.validate_integrity()[0], "PE integrity validation failed after two-hop thunk mutation")
    mutated = _run(path, runtime)
    expect(
        imported.get("pe_fallback_verified") is True
        and imported.get("pe_fallback_is_iat") is False
        and len(imported.get("pe_verified_call_sites", [])) == 1
        and result.get("imports_hashed") == 1
        and len(records) == 1
        and (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout) == (42, b""),
        f"two-hop thunk was not safely resolved: imported={imported!r}, result={result!r}, "
        f"records={records!r}, original={original!r}, mutated={mutated!r}",
    )


def verify_api_hashing_pe_x86_two_relative_jump_hops_noop(tmp_path: Path) -> None:
    path, runtime, original = _fixture(tmp_path)
    image = path.read_bytes()
    api_hashing = APIHashingPass(config={"api_list": [], "arch": "x86"})
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = api_hashing.apply(binary)
        binary.save()
    after = _run(path, runtime)
    expect(result.get("imports_hashed") == 0 and not api_hashing.get_records(), f"no-op changed state: {result!r}")
    expect(path.read_bytes() == image, "unconfigured API hashing changed two-hop fixture bytes")
    expect((after.returncode, after.stdout) == (original.returncode, original.stdout), "no-op changed execution")


def verify_api_hashing_pe_x86_two_relative_jump_hops_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, runtime, original = _fixture(tmp_path)
    image = path.read_bytes()
    api_hashing = APIHashingPass(config={"api_list": ["GetCurrentProcessId"], "arch": "x86"})
    injected = False
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        original_write = binary.write_bytes

        def fail_after_partial_stub_write(address: int, data: bytes) -> bool:
            nonlocal injected
            if not injected:
                injected = True
                expect(len(data) > _PARTIAL_WRITE_LENGTH, f"unexpected resolver-stub write: {data.hex()}")
                expect(
                    original_write(address, data[:_PARTIAL_WRITE_LENGTH]),
                    "could not inject a partial resolver-stub write",
                )
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_after_partial_stub_write)
        result = api_hashing.apply(binary)
        records = api_hashing.get_records()
        binary.save()
    restored = _run(path, runtime)
    expect(injected, "two-hop thunk did not reach resolver-stub write")
    expect(result.get("imports_hashed") == 0 and not records, f"failed mutation was retained: {result!r}, {records!r}")
    expect(path.read_bytes() == image, "partial resolver-stub failure did not restore the full image")
    expect(
        (restored.returncode, restored.stdout) == (original.returncode, original.stdout),
        f"rollback changed native execution: original={original!r}, restored={restored!r}",
    )


def verify_api_hashing_pe_x86_two_relative_jump_hops_fails_closed() -> None:
    class BinaryStub:
        def __init__(self) -> None:
            self.reads: list[int] = []

        def read_bytes(self, address: int, length: int) -> bytes:
            self.reads.append(address)
            encoded = {
                0x1000: b"\xe9\xfb\x00\x00\x00\xcc",  # -> 0x1100, outside range
            }
            return encoded.get(address, b"")[:length]

    class R2Stub:
        def cmdj(self, command: str) -> list[dict[str, Any]]:
            return [{"opcode": "jmp 0x1100", "size": 5}]

    binary = BinaryStub()
    expect(
        not APIHashingPass._pe_x86_verified_iat_jump(
            binary, R2Stub(), 0x1000, {0x3000}, [(0x1000, 0x10FF)]
        ),
        "two-hop resolver accepted a branch outside executable section bounds",
    )
    expect(binary.reads == [0x1000], f"resolver read an out-of-bounds branch target: {binary.reads!r}")


def verify_api_hashing_pe_x86_two_relative_jump_hops_enforces_limit() -> None:
    class BinaryStub:
        def __init__(self) -> None:
            self.reads: list[int] = []

        def read_bytes(self, address: int, length: int) -> bytes:
            self.reads.append(address)
            return b"\xe9\xfb\x00\x00\x00\xcc" if address in {0x1000, 0x1100, 0x1200} else b""

    class R2Stub:
        def cmdj(self, command: str) -> list[dict[str, Any]]:
            return [{"opcode": "jmp", "size": 5}]

    binary = BinaryStub()
    expect(
        not APIHashingPass._pe_x86_verified_iat_jump(
            binary, R2Stub(), 0x1000, {0x3000}, [(0x1000, 0x1400)]
        ),
        "resolver accepted a chain longer than the two-hop limit",
    )
    expect(binary.reads == [0x1000, 0x1100, 0x1200], f"resolver exceeded the hop limit: {binary.reads!r}")


@pytest.mark.integration
def test_api_hashing_pe_x86_two_relative_jump_hops_native_parity(tmp_path: Path) -> None:
    verify_api_hashing_pe_x86_two_relative_jump_hops_native_parity(tmp_path)


@pytest.mark.integration
def test_api_hashing_pe_x86_two_relative_jump_hops_noop(tmp_path: Path) -> None:
    verify_api_hashing_pe_x86_two_relative_jump_hops_noop(tmp_path)


@pytest.mark.integration
def test_api_hashing_pe_x86_two_relative_jump_hops_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    verify_api_hashing_pe_x86_two_relative_jump_hops_rollback(tmp_path, monkeypatch)


def test_api_hashing_pe_x86_two_relative_jump_hops_fails_closed() -> None:
    verify_api_hashing_pe_x86_two_relative_jump_hops_fails_closed()
    verify_api_hashing_pe_x86_two_relative_jump_hops_enforces_limit()
