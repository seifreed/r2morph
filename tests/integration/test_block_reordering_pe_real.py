"""Native execution regression for PE block reordering."""

import logging
import os
import platform
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.block_reordering import BlockReorderingPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect
from tests.utils.process import run_command

_INPUTS = (-9, -2, -1, 0, 2, 5, 10, 18, 21)
_PE_EXECUTION_TIMEOUT_SECONDS = 60


def _pe_toolchain(architecture: str = "x86_64") -> tuple[str, str | None]:
    toolchain = "x86_64" if architecture == "x86_64" else "i686"
    compiler = shutil.which(f"{toolchain}-w64-mingw32-gcc")
    is_windows = platform.system() == "Windows"
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a PE compiler and a native Windows or Wine runtime are required")
    return compiler, runtime


def _build_pe_binary(directory: Path, compiler: str) -> Path:
    source = directory / "block_reordering.c"
    source.write_text(
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "__attribute__((noinline)) int branchy(int value) {\n"
        "  int result;\n"
        "  if (value < 0) result = value * 3 + 7;\n"
        "  else result = value / 2 - 5;\n"
        "  if (result == 4) result += 11;\n"
        "  else result -= 3;\n"
        "  return result;\n"
        "}\n"
        "int main(int argc, char **argv) {\n"
        "  if (argc != 10) return 125;\n"
        "  for (int index = 1; index < argc; ++index) {\n"
        '    printf("%d\\n", branchy((int)strtol(argv[index], 0, 10)));\n'
        "  }\n"
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    binary = directory / "block_reordering.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary), str(source)], check=True)
    return binary


def _run_pe(binary: Path, runtime: str | None, wine_prefix: Path) -> Any:
    arguments = [str(value) for value in _INPUTS]
    command = [str(binary), *arguments] if runtime is None else [runtime, str(binary), *arguments]
    env = None
    if runtime is not None:
        env = os.environ.copy()
        env["WINEPREFIX"] = str(wine_prefix)
    # Wine combines host diagnostics with stderr; compare the child's exit and stdout.
    return run_command(command, text=True, timeout=_PE_EXECUTION_TIMEOUT_SECONDS, env=env)


def _main_control_flow(binary_path: Path) -> dict[str, Any]:
    with Binary(binary_path) as binary:
        binary.analyze("aa")
        image = binary.r2.cmdj("ij") or {}
        main = next(function for function in binary.get_functions() if function.get("name", "").endswith("_main"))
        blocks = binary.get_basic_blocks(main["addr"])
        transfers = []
        for block in blocks:
            instructions = binary.r2.cmdj(f"pdbj @ 0x{block['addr']:x}") or []
            transfers.extend(
                {
                    key: instruction.get(key)
                    for key in ("addr", "disasm", "type", "jump", "fail")
                    if instruction.get(key) is not None
                }
                for instruction in instructions
                if instruction.get("type") in {"jmp", "cjmp", "call"}
            )
        return {
            "image_base": (image.get("bin") or {}).get("baddr"),
            "main": main["addr"],
            "blocks": [(block["addr"], block["size"]) for block in blocks],
            "transfers": transfers,
        }


def test_pe_x86_64_block_reordering_preserves_native_observables(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="r2morph.mutations.block_reordering_relocation")
    compiler, runtime = _pe_toolchain()
    binary_path = _build_pe_binary(tmp_path, compiler)
    wine_prefix = tmp_path / "wine-prefix"
    original = _run_pe(binary_path, runtime, wine_prefix)
    expect(len(set(original.stdout.splitlines())) > 1, "PE fixture inputs did not exercise distinct outcomes")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 100, "seed": 2}).apply(binary)

    handler = PEHandler(binary_path)
    reorder_diagnostics = [record.getMessage() for record in caplog.records if "branchy" in record.getMessage()]
    expect(
        result["mutations_applied"] > 0,
        f"PE x86-64 block reordering made no change: {result!r}; " f"reorder_diagnostics={reorder_diagnostics!r}",
    )
    expect(handler.fix_checksum(), "failed to repair the PE checksum after block reordering")
    expect(handler.validate_integrity()[0], "PE integrity validation failed after block reordering")
    mutated = _run_pe(binary_path, runtime, wine_prefix)

    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        "PE x86-64 block reordering changed return codes or stdout across the input set",
    )


def test_pe_x86_64_block_reordering_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    compiler, _runtime = _pe_toolchain()
    binary_path = _build_pe_binary(tmp_path, compiler)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = BlockReorderingPass({"probability": 0.0, "max_functions": 100, "seed": 2}).apply(binary)

    expect(result["mutations_applied"] == 0, f"probability=0 reordered a PE x86-64 function: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the PE x86-64 image")


def test_pe_x86_64_block_reordering_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compiler, _runtime = _pe_toolchain()
    binary_path = _build_pe_binary(tmp_path, compiler)
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "original PE x86-64 image is invalid")
    original_image = binary_path.read_bytes()
    write_state: dict[str, Any] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        target = next(function for function in binary.get_functions() if function.get("name", "").endswith("branchy"))
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state:
                original_bytes = binary.read_bytes(address, len(data))
                write_state.update(address=address, original_bytes=original_bytes)
                expect(original_write(address, data[:1]), "could not inject the partial PE x86-64 write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 100, "seed": 2}).apply(binary)

    expect(write_state, "the fixture did not attempt a PE x86-64 block-reordering write")
    expect(result["mutations_applied"] == 0, f"partial PE x86-64 block reordering was counted: {result!r}")
    expect(binary_path.read_bytes() == original_image, "partial write failed to restore the full PE x86-64 image")
    expect(handler.validate_integrity()[0], "partial-write rollback left the PE x86-64 image invalid")


def test_pe_x86_64_block_reordering_write_exception_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compiler, _runtime = _pe_toolchain()
    binary_path = _build_pe_binary(tmp_path, compiler)
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "original PE x86-64 image is invalid")
    original_image = binary_path.read_bytes()
    write_state: dict[str, Any] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        target = next(function for function in binary.get_functions() if function.get("name", "").endswith("branchy"))
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        original_write = binary.write_bytes

        def interrupted_write(address: int, data: bytes) -> bool:
            if not write_state:
                original_bytes = binary.read_bytes(address, len(data))
                write_state.update(address=address, original_bytes=original_bytes)
                expect(original_write(address, data[:1]), "could not inject the partial PE x86-64 write")
                raise OSError("injected PE x86-64 block-reordering write exception")
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", interrupted_write)
        with pytest.raises(OSError, match="injected PE x86-64 block-reordering write exception"):
            BlockReorderingPass({"probability": 1.0, "max_functions": 100, "seed": 2}).apply(binary)

    expect(write_state, "the fixture did not attempt a PE x86-64 block-reordering write")
    expect(binary_path.read_bytes() == original_image, "write exception failed to restore the full PE x86-64 image")


def test_pe_x86_block_reordering_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    compiler, _runtime = _pe_toolchain("x86")
    binary_path = _build_pe_binary(tmp_path, compiler)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = BlockReorderingPass({"probability": 0.0, "max_functions": 100, "seed": 2}).apply(binary)

    expect(result["mutations_applied"] == 0, f"probability=0 reordered a PE x86 function: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the PE x86 image")


def test_pe_x86_block_reordering_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compiler, _runtime = _pe_toolchain("x86")
    binary_path = _build_pe_binary(tmp_path, compiler)
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "original PE x86 image is invalid")
    original_image = binary_path.read_bytes()
    write_state: dict[str, Any] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        target = next(function for function in binary.get_functions() if function.get("name", "").endswith("branchy"))
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state:
                original_bytes = binary.read_bytes(address, len(data))
                write_state.update(address=address, original_bytes=original_bytes)
                expect(original_write(address, data[:1]), "could not inject the partial PE x86 write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 100, "seed": 2}).apply(binary)

    expect(write_state, "the fixture did not attempt a PE x86 block-reordering write")
    expect(result["mutations_applied"] == 0, f"partial PE x86 block reordering was counted: {result!r}")
    expect(binary_path.read_bytes() == original_image, "partial write failed to restore the full PE x86 image")
    expect(handler.validate_integrity()[0], "partial-write rollback left the PE x86 image invalid")


def test_pe_x86_block_reordering_write_exception_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compiler, _runtime = _pe_toolchain("x86")
    binary_path = _build_pe_binary(tmp_path, compiler)
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "original PE x86 image is invalid")
    original_image = binary_path.read_bytes()
    write_state: dict[str, Any] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        target = next(function for function in binary.get_functions() if function.get("name", "").endswith("branchy"))
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        original_write = binary.write_bytes

        def interrupted_write(address: int, data: bytes) -> bool:
            if not write_state:
                original_bytes = binary.read_bytes(address, len(data))
                write_state.update(address=address, original_bytes=original_bytes)
                expect(original_write(address, data[:1]), "could not inject the partial PE x86 write")
                raise OSError("injected PE x86 block-reordering write exception")
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", interrupted_write)
        with pytest.raises(OSError, match="injected PE x86 block-reordering write exception"):
            BlockReorderingPass({"probability": 1.0, "max_functions": 100, "seed": 2}).apply(binary)

    expect(write_state, "the fixture did not attempt a PE x86 block-reordering write")
    expect(binary_path.read_bytes() == original_image, "write exception failed to restore the full PE x86 image")
    expect(handler.validate_integrity()[0], "write-exception rollback left the PE x86 image invalid")


def test_pe_x86_block_reordering_preserves_native_observables(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger="r2morph.mutations.block_reordering_relocation")
    caplog.set_level(logging.DEBUG, logger="r2morph.mutations.block_reordering")
    compiler, runtime = _pe_toolchain("x86")
    binary_path = _build_pe_binary(tmp_path, compiler)
    wine_prefix = tmp_path / "wine-prefix"
    original = _run_pe(binary_path, runtime, wine_prefix)
    original_control_flow = _main_control_flow(binary_path)
    expect(len(set(original.stdout.splitlines())) > 1, "PE x86 fixture inputs did not exercise distinct outcomes")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 100, "seed": 2}).apply(binary)

    handler = PEHandler(binary_path)
    reorder_diagnostics = [record.getMessage() for record in caplog.records if "branchy" in record.getMessage()]
    expect(
        result["mutations_applied"] > 0,
        f"PE x86 block reordering made no change: {result!r}; reorder_diagnostics={reorder_diagnostics!r}",
    )
    expect(
        any("contains a PE base relocation" in record.getMessage() for record in caplog.records),
        "PE x86 block reordering did not skip a function containing base relocations",
    )
    expect(handler.fix_checksum(), "failed to repair the PE x86 checksum after block reordering")
    expect(handler.validate_integrity()[0], "PE x86 integrity validation failed after block reordering")
    mutated = _run_pe(binary_path, runtime, wine_prefix)
    mutated_control_flow = (
        _main_control_flow(binary_path)
        if (mutated.returncode, mutated.stdout) != (original.returncode, original.stdout)
        else None
    )

    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        "PE x86 block reordering changed return codes or stdout across the input set: "
        f"returncode {original.returncode} -> {mutated.returncode}; "
        f"stdout {original.stdout!r} -> {mutated.stdout!r}; "
        f"main control flow {original_control_flow!r} -> {mutated_control_flow!r}",
    )
