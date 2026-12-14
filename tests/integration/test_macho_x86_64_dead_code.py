"""Native Intel Mach-O regression for dead-code injection."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.platform.codesign import CodeSigner
from tests.utils.assertions import expect
from tests.utils.process import run_command


def _build_macho_with_nop_padding(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native Mach-O integration test")
    source = tmp_path / "macho_x86_64_padding.c"
    nop_sled = r"nop\n\t" * 31 + "nop"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) long transform(long value) {\n"
        f'    __asm__ volatile("{nop_sled}" ::: "rax", "cc");\n'
        "    return value + 1;\n"
        "}\n"
        'int main(void) { puts("hello"); return transform(41) == 42 ? 0 : 1; }\n',
        encoding="utf-8",
    )
    binary = tmp_path / "macho_x86_64_padding"
    run_command(
        [clang, "-arch", "x86_64", "-O0", "-fno-inline", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _execute_macho(binary: Path) -> tuple[int, str, str]:
    result = run_command([binary], capture_output=True, check=False, text=True, timeout=30)
    return result.returncode, result.stdout, result.stderr


def _require_native_intel_macho() -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native x86-64 Mach-O execution requires an Intel macOS host")


def _new_dead_code_pass(probability: float = 1.0) -> DeadCodeInjectionPass:
    return DeadCodeInjectionPass(
        {
            "probability": probability,
            "max_injections_per_function": 1,
            "min_padding_size": 16,
            "code_complexity": "medium",
            "seed": 1338,
        }
    )


def _transform_function(binary: Binary) -> dict[str, Any]:
    functions = [function for function in binary.get_functions() if str(function.get("name", "")).endswith("transform")]
    expect(len(functions) == 1, f"expected one transform function, found {functions!r}")
    return functions[0]


def _nop_ranges(binary: Binary, function: dict[str, Any]) -> list[tuple[int, int]]:
    address = function.get("offset", function.get("addr"))
    instructions = binary.get_function_disasm(address)
    ranges: list[tuple[int, int]] = []
    start: int | None = None
    end: int | None = None
    for instruction in instructions:
        mnemonic = str(instruction.get("opcode") or instruction.get("disasm") or "").split()
        current = instruction.get("addr", instruction.get("offset"))
        size = instruction.get("size")
        is_nop = bool(mnemonic) and mnemonic[0].lower() in DeadCodeInjectionPass.PADDING_INSTRUCTIONS
        if not is_nop or not isinstance(current, int) or not isinstance(size, int):
            if start is not None and end is not None:
                ranges.append((start, end))
            start = end = None
            continue
        if start is None or end != current:
            if start is not None and end is not None:
                ranges.append((start, end))
            start, end = current, current + size
        else:
            end += size
    if start is not None and end is not None:
        ranges.append((start, end))
    return ranges


@pytest.mark.integration
def test_macho_x86_64_dead_code_injection_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native x86-64 Mach-O execution requires an Intel macOS host")

    original = _build_macho_with_nop_padding(tmp_path)
    protected = tmp_path / "macho_x86_64_dead_code_injected"
    shutil.copy2(original, protected)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        transform = _transform_function(binary)
        nop_ranges = _nop_ranges(binary, transform)
        mutation = _new_dead_code_pass()
        result = mutation.apply(binary)
        records = mutation.get_records()
        binary.save()

    bytes_changed = protected.read_bytes() != original.read_bytes()
    signed = CodeSigner().sign(protected, adhoc=True)
    verified = CodeSigner().verify(protected)
    original_result = _execute_macho(original)
    injected_result = _execute_macho(protected)
    expect(
        result["mutations_applied"] > 0
        and len(records) == result["mutations_applied"]
        and all(
            record.function_address == transform.get("offset", transform.get("addr"))
            and any(start <= record.start_address <= record.end_address < end for start, end in nop_ranges)
            for record in records
        )
        and bytes_changed
        and signed
        and verified
        and original_result == injected_result == (0, "hello\n", ""),
        f"mutation={result}, bytes_changed={bytes_changed}, signed={signed}, "
        f"verified={verified}, original={original_result}, injected={injected_result}",
    )


@pytest.mark.integration
def test_macho_x86_64_dead_code_injection_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_native_intel_macho()

    binary_path = _build_macho_with_nop_padding(tmp_path)
    original_image = binary_path.read_bytes()
    mutation = _new_dead_code_pass(probability=0.0)
    writes: list[tuple[int, bytes]] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        binary.write_bytes = capture_write
        result = mutation.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied dead code: {result!r}")
    expect(not mutation.get_records(), "probability=0 retained dead-code mutation records")
    expect(not writes, f"probability=0 attempted binary writes: {writes!r}")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete Mach-O image")


@pytest.mark.integration
def test_macho_x86_64_dead_code_injection_unsafe_padding_is_rejected_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_intel_macho()

    binary_path = _build_macho_with_nop_padding(tmp_path)
    original_image = binary_path.read_bytes()
    mutation = _new_dead_code_pass()
    writes: list[tuple[int, bytes]] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        monkeypatch.setattr(DeadCodeInjectionPass, "_has_interior_references", staticmethod(lambda *_args: True))
        result = mutation.apply(binary)
        binary.save()

    expect(result["injection_points_found"] > 0, f"fixture produced no unsafe padding candidates: {result!r}")
    expect(result["mutations_applied"] == 0, f"unsafe padding was mutated: {result!r}")
    expect(not mutation.get_records(), "unsafe padding rejection retained mutation records")
    expect(not writes, f"unsafe padding rejection attempted binary writes: {writes!r}")
    expect(binary_path.read_bytes() == original_image, "unsafe padding rejection changed the full Mach-O image")


@pytest.mark.integration
def test_macho_x86_64_dead_code_injection_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_intel_macho()

    binary_path = _build_macho_with_nop_padding(tmp_path)
    original_image = binary_path.read_bytes()
    mutation = _new_dead_code_pass()
    interrupted: list[int] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not interrupted and data != binary.read_bytes(address, len(data)):
                interrupted.append(address)
                expect(write_bytes(address, data[: max(1, len(data) // 2)]), "could not inject partial Mach-O write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation.apply(binary)
        binary.save()

    expect(interrupted, "fixture did not reach a dead-code write")
    expect(result["mutations_applied"] == 0, f"partial dead-code write was accepted: {result!r}")
    expect(not mutation.get_records(), "partial-write rollback retained dead-code records")
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the full Mach-O image")


@pytest.mark.integration
def test_macho_x86_64_dead_code_injection_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_native_intel_macho()

    binary_path = _build_macho_with_nop_padding(tmp_path)
    original_image = binary_path.read_bytes()
    mutation = _new_dead_code_pass()
    validation_calls: list[dict[str, Any]] = []
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validation_calls.append(record)
                or SimpleNamespace(passed=False),
            )
        )
        result = mutation.apply(binary)
        binary.save()

    expect(validation_calls, "fixture did not reach mutation validation")
    expect(result["mutations_applied"] == 0, f"validator-rejected dead code was counted: {result!r}")
    expect(not mutation.get_records(), "validator rejection retained dead-code records")
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the full Mach-O image")


@pytest.mark.integration
def test_macho_x86_64_dead_code_injection_validator_exception_restores_full_image(tmp_path: Path) -> None:
    _require_native_intel_macho()

    binary_path = _build_macho_with_nop_padding(tmp_path)
    original_image = binary_path.read_bytes()
    mutation = _new_dead_code_pass()

    def fail_validation(*_args: Any) -> Any:
        raise RuntimeError("injected validator failure")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=fail_validation,
            )
        )
        with pytest.raises(RuntimeError, match="injected validator failure"):
            mutation.apply(binary)
        binary.save()

    expect(not mutation.get_records(), "validator exception rollback retained dead-code records")
    expect(binary_path.read_bytes() == original_image, "validator exception changed the full Mach-O image")
