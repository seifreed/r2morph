"""Native Windows x86-64 transaction evidence for PE StackStrings."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.stack_strings import StackStringsPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect
from tests.utils.process import run_command

_LITERAL = b"stack-pe-x64-transaction"


def _pe_toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("x86_64-w64-mingw32-gcc")
    if compiler is None and is_windows:
        compiler = shutil.which("gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("an x86-64 PE compiler and a native Windows or Wine runtime are required")
    if is_windows:
        expect(runtime is None, "native Windows PE tests must run without Wine")
        expect(platform.machine().lower() in {"amd64", "x86_64"}, "native PE x86-64 tests require an x64 host")
    return compiler, runtime


def _build_fixture(tmp_path: Path) -> tuple[Path, str | None]:
    compiler, runtime = _pe_toolchain()
    checks = " || ".join(f"value[{index}] != {byte}" for index, byte in enumerate(_LITERAL))
    source = tmp_path / "stack_strings_x64.c"
    source.write_text(
        "__attribute__((noinline)) int check_stack_string(const char *value) {\n"
        f"  return {checks} || value[{len(_LITERAL)}] != 0;\n"
        "}\n"
        '__asm__(".text\\n"'
        '        ".globl build_stack_string\\n"'
        '        "build_stack_string:\\n"'
        '        "sub $40, %rsp\\n"'
        '        "lea stack_string_native(%rip), %rcx\\n"'
        '        "call check_stack_string\\n"'
        '        "add $40, %rsp\\n"'
        '        "ret\\n"'
        '        ".section .rdata,\\"dr\\"\\n"'
        '        "stack_string_native:\\n"'
        f'        ".asciz \\"{_LITERAL.decode()}\\"\\n"'
        '        ".section .text\\n"'
        '        ".globl stack_string_cave\\n"'
        '        "stack_string_cave:\\n"'
        '        ".rept 512\\n\\tnop\\n\\t.endr\\n\\tret\\n");\n'
        "int build_stack_string(void);\n"
        "int main(void) { return build_stack_string(); }\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "stack_strings_x64.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum(), "could not normalize PE fixture checksum")
    valid, issues = handler.validate_integrity()
    expect(valid, f"compiled PE fixture failed integrity validation: {issues!r}")
    return binary_path, runtime


def _run_pe(path: Path, runtime: str | None) -> Any:
    command = [str(path)] if runtime is None else [runtime, str(path)]
    return run_command(command, timeout=30)


def _observables(path: Path, runtime: str | None) -> tuple[int, bytes] | tuple[int, bytes, bytes]:
    result = _run_pe(path, runtime)
    observables = (result.returncode, result.stdout)
    # Wine can emit host startup diagnostics on stderr; native Windows compares stderr too.
    return observables if runtime is not None else (*observables, result.stderr)


def _new_pass(probability: float = 1.0) -> StackStringsPass:
    return StackStringsPass(
        {"probability": probability, "max_strings": 1, "encoding": "xor_single", "interleave_junk": False}
    )


def _find_target(binary: Binary, mutation_pass: StackStringsPass) -> dict[str, Any] | None:
    return next(
        (
            string
            for section in binary.r2.cmdj("iSj") or []
            for string in mutation_pass._find_strings_in_section(binary, section)
            if string["data"] == _LITERAL
        ),
        None,
    )


@pytest.mark.integration
def test_native_pe_x86_64_stack_strings_preserves_execution_and_removes_literal(tmp_path: Path) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original = _observables(binary_path, runtime)
    expect(original[0] == 0, f"original PE fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = _new_pass()
        result = mutation_pass.apply(binary)
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE integrity check failed")
    mutated_image = binary_path.read_bytes()
    mutated = _observables(binary_path, runtime)
    expect(
        result["mutations_applied"] == result["strings_transformed"] == 1
        and len(mutation_pass.get_records()) == 1
        and _LITERAL not in mutated_image
        and mutated == original,
        f"PE x86-64 StackStrings changed observable execution: {result=}, {original=}, {mutated=}",
    )


@pytest.mark.integration
def test_native_pe_x86_64_stack_strings_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _observables(binary_path, runtime)
    expect(original[0] == 0, f"original PE fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = _new_pass(probability=0.0)
        target = _find_target(binary, mutation_pass)
        expect(target is not None, "fixture did not expose its referenced stack-string literal")
        expect(mutation_pass._prepare_rewrite(binary, target) is not None, "fixture rewrite is not eligible")
        result = mutation_pass.apply(binary)
        binary.save()

    handler = PEHandler(binary_path)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero run changed the complete PE image")
    expect(handler.validate_integrity()[0], "probability-zero run damaged PE integrity")
    expect(_observables(binary_path, runtime) == original, "probability-zero run changed process observables")


@pytest.mark.integration
def test_native_pe_x86_64_stack_strings_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _observables(binary_path, runtime)
    expect(original[0] == 0, f"original PE fixture failed: {original!r}")
    injected = False

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = _new_pass()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal injected
            pristine = binary.read_bytes(address, len(data))
            if not injected and len(data) > 1 and data != pristine:
                partial_size = max(1, len(data) // 2)
                expect(partial_size < len(data), "StackStrings write is too short for partial-write injection")
                expect(write_bytes(address, data[:partial_size]), "could not inject partial PE x86-64 write")
                injected = True
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(injected, "fixture did not reach a multi-byte StackStrings write")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the complete PE image")
    expect(_observables(binary_path, runtime) == original, "partial-write rollback changed process observables")


@pytest.mark.integration
def test_native_pe_x86_64_stack_strings_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _observables(binary_path, runtime)
    expect(original[0] == 0, f"original PE fixture failed: {original!r}")
    validations: list[dict[str, Any]] = []

    def reject_validation(_binary: object, record: dict[str, Any]) -> SimpleNamespace:
        validations.append(record)
        return SimpleNamespace(passed=False)

    mutation_pass = _new_pass()
    mutation_pass._validation_manager = SimpleNamespace(validate_mutation=reject_validation)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(bool(validations), "validator did not inspect the PE x86-64 StackStrings record")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the complete PE image")
    expect(_observables(binary_path, runtime) == original, "validator rejection changed process observables")


@pytest.mark.integration
def test_native_pe_x86_64_stack_strings_validator_exception_restores_full_image(tmp_path: Path) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _observables(binary_path, runtime)
    expect(original[0] == 0, f"original PE fixture failed: {original!r}")
    validation_calls: list[dict[str, Any]] = []

    def fail_validation(_binary: object, record: dict[str, Any]) -> None:
        validation_calls.append(record)
        raise RuntimeError("injected StackStrings validation exception")

    mutation_pass = _new_pass()
    mutation_pass._validation_manager = SimpleNamespace(validate_mutation=fail_validation)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(bool(validation_calls), "validator did not inspect the PE x86-64 StackStrings record")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator exception changed the complete PE image")
    expect(_observables(binary_path, runtime) == original, "validator exception changed process observables")
