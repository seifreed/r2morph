"""Verify bounded PE ARM64 string-data mutation with a real PE image."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R4,
    UC_ARM_REG_SP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_string_obfuscation.exe"
_PE_ARM64_MACHINE = 0xAA64
_ARM32_RETURN_SENTINEL = 0x500000
_PE_ARMNT_MACHINE = 0x1C4
_EXPECTED_EXIT_CODE = 42
_PE_ARM64_SHA256 = "cda9907103821bcb204e76660517d0511176c5241d2a2198f78b9ba1342e85cc"
_PE_ARMNT_SHA256 = "3005792a3bf86e72b51cf5d62b980510d48042cbd63562f59a7056f3223ecb3b"
_FIXTURE_CASES = {
    "pe_arm64_string_obfuscation.exe": {
        "target_string": b"pe-arm64-string-evidence",
        "machine": _PE_ARM64_MACHINE,
        "architecture": ("arm", 64, "PE32+"),
        "radare_machine": "ARM64",
        "sha256": _PE_ARM64_SHA256,
    },
    "pe_arm32_string_obfuscation.exe": {
        "target_string": b"pe-arm32-string-evidence",
        "machine": _PE_ARMNT_MACHINE,
        "architecture": ("arm", 16, "PE32"),
        "radare_machine": "unknown",
        "sha256": _PE_ARMNT_SHA256,
    },
}
_ARM32_FLAGS = tuple(nzcv << 28 for nzcv in range(16))


def _emulate_arm32_thumb(code: bytes, flags: int) -> tuple[int, ...]:
    base, stack, sentinel = 0x1000, 0x700000, _ARM32_RETURN_SENTINEL
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, code)
    emulator.mem_map(stack, 0x1000)
    emulator.mem_map(sentinel, 0x1000)
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x30)
    emulator.reg_write(UC_ARM_REG_R0, 0xDEADBEEF)
    emulator.reg_write(UC_ARM_REG_R1, 0x12345678)
    emulator.reg_write(UC_ARM_REG_R4, 0x87654321)
    emulator.reg_write(UC_ARM_REG_SP, stack + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, sentinel | 1)
    emulator.emu_start(base | 1, sentinel, count=16)
    return tuple(
        emulator.reg_read(register)
        for register in (
            UC_ARM_REG_R0,
            UC_ARM_REG_R1,
            UC_ARM_REG_R4,
            UC_ARM_REG_SP,
            UC_ARM_REG_LR,
            UC_ARM_REG_CPSR,
            UC_ARM_REG_PC,
        )
    )


def _assert_pe_string_obfuscation(tmp_path: Path, fixture_name: str) -> None:
    fixture_case = _FIXTURE_CASES[fixture_name]
    fixture = _FIXTURE.with_name(fixture_name)
    target = tmp_path / fixture.name
    shutil.copyfile(fixture, target)
    original = target.read_bytes()
    header_before = read_pe_header(target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        sections = binary.get_sections()
        text = next(section for section in sections if section.get("name") == ".text")
        text_start = text["paddr"]
        text_before = original[text_start : text_start + text["size"]]
        code_before = binary.read_bytes(text["vaddr"], text["size"])
        result = StringObfuscationPass({"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100}).apply(
            binary
        )

    mutated = target.read_bytes()
    text_after = mutated[text_start : text_start + text["size"]]
    target_offset = original.find(fixture_case["target_string"])
    changed_offsets = {
        offset for offset, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        code_after = reopened.read_bytes(text["vaddr"], text["size"])

    thumb_states_before = (
        tuple(_emulate_arm32_thumb(code_before, flags) for flags in _ARM32_FLAGS)
        if fixture_case["machine"] == _PE_ARMNT_MACHINE
        else ()
    )
    thumb_states_after = (
        tuple(_emulate_arm32_thumb(code_after, flags) for flags in _ARM32_FLAGS)
        if fixture_case["machine"] == _PE_ARMNT_MACHINE
        else ()
    )

    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == fixture_case["sha256"],
        "PE machine": header_before["machine"] == fixture_case["machine"],
        "target architecture": (
            architecture["arch"],
            architecture["bits"],
            architecture["format"],
        )
        == fixture_case["architecture"],
        "one string mutated": result["mutations_applied"] == 1,
        "string removed": fixture_case["target_string"] in original and fixture_case["target_string"] not in mutated,
        "file size preserved": len(mutated) == len(original),
        "code section preserved": text_after == text_before,
        "only the selected string data changed": target_offset >= 0
        and bool(changed_offsets)
        and changed_offsets <= set(range(target_offset, target_offset + len(fixture_case["target_string"]))),
        "PE ARMNT Thumb execution state preserved across flags": fixture_case["machine"] != _PE_ARMNT_MACHINE
        or (
            thumb_states_before == thumb_states_after
            and all(state[0] == 0 and state[-1] == _ARM32_RETURN_SENTINEL for state in thumb_states_before)
        ),
        "PE header preserved": read_pe_header(target) == header_before,
        "reopened machine": reopened_architecture["machine"] == fixture_case["radare_machine"],
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_pe_arm64_string_obfuscation_mutates_only_unreferenced_data(tmp_path: Path) -> None:
    _assert_pe_string_obfuscation(tmp_path, "pe_arm64_string_obfuscation.exe")


@pytest.mark.integration
def test_pe_arm32_string_obfuscation_mutates_only_unreferenced_data(tmp_path: Path) -> None:
    _assert_pe_string_obfuscation(tmp_path, "pe_arm32_string_obfuscation.exe")


@pytest.mark.integration
def test_pe_arm32_string_obfuscation_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    fixture = _FIXTURE.with_name("pe_arm32_string_obfuscation.exe")
    target = tmp_path / fixture.name
    shutil.copyfile(fixture, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = StringObfuscationPass(
            {"probability": 0.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero ARMNT string mutation retained records")
    expect(target.read_bytes() == original, "probability-zero ARMNT string pass changed the full image")


@pytest.mark.integration
def test_pe_arm32_string_obfuscation_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = _FIXTURE.with_name("pe_arm32_string_obfuscation.exe")
    target = tmp_path / fixture.name
    shutil.copyfile(fixture, target)
    original = target.read_bytes()
    partial_writes: set[int] = set()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            current = binary.read_bytes(address, len(data))
            if address not in partial_writes and data != current:
                partial_writes.add(address)
                expect(write_bytes(address, data[: max(1, len(data) // 2)]), "could not inject partial ARMNT write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = StringObfuscationPass(
            {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "the ARMNT fixture produced no string write to interrupt")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "partial ARMNT string write changed the full image")


@pytest.mark.integration
def test_pe_arm32_string_obfuscation_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    fixture = _FIXTURE.with_name("pe_arm32_string_obfuscation.exe")
    target = tmp_path / fixture.name
    shutil.copyfile(fixture, target)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []

    class RejectValidation:
        @staticmethod
        def capture_structural_baseline(_binary: Binary, _function_address: int | None) -> dict[str, object]:
            return {}

        @staticmethod
        def validate_mutation(_binary: Binary, record: dict[str, Any]) -> ValidationOutcome:
            validations.append(record)
            return ValidationOutcome(validator_type="test-rejection", passed=False, scope="mutation")

    mutation_pass = StringObfuscationPass(
        {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
    )
    mutation_pass.bind_runtime(validation_manager=RejectValidation())
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not inspect the ARMNT string mutation")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validator rejection changed the full ARMNT image")


@pytest.mark.integration
def test_pe_arm32_string_obfuscation_validation_exception_restores_full_image(tmp_path: Path) -> None:
    fixture = _FIXTURE.with_name("pe_arm32_string_obfuscation.exe")
    target = tmp_path / fixture.name
    shutil.copyfile(fixture, target)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []

    def raise_validation(_binary: Binary, record: dict[str, Any]) -> ValidationOutcome:
        validations.append(record)
        raise RuntimeError("injected ARMNT string validation failure")

    mutation_pass = StringObfuscationPass(
        {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
    )
    mutation_pass.bind_runtime(
        validation_manager=type(
            "RaiseValidation",
            (),
            {
                "capture_structural_baseline": staticmethod(lambda *_args: {}),
                "validate_mutation": staticmethod(raise_validation),
            },
        )()
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator exception did not inspect the ARMNT string mutation")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validator exception changed the full ARMNT image")


@pytest.mark.integration
def test_pe_arm64_string_obfuscation_preserves_native_exit_code(tmp_path: Path) -> None:
    _require_native_arm64_runner()
    original = subprocess.run([str(_FIXTURE)], capture_output=True, timeout=10, check=False)  # noqa: S603
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = StringObfuscationPass(
            {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
        ).apply(binary)
    mutated_image = target.read_bytes()
    mutated = subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603

    expect(
        result["mutations_applied"] == 1
        and _FIXTURE_CASES["pe_arm64_string_obfuscation.exe"]["target_string"] not in mutated_image
        and original.returncode == mutated.returncode == _EXPECTED_EXIT_CODE
        and original.stdout == mutated.stdout
        and original.stderr == mutated.stderr,
        {
            "mutations_applied": result["mutations_applied"],
            "original_exit_code": original.returncode,
            "mutated_exit_code": mutated.returncode,
        },
    )


def _require_native_arm64_runner() -> None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        pytest.skip("requires the dedicated native Windows ARM64 runner")
    expect(platform.system() == "Windows" and os.environ.get("R2MORPH_RUNNER_ARCH") == "ARM64")
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _PE_ARM64_SHA256)


def test_pe_arm64_string_obfuscation_probability_zero_is_full_image_noop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_native_arm64_runner()
    monkeypatch.setattr("r2morph.mutations.string_obfuscation.random.random", lambda: 0.0)
    original_image = _FIXTURE.read_bytes()
    original = subprocess.run([str(_FIXTURE)], capture_output=True, timeout=10, check=False)  # noqa: S603
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = StringObfuscationPass(
            {"probability": 0.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
        ).apply(binary)
        binary.save()

    mutated_image = target.read_bytes()
    mutated = subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603
    expect(result["mutations_applied"] == 0 and mutated_image == original_image)
    expect(original.returncode == mutated.returncode == _EXPECTED_EXIT_CODE)
    expect(original.stdout == mutated.stdout and original.stderr == mutated.stderr)


def test_pe_arm64_string_obfuscation_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_native_arm64_runner()
    original_image = _FIXTURE.read_bytes()
    original = subprocess.run([str(_FIXTURE)], capture_output=True, timeout=10, check=False)  # noqa: S603
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    partial_writes: set[int] = set()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            current = binary.read_bytes(address, len(data))
            if address not in partial_writes and data != current:
                partial_writes.add(address)
                write_bytes(address, data[: max(1, len(data) // 2)])
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = StringObfuscationPass(
            {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_image = target.read_bytes()
    mutated = subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603
    expect(partial_writes, "the fixture produced no string write to interrupt")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records())
    expect(mutated_image == original_image, "partial string write changed the full PE image")
    expect(original.returncode == mutated.returncode == _EXPECTED_EXIT_CODE)
    expect(original.stdout == mutated.stdout and original.stderr == mutated.stderr)


def test_pe_arm64_string_obfuscation_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_native_arm64_runner()
    original_image = _FIXTURE.read_bytes()
    original = subprocess.run([str(_FIXTURE)], capture_output=True, timeout=10, check=False)  # noqa: S603
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    class RejectValidation:
        @staticmethod
        def capture_structural_baseline(_binary: Binary, _function_address: int | None) -> dict[str, object]:
            return {}

        @staticmethod
        def validate_mutation(_binary: Binary, _mutation: dict[str, object]) -> ValidationOutcome:
            return ValidationOutcome(validator_type="test-rejection", passed=False, scope="mutation")

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = StringObfuscationPass(
            {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
        )
        mutation_pass.bind_runtime(validation_manager=RejectValidation())
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_image = target.read_bytes()
    mutated = subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records())
    expect(mutated_image == original_image, "validation rejection changed the full PE image")
    expect(original.returncode == mutated.returncode == _EXPECTED_EXIT_CODE)
    expect(original.stdout == mutated.stdout and original.stderr == mutated.stderr)
