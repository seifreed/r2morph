import platform
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.mutations.nop_insertion import NopInsertionPass
from r2morph.platform.codesign import CodeSigner
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_ARM64_BITS = 64
_ARM64_INSTRUCTION_SIZE = 4


def _require_native_macos_arm64() -> None:
    if platform.system() != "Darwin":
        pytest.skip("Mach-O arm64 execution requires macOS")
    if platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip(f"requires a native macOS ARM64 host, got {platform.machine()}")


def _assert_only_recorded_text_bytes_changed(
    original_image: bytes,
    mutated_image: bytes,
    text_section: dict[str, int],
    records: list[dict[str, object]],
) -> None:
    changed_offsets = {
        offset
        for offset, (before, after) in enumerate(zip(original_image, mutated_image, strict=True))
        if before != after
    }
    expected_offsets = {
        text_section["paddr"] + record["start_address"] - text_section["vaddr"] + offset
        for record in records
        for offset in record["changed_byte_offsets"]
    }
    expect(
        records and changed_offsets == expected_offsets,
        f"Mach-O ARM64 NOP writes were not exact: {changed_offsets=}, {expected_offsets=}, {records=}",
    )


def _build_arm64_return_binary(tmp_path: Path, return_code: int) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang not available")
    source = tmp_path / f"arm64_return_{return_code}.c"
    source.write_text(f"int main(void) {{ return {return_code}; }}\n")
    binary_path = tmp_path / f"arm64_return_{return_code}"
    run_command(
        [clang, "-arch", "arm64", "-O0", "-fno-inline", "-o", str(binary_path), str(source)],
        check=True,
        text=True,
    )
    return binary_path


def _build_arm64_control_flow_binary(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang not available")
    source = tmp_path / "arm64_control_flow.c"
    source.write_text(
        "#include <stdint.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "    volatile uint32_t cell = (uint32_t)value;\n"
        "    if ((cell & 1U) != 0U) {\n"
        "        cell = cell * 3U + 2U;\n"
        "    } else {\n"
        "        cell = cell / 2U;\n"
        "    }\n"
        '    __asm__ volatile("mov w8, w8" ::: "w8");\n'
        "    return (int)(cell ^ 0x5aU);\n"
        "}\n"
        "int main(void) { return transform(7) == 77 ? 0 : 1; }\n"
    )
    binary_path = tmp_path / "arm64_control_flow"
    run_command(
        [clang, "-arch", "arm64", "-O0", "-fno-inline", "-o", str(binary_path), str(source)],
        check=True,
        text=True,
    )
    return binary_path


def _build_arm64_expansion_binary(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang not available")
    source = tmp_path / "arm64_expansion.c"
    source.write_text(
        "__attribute__((noinline)) int transform(int value) {\n"
        '    __asm__ volatile("lsl %w0, %w0, #1" : "+r"(value));\n'
        "    return value + 2;\n"
        "}\n"
        "int main(void) { return transform(20) == 42 ? 0 : 1; }\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "arm64_expansion"
    run_command(
        [clang, "-arch", "arm64", "-O0", "-fno-inline", "-o", str(binary_path), str(source)],
        check=True,
        text=True,
    )
    return binary_path


def test_nop_insertion_arm64_path(tmp_path: Path):
    binary_path = Path("fixtures/dataset/macho_arm64")
    if not binary_path.exists():
        pytest.skip("Mach-O binary not available")

    temp_binary = tmp_path / "macho_arm64_nop"
    shutil.copy(binary_path, temp_binary)

    with Binary(temp_binary, writable=True) as bin_obj:
        bin_obj.analyze()
        pass_obj = NopInsertionPass(config={"max_nops_per_function": 2, "probability": 1.0})
        result = pass_obj.apply(bin_obj)

    expect(not ("mutations_applied" not in result))


def test_nop_insertion_arm64_preserves_native_output(tmp_path: Path):
    _require_native_macos_arm64()

    binary_path = Path("fixtures/dataset/macho_arm64")
    if not binary_path.exists():
        pytest.skip("Mach-O binary not available")

    temp_binary = tmp_path / "macho_arm64_runtime"
    shutil.copy(binary_path, temp_binary)
    original_image = temp_binary.read_bytes()
    original = run_command([temp_binary], text=True, timeout=30)

    with Binary(temp_binary, writable=True) as bin_obj:
        bin_obj.analyze()
        text_section = next(section for section in bin_obj.get_sections() if section["name"].endswith("__text"))
        arch_info = bin_obj.get_arch_info()
        pass_obj = NopInsertionPass(config={"max_nops_per_function": 2, "probability": 1.0, "seed": 1337})
        result = pass_obj.apply(bin_obj)
        records = [record.to_dict() for record in pass_obj.get_records()]

    mutated_image = temp_binary.read_bytes()
    expect(
        arch_info["arch"] == "arm" and arch_info["bits"] == _ARM64_BITS and result["mutations_applied"] == len(records),
        f"expected a mutated Mach-O ARM64 image, got {arch_info=}, {result=}, {records=}",
    )
    _assert_only_recorded_text_bytes_changed(original_image, mutated_image, text_section, records)
    expect(CodeSigner().sign(temp_binary, adhoc=True), "failed to re-sign mutated Mach-O")
    mutated = run_command([temp_binary], text=True, timeout=30)
    expect(
        result["mutations_applied"] > 0
        and (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr)
        == (0, "hello\n", ""),
        "ARM64 Mach-O NOP insertion changed native execution",
    )


def test_constant_unfolding_arm64_preserves_native_output(tmp_path: Path) -> None:
    """Record real Mach-O ARM64 evidence for the fixed-width zeroing rule."""
    if platform.system() != "Darwin":
        pytest.skip("Mach-O arm64 execution requires macOS")

    binary_path = _build_arm64_return_binary(tmp_path, 0)
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as bin_obj:
        bin_obj.analyze()
        result = ConstantUnfoldingPass({"probability": 1.0, "seed": 20260921}).apply(bin_obj)

    expect(CodeSigner().sign(binary_path, adhoc=True), "failed to re-sign mutated Mach-O")
    mutated = run_command([binary_path], text=True, timeout=30)
    expect(
        result["mutations_applied"] > 0
        and (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr)
        == (0, "", ""),
        "ARM64 Mach-O constant unfolding changed native execution",
    )


def test_instruction_expansion_arm64_preserves_native_output(tmp_path: Path) -> None:
    _require_native_macos_arm64()

    binary_path = _build_arm64_expansion_binary(tmp_path)
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as bin_obj:
        bin_obj.analyze()
        result = InstructionExpansionPass(
            {"probability": 1.0, "max_expansions_per_function": 1, "seed": 20260923}
        ).apply(bin_obj)

    expect(CodeSigner().sign(binary_path, adhoc=True), "failed to re-sign mutated Mach-O")
    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] > 0)
    expect(
        (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr)
        == (0, "", ""),
        "ARM64 Mach-O instruction expansion changed native execution",
    )


@pytest.mark.integration
def test_instruction_expansion_arm64_probability_zero_preserves_full_image(tmp_path: Path) -> None:
    _require_native_macos_arm64()
    binary_path = _build_arm64_expansion_binary(tmp_path)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = InstructionExpansionPass(
            {"probability": 0.0, "max_expansions_per_function": 1, "seed": 20260923}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied instruction expansion: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 produced instruction-expansion records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the full Mach-O image")


@pytest.mark.integration
def test_instruction_expansion_arm64_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_macos_arm64()
    binary_path = _build_arm64_expansion_binary(tmp_path)
    original_image = binary_path.read_bytes()
    original_writes: dict[int, bytes] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if address in original_writes and data == original_writes[address]:
                return original_write(address, data)
            original_writes.setdefault(address, binary.read_bytes(address, len(data)))
            expect(original_write(address, data[: len(data) // 2]), "could not inject partial Mach-O write")
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = InstructionExpansionPass(
            {"probability": 1.0, "max_expansions_per_function": 1, "seed": 20260923}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(original_writes, "the fixture did not reach an instruction-expansion write")
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"partial write was recorded: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the full Mach-O image")


@pytest.mark.integration
def test_instruction_expansion_arm64_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_native_macos_arm64()
    original_path = _build_arm64_expansion_binary(tmp_path)
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "macho-arm64-instruction-expansion-validation-rejection")
    working_path = session.start(original_path)
    validations: list[dict[str, object]] = []

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = InstructionExpansionPass(
            {"probability": 1.0, "max_expansions_per_function": 1, "seed": 20260923}
        )
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "the fixture did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"validator-rejected instruction expansion was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained instruction-expansion records")
    expect(working_path.read_bytes() == original_image, "validator rejection did not restore the full image")
    expect(session.cleanup(), "Mach-O ARM64 instruction-expansion validation session cleanup failed")


def test_nop_insertion_arm64_does_not_record_encoding_identical_rewrites(tmp_path: Path):
    """ARM64 zero-immediate replacement must change bytes without false records."""
    binary_path = Path("fixtures/dataset/macho_arm64")
    if not binary_path.exists():
        pytest.skip("Mach-O binary not available")

    temp_binary = tmp_path / "macho_arm64_noop"
    shutil.copy(binary_path, temp_binary)

    with Binary(temp_binary, writable=True) as bin_obj:
        bin_obj.analyze()
        pass_obj = NopInsertionPass(config={"max_nops_per_function": 2, "probability": 1.0})
        result = pass_obj.apply(bin_obj)

    noop_records = [r for r in pass_obj._records if r.original_bytes == r.mutated_bytes]
    expect(noop_records == [])
    expect(result["mutations_applied"] > 0)
    expect(result["mutations_applied"] == len(pass_obj._records))


def test_instruction_substitution_arm64_changes_real_instruction_encoding(tmp_path: Path):
    binary_path = Path("fixtures/dataset/macho_arm64")
    if not binary_path.exists():
        pytest.skip("Mach-O binary not available")

    temp_binary = tmp_path / "macho_arm64_substitution"
    shutil.copy(binary_path, temp_binary)

    with Binary(temp_binary, writable=True) as bin_obj:
        bin_obj.analyze()
        candidate = next(
            instruction
            for function in bin_obj.get_functions()
            for instruction in bin_obj.get_function_disasm(function["addr"])
            if instruction.get("disasm", "").startswith("mov w0, 0")
        )
        original_bytes = bin_obj.read_bytes(candidate["addr"], candidate["size"])
        result = InstructionSubstitutionPass({"max_substitutions_per_function": 1, "probability": 1.0}).apply(bin_obj)
        mutated_bytes = bin_obj.read_bytes(candidate["addr"], candidate["size"])

    expect(result["mutations_applied"] > 0)
    expect(mutated_bytes != original_bytes)


def test_instruction_substitution_arm64_preserves_native_output(tmp_path: Path):
    if platform.system() != "Darwin":
        pytest.skip("Mach-O arm64 execution requires macOS")

    binary_path = Path("fixtures/dataset/macho_arm64")
    if not binary_path.exists():
        pytest.skip("Mach-O binary not available")

    temp_binary = tmp_path / "macho_arm64_substitution_runtime"
    shutil.copy(binary_path, temp_binary)
    original = run_command([temp_binary], text=True, timeout=30)

    with Binary(temp_binary, writable=True) as bin_obj:
        bin_obj.analyze()
        result = InstructionSubstitutionPass(
            {"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
        ).apply(bin_obj)

    expect(CodeSigner().sign(temp_binary, adhoc=True), "failed to re-sign mutated Mach-O")
    mutated = run_command([temp_binary], text=True, timeout=30)
    expect(
        result["mutations_applied"] > 0
        and (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr)
        == (0, "hello\n", ""),
        "ARM64 instruction substitution changed native execution",
    )


def test_instruction_substitution_arm64_compiled_binary_preserves_return_code(tmp_path: Path):
    if platform.system() != "Darwin":
        pytest.skip("Mach-O arm64 execution requires macOS")

    binary_path = _build_arm64_return_binary(tmp_path, 3)
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as bin_obj:
        bin_obj.analyze()
        result = InstructionSubstitutionPass(
            {"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
        ).apply(bin_obj)

    expect(CodeSigner().sign(binary_path, adhoc=True), "failed to re-sign mutated Mach-O")
    mutated = run_command([binary_path], text=True, timeout=30)
    expect(
        result["mutations_applied"] > 0
        and (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr)
        == (3, "", ""),
        "ARM64 substitution changed a compiled binary return code",
    )


def test_instruction_substitution_arm64_compiled_binary_rejects_unrepresentable_immediate(
    tmp_path: Path,
):
    if platform.system() != "Darwin":
        pytest.skip("Mach-O arm64 execution requires macOS")

    binary_path = _build_arm64_return_binary(tmp_path, 0x1001)
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as bin_obj:
        bin_obj.analyze()
        result = InstructionSubstitutionPass(
            {"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
        ).apply(bin_obj)

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(
        result["mutations_applied"] == 0
        and (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr)
        == (1, "", ""),
        "ARM64 substitution did not fail closed for an unrepresentable immediate",
    )


def test_instruction_substitution_arm64_preserves_compiled_control_flow_and_memory(
    tmp_path: Path,
):
    _require_native_macos_arm64()

    binary_path = _build_arm64_control_flow_binary(tmp_path)
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as bin_obj:
        bin_obj.analyze()
        result = InstructionSubstitutionPass(
            {"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
        ).apply(bin_obj)

    expect(CodeSigner().sign(binary_path, adhoc=True), "failed to re-sign mutated Mach-O")
    mutated = run_command([binary_path], text=True, timeout=30)
    expect(
        result["mutations_applied"] > 0
        and (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr)
        == (0, "", ""),
        "ARM64 substitution changed compiled control-flow or memory semantics",
    )


@pytest.mark.integration
def test_instruction_substitution_arm64_probability_zero_preserves_full_image(tmp_path: Path) -> None:
    _require_native_macos_arm64()
    binary_path = _build_arm64_control_flow_binary(tmp_path)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = InstructionSubstitutionPass(
            {"max_substitutions_per_function": 1, "probability": 0.0, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied a substitution: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 produced substitution records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the full Mach-O image")


@pytest.mark.integration
def test_instruction_substitution_arm64_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_macos_arm64()
    binary_path = _build_arm64_control_flow_binary(tmp_path)
    original_image = binary_path.read_bytes()
    original_writes: dict[int, bytes] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if address in original_writes and data == original_writes[address]:
                return original_write(address, data)
            original_writes.setdefault(address, binary.read_bytes(address, len(data)))
            expect(
                original_write(address, data[: len(data) // 2]),
                "could not inject partial Mach-O write",
            )
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = InstructionSubstitutionPass(
            {"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(original_writes, "the fixture did not reach a substitution write")
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"partial write was recorded: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the full Mach-O image")


@pytest.mark.integration
def test_instruction_substitution_arm64_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_native_macos_arm64()
    original_path = _build_arm64_control_flow_binary(tmp_path)
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "macho-arm64-substitution-validation-rejection")
    working_path = session.start(original_path)
    validations: list[dict[str, object]] = []

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = InstructionSubstitutionPass(
            {"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
        )
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "the fixture did not reach a validator rejection")
    expect(result["mutations_applied"] == 0, f"validator-rejected substitution was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection left a substitution record")
    expect(working_path.read_bytes() == original_image, "validator rejection did not restore the full image")
    expect(session.cleanup(), "Mach-O ARM64 substitution validation session cleanup failed")


def test_nop_insertion_arm64_preserves_compiled_control_flow_and_memory(
    tmp_path: Path,
):
    _require_native_macos_arm64()

    binary_path = _build_arm64_control_flow_binary(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as bin_obj:
        bin_obj.analyze()
        text_section = next(section for section in bin_obj.get_sections() if section["name"].endswith("__text"))
        instructions = [
            instruction
            for function in bin_obj.get_functions()
            for instruction in bin_obj.get_function_disasm(function["addr"])
        ]
        control_flow_before = {
            instruction["addr"]: bin_obj.read_bytes(instruction["addr"], instruction["size"])
            for instruction in instructions
            if instruction.get("type") in {"jmp", "cjmp", "call", "ret", "ujmp", "rcall"}
        }
        pass_obj = NopInsertionPass({"max_nops_per_function": 2, "probability": 1.0, "seed": 1337})
        result = pass_obj.apply(bin_obj)
        records = [record.to_dict() for record in pass_obj.get_records()]
        control_flow_after = {
            address: bin_obj.read_bytes(address, len(instruction_bytes))
            for address, instruction_bytes in control_flow_before.items()
        }

    mutated_image = binary_path.read_bytes()
    expect(
        control_flow_after == control_flow_before
        and all(
            record["original_disasm"].split(maxsplit=1)[0].lower()
            not in {"b", "bl", "br", "ret", "cbz", "cbnz", "tbz", "tbnz"}
            for record in records
        ),
        f"NOP insertion rewrote an ARM64 control-flow instruction: {records=}",
    )
    _assert_only_recorded_text_bytes_changed(original_image, mutated_image, text_section, records)
    expect(CodeSigner().sign(binary_path, adhoc=True), "failed to re-sign mutated Mach-O")
    mutated = run_command([binary_path], text=True, timeout=30)
    expect(
        result["mutations_applied"] > 0
        and (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr)
        == (0, "", ""),
        "ARM64 NOP insertion changed compiled control-flow or memory semantics",
    )


def test_nop_insertion_arm64_probability_zero_is_a_byte_noop(tmp_path: Path):
    binary_path = Path("fixtures/dataset/macho_arm64")
    if not binary_path.exists():
        pytest.skip("Mach-O binary not available")

    temp_binary = tmp_path / "macho_arm64_nop_probability_zero"
    shutil.copy(binary_path, temp_binary)
    original_image = temp_binary.read_bytes()

    with Binary(temp_binary, writable=True) as bin_obj:
        bin_obj.analyze()
        pass_obj = NopInsertionPass({"max_nops_per_function": 2, "probability": 0.0, "seed": 1337})
        result = pass_obj.apply(bin_obj)
        bin_obj.save()

    expect(
        result["mutations_applied"] == 0
        and pass_obj.get_records() == []
        and temp_binary.read_bytes() == original_image,
        f"probability=0 changed Mach-O ARM64 image: {result!r}",
    )


def test_nop_insertion_arm64_restores_partial_instruction_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    binary_path = Path("fixtures/dataset/macho_arm64")
    if not binary_path.exists():
        pytest.skip("Mach-O binary not available")

    temp_binary = tmp_path / "macho_arm64_nop_partial_write"
    shutil.copy(binary_path, temp_binary)
    original_image = temp_binary.read_bytes()

    with Binary(temp_binary, writable=True) as bin_obj:
        bin_obj.analyze()
        real_write_bytes = bin_obj.write_bytes
        injected_partial_write = False
        failed_address: int | None = None

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal injected_partial_write, failed_address
            if failed_address is not None and address == failed_address:
                return real_write_bytes(address, data)
            if failed_address is None and len(data) == _ARM64_INSTRUCTION_SIZE:
                failed_address = address
                injected_partial_write = True
                expect(real_write_bytes(address, data[:2]), "could not inject partial Mach-O ARM64 write")
                return False
            return False

        monkeypatch.setattr(bin_obj, "write_bytes", partial_write_once)
        pass_obj = NopInsertionPass({"max_nops_per_function": 2, "probability": 1.0, "seed": 1337})
        result = pass_obj.apply(bin_obj)
        bin_obj.save()

    expect(
        injected_partial_write
        and result["mutations_applied"] == 0
        and pass_obj.get_records() == []
        and temp_binary.read_bytes() == original_image,
        f"partial Mach-O ARM64 instruction write was not restored: {result!r}",
    )


def test_nop_insertion_arm64_validation_rejection_restores_full_image(tmp_path: Path):
    original_path = Path("fixtures/dataset/macho_arm64")
    if not original_path.exists():
        pytest.skip("Mach-O binary not available")
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "macho-arm64-nop-validation-rejection")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []

    with Binary(working_path, writable=True) as bin_obj:
        bin_obj.analyze()
        pass_obj = NopInsertionPass({"max_nops_per_function": 2, "probability": 1.0, "seed": 1337})
        pass_obj.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validation_calls.append(record)
                or SimpleNamespace(passed=False),
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = pass_obj.apply(bin_obj)
        bin_obj.save()

    expect(
        validation_calls
        and result["mutations_applied"] == 0
        and pass_obj.get_records() == []
        and working_path.read_bytes() == original_image,
        f"validator rejection did not restore Mach-O ARM64 image: {result!r}, {validation_calls!r}",
    )
    expect(session.cleanup(), "Mach-O ARM64 NOP validator-rejection session cleanup failed")


def test_nop_then_instruction_substitution_arm64_preserves_native_output(tmp_path: Path):
    if platform.system() != "Darwin":
        pytest.skip("Mach-O arm64 execution requires macOS")

    binary_path = _build_arm64_control_flow_binary(tmp_path)
    temp_binary = tmp_path / "macho_arm64_composed_runtime"
    shutil.copy(binary_path, temp_binary)
    command = [temp_binary]
    original = run_command(command, text=True, timeout=30)

    with Binary(temp_binary, writable=True) as bin_obj:
        bin_obj.analyze("aaa")
        first_result = NopInsertionPass({"max_nops_per_function": 2, "probability": 1.0, "seed": 1337}).apply(bin_obj)
        bin_obj.save()
        bin_obj.reload()
        bin_obj.analyze("aaa")
        second_result = InstructionSubstitutionPass(
            {"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1338}
        ).apply(bin_obj)

    expect(CodeSigner().sign(temp_binary, adhoc=True), "failed to re-sign composed Mach-O")
    mutated = run_command(command, text=True, timeout=30)
    expect(
        first_result["mutations_applied"] > 0
        and second_result["mutations_applied"] > 0
        and (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr)
        == (0, "", ""),
        f"Mach-O ARM64 pass composition changed native execution: "
        f"{first_result=}, {second_result=}, {original=}, {mutated=}",
    )
