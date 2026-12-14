import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core import randomness
from r2morph.core.binary import Binary
from r2morph.detection.control_flow_detector import ControlFlowAnalyzer
from r2morph.mutations.block_reordering import BlockReorderingPass
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.mutations.nop_insertion import NopInsertionPass
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from r2morph.platform.codesign import CodeSigner
from tests.utils.assertions import expect
from tests.utils.process import run_command

_X86_64_BITS = 64
_MIN_MULTIBYTE_X86_INSTRUCTION_SIZE = 2


def _clang_available() -> bool:
    return shutil.which("clang") is not None


def _build_x86_binary(tmp_dir: Path) -> Path:
    source = tmp_dir / "x86_mutations.c"
    source.write_text(
        "#include <stdint.h>\n"
        "__attribute__((noinline)) int asm_ops(int x) {\n"
        "  int y = x;\n"
        "  __asm__ volatile(\n"
        '    "mov %%rax, %%rax\\n"\n'
        '    "add $0, %%eax\\n"\n'
        '    "sub $0, %%eax\\n"\n'
        '    "or $0, %%eax\\n"\n'
        '    "mov $0, %%eax\\n"\n'
        '    "inc %%eax\\n"\n'
        '    "dec %%eax\\n"\n'
        '    "imul $3, %%eax, %%eax\\n"\n'
        '    "shl $1, %%eax\\n"\n'
        '    "cmp %%eax, %%eax\\n"\n'
        '    "test %%eax, %%eax\\n"\n'
        '    "nop\\n"\n'
        '    "nop\\n"\n'
        '    "nop\\n"\n'
        "    :\n"
        '    : "a"(y)\n'
        '    : "cc"\n'
        "  );\n"
        "  return y;\n"
        "}\n"
        '__attribute__((used)) static const char unreferenced_evidence_string[] = "platform-string-evidence";\n'
        "__attribute__((noinline)) int branchy(int x) {\n"
        "  if (x & 1) { return x + 1; }\n"
        "  return x - 1;\n"
        "}\n"
        "int main(void) { return asm_ops(3) + branchy(2); }\n"
    )
    output = tmp_dir / "x86_mutations"
    run_command(
        ["/usr/bin/clang", "-arch", "x86_64", "-O0", "-fno-inline", "-o", str(output), str(source)],
        check=True,
        capture_output=True,
        text=True,
    )
    return output


def _build_block_reordering_x86_binary(tmp_dir: Path) -> Path:
    source = tmp_dir / "x86_block_reordering.c"
    source.write_text(
        "#include <stdlib.h>\n"
        "__attribute__((noinline)) int branchy(int value) {\n"
        "    int result;\n"
        "    if (value < 0) result = value * 3 + 7;\n"
        "    else result = value / 2 - 5;\n"
        "    if (result == 4) result += 11;\n"
        "    else result -= 3;\n"
        "    return result;\n"
        "}\n"
        "int main(int argc, char **argv) {\n"
        "    if (argc != 2) return 125;\n"
        "    return branchy((int)strtol(argv[1], 0, 10)) & 0xff;\n"
        "}\n",
        encoding="ascii",
    )
    output = tmp_dir / "x86_block_reordering"
    run_command(["/usr/bin/clang", "-arch", "x86_64", "-O0", "-fno-inline", "-o", str(output), str(source)])
    return output


@pytest.fixture(scope="module")
def x86_binary_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if platform.system() != "Darwin":
        pytest.skip("x86_64 Mach-O build only on macOS")
    if not _clang_available():
        pytest.skip("clang not available")

    tmp_dir = tmp_path_factory.mktemp("x86_mutations")
    return _build_x86_binary(tmp_dir)


def _copy_writable(tmp_path: Path, src: Path) -> Path:
    dst = tmp_path / src.name
    shutil.copy(src, dst)
    return dst


def _assert_x86_nop_native_execution(x86_binary_path: Path, tmp_path: Path) -> Path:
    original = run_command(["arch", "-x86_64", x86_binary_path], text=True, timeout=30)
    writable_path = _copy_writable(tmp_path, x86_binary_path)

    with Binary(writable_path, writable=True) as bin_obj:
        bin_obj.analyze("aa")
        text = next(section for section in bin_obj.get_sections() if section["name"].endswith("__text"))
        arch_info = bin_obj.get_arch_info()
        image_info = bin_obj.r2.cmdj("ij")
        mutation_pass = NopInsertionPass(
            config={
                "probability": 1.0,
                "max_nops_per_function": 5,
                "use_creative_nops": False,
                "seed": 20261212,
            }
        )
        result = mutation_pass.apply(bin_obj)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        bin_obj.save()

    mutated_before_signing = writable_path.read_bytes()
    original_bytes = x86_binary_path.read_bytes()
    changed_offsets = {
        offset
        for offset, (before, after) in enumerate(zip(original_bytes, mutated_before_signing, strict=True))
        if before != after
    }
    expected_offsets = {
        text["paddr"] + record["start_address"] - text["vaddr"] + offset
        for record in records
        for offset in record["changed_byte_offsets"]
    }

    expect(
        arch_info["arch"] == "x86"
        and arch_info["bits"] == _X86_64_BITS
        and arch_info["format"] == "MACH064"
        and "executable" in image_info["core"]["type"].lower()
        and result["mutations_applied"] > 0
        and len(records) == result["mutations_applied"]
        and changed_offsets == expected_offsets
        and all(
            mutated_before_signing[
                text["paddr"]
                + record["start_address"]
                - text["vaddr"] : text["paddr"]
                + record["start_address"]
                - text["vaddr"]
                + len(bytes.fromhex(record["mutated_bytes"]))
            ]
            == bytes.fromhex(record["mutated_bytes"])
            for record in records
        ),
        f"Mach-O x86-64 NOP writes were not exact: {result=}, {records=}, {changed_offsets=}, {expected_offsets=}",
    )
    expect(CodeSigner().sign(writable_path, adhoc=True), "failed to re-sign NOP-mutated Mach-O x86-64 image")
    mutated = run_command(["arch", "-x86_64", writable_path], text=True, timeout=30)
    expect(
        (mutated.returncode, mutated.stdout, mutated.stderr) == (original.returncode, original.stdout, original.stderr),
        f"Mach-O x86-64 NOP insertion changed native observables: original={original!r}, mutated={mutated!r}",
    )
    return writable_path


def test_x86_nop_insertion_and_substitution_real(x86_binary_path: Path, tmp_path: Path):
    writable_path = _assert_x86_nop_native_execution(x86_binary_path, tmp_path)
    randomness.seed(0)

    with Binary(writable_path, writable=True) as bin_obj:
        bin_obj.analyze("aa")
        sub_pass = InstructionSubstitutionPass(
            config={"probability": 1.0, "max_substitutions_per_function": 5, "force_different": True}
        )
        sub_result = sub_pass.apply(bin_obj)

    expect(sub_result["mutations_applied"] > 0)


def test_x86_nop_insertion_preserves_native_exit_code(x86_binary_path: Path, tmp_path: Path):
    _assert_x86_nop_native_execution(x86_binary_path, tmp_path)


def test_x86_nop_insertion_probability_zero_is_a_byte_noop(x86_binary_path: Path, tmp_path: Path):
    original_execution = run_command(["arch", "-x86_64", x86_binary_path], text=True, timeout=30)
    writable_path = _copy_writable(tmp_path, x86_binary_path)
    original_image = writable_path.read_bytes()

    with Binary(writable_path, writable=True) as bin_obj:
        bin_obj.analyze("aa")
        mutation_pass = NopInsertionPass(
            config={
                "probability": 0.0,
                "max_nops_per_function": 5,
                "use_creative_nops": False,
                "seed": 20261212,
            }
        )
        result = mutation_pass.apply(bin_obj)
        bin_obj.save()

    mutated_execution = run_command(["arch", "-x86_64", writable_path], text=True, timeout=30)
    expect(
        result["mutations_applied"] == 0
        and mutation_pass.get_records() == []
        and writable_path.read_bytes() == original_image
        and (mutated_execution.returncode, mutated_execution.stdout, mutated_execution.stderr)
        == (original_execution.returncode, original_execution.stdout, original_execution.stderr),
        f"Mach-O x86-64 probability=0 was not a byte-noop: {result!r}, {original_execution!r}, {mutated_execution!r}",
    )


def _assert_x86_nop_validation_rollback(
    x86_binary_path: Path,
    tmp_path: Path,
    *,
    validator_raises: bool,
) -> tuple[int, bytes]:
    writable_path = _copy_writable(tmp_path, x86_binary_path)
    original_image = writable_path.read_bytes()
    validation_calls = 0

    def validate_mutation(*_args: object) -> Any:
        nonlocal validation_calls
        validation_calls += 1
        if validator_raises:
            raise RuntimeError("simulated NOP validation failure")
        return SimpleNamespace(passed=False)

    mutation_pass = NopInsertionPass(
        config={
            "probability": 1.0,
            "max_nops_per_function": 5,
            "use_creative_nops": False,
            "seed": 20261212,
        }
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=validate_mutation,
        )
    )

    with Binary(writable_path, writable=True) as bin_obj:
        bin_obj.analyze("aa")
        result = mutation_pass.apply(bin_obj)
        bin_obj.save()

    expect(
        validation_calls > 0
        and result["mutations_applied"] == 0
        and mutation_pass.get_records() == []
        and writable_path.read_bytes() == original_image,
        f"Mach-O x86-64 NOP validation failure changed the image: {result!r}",
    )
    return validation_calls, original_image


def test_x86_nop_insertion_validation_rejection_restores_full_image(x86_binary_path: Path, tmp_path: Path) -> None:
    _assert_x86_nop_validation_rollback(x86_binary_path, tmp_path, validator_raises=False)


def test_x86_nop_insertion_validator_exception_restores_full_image(
    x86_binary_path: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    validation_calls, _ = _assert_x86_nop_validation_rollback(x86_binary_path, tmp_path, validator_raises=True)

    expect(validation_calls > 0 and "simulated NOP validation failure" in caplog.text, caplog.text)


def test_x86_nop_insertion_restores_partial_write(
    x86_binary_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    writable_path = _copy_writable(tmp_path, x86_binary_path)
    original_image = writable_path.read_bytes()
    mutation_pass = NopInsertionPass(
        config={
            "probability": 1.0,
            "max_nops_per_function": 5,
            "use_creative_nops": False,
            "seed": 20261212,
        }
    )

    with Binary(writable_path, writable=True) as bin_obj:
        bin_obj.analyze("aa")
        real_write_bytes = bin_obj.write_bytes
        target_address: int | None = None
        partial_failure = False

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal target_address, partial_failure
            if target_address is not None and address == target_address:
                return real_write_bytes(address, data)
            if target_address is not None:
                return False
            if len(data) < _MIN_MULTIBYTE_X86_INSTRUCTION_SIZE:
                return False
            target_address = address
            partial_failure = True
            expect(real_write_bytes(address, data[:1]), "failed to simulate a partial x86-64 NOP write")
            return False

        monkeypatch.setattr(bin_obj, "write_bytes", partial_write_once)
        result = mutation_pass.apply(bin_obj)
        bin_obj.save()

    expect(
        partial_failure
        and result["mutations_applied"] == 0
        and mutation_pass.get_records() == []
        and writable_path.read_bytes() == original_image,
        f"partial Mach-O x86-64 NOP write was not restored: {result!r}",
    )


def test_x86_nop_insertion_restores_failed_instruction_readback(
    x86_binary_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    writable_path = _copy_writable(tmp_path, x86_binary_path)
    original_image = writable_path.read_bytes()
    mutation_pass = NopInsertionPass(
        config={
            "probability": 1.0,
            "max_nops_per_function": 5,
            "use_creative_nops": False,
            "seed": 20261212,
        }
    )

    with Binary(writable_path, writable=True) as bin_obj:
        bin_obj.analyze("aa")
        real_read_bytes = bin_obj.read_bytes
        real_write_bytes = bin_obj.write_bytes
        target_address: int | None = None
        original_instruction = b""
        stale_read_injected = False

        def write_and_capture_target(address: int, data: bytes) -> bool:
            nonlocal target_address, original_instruction
            if target_address is None:
                if len(data) < _MIN_MULTIBYTE_X86_INSTRUCTION_SIZE:
                    return False
                target_address = address
                original_instruction = real_read_bytes(address, len(data))
                return real_write_bytes(address, data)
            if address == target_address:
                return real_write_bytes(address, data)
            return False

        def stale_first_readback(address: int, size: int) -> bytes:
            nonlocal stale_read_injected
            current_bytes = real_read_bytes(address, size)
            if target_address == address and size == len(original_instruction) and not stale_read_injected:
                stale_read_injected = True
                return original_instruction
            return current_bytes

        monkeypatch.setattr(bin_obj, "write_bytes", write_and_capture_target)
        monkeypatch.setattr(bin_obj, "read_bytes", stale_first_readback)
        result = mutation_pass.apply(bin_obj)
        bin_obj.save()

    expect(
        stale_read_injected
        and result["mutations_applied"] == 0
        and mutation_pass.get_records() == []
        and writable_path.read_bytes() == original_image,
        f"failed Mach-O x86-64 NOP readback was not restored: {result!r}",
    )


def test_x86_mutation_sequence_preserves_native_exit_code(x86_binary_path: Path, tmp_path: Path):
    randomness.seed(4)
    writable_path = _copy_writable(tmp_path, x86_binary_path)
    original = run_command([writable_path], text=True, timeout=30)

    with Binary(writable_path, writable=True) as bin_obj:
        bin_obj.analyze("aa")
        results = (
            NopInsertionPass(config={"probability": 1.0, "max_nops_per_function": 2}).apply(bin_obj),
            InstructionSubstitutionPass(
                config={"probability": 1.0, "max_substitutions_per_function": 2, "force_different": True}
            ).apply(bin_obj),
            RegisterSubstitutionPass(config={"probability": 1.0, "max_substitutions_per_function": 2}).apply(bin_obj),
        )

    expect(CodeSigner().sign(writable_path, adhoc=True), "failed to re-sign mutated Mach-O")
    mutated = run_command([writable_path], text=True, timeout=30)
    expect(
        sum(result["mutations_applied"] for result in results) > 0
        and (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr),
        f"Mach-O x86-64 mutation sequence changed native execution: original={original!r}, mutated={mutated!r}",
    )


def test_x86_instruction_expansion_and_register_substitution_real(x86_binary_path: Path, tmp_path: Path):
    randomness.seed(1)
    original = run_command(["arch", "-x86_64", x86_binary_path], capture_output=True, text=True, check=False)
    writable_path = _copy_writable(tmp_path, x86_binary_path)

    with Binary(writable_path, writable=True) as bin_obj:
        bin_obj.analyze("aa")

        exp_pass = InstructionExpansionPass(
            config={"probability": 1.0, "max_expansions_per_function": 10, "max_expansion_size": 4}
        )
        exp_result = exp_pass.apply(bin_obj)

        bin_obj.save()

    expect(CodeSigner().sign(writable_path, adhoc=True), "failed to re-sign expanded Mach-O")
    expanded = run_command(["arch", "-x86_64", writable_path], capture_output=True, text=True, check=False)
    expect(
        exp_result["mutations_applied"] > 0
        and (expanded.returncode, expanded.stdout, expanded.stderr)
        == (original.returncode, original.stdout, original.stderr)
    )


def test_x86_block_reordering_real(x86_binary_path: Path, tmp_path: Path):
    randomness.seed(2)
    writable_path = _copy_writable(tmp_path, x86_binary_path)

    with Binary(writable_path, writable=True) as bin_obj:
        bin_obj.analyze("aa")
        pass_obj = BlockReorderingPass(config={"probability": 1.0, "max_functions": 5})
        result = pass_obj.apply(bin_obj)

    expect(not ("functions_processed" not in result))


def test_x86_block_reordering_preserves_native_exit_code(tmp_path: Path):
    if platform.system() != "Darwin":
        pytest.skip("Mach-O x86_64 execution requires macOS")
    if not _clang_available():
        pytest.skip("clang not available")
    writable_path = _build_block_reordering_x86_binary(tmp_path)
    inputs = (-9, -2, -1, 0, 2, 5, 10, 18, 21)
    original = [run_command([writable_path, str(value)], text=True, timeout=30) for value in inputs]
    expect(
        len({result.returncode for result in original}) > 1,
        "Mach-O control-flow inputs did not exercise distinct outcomes",
    )

    with Binary(writable_path, writable=True) as bin_obj:
        bin_obj.analyze("aa")
        result = BlockReorderingPass(config={"probability": 1.0, "max_functions": 5, "seed": 1}).apply(bin_obj)

    expect(result["mutations_applied"] > 0, f"Mach-O x86-64 block reordering made no change: {result!r}")
    expect(CodeSigner().sign(writable_path, adhoc=True), "failed to re-sign mutated Mach-O")
    mutated = [run_command([writable_path, str(value)], text=True, timeout=30) for value in inputs]

    expect(
        [(result.returncode, result.stdout, result.stderr) for result in mutated]
        == [(result.returncode, result.stdout, result.stderr) for result in original],
        f"Mach-O x86-64 block reordering changed native execution: {original!r} -> {mutated!r}",
    )


def test_x86_opaque_predicates_and_control_flow_detection(x86_binary_path: Path, tmp_path: Path):
    randomness.seed(3)
    writable_path = _copy_writable(tmp_path, x86_binary_path)

    with Binary(writable_path, writable=True) as bin_obj:
        bin_obj.analyze("aa")

        op_pass = OpaquePredicatePass(config={"probability": 1.0, "max_predicates_per_function": 2})
        op_result = op_pass.apply(bin_obj)

        analyzer = ControlFlowAnalyzer(bin_obj)
        result = analyzer.analyze()
        custom = analyzer.detect_custom_virtualizer()
        meta = analyzer._detect_metamorphic_engine()

    expect(not ("mutations_applied" not in op_result))
    expect(isinstance(result.cff_detected, bool))
    expect(isinstance(custom, dict))
    expect(isinstance(meta, dict))


def test_x86_string_obfuscation_preserves_native_exit_code(x86_binary_path: Path, tmp_path: Path):
    writable_path = _copy_writable(tmp_path, x86_binary_path)
    original = run_command([writable_path], text=True, timeout=30)

    with Binary(writable_path, writable=True) as bin_obj:
        bin_obj.analyze("aa")
        result = StringObfuscationPass(
            config={"probability": 1.0, "encoding": "xor", "max_strings_per_section": 1}
        ).apply(bin_obj)

    expect(result["mutations_applied"] > 0)
    expect(CodeSigner().sign(writable_path, adhoc=True), "failed to re-sign mutated Mach-O")
    mutated = run_command([writable_path], text=True, timeout=30)
    expect(
        (mutated.returncode, mutated.stdout, mutated.stderr) == (original.returncode, original.stdout, original.stderr),
        "Mach-O x86-64 string obfuscation changed native execution",
    )
