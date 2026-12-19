"""Real-fixture regression coverage for composed mutation reporting."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph import MorphEngine
from r2morph.core.binary import Binary
from r2morph.core.engine_run import EngineRunOptions
from r2morph.mutations import ConstantUnfoldingPass, InstructionSubstitutionPass, NopInsertionPass
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.mutations.block_reordering import BlockReorderingPass
from r2morph.mutations.code_mobility import CodeMobilityPass
from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.mutations.function_outlining import FunctionOutliningPass
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from r2morph.mutations.polymorphic_engine import PolymorphicEnginePass
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from r2morph.mutations.stack_strings import StackStringsPass
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from tests._doubles.in_memory_import_composition_binary import InMemoryImportCompositionBinary
from tests.conftest import _compile_elf_x86_64_binary
from tests.integration.elf_emulator import emulate_exit_code
from tests.utils.assertions import expect
from tests.utils.platform_binaries import supports_native_elf_x86_64
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "dataset" / "elf_nop_x86_64"
_COMPOSITION_SOURCE = Path(__file__).resolve().parents[2] / "fixtures" / "dataset" / "elf_composition_x86_64.S"
_CFF_COMPOSITION_SOURCE = (
    Path(__file__).resolve().parents[1] / "fixtures" / "control_flow_flattening_elf_x86_64_dispatcher.S"
)
_SEED = 20260913
_EXPECTED_COMPOSED_PASSES = 2
_EXPECTED_IMPORT_EXIT_CODE = 42
_EXTENDED_COMPOSITION_PASSES = (
    ("AntiDisassembly", AntiDisassemblyPass),
    ("APIHashing", APIHashingPass),
    ("CodeMobility", CodeMobilityPass),
    ("DataFlowMutation", DataFlowMutationPass),
    ("FunctionOutlining", FunctionOutliningPass),
    ("ImportObfuscation", ImportTableObfuscationPass),
    ("OpaquePredicates", OpaquePredicatePass),
    ("PolymorphicEngine", PolymorphicEnginePass),
    ("SelfModifyingCode", SelfModifyingCodePass),
    ("ShortJumpPatching", ShortJumpPatchingPass),
    ("StackStrings", StackStringsPass),
    ("StringObfuscation", StringObfuscationPass),
)
_CORE_COMPOSITION_CASES = (
    ("BlockReordering", "elf_jumpchain_x86_64", BlockReorderingPass, {"max_functions": 10}, "before_nop", _SEED),
    ("BlockReordering", "elf_jumpchain_x86_64", BlockReorderingPass, {"max_functions": 10}, "after_nop", _SEED + 1),
    ("CodeVirtualization", "elf_vm_arith_x86_64", CodeVirtualizationPass, {"max_functions": 2}, "before_nop", _SEED),
    ("CodeVirtualization", "elf_vm_arith_x86_64", CodeVirtualizationPass, {"max_functions": 2}, "after_nop", _SEED + 1),
    (
        "ControlFlowFlattening",
        "control_flow_flattening_dispatcher",
        ControlFlowFlatteningPass,
        {"max_functions_to_flatten": 2},
        "before_nop",
        _SEED,
    ),
    (
        "ControlFlowFlattening",
        "control_flow_flattening_dispatcher",
        ControlFlowFlatteningPass,
        {"max_functions_to_flatten": 2},
        "after_nop",
        _SEED + 1,
    ),
    (
        "DeadCodeInjection",
        "elf_cff_flagdead_x86_64",
        DeadCodeInjectionPass,
        {"max_injections_per_function": 2},
        "before_nop",
        _SEED,
    ),
    (
        "DeadCodeInjection",
        "elf_cff_flagdead_x86_64",
        DeadCodeInjectionPass,
        {"max_injections_per_function": 2},
        "after_nop",
        _SEED + 1,
    ),
    (
        "InstructionExpansion",
        "elf_vm_shift_x86_64",
        InstructionExpansionPass,
        {"max_expansions_per_function": 2},
        "before_nop",
        _SEED,
    ),
    (
        "InstructionExpansion",
        "elf_vm_shift_x86_64",
        InstructionExpansionPass,
        {"max_expansions_per_function": 2},
        "after_nop",
        _SEED + 1,
    ),
    (
        "PatternSubstitution",
        "elf_vm_call_x86_64",
        PatternSubstitutionPass,
        {"max_substitutions_per_function": 2},
        "after_nop",
        20260920,
    ),
    (
        "PatternSubstitution",
        "elf_vm_call_x86_64",
        PatternSubstitutionPass,
        {"max_substitutions_per_function": 2},
        "before_nop",
        20260922,
    ),
    (
        "RegisterSubstitution",
        "elf_vm_redzone_x86_64",
        RegisterSubstitutionPass,
        {"max_substitutions_per_function": 2},
        "before_nop",
        20260901,
    ),
    (
        "RegisterSubstitution",
        "elf_vm_redzone_x86_64",
        RegisterSubstitutionPass,
        {"max_substitutions_per_function": 2},
        "after_nop",
        20260903,
    ),
)
_COMPOSITION_PASSES_WITH_REAL_APPLICATION = frozenset(
    {
        "AntiDisassembly",
        "CodeMobility",
        "ControlFlowFlattening",
        "DataFlowMutation",
        "FunctionOutlining",
        "OpaquePredicates",
        "PolymorphicEngine",
        "SelfModifyingCode",
        "ShortJumpPatching",
        "StackStrings",
        "StringObfuscation",
    }
)


@pytest.fixture(scope="module")
def composition_fixture(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _compile_elf_x86_64_binary(
        tmp_path_factory.mktemp("polymorphic-composition"),
        "elf_composition_x86_64",
        _COMPOSITION_SOURCE.read_text(encoding="utf-8"),
    )


def _build_composition_pass(name: str, seed: int):
    if name == "nop":
        return NopInsertionPass(config={"probability": 1.0, "max_nops_per_function": 2, "seed": seed})
    if name == "constant":
        return ConstantUnfoldingPass(config={"probability": 1.0, "max_unfolds_per_function": 5, "seed": seed})
    if name == "substitution":
        return InstructionSubstitutionPass(
            config={
                "probability": 1.0,
                "max_substitutions_per_function": 2,
                "force_different": True,
                "seed": seed,
            }
        )
    raise ValueError(f"unsupported composition pass: {name}")


def _run_import_composition(selected_name: str, pass_type: type, after_nop: bool) -> tuple[dict, dict]:
    binary = InMemoryImportCompositionBinary()
    if selected_name == "APIHashing":
        selected = pass_type(config={"api_list": ["MyApi"], "probability": 1.0, "seed": _SEED})
    else:
        selected = pass_type(config={"max_imports": 1, "probability": 1.0, "seed": _SEED})
    nop = NopInsertionPass(
        config={"probability": 1.0, "max_nops_per_function": 2, "use_creative_nops": False, "seed": _SEED}
    )
    if after_nop:
        nop_result = nop.apply(binary)
        selected_result = selected.apply(binary)
    else:
        selected_result = selected.apply(binary)
        nop_result = nop.apply(binary)
    return selected_result, nop_result


def test_polymorphic_engine_reports_composed_mutations_and_preserves_exit_code(tmp_path: Path) -> None:
    mutated = tmp_path / "elf_vm_arith_polymorphic"
    shutil.copyfile(_FIXTURE, mutated)
    baseline_exit_code = emulate_exit_code(_FIXTURE)
    polymorphic_pass = PolymorphicEnginePass(config={"seed": _SEED, "force_different": True, "max_iterations": 10})

    with Binary(mutated, writable=True) as binary:
        binary.analyze("aa")
        result = polymorphic_pass.apply(binary)
        binary.save()

    expect(
        result["mutations_applied"] > 0
        and result["mutations_applied"] == result["successful_mutations"]
        and result["failed_mutations"] == 0
        and emulate_exit_code(mutated) == baseline_exit_code,
        f"result={result!r}, baseline_exit_code={baseline_exit_code}, "
        f"mutated_exit_code={emulate_exit_code(mutated)}",
    )


@pytest.mark.integration
@pytest.mark.skipif(
    platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"},
    reason="native PolymorphicEngine execution requires Linux x86-64",
)
def test_polymorphic_engine_composition_preserves_native_elf_behavior(tmp_path: Path) -> None:
    """Validate the composed ELF through the Linux kernel, not only Unicorn."""
    mutated = tmp_path / "elf_vm_arith_polymorphic_native"
    shutil.copy2(_FIXTURE, mutated)
    baseline = run_command([_FIXTURE], capture_output=True, timeout=10)
    polymorphic_pass = PolymorphicEnginePass(config={"seed": _SEED, "force_different": True, "max_iterations": 10})

    with Binary(mutated, writable=True) as binary:
        binary.analyze("aa")
        result = polymorphic_pass.apply(binary)
        binary.save()

    transformed = run_command([mutated], capture_output=True, timeout=10)
    expect(
        result["mutations_applied"] > 0
        and result["mutations_applied"] == result["successful_mutations"]
        and result["failed_mutations"] == 0
        and (transformed.returncode, transformed.stdout, transformed.stderr)
        == (baseline.returncode, baseline.stdout, baseline.stderr),
        f"result={result!r}, baseline={(baseline.returncode, baseline.stdout, baseline.stderr)!r}, "
        f"transformed={(transformed.returncode, transformed.stdout, transformed.stderr)!r}",
    )


def test_elf_x86_64_import_obfuscation_preserves_native_output(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native import-obfuscation preview requires Linux x86-64")

    source = tmp_path / "import_obfuscation.c"
    original = tmp_path / "import_obfuscation"
    source.write_text(
        "#include <stdio.h>\n"
        f'int main(void) {{ puts("import-obfuscation"); return {_EXPECTED_IMPORT_EXIT_CODE}; }}\n'
        '__asm__(".section .text.import_cave,\\"ax\\",@progbits\\n"'
        '       ".p2align 4\\n.fill 4096,1,0x90\\n.text");\n',
        encoding="utf-8",
    )
    run_command(["gcc", "-O0", "-fno-pie", "-no-pie", "-o", original, source], check=True, timeout=30)
    mutated = tmp_path / "import_obfuscation.mutated"
    shutil.copyfile(original, mutated)
    mutated.chmod(original.stat().st_mode)
    baseline = run_command([original], capture_output=True, text=True, timeout=30)

    with Binary(mutated, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass(config={"probability": 1.0, "max_imports": 100, "seed": _SEED})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    transformed = run_command([mutated], capture_output=True, text=True, timeout=30)
    expect(
        any(record["metadata"].get("import_name") == "puts" for record in records)
        and result["imports_obfuscated"] > 0
        and result["call_sites_patched"] > 0
        and baseline.returncode == transformed.returncode == _EXPECTED_IMPORT_EXIT_CODE
        and baseline.stdout == transformed.stdout == "import-obfuscation\n"
        and baseline.stderr == transformed.stderr,
        f"result={result!r}, baseline={baseline!r}, transformed={transformed!r}",
    )


def test_stack_strings_rewrites_unique_call_argument_and_preserves_exit_code(tmp_path: Path) -> None:
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native stack-string regression requires an x86-64 ELF runner")
    source = tmp_path / "stack_string.c"
    original = tmp_path / "stack_string"
    mutated = tmp_path / "stack_string.mutated"
    source.write_text("""
__attribute__((noinline)) int consume(const char *value) {
    return value[0] == 's' ? 0 : 1;
}
__attribute__((noinline)) int run(void) { return consume("stack-string-native"); }
int main(void) { return run(); }
__asm__(".section .text.stack_cave,\\\"ax\\\",@progbits\\n.p2align 4\\n.fill 4096,1,0x90\\n.text");
""")
    compile_result = run_command(["gcc", "-O2", "-fno-pie", "-no-pie", "-o", original, source], timeout=30)
    expect(compile_result.returncode == 0, "failed to compile stack-string fixture")
    shutil.copyfile(original, mutated)
    mutated.chmod(original.stat().st_mode)
    baseline = run_command([original], timeout=30)

    with Binary(mutated, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = StackStringsPass(config={"probability": 1.0, "seed": _SEED, "interleave_junk": False})
        result = mutation_pass.apply(binary)
        mutation = mutation_pass.get_records()[0].to_dict()
        binary.save()

    expect(
        result["strings_transformed"] == 1
        and result["transformation_status"] == "applied"
        and result["mutations_applied"] == 1
        and {"call", "lea", "mov", "sub"}.issubset(mutation["metadata"]["affected_instruction_mnemonics"])
        and run_command([mutated], timeout=30).returncode == baseline.returncode,
        f"result={result!r}, baseline={baseline.returncode}, mutated={mutated}",
    )


@pytest.mark.parametrize(
    "case",
    (
        pytest.param(
            ("elf_nop_x86_64", "nop", "NopInsertion", "substitution", "InstructionSubstitution", 20260914),
            id="nop_then_substitution",
        ),
        pytest.param(
            (
                "elf_constant_unfold_x86_64",
                "constant",
                "ConstantUnfolding",
                "substitution",
                "InstructionSubstitution",
                20260901,
            ),
            id="constant_then_substitution",
        ),
        pytest.param(
            ("elf_nop_x86_64", "nop", "NopInsertion", "constant", "ConstantUnfolding", 20260915),
            id="nop_then_constant",
        ),
        pytest.param(
            ("elf_constant_unfold_x86_64", "constant", "ConstantUnfolding", "nop", "NopInsertion", 20260916),
            id="constant_then_nop",
        ),
        pytest.param(
            ("elf_vm_arith_x86_64", "substitution", "InstructionSubstitution", "nop", "NopInsertion", 20260919),
            id="substitution_then_nop",
        ),
        pytest.param(
            (
                "elf_vm_arith_x86_64",
                "substitution",
                "InstructionSubstitution",
                "constant",
                "ConstantUnfolding",
                20260921,
            ),
            id="substitution_then_constant",
        ),
    ),
)
def test_composed_real_passes_preserve_exit_code(
    case: tuple[str, str, str, str, str, int],
    composition_fixture: Path,
    tmp_path: Path,
) -> None:
    fixture_name, first_kind, first_name, second_kind, second_name, seed = case
    fixture = (
        composition_fixture
        if fixture_name == "elf_nop_x86_64"
        else Path(__file__).resolve().parents[2] / "fixtures" / "dataset" / fixture_name
    )
    mutated = tmp_path / f"{fixture_name}.composed"
    baseline_exit_code = emulate_exit_code(fixture)

    with MorphEngine(config={"seed": seed}) as engine:
        engine.load_binary(fixture).analyze()
        engine.add_mutation(_build_composition_pass(first_kind, seed))
        engine.add_mutation(_build_composition_pass(second_kind, seed))
        result = engine.run(EngineRunOptions(validation_mode="structural", seed=seed))
        engine.save(mutated)

    first_result = result["pass_results"].get(first_name, {})
    second_result = result["pass_results"].get(second_name, {})
    expect(result["passes_run"] == _EXPECTED_COMPOSED_PASSES and result["failed_passes"] == 0, result)
    expect(first_result.get("status") == "applied", result)
    if "status" in second_result:
        expect(second_result["status"] == "applied", result)
    else:
        expect(second_result.get("mutations_applied") == 0, result)
    expect(emulate_exit_code(mutated) == baseline_exit_code, result)


@pytest.mark.parametrize(
    "pass_name,pass_type",
    _EXTENDED_COMPOSITION_PASSES,
    ids=[name for name, _ in _EXTENDED_COMPOSITION_PASSES],
)
def test_extended_passes_compose_after_nop_without_corrupting_fixture(
    pass_name: str,
    pass_type: type,
    composition_fixture: Path,
    tmp_path: Path,
) -> None:
    if pass_name in {"APIHashing", "ImportObfuscation"}:
        selected_result, nop_result = _run_import_composition(pass_name, pass_type, after_nop=True)
        expect(
            (selected_result.get("imports_hashed", selected_result.get("mutations_applied", 0)) > 0)
            and nop_result.get("mutations_applied", 0) > 0,
            f"{pass_name} composition did not apply both passes: {selected_result!r}, {nop_result!r}",
        )
        return
    fixture = composition_fixture
    mutated = tmp_path / f"elf_nop_{pass_name}.composed"
    baseline_exit_code = emulate_exit_code(fixture)

    with MorphEngine(config={"seed": _SEED}) as engine:
        engine.load_binary(fixture).analyze()
        engine.add_mutation(NopInsertionPass(config={"probability": 1.0, "max_nops_per_function": 2, "seed": _SEED}))
        engine.add_mutation(pass_type(config={"probability": 1.0, "seed": _SEED}))
        result = engine.run(EngineRunOptions(validation_mode="structural", seed=_SEED))
        engine.save(mutated)

    selected_result = result["pass_results"].get(pass_name, {})
    expect(result["passes_run"] == _EXPECTED_COMPOSED_PASSES and result["failed_passes"] == 0, result)
    if pass_name in _COMPOSITION_PASSES_WITH_REAL_APPLICATION:
        expect(
            selected_result.get("status") == "applied" or selected_result.get("mutations_applied", 0) > 0,
            result,
        )
    expect(emulate_exit_code(mutated) == baseline_exit_code, result)


@pytest.mark.parametrize(
    "pass_name,pass_type",
    _EXTENDED_COMPOSITION_PASSES,
    ids=[name for name, _ in _EXTENDED_COMPOSITION_PASSES],
)
def test_extended_passes_compose_before_nop_without_corrupting_fixture(
    pass_name: str,
    pass_type: type,
    composition_fixture: Path,
    tmp_path: Path,
) -> None:
    if pass_name in {"APIHashing", "ImportObfuscation"}:
        selected_result, nop_result = _run_import_composition(pass_name, pass_type, after_nop=False)
        expect(
            (selected_result.get("imports_hashed", selected_result.get("mutations_applied", 0)) > 0)
            and nop_result.get("mutations_applied", 0) > 0,
            f"{pass_name} composition did not apply both passes: {selected_result!r}, {nop_result!r}",
        )
        return
    fixture = composition_fixture
    mutated = tmp_path / f"elf_{pass_name}_then_nop.composed"
    baseline_exit_code = emulate_exit_code(fixture)

    with MorphEngine(config={"seed": _SEED}) as engine:
        engine.load_binary(fixture).analyze()
        engine.add_mutation(pass_type(config={"probability": 1.0, "seed": _SEED}))
        engine.add_mutation(NopInsertionPass(config={"probability": 1.0, "max_nops_per_function": 2, "seed": _SEED}))
        result = engine.run(EngineRunOptions(validation_mode="structural", seed=_SEED))
        engine.save(mutated)

    selected_result = result["pass_results"].get(pass_name, {})
    expect(result["passes_run"] == _EXPECTED_COMPOSED_PASSES and result["failed_passes"] == 0, result)
    if pass_name in _COMPOSITION_PASSES_WITH_REAL_APPLICATION:
        expect(
            selected_result.get("status") == "applied" or selected_result.get("mutations_applied", 0) > 0,
            result,
        )
    expect(emulate_exit_code(mutated) == baseline_exit_code, result)


@pytest.mark.parametrize(
    "case",
    _CORE_COMPOSITION_CASES,
    ids=[f"{name}_{order}" for name, _, _, _, order, _ in _CORE_COMPOSITION_CASES],
)
def test_core_passes_compose_with_nop_and_preserve_exit_code(
    case: tuple[str, str, type, dict[str, int], str, int],
    tmp_path: Path,
) -> None:
    pass_name, fixture_name, pass_type, pass_options, order, seed = case
    if pass_type is DeadCodeInjectionPass and not supports_native_elf_x86_64():
        pytest.skip("positive dead-code injection composition requires Linux ELF x86-64")
    fixture = (
        _compile_elf_x86_64_binary(tmp_path, "cff_dispatcher_composition", _CFF_COMPOSITION_SOURCE.read_text())
        if fixture_name == "control_flow_flattening_dispatcher"
        else Path(__file__).resolve().parents[2] / "fixtures" / "dataset" / fixture_name
    )
    mutated = tmp_path / f"{fixture_name}_{pass_name}.composed"
    baseline_exit_code = emulate_exit_code(fixture)
    pass_config = {"probability": 1.0, "seed": seed, **pass_options}
    nop = NopInsertionPass(config={"probability": 1.0, "max_nops_per_function": 2, "seed": seed})
    selected = pass_type(config=pass_config)

    with MorphEngine(config={"seed": seed}) as engine:
        engine.load_binary(fixture).analyze()
        if order == "after_nop":
            engine.add_mutation(nop)
            engine.add_mutation(selected)
        else:
            engine.add_mutation(selected)
            engine.add_mutation(nop)
        result = engine.run(EngineRunOptions(validation_mode="structural", seed=seed))
        engine.save(mutated)

    selected_result = result["pass_results"].get(pass_name, {})
    expect(result["passes_run"] == _EXPECTED_COMPOSED_PASSES and result["failed_passes"] == 0, result)
    expect(selected_result.get("status") == "applied", result)
    expect(emulate_exit_code(mutated) == baseline_exit_code, result)
