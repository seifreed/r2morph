"""
Comprehensive real tests for mutation modules using dataset binaries.
"""

import importlib.util
import platform
import shutil
from pathlib import Path

import pytest

from tests.utils.assertions import expect
from tests.utils.process import run_command

if importlib.util.find_spec("r2pipe") is None:
    pytest.skip("r2pipe not installed", allow_module_level=True)
if importlib.util.find_spec("yaml") is None:
    pytest.skip("pyyaml not installed", allow_module_level=True)


pytest.importorskip("yaml")

from r2morph.core.binary import Binary
from r2morph.mutations import (
    BlockReorderingPass,
    InstructionExpansionPass,
    InstructionSubstitutionPass,
    NopInsertionPass,
    RegisterSubstitutionPass,
)
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.mutations.opaque_predicates import OpaquePredicatePass


class TestMutationsComprehensiveReal:
    """Comprehensive real tests for all mutations."""

    @pytest.fixture
    def ls_elf(self):
        """Path to ls ELF binary."""
        return Path(__file__).parent.parent.parent / "fixtures" / "dataset" / "elf_x86_64"

    def test_dead_code_injection_basic(self, ls_elf, tmp_path):
        """Test dead code injection."""
        if not ls_elf.exists():
            pytest.skip("ELF binary not available")

        temp_binary = tmp_path / "ls_dead_code"
        shutil.copy(ls_elf, temp_binary)

        with Binary(temp_binary, writable=True) as binary:
            binary.analyze()

            pass_obj = DeadCodeInjectionPass(config={"max_injections_per_function": 3, "probability": 1.0})

            result = pass_obj.apply(binary)
            expect(isinstance(result, dict))
            expect(not ("mutations_applied" not in result))

    def test_dead_code_injection_patterns(self, ls_elf, tmp_path):
        """Test dead code injection with different patterns."""
        if not ls_elf.exists():
            pytest.skip("ELF binary not available")

        temp_binary = tmp_path / "ls_dead_code_patterns"
        shutil.copy(ls_elf, temp_binary)

        with Binary(temp_binary, writable=True) as binary:
            binary.analyze()

            pass_obj = DeadCodeInjectionPass(config={"max_injections_per_function": 5, "probability": 0.8})

            result = pass_obj.apply(binary)
            expect(isinstance(result, dict))

    def test_opaque_predicate_basic(self, ls_elf, tmp_path):
        """Test opaque predicate insertion."""
        if not ls_elf.exists():
            pytest.skip("ELF binary not available")

        temp_binary = tmp_path / "ls_opaque"
        shutil.copy(ls_elf, temp_binary)

        with Binary(temp_binary, writable=True) as binary:
            binary.analyze()

            pass_obj = OpaquePredicatePass(config={"max_predicates_per_function": 2, "probability": 1.0})

            result = pass_obj.apply(binary)
            expect(isinstance(result, dict))
            expect(not ("mutations_applied" not in result))

    def test_opaque_predicate_types(self, ls_elf, tmp_path):
        """Test different types of opaque predicates."""
        if not ls_elf.exists():
            pytest.skip("ELF binary not available")

        temp_binary = tmp_path / "ls_opaque_types"
        shutil.copy(ls_elf, temp_binary)

        with Binary(temp_binary, writable=True) as binary:
            binary.analyze()

            pass_obj = OpaquePredicatePass(config={"max_predicates_per_function": 3, "probability": 0.8})

            result = pass_obj.apply(binary)
            expect(isinstance(result, dict))

    def test_control_flow_flattening_basic(self, ls_elf, tmp_path):
        """Test control flow flattening."""
        if not ls_elf.exists():
            pytest.skip("ELF binary not available")

        temp_binary = tmp_path / "ls_flatten"
        shutil.copy(ls_elf, temp_binary)

        with Binary(temp_binary, writable=True) as binary:
            binary.analyze()

            pass_obj = ControlFlowFlatteningPass(config={"max_functions_to_flatten": 2, "probability": 1.0})

            result = pass_obj.apply(binary)
            expect(isinstance(result, dict))
            expect(not ("mutations_applied" not in result))

    def test_control_flow_flattening_dispatcher(self, ls_elf, tmp_path):
        """Test control flow flattening with dispatcher."""
        if not ls_elf.exists():
            pytest.skip("ELF binary not available")

        temp_binary = tmp_path / "ls_flatten_dispatch"
        shutil.copy(ls_elf, temp_binary)

        with Binary(temp_binary, writable=True) as binary:
            binary.analyze()

            pass_obj = ControlFlowFlatteningPass(config={"max_functions_to_flatten": 1, "probability": 1.0})

            result = pass_obj.apply(binary)
            expect(isinstance(result, dict))

    def test_register_substitution_comprehensive(self, ls_elf, tmp_path):
        """Test comprehensive register substitution."""
        if not ls_elf.exists():
            pytest.skip("ELF binary not available")

        temp_binary = tmp_path / "ls_reg_subst"
        shutil.copy(ls_elf, temp_binary)

        with Binary(temp_binary, writable=True) as binary:
            binary.analyze()

            pass_obj = RegisterSubstitutionPass(config={"max_substitutions_per_function": 5, "probability": 1.0})

            result = pass_obj.apply(binary)
            expect(isinstance(result, dict))
            expect(not ("mutations_applied" not in result))

    def test_instruction_expansion_comprehensive(self, ls_elf, tmp_path):
        """Test comprehensive instruction expansion."""
        if not ls_elf.exists():
            pytest.skip("ELF binary not available")

        temp_binary = tmp_path / "ls_expand"
        shutil.copy(ls_elf, temp_binary)

        with Binary(temp_binary, writable=True) as binary:
            binary.analyze()

            pass_obj = InstructionExpansionPass(config={"max_expansions_per_function": 5, "probability": 1.0})

            result = pass_obj.apply(binary)
            expect(isinstance(result, dict))
            expect(not ("mutations_applied" not in result))

    def test_instruction_expansion_elf_x86_64_preserves_native_exit_code(self, tmp_path):
        """Prove the supported ELF x86-64 rewrite executes with the same result."""
        if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
            pytest.skip("native ELF x86-64 execution requires a Linux x86-64 runner")

        compiler = shutil.which("clang") or shutil.which("gcc")
        if compiler is None:
            raise RuntimeError("clang or gcc is required for the ELF x86-64 expansion fixture")

        source = tmp_path / "elf_x86_64_instruction_expansion.S"
        source.write_text(
            ".text\n"
            ".globl _start\n"
            "_start:\n"
            "    mov $21, %rdi\n"
            "    .byte 0x48, 0xc1, 0xe7, 0x01\n"
            "    mov $60, %rax\n"
            "    syscall\n"
            "    .rept 10\n"
            "    nop\n"
            "    .endr\n",
            encoding="ascii",
        )
        binary_path = tmp_path / "elf_x86_64_instruction_expansion"
        run_command(
            [
                compiler,
                "-nostdlib",
                "-static",
                "-no-pie",
                "-Wl,-e,_start",
                "-x",
                "assembler",
                "-o",
                binary_path,
                source,
            ],
            check=True,
            text=True,
        )
        original = run_command([binary_path], text=True, timeout=30)
        pass_obj = InstructionExpansionPass(config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1337})

        with Binary(binary_path, writable=True) as binary:
            binary.analyze()
            result = pass_obj.apply(binary)
        records = pass_obj.get_records()
        mutated = run_command([binary_path], text=True, timeout=30)

        expect(result["mutations_applied"] == 1, f"ELF x86-64 instruction was not rewritten: {result!r}")
        expect(len(records) == 1, f"unexpected expansion records: {records!r}")
        expect(records[0].original_disasm.lower().startswith("shl"), records[0].original_disasm)
        expect(records[0].mutated_disasm.lower() == "add rdi, rdi; nop", records[0].mutated_disasm)
        expect(records[0].original_bytes != records[0].mutated_bytes, "instruction bytes did not change")
        expect(
            (original.returncode, original.stdout, original.stderr)
            == (mutated.returncode, mutated.stdout, mutated.stderr)
            == (42, "", ""),
            "ELF x86-64 instruction expansion changed native execution",
        )

    def test_instruction_expansion_rejects_imul_flag_mismatch(self, tmp_path):
        """Keep the IMUL overflow flags when no proven equivalent rewrite exists."""
        if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
            pytest.skip("native ELF x86-64 execution requires a Linux x86-64 runner")

        compiler = shutil.which("clang") or shutil.which("gcc")
        if compiler is None:
            raise RuntimeError("clang or gcc is required for the ELF x86-64 expansion fixture")
        source = tmp_path / "elf_x86_64_imul_flags.S"
        source.write_text(
            ".text\n"
            ".globl _start\n"
            "_start:\n"
            "    movabs $0x4000000000000000, %rax\n"
            "    imul $2, %rax, %rax\n"
            "    setc %dil\n"
            "    seto %sil\n"
            "    movzbl %dil, %edi\n"
            "    movzbl %sil, %esi\n"
            "    lea (%rdi,%rsi,2), %edi\n"
            "    mov $60, %eax\n"
            "    syscall\n",
            encoding="ascii",
        )
        binary_path = tmp_path / "elf_x86_64_imul_flags"
        run_command(
            [
                compiler,
                "-nostdlib",
                "-static",
                "-no-pie",
                "-Wl,-e,_start",
                "-x",
                "assembler",
                "-o",
                binary_path,
                source,
            ],
            check=True,
            text=True,
        )
        original_bytes = binary_path.read_bytes()
        original = run_command([binary_path], text=True, timeout=30)
        pass_obj = InstructionExpansionPass(config={"probability": 1.0, "seed": 1337})
        with Binary(binary_path, writable=True) as binary:
            binary.analyze()
            result = pass_obj.apply(binary)
        mutated = run_command([binary_path], text=True, timeout=30)

        expect(result["mutations_applied"] == 0, f"unsafe IMUL rewrite was applied: {result!r}")
        expect(binary_path.read_bytes() == original_bytes, "rejected IMUL rewrite changed the binary")
        expect(
            (original.returncode, original.stdout, original.stderr)
            == (mutated.returncode, mutated.stdout, mutated.stderr)
            == (3, "", ""),
            "IMUL CF/OF observables changed",
        )

    def test_instruction_expansion_restores_bytes_when_nop_fill_fails(self, tmp_path, monkeypatch):
        """A failed short-sequence fill must not leave the original instruction overwritten."""
        if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
            pytest.skip("native ELF x86-64 execution requires a Linux x86-64 runner")
        compiler = shutil.which("clang") or shutil.which("gcc")
        if compiler is None:
            raise RuntimeError("clang or gcc is required for the ELF x86-64 expansion fixture")
        source = tmp_path / "elf_x86_64_expansion_rollback.S"
        source.write_text(
            ".text\n"
            ".globl _start\n"
            "_start:\n"
            "    mov $21, %rdi\n"
            "    .byte 0x40, 0x48, 0xc1, 0xe7, 0x01\n"
            "    mov $60, %rax\n"
            "    syscall\n",
            encoding="ascii",
        )
        binary_path = tmp_path / "elf_x86_64_expansion_rollback"
        run_command(
            [
                compiler,
                "-nostdlib",
                "-static",
                "-no-pie",
                "-Wl,-e,_start",
                "-x",
                "assembler",
                "-o",
                binary_path,
                source,
            ],
            check=True,
            text=True,
        )
        original_bytes = binary_path.read_bytes()
        pass_obj = InstructionExpansionPass(config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1337})
        with Binary(binary_path, writable=True) as binary:
            binary.analyze()
            monkeypatch.setattr(binary, "nop_fill", lambda *_args, **_kwargs: False)
            result = pass_obj.apply(binary)

        expect(result["mutations_applied"] == 0, f"failed NOP fill was recorded as a mutation: {result!r}")
        expect(binary_path.read_bytes() == original_bytes, "failed NOP fill left modified instruction bytes")

    def test_instruction_expansion_restores_bytes_when_write_fails(self, tmp_path, monkeypatch):
        """Restore even when the binary writer reports failure after a partial write."""
        if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
            pytest.skip("native ELF x86-64 execution requires a Linux x86-64 runner")
        compiler = shutil.which("clang") or shutil.which("gcc")
        if compiler is None:
            raise RuntimeError("clang or gcc is required for the ELF x86-64 expansion fixture")
        source = tmp_path / "elf_x86_64_expansion_write_rollback.S"
        source.write_text(
            ".text\n"
            ".globl _start\n"
            "_start:\n"
            "    mov $21, %rdi\n"
            "    .byte 0x48, 0xc1, 0xe7, 0x01\n"
            "    mov $60, %rax\n"
            "    syscall\n",
            encoding="ascii",
        )
        binary_path = tmp_path / "elf_x86_64_expansion_write_rollback"
        run_command(
            [
                compiler,
                "-nostdlib",
                "-static",
                "-no-pie",
                "-Wl,-e,_start",
                "-x",
                "assembler",
                "-o",
                binary_path,
                source,
            ],
            check=True,
            text=True,
        )
        original_bytes = binary_path.read_bytes()
        pass_obj = InstructionExpansionPass(config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1337})
        with Binary(binary_path, writable=True) as binary:
            binary.analyze()
            function = binary.get_functions()[0]
            instruction = next(
                insn
                for insn in pass_obj._get_instructions(binary, function)
                if insn.get("disasm", "").startswith("shl")
            )
            address = instruction["addr"]
            original_instruction = binary.read_bytes(address, instruction["size"])
            write_bytes = binary.write_bytes

            def partial_failure(write_address, data):
                if write_address == address and data != original_instruction:
                    write_bytes(write_address, data[:1])
                    return False
                return write_bytes(write_address, data)

            monkeypatch.setattr(binary, "write_bytes", partial_failure)
            result = pass_obj.apply(binary)

        expect(result["mutations_applied"] == 0, f"failed write was recorded as a mutation: {result!r}")
        expect(binary_path.read_bytes() == original_bytes, "failed write left modified instruction bytes")

    def test_block_reordering_comprehensive(self, ls_elf, tmp_path):
        """Test comprehensive block reordering."""
        if not ls_elf.exists():
            pytest.skip("ELF binary not available")

        temp_binary = tmp_path / "ls_reorder"
        shutil.copy(ls_elf, temp_binary)

        with Binary(temp_binary, writable=True) as binary:
            binary.analyze()

            pass_obj = BlockReorderingPass(config={"max_reorderings_per_function": 3, "probability": 1.0})

            result = pass_obj.apply(binary)
            expect(isinstance(result, dict))
            expect(not ("mutations_applied" not in result))

    def test_combined_mutations(self, ls_elf, tmp_path):
        """Test applying multiple mutations together."""
        if not ls_elf.exists():
            pytest.skip("ELF binary not available")

        temp_binary = tmp_path / "ls_combined"
        shutil.copy(ls_elf, temp_binary)

        with Binary(temp_binary, writable=True) as binary:
            binary.analyze()

            mutations = [
                NopInsertionPass(config={"max_nops_per_function": 2, "probability": 1.0}),
                InstructionSubstitutionPass(config={"max_substitutions_per_function": 3, "probability": 1.0}),
                RegisterSubstitutionPass(config={"max_substitutions_per_function": 2, "probability": 1.0}),
            ]

            for mutation in mutations:
                result = mutation.apply(binary)
                expect(isinstance(result, dict))

    def test_mutations_with_low_probability(self, ls_elf, tmp_path):
        """Test mutations with low probability."""
        if not ls_elf.exists():
            pytest.skip("ELF binary not available")

        temp_binary = tmp_path / "ls_low_prob"
        shutil.copy(ls_elf, temp_binary)

        with Binary(temp_binary, writable=True) as binary:
            binary.analyze()

            mutations = [
                NopInsertionPass(config={"max_nops_per_function": 5, "probability": 0.1}),
                DeadCodeInjectionPass(config={"max_injections_per_function": 3, "probability": 0.1}),
                OpaquePredicatePass(config={"max_predicates_per_function": 2, "probability": 0.1}),
            ]

            for mutation in mutations:
                result = mutation.apply(binary)
                expect(isinstance(result, dict))

    def test_mutations_error_handling(self, ls_elf, tmp_path):
        """Test mutation error handling."""
        if not ls_elf.exists():
            pytest.skip("ELF binary not available")

        temp_binary = tmp_path / "ls_errors"
        shutil.copy(ls_elf, temp_binary)

        with Binary(temp_binary, writable=True) as binary:
            binary.analyze()

            pass_obj = NopInsertionPass(config={"max_nops_per_function": 100, "probability": 1.0})

            result = pass_obj.apply(binary)
            expect(isinstance(result, dict))
            # Just check the result is valid
            expect(not ("mutations_applied" not in result))
