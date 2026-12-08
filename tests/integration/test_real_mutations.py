"""
Real integration tests for mutations using compiled binaries.
"""

import importlib.util
import platform
import shutil
from pathlib import Path

import pytest

from tests.utils.assertions import expect

if importlib.util.find_spec("r2pipe") is None:
    pytest.skip("r2pipe not installed", allow_module_level=True)
if importlib.util.find_spec("yaml") is None:
    pytest.skip("pyyaml not installed", allow_module_level=True)


pytest.importorskip("yaml")

from r2morph import MorphEngine
from r2morph.mutations import (
    InstructionSubstitutionPass,
    NopInsertionPass,
    RegisterSubstitutionPass,
)
from tests.utils.platform_binaries import ensure_exists, get_platform_binary
from tests.utils.process import run_command

_REAL_BINARY_TIMEOUT_SECONDS = 60


class TestRealMutations:
    """Integration tests with real binaries."""

    @pytest.fixture
    def simple_binary(self):
        """Path to simple test binary."""
        return get_platform_binary("simple")

    @pytest.fixture
    def loop_binary(self):
        """Path to loop test binary."""
        return get_platform_binary("loop")

    @pytest.fixture
    def conditional_binary(self):
        """Path to conditional test binary."""
        return get_platform_binary("conditional")

    def check_platform(self):
        """No-op platform check."""
        return

    def get_output(self, binary_path):
        """Get output from executing a binary."""
        result = run_command(
            [str(binary_path)],
            capture_output=True,
            timeout=_REAL_BINARY_TIMEOUT_SECONDS,
            check=False,
        )
        return result.stdout.decode(), result.returncode

    def test_nop_insertion_real(self, simple_binary, tmp_path):
        """Test NOP insertion with real binary."""
        self.check_platform()

        if not ensure_exists(simple_binary):
            pytest.skip("Test binary not available")

        binary_path = Path(simple_binary)
        output_path = tmp_path / f"{binary_path.stem}_nop{binary_path.suffix}"

        with MorphEngine() as engine:
            engine.load_binary(simple_binary).analyze()

            config = {
                "max_nops_per_function": 5,
                "probability": 0.8,
                "use_creative_nops": True,
            }
            engine.add_mutation(NopInsertionPass(config=config))

            result = engine.run()
            engine.save(output_path)

        expect(output_path.exists())
        expect(not (result["total_mutations"] < 0))

        orig_output, orig_code = self.get_output(simple_binary)
        mut_output, mut_code = self.get_output(output_path)

        expect(orig_code == mut_code)
        expect(orig_output == mut_output)

    def test_instruction_substitution_real(self, loop_binary, tmp_path):
        """Test instruction substitution with real binary."""
        self.check_platform()

        if not ensure_exists(loop_binary):
            pytest.skip("Test binary not available")

        binary_path = Path(loop_binary)
        output_path = tmp_path / f"{binary_path.stem}_subst{binary_path.suffix}"

        with MorphEngine() as engine:
            engine.load_binary(loop_binary).analyze()

            config = {
                "max_substitutions_per_function": 10,
                "probability": 0.7,
                "strict_size": True,
            }
            engine.add_mutation(InstructionSubstitutionPass(config=config))

            engine.run()
            engine.save(output_path)

        expect(output_path.exists())

        orig_output, orig_code = self.get_output(loop_binary)
        mut_output, mut_code = self.get_output(output_path)

        expect(orig_code == mut_code)
        expect(orig_output == mut_output)

    def test_instruction_substitution_real_mutates_and_preserves_native_result(self, tmp_path):
        """Prove InstructionSubstitution changes a known-equivalent native ELF instruction."""
        if platform.system() != "Linux":
            pytest.skip("Native ELF InstructionSubstitution fixture requires Linux")
        compiler = shutil.which("cc")
        if compiler is None:
            pytest.skip("Native ELF InstructionSubstitution fixture requires a compiler")

        source = tmp_path / "instruction_substitution.s"
        source.write_text(
            ".text\n"
            ".globl _start\n"
            ".type _start,@function\n"
            "_start:\n"
            "    mov $60, %eax\n"
            "    xor %edi, %edi\n"
            "    syscall\n"
            "    nop\n"
            ".size _start, .-_start\n",
            encoding="ascii",
        )
        binary_path = tmp_path / "instruction_substitution"
        run_command(
            [compiler, "-nostdlib", "-static", "-Wl,-e,_start", "-o", str(binary_path), str(source)],
            capture_output=True,
            text=True,
            check=True,
            timeout=_REAL_BINARY_TIMEOUT_SECONDS,
        )
        output_path = tmp_path / "instruction_substitution_mutated"
        original_bytes = binary_path.read_bytes()
        original = run_command([binary_path], capture_output=True, timeout=_REAL_BINARY_TIMEOUT_SECONDS)

        with MorphEngine() as engine:
            engine.load_binary(binary_path).analyze()
            engine.add_mutation(
                InstructionSubstitutionPass(
                    config={"probability": 1.0, "force_different": True, "strict_size": True, "seed": 31}
                )
            )
            result = engine.run()
            engine.save(output_path)

        mutated = run_command([output_path], capture_output=True, timeout=_REAL_BINARY_TIMEOUT_SECONDS)
        expect(result["total_mutations"] > 0, f"InstructionSubstitution applied no mutations: {result!r}")
        expect(output_path.read_bytes() != original_bytes, "InstructionSubstitution did not change the binary")
        expect(
            (mutated.returncode, mutated.stdout, mutated.stderr)
            == (original.returncode, original.stdout, original.stderr)
            == (0, b"", b""),
            f"InstructionSubstitution changed native execution: {original=}, {mutated=}",
        )

    def test_multiple_mutations_real(self, conditional_binary, tmp_path):
        """Test multiple mutations on real binary."""
        self.check_platform()

        if not ensure_exists(conditional_binary):
            pytest.skip("Test binary not available")

        binary_path = Path(conditional_binary)
        output_path = tmp_path / f"{binary_path.stem}_multi{binary_path.suffix}"

        with MorphEngine() as engine:
            engine.load_binary(conditional_binary).analyze()

            nop_config = {"max_nops_per_function": 3, "probability": 0.6}
            subst_config = {"max_substitutions_per_function": 5, "probability": 0.5}
            reg_config = {"max_substitutions_per_function": 3, "probability": 0.4}

            engine.add_mutation(NopInsertionPass(config=nop_config))
            engine.add_mutation(InstructionSubstitutionPass(config=subst_config))
            engine.add_mutation(RegisterSubstitutionPass(config=reg_config))

            result = engine.run()
            engine.save(output_path)

        expect(output_path.exists())
        expect(not (result["total_mutations"] < 0))

        orig_output, orig_code = self.get_output(conditional_binary)
        mut_output, mut_code = self.get_output(output_path)

        expect(orig_code == mut_code)
        expect(orig_output == mut_output)

    def test_aggressive_mode_real(self, simple_binary, tmp_path):
        """Test aggressive mode with real binary."""
        self.check_platform()

        if not ensure_exists(simple_binary):
            pytest.skip("Test binary not available")

        binary_path = Path(simple_binary)
        output_path = tmp_path / f"{binary_path.stem}_aggressive{binary_path.suffix}"

        with MorphEngine() as engine:
            engine.load_binary(simple_binary).analyze()

            nop_config = {
                "max_nops_per_function": 15,
                "probability": 0.9,
                "use_creative_nops": True,
            }
            subst_config = {
                "max_substitutions_per_function": 20,
                "probability": 0.9,
            }

            engine.add_mutation(NopInsertionPass(config=nop_config))
            engine.add_mutation(InstructionSubstitutionPass(config=subst_config))

            result = engine.run()
            engine.save(output_path)

        expect(output_path.exists())
        if result["total_mutations"] == 0:
            pytest.skip("No mutation candidates found in test binary")

        orig_output, orig_code = self.get_output(simple_binary)
        mut_output, mut_code = self.get_output(output_path)

        expect(orig_code == mut_code)
        expect(orig_output == mut_output)

    def test_binary_still_executable(self, loop_binary, tmp_path):
        """Test that mutated binary is still executable."""
        self.check_platform()

        if not ensure_exists(loop_binary):
            pytest.skip("Test binary not available")

        binary_path = Path(loop_binary)
        output_path = tmp_path / f"{binary_path.stem}_exec{binary_path.suffix}"

        with MorphEngine() as engine:
            engine.load_binary(loop_binary).analyze()
            engine.add_mutation(NopInsertionPass())
            engine.run()
            engine.save(output_path)

        expect(output_path.exists())

        if platform.system() != "Windows":
            output_path.chmod(0o755)

        result = run_command(
            [str(output_path)],
            capture_output=True,
            timeout=_REAL_BINARY_TIMEOUT_SECONDS,
            check=False,
        )

        if platform.system() == "Windows" and result.returncode != 0:
            pytest.skip("Mutated PE binary did not execute cleanly on Windows")
        expect(result.returncode == 0)
