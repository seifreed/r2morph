"""
Register substitution mutation pass.

Replaces registers with equivalent unused registers in code sequences.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from r2morph.core.constants import ARCH_BITS_64, MAX_FUNCTION_ANALYSIS_COUNT, MINIMUM_FUNCTION_SIZE
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.mutations.register_substitution_helpers import (
    _has_unbased_memory_operand,
    count_register_uses,
    find_substitution_candidates,
    get_register_class,
    is_safe_lea_substitution,
    is_safe_size_extension_substitution,
    select_candidates,
)

logger = logging.getLogger(__name__)

_PreparedSubstitution = tuple[dict[str, Any], str, bytes, str, str]

_UNSAFE_MNEMONICS = {
    "xlat",
    "movabs",
    "setne",
    "sete",
    "setz",
    "setnz",
    "lock",
    "xadd",
    "cmpxchg",
}
_AARCH64_CONDITIONAL_SELECT_MNEMONICS = {"csel", "csinc", "csinv", "csneg"}
_AARCH64_INSTRUCTION_SIZE = 4
_AARCH64_REGISTER_MASK = 0x1F
_AARCH64_REGISTER_OPERAND_SHIFTS = (0, 5, 16)


class RegisterSubstitutionPass(MutationPass):
    """
    Mutation pass that substitutes registers with equivalent ones.

    This mutation replaces registers throughout a code sequence with
    different but equivalent registers, preserving program semantics.

    Example (x86):
        mov eax, 5     ->    mov ecx, 5
        add eax, 3     ->    add ecx, 3
        ret            ->    mov eax, ecx
                             ret

    The key is to ensure the substitution is valid within the scope
    and restore original values when needed (e.g., for calling conventions).

    Config options:
        - probability: Probability of substituting in a function (default: 0.2)
        - max_substitutions_per_function: Max substitutions per function (default: 3)
        - respect_calling_convention: Respect ABI calling conventions (default: True)
    """

    def __init__(self, config: dict[str, Any] | None = None):
        """
        Initialize register substitution pass.

        Args:
            config: Configuration dictionary
        """
        super().__init__(name="RegisterSubstitution", config=config)
        self.probability = self.config.get("probability", 0.2)
        self.max_substitutions = self.config.get("max_substitutions_per_function", 3)
        self.respect_calling_convention = self.config.get("respect_calling_convention", True)
        self.set_support(
            formats=("ELF", "PE", "Mach-O"),
            architectures=("x86_64", "x86", "arm64", "arm"),
            validators=("structural", "runtime", "symbolic"),
            stability="stable",
            notes=(
                "ABI-aware caller-saved substitution",
                "arm64: uses caller-saved registers x0-x17, x30",
            ),
            validator_capabilities={
                "structural": {
                    "mode": "region",
                    "coverage": "patch integrity + invariant checks",
                },
                "runtime": {
                    "mode": "per-pass + final",
                    "coverage": "sample-based equivalence",
                    "recommended": True,
                },
                "symbolic": {
                    "mode": "experimental",
                    "scope": "bounded real-binary observables on mutated instructions",
                    "confidence": "limited",
                    "recommended": False,
                    "known_limitations": (
                        "register substitutions may diverge under single-step observable checks",
                        "prefer structural + runtime for release decisions",
                    ),
                    "expected_statuses": (
                        "real-binary-observable-mismatch",
                        "bounded-step-passed",
                    ),
                },
            },
        )

    def _get_register_class(self, arch: str, binary_format: str | None = None) -> dict[str, list[str]]:
        return get_register_class(arch, binary_format)

    def _find_substitution_candidates(
        self,
        instructions: list[dict[str, Any]],
        arch: str,
        binary_format: str | None = None,
    ) -> list[tuple[str, str]]:
        return find_substitution_candidates(instructions, arch, binary_format=binary_format)

    def _count_register_uses(self, instructions: list[dict[str, Any]], register: str) -> int:
        return count_register_uses(instructions, register)

    def _is_safe_size_extension_substitution(self, disasm: str, orig_reg: str, subst_reg: str) -> bool:
        return is_safe_size_extension_substitution(disasm, orig_reg, subst_reg)

    def _is_safe_lea_substitution(self, disasm: str, orig_reg: str, subst_reg: str) -> bool:
        return is_safe_lea_substitution(disasm, orig_reg, subst_reg)

    def _select_candidates(
        self,
        binary: Any,
        functions: list[dict[str, Any]],
        arch: str,
    ) -> list[tuple[dict[str, Any], list[dict[str, Any]], list[tuple[str, str]]]]:
        if binary.get_arch_info().get("format") in {"PE", "PE32", "PE32+"}:
            functions = self._file_backed_pe_functions(binary, functions)
        sampled_functions = self._sample_functions(functions)
        logger.info(
            "Register substitution: analyzing %d of %d eligible functions",
            len(sampled_functions),
            len(functions),
        )
        return select_candidates(binary, sampled_functions, arch, self.probability, self.max_substitutions)

    @staticmethod
    def _sample_functions(functions: list[dict[str, Any]]) -> list[dict[str, Any]]:
        eligible = [func for func in functions if func.get("size", 0) >= MINIMUM_FUNCTION_SIZE]
        if len(eligible) <= MAX_FUNCTION_ANALYSIS_COUNT:
            return eligible

        spacing = (len(eligible) - 1) / (MAX_FUNCTION_ANALYSIS_COUNT - 1)
        sampled = [eligible[int(index * spacing)] for index in range(MAX_FUNCTION_ANALYSIS_COUNT)]
        logger.warning(
            "Register substitution analysis limited to %d of %d eligible functions (%d total)",
            len(sampled),
            len(eligible),
            len(functions),
        )
        return sampled

    @staticmethod
    def _file_backed_pe_functions(binary: Any, functions: list[dict[str, Any]]) -> list[dict[str, Any]]:
        ranges = []
        for section in binary.get_sections():
            try:
                start, size = int(section["vaddr"]), int(section["size"])
            except (KeyError, TypeError, ValueError):
                continue
            if size > 0 and "x" in str(section.get("perm", "")):
                ranges.append((start, start + size))
        return [
            function
            for function in functions
            if isinstance(function.get("addr"), int)
            and isinstance(function.get("size"), int)
            and any(start <= function["addr"] < function["addr"] + function["size"] <= end for start, end in ranges)
        ]

    @staticmethod
    def _register_only_in_memory(disasm: str, register: str) -> bool:
        if "[" not in disasm or "]" not in disasm:
            return False
        before_memory, remainder = disasm.split("[", maxsplit=1)
        memory, after_memory = remainder.split("]", maxsplit=1)
        return register in memory and register not in before_memory + after_memory

    def _substituted_disasm(self, instruction: dict[str, Any], original: str, substitute: str) -> str | None:
        disasm = str(instruction.get("disasm", "")).lower()
        if original not in disasm or _has_unbased_memory_operand(disasm):
            return None
        mnemonic = disasm.split()[0] if disasm else ""
        if mnemonic.startswith("cmov") or mnemonic in _UNSAFE_MNEMONICS:
            return None
        if mnemonic in ("movzx", "movsx") and not self._is_safe_size_extension_substitution(
            disasm, original, substitute
        ):
            return None
        if mnemonic == "lea" and not self._is_safe_lea_substitution(disasm, original, substitute):
            return None
        if self._register_only_in_memory(disasm, original):
            return None
        return re.sub(rf"\b{re.escape(original)}\b", substitute, disasm)

    @staticmethod
    def _rewrite_aarch64_conditional_select(
        disasm: str,
        original_register: str,
        substitute_register: str,
        original_bytes: bytes,
    ) -> bytes | None:
        """Change only register fields, preserving condition bits radare2 may misassemble."""
        parts = disasm.split(None, 1)
        if (
            len(parts) == 1
            or parts[0] not in _AARCH64_CONDITIONAL_SELECT_MNEMONICS
            or len(original_bytes) != _AARCH64_INSTRUCTION_SIZE
        ):
            return None
        operands = [operand.strip() for operand in parts[1].split(",")]
        if len(operands) != len(_AARCH64_REGISTER_OPERAND_SHIFTS) + 1:
            return None

        def register_number(name: str) -> int | None:
            if name in ("wzr", "xzr"):
                return 31
            match = re.fullmatch(r"[wx](\d+)", name)
            return int(match.group(1)) if match else None

        original_number = register_number(original_register)
        substitute_number = register_number(substitute_register)
        if original_number is None or substitute_number is None or original_register[0] != substitute_register[0]:
            return None

        word = int.from_bytes(original_bytes, "little")
        changed = False
        for index, shift in enumerate(_AARCH64_REGISTER_OPERAND_SHIFTS):
            if operands[index] != original_register:
                continue
            if (word >> shift) & _AARCH64_REGISTER_MASK != original_number:
                return None
            word = (word & ~(_AARCH64_REGISTER_MASK << shift)) | (substitute_number << shift)
            changed = True
        return word.to_bytes(_AARCH64_INSTRUCTION_SIZE, "little") if changed else None

    def _apply_instruction_substitution(
        self,
        binary: Any,
        function: dict[str, Any],
        prepared: _PreparedSubstitution,
    ) -> bool:
        instruction, replacement, new_bytes, original_register, substitute_register = prepared
        address = instruction.get("addr", 0)
        original_size = instruction.get("size", 0)
        checkpoint = self._create_mutation_checkpoint("reg")
        baseline = {}
        if self._validation_manager is not None:
            baseline = self._validation_manager.capture_structural_baseline(binary, function["addr"])
        original_bytes = binary.read_bytes(address, original_size)
        if not binary.write_bytes(address, new_bytes):
            return False
        if binary.read_bytes(address, len(new_bytes)) != new_bytes:
            return False
        if len(new_bytes) < original_size and not binary.nop_fill(
            address + len(new_bytes), original_size - len(new_bytes)
        ):
            self._rollback_uncommitted(
                binary,
                checkpoint,
                reason="Register-substitution NOP fill failed; aborting (fail-fast)",
            )
            return False
        logger.debug(
            f"Substituted {original_register} -> {substitute_register} at 0x{address:x}: "
            f"'{instruction.get('disasm', '').lower()}' -> '{replacement}'"
        )
        record = self._record_mutation(
            function_address=function["addr"],
            start_address=address,
            end_address=address + original_size - 1,
            original_bytes=original_bytes,
            mutated_bytes=binary.read_bytes(address, original_size),
            original_disasm=instruction.get("disasm", ""),
            mutated_disasm=replacement,
            mutation_kind="register_substitution",
            metadata={
                "original_register": original_register,
                "substitute_register": substitute_register,
                "structural_baseline": baseline,
            },
        )
        return not self._validate_mutation_or_rollback(binary, record, checkpoint)

    def _prepare_substitution(
        self,
        binary: Any,
        function: dict[str, Any],
        instructions: list[dict[str, Any]],
        original_register: str,
        substitute_register: str,
    ) -> list[_PreparedSubstitution] | None:
        prepared: list[_PreparedSubstitution] = []
        arch_info = binary.get_arch_info()
        is_arm64 = arch_info.get("arch") in {"arm64", "aarch64"} or (
            arch_info.get("arch") == "arm" and arch_info.get("bits") == ARCH_BITS_64
        )
        for instruction in instructions:
            disasm = str(instruction.get("disasm", "")).lower()
            if original_register not in disasm:
                continue
            replacement = self._substituted_disasm(instruction, original_register, substitute_register)
            address = instruction.get("addr", 0)
            original_size = instruction.get("size", 0)
            if replacement is None or address == 0 or original_size == 0:
                return None
            mnemonic = disasm.split(None, 1)[0] if disasm else ""
            if is_arm64 and mnemonic in _AARCH64_CONDITIONAL_SELECT_MNEMONICS:
                new_bytes = self._rewrite_aarch64_conditional_select(
                    disasm,
                    original_register,
                    substitute_register,
                    binary.read_bytes(address, original_size),
                )
            else:
                new_bytes = binary.assemble(replacement, function["addr"])
            if not new_bytes or len(new_bytes) > original_size:
                return None
            prepared.append((instruction, replacement, new_bytes, original_register, substitute_register))
        return prepared or None

    def _restore_substitution(
        self,
        binary: Any,
        originals: list[tuple[int, bytes]],
        record_count: int,
    ) -> None:
        failures: list[tuple[int, Exception]] = []
        for address, original in reversed(originals):
            try:
                binary.write_bytes(address, original)
                if binary.read_bytes(address, len(original)) != original:
                    raise OSError("restored bytes do not match the original snapshot")
            except Exception as error:
                failures.append((address, error))
        if failures:
            address, cause = failures[0]
            raise MutationRollbackError(f"Failed to restore partial register substitution at 0x{address:x}") from cause
        del self._records[record_count:]

    def _apply_with_group_rollback(
        self,
        binary: Any,
        function: dict[str, Any],
        prepared: _PreparedSubstitution,
        originals: list[tuple[int, bytes]],
        record_count: int,
    ) -> bool:
        try:
            return self._apply_instruction_substitution(binary, function, prepared)
        except (ValueError, OSError, BrokenPipeError, RuntimeError):
            raise
        except Exception:
            self._restore_substitution(binary, originals, record_count)
            raise

    def apply(self, binary: Any) -> dict[str, Any]:
        """
        Apply register substitution mutations to the binary.

        Args:
            binary: Object satisfying BinaryAccessProtocol

        Returns:
            Dictionary with mutation statistics
        """
        self._reset_random()

        self._ensure_analyzed(binary)

        arch_info = binary.get_arch_info()
        arch = arch_info.get("arch", "unknown")
        bits = arch_info.get("bits", 0)
        binary_format = arch_info.get("format")

        arch_key = arch
        if arch == "x86" and bits == ARCH_BITS_64:
            arch_key = "x64"
        elif arch == "arm" and bits == ARCH_BITS_64:
            arch_key = "arm64"

        register_classes = self._get_register_class(arch_key, binary_format)
        if not register_classes:
            logger.warning(f"No register classes defined for architecture: {arch}")
            return {
                "mutations_applied": 0,
                "error": f"Unsupported architecture: {arch}",
            }

        functions = binary.get_functions()
        mutations_applied = 0
        functions_mutated = 0
        total_registers_substituted = 0

        for func, instructions, selected in self._select_candidates(binary, functions, arch_key):
            func_mutations = 0
            for orig_reg, subst_reg in selected:
                prepared = self._prepare_substitution(binary, func, instructions, orig_reg, subst_reg)
                if prepared is None:
                    continue
                originals = [
                    (insn["addr"], binary.read_bytes(insn["addr"], insn["size"])) for insn, _, _, _, _ in prepared
                ]
                record_count = len(self._records)
                for prepared_instruction in prepared:
                    insn = prepared_instruction[0]
                    address = insn.get("addr", 0)
                    try:
                        applied = self._apply_with_group_rollback(
                            binary,
                            func,
                            prepared_instruction,
                            originals,
                            record_count,
                        )
                    except (ValueError, OSError, BrokenPipeError, RuntimeError) as error:
                        logger.debug(f"Failed to substitute at 0x{address:x}: {error}")
                        applied = False
                    if not applied:
                        self._restore_substitution(binary, originals, record_count)
                        break
                else:
                    substituted_count = len(prepared)
                    func_mutations += substituted_count

                    logger.info(
                        f"Substituted {orig_reg} -> {subst_reg} in {func.get('name')}: {substituted_count} instructions"
                    )
                    total_registers_substituted += 1

            if func_mutations > 0:
                mutations_applied += func_mutations
                functions_mutated += 1

        logger.info(
            f"Register substitution complete: {total_registers_substituted} registers "
            f"substituted in {functions_mutated} functions "
            f"({mutations_applied} total instruction changes)"
        )

        return {
            "mutations_applied": mutations_applied,
            "functions_mutated": functions_mutated,
            "registers_substituted": total_registers_substituted,
            "total_functions": len(functions),
        }
