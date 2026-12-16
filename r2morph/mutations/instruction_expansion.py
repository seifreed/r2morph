"""
Instruction expansion mutation pass.

Expands single instructions into multiple equivalent instructions.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

import r2morph.core.randomness as random
from r2morph.mutations.base import MutationPass
from r2morph.mutations.instruction_expansion_helpers import (
    EXPANSION_RULES as INSTRUCTION_EXPANSION_RULES,
)
from r2morph.mutations.instruction_expansion_helpers import (
    arm_flags_live_after as _arm_flags_live_after,
)
from r2morph.mutations.instruction_expansion_helpers import (
    build_instruction_from_pattern,
    get_expansion_size_increase,
    is_safe_to_expand,
    match_expansion_pattern,
)
from r2morph.mutations.instruction_substitution_helpers import flags_live_after as _x86_flags_live_after

logger = logging.getLogger(__name__)

_MIN_EXPANDABLE_FUNCTION_SIZE_BYTES = 20
_ARM_THUMB_BITS = 16
_ARM64_BITS = 64


class _InstructionExpansionRollbackError(RuntimeError):
    """A failed rollback must escape the pass's best-effort assembly handler."""


@dataclass(frozen=True)
class _ExpansionRollbackContext:
    address: int
    original_bytes: bytes
    checkpoint: str | None
    record_count: int


def _get_architecture_family(arch_info: dict[str, Any]) -> str:
    arch = arch_info.get("arch", "unknown")
    if arch == "arm" and arch_info.get("bits") == _ARM_THUMB_BITS and arch_info.get("format") == "PE32":
        return "arm_thumb"
    if arch in {"arm64", "aarch64"} or (arch == "arm" and arch_info.get("bits") == _ARM64_BITS):
        return "arm64"
    return "x86" if arch in {"x86", "x64"} else arch


class InstructionExpansionPass(MutationPass):
    """
    Mutation pass that expands instructions into equivalent sequences.

    This mutation replaces single instructions with multiple instructions
    that perform the same operation, increasing code size and complexity.

    Examples (x86/x64):
        mov eax, 5    ->    xor eax, eax
                            add eax, 5

        inc eax       ->    add eax, 1

        dec eax       ->    sub eax, 1

        neg eax       ->    not eax
                            inc eax

        shl eax, 1    ->    add eax, eax

        imul eax, 3   ->    mov ebx, eax
                            shl eax, 1
                            add eax, ebx

    Config options:
        - probability: Probability of expanding an instruction (default: 0.2)
        - max_expansions_per_function: Max expansions per function (default: 5)
        - max_expansion_size: Max instruction sequence length (default: 4)
    """

    # Replacement sequences must fit in the original instruction's byte range;
    # sequences that need register allocation or code growth remain unsupported.
    #
    # FLAG SAFETY NOTE:
    # - inc/dec → add/sub: UNSAFE if CF is live (inc/dec preserve CF, add/sub modify it)
    # - x86 add reg, reg → shl reg, 1: unsafe if any flag is live (AF differs)
    # - x86 mov reg, 0 → xor/sub: UNSAFE if flags are live (mov does not touch flags)
    # - A32 add/sub immediate → adds/subs: permitted only when NZCV is dead
    # These rules are excluded or gated to avoid semantic corruption.
    EXPANSION_RULES = INSTRUCTION_EXPANSION_RULES

    def __init__(self, config: dict[str, Any] | None = None):
        """
        Initialize instruction expansion pass.

        Args:
            config: Configuration dictionary
        """
        super().__init__(name="InstructionExpansion", config=config)
        self.set_support(
            formats=("ELF", "PE", "Mach-O"),
            architectures=("x86_64", "x86", "arm", "arm64"),
            validators=("structural", "runtime"),
            stability="stable",
            notes=("architecture-specific equivalent expansion rules",),
        )
        self.probability = self.config.get("probability", 0.2)
        self.max_expansions = self.config.get("max_expansions_per_function", 5)
        self.max_expansion_size = self.config.get("max_expansion_size", 4)

    def configure_for_memory_constraints(self, factor: float) -> None:
        """Reduce expansion count for memory-efficient mode."""
        original = self.max_expansions
        self.max_expansions = max(1, int(self.max_expansions * factor))
        self.config["max_expansions_per_function"] = self.max_expansions
        if self.max_expansions != original:
            logging.getLogger(__name__).debug(
                f"Memory-efficient: reduced max_expansions from {original} to {self.max_expansions}"
            )

    def _match_expansion_pattern(self, instruction: dict[str, Any], arch: str) -> list[list[tuple[str, ...]]]:
        return match_expansion_pattern(instruction, arch, self.EXPANSION_RULES)

    def _build_instruction_from_pattern(self, pattern: tuple[str, ...], orig_parts: list[str]) -> str | None:
        return build_instruction_from_pattern(pattern, orig_parts)

    def _get_expansion_size_increase(self, expansion: list[tuple[str, ...]]) -> int:
        return get_expansion_size_increase(expansion)

    def _is_safe_to_expand(self, instruction: dict[str, Any], function_size: int) -> bool:
        return is_safe_to_expand(instruction, function_size)

    @staticmethod
    def _restore_original_bytes(binary: Any, address: int, original_bytes: bytes) -> None:
        try:
            restored = binary.write_bytes(address, original_bytes)
        except Exception as error:
            raise _InstructionExpansionRollbackError(
                f"Failed to restore original instruction bytes at 0x{address:x}"
            ) from error
        if not restored or binary.read_bytes(address, len(original_bytes)) != original_bytes:
            raise _InstructionExpansionRollbackError(f"Failed to restore original instruction bytes at 0x{address:x}")

    def _rollback_expansion(
        self,
        binary: Any,
        context: _ExpansionRollbackContext,
        *,
        fail_fast: bool,
    ) -> None:
        try:
            if context.checkpoint is not None and self._session is not None:
                self._session.rollback_to(context.checkpoint)
            else:
                self._restore_original_bytes(binary, context.address, context.original_bytes)
            binary.reload()
            del self._records[context.record_count :]
        except Exception as error:
            raise _InstructionExpansionRollbackError(
                f"Failed to roll back instruction expansion at 0x{context.address:x}"
            ) from error
        if fail_fast and self._rollback_policy == "fail-fast":
            raise RuntimeError("Mutation-level validation failed")

    def _validate_expansion(
        self,
        binary: Any,
        record: Any,
        context: _ExpansionRollbackContext,
    ) -> bool:
        if self._validation_manager is None:
            return True
        try:
            outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
        except Exception:
            self._rollback_expansion(binary, context, fail_fast=False)
            raise
        if not outcome.passed:
            self._rollback_expansion(binary, context, fail_fast=True)
            return False
        return True

    @staticmethod
    def _get_instructions(binary: Any, function: dict[str, Any]) -> list[dict[str, Any]]:
        try:
            instructions = binary.get_function_disasm(function["addr"])
            return [instruction for instruction in instructions if isinstance(instruction, dict)]
        except (ValueError, OSError, BrokenPipeError, RuntimeError) as error:
            logger.debug(f"Failed to get disasm for {function.get('name')}: {error}")
            return []

    def _choose_expansion(
        self,
        instruction: dict[str, Any],
        arch_family: str,
        function_size: int,
        *,
        flags_live_after: bool = True,
    ) -> list[tuple[str, ...]] | None:
        if not self._is_safe_to_expand(instruction, function_size):
            return None
        expansions = self._match_expansion_pattern(instruction, arch_family)
        disasm = str(instruction.get("disasm", "")).lower()
        if arch_family == "x86" and flags_live_after and disasm.startswith(("add ", "mov ")):
            return None
        if arch_family == "arm" and flags_live_after:
            expansions = [
                expansion
                for expansion in expansions
                if all(pattern[0] not in {"adds", "subs"} for pattern in expansion)
            ]
        if not expansions or not random.chance(self.probability):
            return None
        chosen = random.choice(expansions)
        return chosen if len(chosen) <= self.max_expansion_size else None

    def _apply_single_expansion(
        self,
        binary: Any,
        function: dict[str, Any],
        instruction: dict[str, Any],
        pattern: list[tuple[str, ...]],
    ) -> int | None:
        address = int(instruction.get("addr", 0))
        original_size = int(instruction.get("size", 0))
        original_disasm = instruction.get("disasm", "")
        instructions = [self._build_instruction_from_pattern(part, original_disasm.lower().split()) for part in pattern]
        if not instructions or any(instruction is None for instruction in instructions):
            return None
        replacements = [instruction for instruction in instructions if instruction is not None]
        replacement = "; ".join(replacements)
        new_bytes = bytearray()
        for replacement_instruction in replacements:
            encoded = binary.assemble(replacement_instruction, address + len(new_bytes))
            if not encoded:
                new_bytes.clear()
                break
            new_bytes.extend(encoded)
        original_bytes = binary.read_bytes(address, original_size)
        if not new_bytes or len(new_bytes) > original_size or len(original_bytes) != original_size:
            return None
        replacement_bytes = bytes(new_bytes)
        checkpoint = self._create_mutation_checkpoint("insn_expand")
        baseline = {}
        if self._validation_manager is not None:
            baseline = self._validation_manager.capture_structural_baseline(binary, function["addr"])
        try:
            written = binary.write_bytes(address, replacement_bytes)
        except Exception:
            self._restore_original_bytes(binary, address, original_bytes)
            raise
        if not written:
            self._restore_original_bytes(binary, address, original_bytes)
            return None
        try:
            filled = len(new_bytes) == original_size or binary.nop_fill(
                address + len(new_bytes), original_size - len(new_bytes)
            )
        except Exception:
            self._restore_original_bytes(binary, address, original_bytes)
            raise
        if not filled:
            logger.warning("NOP fill failed at 0x%x after shorter expansion; rolling back", address + len(new_bytes))
            self._restore_original_bytes(binary, address, original_bytes)
            self._rollback_uncommitted(
                binary,
                checkpoint,
                reason="Instruction-expansion NOP fill failed; aborting (fail-fast)",
            )
            return None
        mutated_bytes = binary.read_bytes(address, original_size)
        record_count = len(self._records)
        context = _ExpansionRollbackContext(address, original_bytes, checkpoint, record_count)
        record = self._record_mutation(
            function_address=function["addr"],
            start_address=address,
            end_address=address + original_size - 1,
            original_bytes=original_bytes if original_bytes else b"",
            mutated_bytes=mutated_bytes if mutated_bytes else replacement_bytes,
            original_disasm=original_disasm,
            mutated_disasm=replacement,
            mutation_kind="instruction_expansion",
            metadata={
                "expansion_type": "sequence" if len(replacements) > 1 else "single",
                "structural_baseline": baseline,
            },
        )
        if not self._validate_expansion(binary, record, context):
            return None
        logger.info(
            f"Expanded '{original_disasm}' -> '{replacement}' at 0x{address:x} "
            f"({original_size} -> {len(new_bytes)} bytes)"
        )
        return len(new_bytes) - original_size

    def apply(self, binary: Any) -> dict[str, Any]:
        """
        Apply instruction expansion mutations to the binary.

        Args:
            binary: Any instance to mutate

        Returns:
            Dictionary with mutation statistics
        """
        self._reset_random()
        self._ensure_analyzed(binary)

        arch_info = binary.get_arch_info()
        arch_family = _get_architecture_family(arch_info)

        if arch_family not in self.EXPANSION_RULES:
            logger.warning(f"No expansion rules for architecture: {arch_info.get('arch', 'unknown')}")
            return {
                "mutations_applied": 0,
                "error": f"Unsupported architecture: {arch_info.get('arch', 'unknown')}",
            }

        functions = binary.get_functions()
        mutations_applied = 0
        functions_mutated = 0
        total_expansions = 0
        size_increase = 0

        logger.info(f"Instruction expansion: processing {len(functions)} functions")

        for func in functions:
            if func.get("size", 0) < _MIN_EXPANDABLE_FUNCTION_SIZE_BYTES:
                continue

            func_expansions = 0
            func_size_increase = 0

            instructions = self._get_instructions(binary, func)
            disasms = (
                [str(item.get("disasm") or item.get("opcode") or "") for item in instructions]
                if arch_family == "x86"
                else []
            )
            for instruction_index, insn in enumerate(instructions):
                if func_expansions >= self.max_expansions:
                    break

                chosen_expansion = self._choose_expansion(
                    insn,
                    arch_family,
                    func.get("size", 0),
                    flags_live_after=(
                        _arm_flags_live_after(instructions, instruction_index)
                        if arch_family == "arm"
                        else (
                            _x86_flags_live_after(disasms, instruction_index)
                            if arch_family == "x86"
                            and str(insn.get("disasm") or insn.get("opcode") or "").lower().startswith(("add ", "mov "))
                            else False
                        )
                    ),
                )
                if chosen_expansion is None:
                    continue

                address = insn.get("addr", 0)
                if address == 0 or insn.get("size", 0) == 0:
                    continue

                try:
                    size_increase_for_instruction = self._apply_single_expansion(binary, func, insn, chosen_expansion)
                except _InstructionExpansionRollbackError:
                    raise
                except (ValueError, OSError, BrokenPipeError, RuntimeError) as error:
                    logger.debug(f"Failed to expand at 0x{address:x}: {error}")
                    continue
                if size_increase_for_instruction is None:
                    continue
                func_expansions += 1
                func_size_increase += size_increase_for_instruction

            if func_expansions > 0:
                mutations_applied += func_expansions
                total_expansions += func_expansions
                size_increase += func_size_increase
                functions_mutated += 1

                logger.info(
                    f"Expanded {func_expansions} instructions in {func.get('name')} (+{func_size_increase} bytes)"
                )

        logger.info(
            f"Instruction expansion complete: {total_expansions} expansions "
            f"in {functions_mutated} functions (+{size_increase} bytes total)"
        )

        return {
            "mutations_applied": mutations_applied,
            "functions_mutated": functions_mutated,
            "total_expansions": total_expansions,
            "size_increase_bytes": size_increase,
            "total_functions": len(functions),
        }
