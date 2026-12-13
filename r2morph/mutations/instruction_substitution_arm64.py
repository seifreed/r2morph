"""ARM64-specific helpers for instruction substitution."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

import r2morph.core.randomness as random
from r2morph.core.constants import MINIMUM_FUNCTION_SIZE
from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.instruction_substitution_helpers import restore_failed_instruction_write

logger = logging.getLogger(__name__)

_ARM_MOV_OPERAND_COUNT = 2
_MAX_ARM_MOV_IMMEDIATE = 0xFFFF
_AARCH64_LOGICAL_IMMEDIATE_WIDTHS = (2, 4, 8, 16, 32, 64)


@dataclass(frozen=True)
class _MutationAttempt:
    function_address: int
    instruction: dict[str, Any]
    address: int
    size: int
    original_bytes: bytes
    replacement_bytes: bytes
    replacement_disasm: str
    checkpoint: Any
    baseline: dict[str, Any]


def _alternative_mov_replacement(destination: str, immediate: int) -> str | None:
    if not destination.startswith(("w", "x")) or immediate < 0:
        return None
    zero_register = "wzr" if destination.startswith("w") else "xzr"
    if immediate == 0:
        return f"orr {destination}, {zero_register}, {zero_register}"
    width = 32 if destination.startswith("w") else 64
    if _is_logical_immediate(immediate, width):
        return f"orr {destination}, {zero_register}, {hex(immediate)}"
    return None


def _is_logical_immediate(value: int, width: int) -> bool:
    """Return whether an integer is encodable by an AArch64 logical immediate."""
    if value <= 0 or value >= (1 << width) - 1:
        return False
    for element_width in _AARCH64_LOGICAL_IMMEDIATE_WIDTHS:
        if element_width > width or width % element_width:
            continue
        element_mask = (1 << element_width) - 1
        element = value & element_mask
        if any((value >> offset) & element_mask != element for offset in range(0, width, element_width)):
            continue
        for rotation in range(element_width):
            rotated = ((element >> rotation) | (element << (element_width - rotation))) & element_mask
            if rotated and rotated != element_mask and rotated & (rotated + 1) == 0:
                return True
    return False


def _movz_replacement(disasm: str) -> str | None:
    normalized = disasm.lower().replace("#", "")
    if not normalized.startswith("mov "):
        return None

    parts = [part.strip() for part in normalized.split(",")]
    if len(parts) != _ARM_MOV_OPERAND_COUNT:
        return None

    dst = parts[0].split()[-1]
    immediate = parts[1]
    if not dst.startswith(("w", "x")) or not (immediate.startswith("0x") or immediate.isdigit()):
        return None

    try:
        value = int(immediate, 16) if immediate.startswith("0x") else int(immediate)
    except ValueError:
        return None
    if not 0 <= value <= _MAX_ARM_MOV_IMMEDIATE:
        return None
    return _alternative_mov_replacement(dst, value)


def _write_instruction_transactionally(binary: Any, address: int, original: bytes, replacement: bytes) -> bool:
    try:
        write_succeeded = binary.write_bytes(address, replacement)
        mutated_bytes = binary.read_bytes(address, len(original))
    except MutationRollbackError:
        raise
    except (ValueError, OSError, BrokenPipeError, RuntimeError) as error:
        restore_failed_instruction_write(binary, address, original)
        logger.error("Failed to substitute ARM64 instruction at 0x%x: %s", address, error)
        return False

    if not write_succeeded or mutated_bytes != replacement:
        restore_failed_instruction_write(binary, address, original)
        return False
    return True


def _prepare_mutation_validation(
    mutation_pass: Any | None, binary: Any, function_address: int
) -> tuple[Any, dict[str, Any]]:
    if mutation_pass is None:
        return None, {}

    checkpoint = mutation_pass._create_mutation_checkpoint("arm64_subst")
    validation_manager = mutation_pass._validation_manager
    baseline = validation_manager.capture_structural_baseline(binary, function_address) if validation_manager else {}
    return checkpoint, baseline


def _record_and_validate_mutation(
    mutation_pass: Any | None,
    binary: Any,
    attempt: _MutationAttempt,
) -> bool:
    if mutation_pass is None:
        return True

    record = mutation_pass._record_mutation(
        function_address=attempt.function_address,
        start_address=attempt.address,
        end_address=attempt.address + attempt.size - 1,
        original_bytes=attempt.original_bytes,
        mutated_bytes=attempt.replacement_bytes,
        original_disasm=attempt.instruction.get("disasm", ""),
        mutated_disasm=attempt.replacement_disasm,
        mutation_kind="instruction_substitution",
        metadata={"equivalence_arch": "arm", "structural_baseline": attempt.baseline},
    )
    return not mutation_pass._validate_mutation_or_rollback(binary, record, attempt.checkpoint)


def _prepare_mutation_attempt(
    binary: Any,
    mutation_pass: Any | None,
    function_address: int,
    instruction: dict[str, Any],
    probability: float,
) -> _MutationAttempt | None:
    address = instruction.get("addr", 0)
    size = instruction.get("size", 0)
    replacement_disasm = _movz_replacement(instruction.get("disasm", ""))
    if replacement_disasm is None or not random.chance(probability):
        return None

    replacement_bytes = binary.assemble(replacement_disasm, function_address)
    if not replacement_bytes or len(replacement_bytes) != size:
        return None

    try:
        original_bytes = binary.read_bytes(address, size)
    except (ValueError, OSError, BrokenPipeError, RuntimeError) as error:
        logger.error("Failed to read ARM64 instruction at 0x%x before substitution: %s", address, error)
        return None
    if len(original_bytes) != size:
        return None

    checkpoint, baseline = _prepare_mutation_validation(mutation_pass, binary, function_address)
    return _MutationAttempt(
        function_address=function_address,
        instruction=instruction,
        address=address,
        size=size,
        original_bytes=original_bytes,
        replacement_bytes=replacement_bytes,
        replacement_disasm=replacement_disasm,
        checkpoint=checkpoint,
        baseline=baseline,
    )


def apply_arm64_mov_substitution(
    binary: Any,
    max_substitutions: int,
    probability: float = 1.0,
    mutation_pass: Any | None = None,
) -> dict[str, Any]:
    """Apply safe ARM64 mov-immediate substitutions."""
    functions = binary.get_functions()
    mutations_applied = 0
    functions_mutated = 0

    for func in functions:
        if func.get("size", 0) < MINIMUM_FUNCTION_SIZE:
            continue

        try:
            func_addr = func.get("offset", func.get("addr", 0))
            instructions = binary.get_function_disasm(func_addr)
        except (ValueError, OSError, BrokenPipeError, RuntimeError) as e:
            logger.debug(f"Failed to get disasm for {func.get('name')}: {e}")
            continue

        func_mutations = 0
        for insn in instructions:
            attempt = _prepare_mutation_attempt(binary, mutation_pass, func_addr, insn, probability)
            if attempt is None:
                continue

            if not _write_instruction_transactionally(
                binary,
                attempt.address,
                attempt.original_bytes,
                attempt.replacement_bytes,
            ):
                continue

            if not _record_and_validate_mutation(mutation_pass, binary, attempt):
                continue

            func_mutations += 1
            mutations_applied += 1

            if func_mutations >= max_substitutions:
                break

        if func_mutations > 0:
            functions_mutated += 1

    return {
        "mutations_applied": mutations_applied,
        "functions_mutated": functions_mutated,
        "total_functions": len(functions),
    }


__all__ = ["apply_arm64_mov_substitution"]
