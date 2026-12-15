"""Leaf helpers for instruction expansion matching and sizing."""

from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

_HEX_PREFIX_LENGTH = 2
_MAX_BYTE_VALUE = 255
_MIN_ORIGINAL_PARTS_FOR_SOURCE_REGISTER = 3
_MAX_EXPANDABLE_FUNCTION_SIZE_BYTES = 1000
_ARM_CONDITION_CODES = frozenset(
    {"eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le"}
)
_ARM_FULL_NZCV_WRITES = frozenset({"adds", "subs", "cmp", "cmn"})

EXPANSION_RULES: dict[str, dict[tuple[str, ...], list[list[tuple[str, ...]]]]] = {
    "x86": {
        ("shl", "reg", "1"): [
            [("add", "reg", "reg")],
        ],
    },
    "arm": {
        ("lsl", "reg", "same_reg", "#1"): [
            [("add", "reg", "reg", "reg")],
        ],
        ("mov", "reg", "distinct_a32_gpr"): [
            [("orr", "reg", "source", "source")],
        ],
        ("add", "reg", "same_reg", "#1"): [
            [("adds", "reg", "reg", "#1")],
        ],
        ("mov", "reg", "#0"): [
            [("eor", "reg", "reg", "reg")],
            [("sub", "reg", "reg", "reg")],
            [("bic", "reg", "reg", "reg")],
        ],
        ("sub", "reg", "same_reg", "#1"): [
            [("subs", "reg", "reg", "#1")],
        ],
    },
    "arm_thumb": {
        ("lsl.w", "reg", "same_reg", "#1"): [
            [("add.w", "reg", "reg", "reg")],
        ],
    },
    "arm64": {
        ("lsl", "reg", "same_reg", "#1"): [
            [("add", "reg", "reg", "reg")],
        ],
        ("mov", "reg", "#0"): [
            [("eor", "reg", "reg", "reg")],
            [("sub", "reg", "reg", "reg")],
        ],
        ("mov", "reg", "xzr"): [
            [("eor", "reg", "reg", "reg")],
        ],
        ("add", "reg", "same_reg", "#1"): [
            [("sub", "reg", "reg", "#-1")],
        ],
        ("sub", "reg", "same_reg", "#1"): [
            [("add", "reg", "reg", "#-1")],
        ],
    },
}

_SIZE_SPECIFIERS = frozenset({"dword", "qword", "byte", "word", "ptr"})


def _is_register_operand(operand: str) -> bool:
    if not operand or operand in _SIZE_SPECIFIERS:
        return False
    if operand.startswith(("[", "-[", "0x", "-0x")):
        return False
    if operand.isdigit() or (operand.startswith("-") and operand[1:].isdigit()):
        return False
    if operand.lower().endswith("h") and all(char in "0123456789abcdefABCDEF" for char in operand[:-1]):
        return False
    return not re.fullmatch(r"\[.+\]", operand) and "," not in operand


def _is_immediate_operand(operand: str) -> bool:
    if operand.isdigit():
        return True
    unsigned = operand[1:] if operand.startswith("-") else operand
    if unsigned.startswith("0x") and len(unsigned) > _HEX_PREFIX_LENGTH:
        return all(char in "0123456789abcdefABCDEF" for char in unsigned[2:])
    return unsigned.lower().endswith("h") and all(char in "0123456789abcdefABCDEF" for char in unsigned[:-1])


def _is_a32_gpr(operand: str) -> bool:
    """Accept only A32 low general registers, excluding SP, LR, and PC."""
    return re.fullmatch(r"r(?:[0-9]|1[0-2])", operand.lower()) is not None


def _parse_supported_immediate(operand: str) -> int | None:
    try:
        return int(operand, 16) if operand.startswith("0x") else int(operand)
    except ValueError:
        return None


def _second_operand_matches(pattern: str, operand: str, first_operand: str) -> bool:
    if pattern in {"reg", "same_reg"}:
        return _is_register_operand(operand) and (pattern == "reg" or operand.lower() == first_operand.lower())
    if pattern == "distinct_a32_gpr":
        return _is_a32_gpr(first_operand) and _is_a32_gpr(operand) and operand.lower() != first_operand.lower()
    normalized_pattern = pattern.removeprefix("#")
    normalized_operand = operand.removeprefix("#")
    if normalized_pattern in {"xzr", "0"}:
        return normalized_operand == "xzr" if normalized_pattern == "xzr" else normalized_operand in {"0", "0x0"}
    value = _parse_supported_immediate(normalized_operand) if _is_immediate_operand(normalized_operand) else None
    if normalized_pattern == "small_imm":
        return value is not None and 0 <= value <= _MAX_BYTE_VALUE
    if normalized_pattern.isdigit() or normalized_pattern.startswith("-"):
        return value == int(normalized_pattern)
    return value is not None


def _pattern_matches(pattern: tuple[str, ...], mnemonic: str, operands: list[str]) -> bool:
    if mnemonic != pattern[0]:
        return False
    pattern_operands = pattern[1:]
    if not pattern_operands:
        return True
    if pattern_operands[0] != "reg" or not operands or not _is_register_operand(operands[0]):
        return False
    if len(operands) < len(pattern_operands):
        return False
    return all(
        _second_operand_matches(pattern_operand, operand, operands[0])
        for pattern_operand, operand in zip(pattern_operands[1:], operands[1:], strict=True)
    )


def match_expansion_pattern(
    instruction: dict[str, Any],
    arch: str,
    expansion_rules: dict[str, dict[tuple[str, ...], list[list[tuple[str, ...]]]]] = EXPANSION_RULES,
) -> list[list[tuple[str, ...]]]:
    """Check if an instruction matches any expansion pattern."""
    arch_family = "x86" if arch in ["x86", "x64"] else arch
    if arch_family not in expansion_rules:
        return []

    disasm = instruction.get("disasm", "").lower()
    parts = disasm.split()
    if not parts:
        return []

    mnemonic = parts[0]
    operands = [p.strip(",") for p in parts[1:]] if len(parts) > 1 else []
    expansions: list[list[tuple[str, ...]]] = []
    for pattern, expansion_list in expansion_rules[arch_family].items():
        if _pattern_matches(pattern, mnemonic, operands):
            expansions.extend(expansion_list)

    return expansions


def _read_register_operand(orig_parts: list[str], index: int) -> str | None:
    if len(orig_parts) <= index:
        return None
    operand = orig_parts[index].strip(",").strip()
    return operand or None


def build_instruction_from_pattern(pattern: tuple[str, ...], orig_parts: list[str]) -> str | None:
    """Build a concrete instruction from a pattern and original instruction parts."""
    try:
        new_mnemonic = pattern[0]
        target_register = _read_register_operand(orig_parts, 1)
        source_register = (
            _read_register_operand(orig_parts, 2)
            if len(orig_parts) >= _MIN_ORIGINAL_PARTS_FOR_SOURCE_REGISTER
            else None
        )
        size_specifiers = {"dword", "qword", "byte", "word", "ptr"}
        if len(orig_parts) > 1 and (
            not target_register or target_register in size_specifiers or target_register.startswith("[")
        ):
            return None

        substitutions = {"reg": target_register, "source": source_register}
        substitutions.update({str(value): str(value) for value in (0, 1, 2, 3, 4, 5, -1)})
        new_operands = []
        for param in pattern[1:]:
            replacement = substitutions.get(param)
            if replacement is None and param in {"reg", "source"}:
                return None
            new_operands.append(param if replacement is None else replacement)

        return f"{new_mnemonic} {', '.join(new_operands)}" if new_operands else new_mnemonic
    except (ValueError, IndexError, KeyError) as error:
        logger.debug(f"Failed to build instruction from pattern {pattern}: {error}")
        return None


def get_expansion_size_increase(expansion: list[tuple[str, ...]]) -> int:
    """Calculate how many bytes the expansion adds."""
    original_size = 3
    expanded_size = len(expansion) * 3
    return expanded_size - original_size


def is_safe_to_expand(instruction: dict[str, Any], function_size: int) -> bool:
    """Check if it is safe to expand this instruction."""
    insn_type = instruction.get("type", "")
    if insn_type in ["jmp", "cjmp", "call", "ret", "ujmp"]:
        return False

    return function_size <= _MAX_EXPANDABLE_FUNCTION_SIZE_BYTES


def arm_flags_live_after(instructions: list[dict[str, Any]], index: int) -> bool:
    """Conservatively detect A32 NZCV reads before an unconditional full overwrite.

    Conditional execution and unknown control-flow keep the old flags live. This
    is used only for rewrites from non-flag-setting ADD/SUB to ADDS/SUBS.
    """
    for instruction in instructions[index + 1 :]:
        disasm = str(instruction.get("disasm") or instruction.get("opcode") or "").lower().strip()
        tokens = disasm.split()
        mnemonic = tokens[0].split(".", maxsplit=1)[0] if tokens else ""
        operands = " ".join(tokens[1:])
        instruction_type = str(instruction.get("type", "")).lower()

        is_return = (mnemonic in {"bx", "ret"} and operands in {"lr", ""}) or (
            mnemonic == "pop" and "pc" in operands.replace(" ", "")
        )
        if is_return:
            return False
        if instruction_type in {"cjmp", "call", "jmp", "ujmp"} or mnemonic in {
            "b",
            "bl",
            "blx",
            "bxj",
            "svc",
            "hvc",
            "smc",
        }:
            return True
        if mnemonic in {"mrs", "vmrs"} and any(flag_reg in operands for flag_reg in ("apsr", "cpsr", "spsr")):
            return True
        if mnemonic in _ARM_FULL_NZCV_WRITES:
            return False
        if any(mnemonic.endswith(condition) for condition in _ARM_CONDITION_CODES):
            return True
    # A truncated or incomplete disassembly does not prove that NZCV is dead.
    return True


__all__ = [
    "EXPANSION_RULES",
    "arm_flags_live_after",
    "build_instruction_from_pattern",
    "get_expansion_size_increase",
    "is_safe_to_expand",
    "match_expansion_pattern",
]
