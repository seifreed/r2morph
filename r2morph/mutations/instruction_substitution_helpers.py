"""Leaf helpers for instruction substitution equivalence matching."""

from __future__ import annotations

import logging
from typing import Any

import r2morph.core.randomness as random
from r2morph.core.constants import MINIMUM_FUNCTION_SIZE
from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.equivalences import load_equivalence_rules

logger = logging.getLogger(__name__)


def restore_failed_instruction_write(binary: Any, address: int, original_bytes: bytes) -> None:
    """Restore and verify an instruction span after a rejected write."""
    try:
        if binary.read_bytes(address, len(original_bytes)) == original_bytes:
            return
    except Exception as error:
        logger.warning("Could not inspect failed instruction write at 0x%x: %s", address, error)

    try:
        binary.write_bytes(address, original_bytes)
        restored_bytes = binary.read_bytes(address, len(original_bytes))
    except Exception as error:
        raise MutationRollbackError(
            f"Instruction-substitution rollback could not verify bytes at 0x{address:x}"
        ) from error
    if restored_bytes != original_bytes:
        raise MutationRollbackError(f"Instruction-substitution rollback could not verify bytes at 0x{address:x}")


def init_substitution_rules() -> tuple[dict[str, list[list[str]]], dict[str, dict[str, int]]]:
    """Load and index substitution rules for all supported architectures."""
    equivalence_groups = {
        "x86": load_equivalence_rules("x86"),
        "arm": load_equivalence_rules("arm"),
        "arm64": load_equivalence_rules("arm64"),
    }

    for groups in equivalence_groups.values():
        for group in groups:
            random.shuffle(group)

    pattern_to_group: dict[str, dict[str, int]] = {}
    for arch, groups in equivalence_groups.items():
        pattern_to_group.setdefault(arch, {})
        for group_idx, group in enumerate(groups):
            for pattern in group:
                normalized = normalize_instruction(pattern)
                pattern_to_group[arch][normalized] = group_idx

    return equivalence_groups, pattern_to_group


def normalize_instruction(disasm: str) -> str:
    """Normalize instruction text for pattern matching."""
    normalized = " ".join(disasm.lower().split())
    normalized = normalized.replace("#", "")
    normalized = normalized.replace("0x0", "0")
    normalized = normalized.replace("0x1", "1")
    return normalized


# x86 status flags tracked by substitution liveness. AF matters to LAHF/PUSHF,
# even though most equivalence rules do not distinguish its exact value.
_ALL_STATUS_FLAGS = frozenset({"CF", "PF", "AF", "ZF", "SF", "OF"})
_ARITH_FLAGS = _ALL_STATUS_FLAGS
_NO_CARRY_FLAGS = _ALL_STATUS_FLAGS - {"CF"}
_MULDIV_FLAGS = frozenset({"CF", "OF"})
_LOGICAL_DEFINED_FLAGS = _ALL_STATUS_FLAGS - {"AF"}
_SHIFT_DEFINED_FLAGS = frozenset({"CF", "PF", "ZF", "SF"})


def _build_flag_writes() -> dict[str, frozenset[str]]:
    arith = (
        "add",
        "sub",
        "cmp",
        "neg",
        "adc",
        "sbb",
    )
    writes = {mnemonic: _ARITH_FLAGS for mnemonic in arith}
    writes.update({mnemonic: _LOGICAL_DEFINED_FLAGS for mnemonic in ("and", "or", "xor", "test")})
    writes.update({mnemonic: frozenset({"CF"}) for mnemonic in ("bt", "bts", "btr", "btc")})
    writes.update({mnemonic: _NO_CARRY_FLAGS for mnemonic in ("inc", "dec")})
    writes.update({mnemonic: _MULDIV_FLAGS for mnemonic in ("mul", "imul")})
    writes.update({mnemonic: frozenset({"CF"}) for mnemonic in ("clc", "stc", "cmc")})
    writes.update({"sahf": frozenset({"CF", "PF", "AF", "ZF", "SF"})})
    writes.update({"popf": _ALL_STATUS_FLAGS, "popfd": _ALL_STATUS_FLAGS, "popfq": _ALL_STATUS_FLAGS})
    writes.update({"adcx": frozenset({"CF"}), "adox": frozenset({"OF"})})
    return writes


_FLAG_WRITES = _build_flag_writes()
_FLAG_NEUTRAL_TERMINATORS = frozenset({"hlt", "ret", "retn"})
_UNKNOWN_FLAG_FLOW = frozenset({"call", "callf", "lcall", "int", "int1", "int3", "syscall", "sysenter"})
_INSTRUCTION_PREFIXES = frozenset({"bnd", "lock", "notrack", "rep", "repe", "repne", "repnz", "repz"})
_CARRY_FLAG = frozenset({"CF"})
_OVERFLOW_FLAG = frozenset({"OF"})
_ZERO_FLAG = frozenset({"ZF"})
_PARITY_FLAG = frozenset({"PF"})
_SIGN_FLAG = frozenset({"SF"})
_LAHF_FLAGS = frozenset({"CF", "PF", "AF", "ZF", "SF"})
_FLAG_READS = {
    "adc": _CARRY_FLAG,
    "adcx": _CARRY_FLAG,
    "adox": _OVERFLOW_FLAG,
    "cmc": _CARRY_FLAG,
    "into": _OVERFLOW_FLAG,
    "lahf": _LAHF_FLAGS,
    "pushf": _ALL_STATUS_FLAGS,
    "pushfd": _ALL_STATUS_FLAGS,
    "pushfq": _ALL_STATUS_FLAGS,
    "rcl": _CARRY_FLAG,
    "rcr": _CARRY_FLAG,
    "salc": _CARRY_FLAG,
    "sbb": _CARRY_FLAG,
}
_CONDITION_FLAGS = {
    "a": frozenset({"CF", "ZF"}),
    "ae": _CARRY_FLAG,
    "b": _CARRY_FLAG,
    "be": frozenset({"CF", "ZF"}),
    "c": _CARRY_FLAG,
    "e": _ZERO_FLAG,
    "g": frozenset({"ZF", "SF", "OF"}),
    "ge": frozenset({"SF", "OF"}),
    "l": frozenset({"SF", "OF"}),
    "le": frozenset({"ZF", "SF", "OF"}),
    "na": frozenset({"CF", "ZF"}),
    "nae": _CARRY_FLAG,
    "nb": _CARRY_FLAG,
    "nbe": frozenset({"CF", "ZF"}),
    "nc": _CARRY_FLAG,
    "ne": _ZERO_FLAG,
    "ng": frozenset({"ZF", "SF", "OF"}),
    "nge": frozenset({"SF", "OF"}),
    "nl": frozenset({"SF", "OF"}),
    "nle": frozenset({"ZF", "SF", "OF"}),
    "no": _OVERFLOW_FLAG,
    "np": _PARITY_FLAG,
    "ns": _SIGN_FLAG,
    "nz": _ZERO_FLAG,
    "o": _OVERFLOW_FLAG,
    "p": _PARITY_FLAG,
    "pe": _PARITY_FLAG,
    "po": _PARITY_FLAG,
    "s": _SIGN_FLAG,
    "z": _ZERO_FLAG,
    "u": _CARRY_FLAG,
    "nu": _CARRY_FLAG,
}
_CONDITIONAL_MNEMONIC_PREFIXES = ("fcmov", "cmov", "set", "j")
_ROTATE_MNEMONICS = frozenset({"rol", "ror"})
_SHIFT_COUNT_MASK = 0x1F
_MIN_SHIFT_OPERAND_COUNT = 2
_X86_32_BITS = 32
_X86_64_BITS = 64


def instruction_flags_written(disasm: str) -> frozenset[str]:
    """x86 status flags with defined replacement values; undefined flags stay live."""
    tokens = disasm.lower().split()
    while tokens and tokens[0] in _INSTRUCTION_PREFIXES:
        tokens.pop(0)
    if not tokens:
        return frozenset()
    mnemonic = tokens[0]
    if mnemonic in _ROTATE_MNEMONICS or mnemonic in {"rcl", "rcr", "shl", "sal", "shr", "sar"}:
        return _shift_flags_written(mnemonic, tokens)
    return _FLAG_WRITES.get(mnemonic, frozenset())


def equivalent_flags_written(equivalent: str) -> frozenset[str]:
    """Net flags left by an equivalent (the last sub-instruction that writes any)."""
    net: frozenset[str] = frozenset()
    for part in equivalent.split(";"):
        written = instruction_flags_written(part.strip())
        if written:
            net = written
    return net


def flag_effects_compatible(original: str, equivalent: str) -> bool:
    """Preserve defined flag effects; logical instructions may refine undefined AF."""
    original_flags = instruction_flags_written(original)
    equivalent_flags = equivalent_flags_written(equivalent)
    if original_flags == equivalent_flags:
        return True
    tokens = original.lower().split()
    while tokens and tokens[0] in _INSTRUCTION_PREFIXES:
        tokens.pop(0)
    return bool(tokens and tokens[0] in {"and", "or", "test", "xor"}) and (
        original_flags | frozenset({"AF"}) == equivalent_flags
    )


def _flags_read(disasm: str) -> frozenset[str]:
    tokens = disasm.lower().split()
    has_repeat_prefix = False
    while tokens and tokens[0] in _INSTRUCTION_PREFIXES:
        has_repeat_prefix = has_repeat_prefix or tokens[0].startswith("rep")
        tokens.pop(0)
    read_flags: frozenset[str] = frozenset()
    if tokens:
        mnemonic = tokens[0]
        if mnemonic in _FLAG_READS:
            read_flags = _FLAG_READS[mnemonic]
        elif mnemonic.startswith(_CONDITIONAL_MNEMONIC_PREFIXES) and mnemonic != "jmp":
            suffix = mnemonic
            for prefix in _CONDITIONAL_MNEMONIC_PREFIXES:
                if mnemonic.startswith(prefix):
                    suffix = mnemonic[len(prefix) :]
                    break
            read_flags = _CONDITION_FLAGS.get(suffix, _ALL_STATUS_FLAGS)
        elif (has_repeat_prefix and mnemonic.startswith(("cmps", "scas"))) or mnemonic in (
            "loope",
            "loopne",
            "loopz",
            "loopnz",
        ):
            read_flags = _ZERO_FLAG
    return read_flags


def _shift_flags_written(mnemonic: str, tokens: list[str]) -> frozenset[str]:
    if mnemonic in _ROTATE_MNEMONICS or mnemonic in {"rcl", "rcr"}:
        # Rotates have operand-width-dependent count reduction. Treat their
        # flags as live unless a dedicated decoder can prove an effective zero.
        return frozenset()
    operands = " ".join(tokens[1:]).split(",")
    if len(operands) < _MIN_SHIFT_OPERAND_COUNT:
        return frozenset()
    try:
        count = int(operands[-1].strip().lstrip("#$"), 0)
    except ValueError:
        return frozenset()
    if count & _SHIFT_COUNT_MASK == 0:
        # A zero/masked count preserves flags.
        return frozenset()
    written = _SHIFT_DEFINED_FLAGS
    if count & _SHIFT_COUNT_MASK == 1:
        written |= _OVERFLOW_FLAG
    return written


def flags_live_after(disasms: list[str], index: int) -> bool:
    """True if a status flag may be read before being overwritten after ``index``.

    Conservative at control flow: an unconditional jump leaves the target unknown
    (assumed live). Opaque calls and system transitions may preserve or alter flags,
    so their outgoing flag state is unknown and treated as live. Returns and HLT end
    the current execution path."""
    live_flags = set(_ALL_STATUS_FLAGS)
    for following in disasms[index + 1 :]:
        if _flags_read(following) & live_flags:
            return True
        live_flags.difference_update(instruction_flags_written(following))
        if not live_flags:
            return False
        tokens = following.split()
        while tokens and tokens[0] in _INSTRUCTION_PREFIXES:
            tokens.pop(0)
        mnemonic = tokens[0] if tokens else ""
        if mnemonic in _UNKNOWN_FLAG_FLOW:
            return True
        if mnemonic in _FLAG_NEUTRAL_TERMINATORS:
            return False
        if mnemonic == "jmp" or mnemonic.startswith(("j", "loop")):
            return True
    return False


def flags_live_at(instructions: list[dict[str, Any]], insert_addr: int, arch: str) -> bool:
    """True if inserting flag-clobbering code at ``insert_addr`` could corrupt flow.

    Returns True when an x86 status flag may be read after ``insert_addr`` before
    being overwritten, so a flag-clobbering insertion there would break a
    downstream conditional. Conservatively True for non-x86 architectures, where
    there is no flag model yet, so flag-clobbering code is never inserted there.

    ``instructions`` are radare2 disassembly records (address under ``addr``,
    text under ``disasm``/``opcode``) in ascending address order.
    """
    if arch != "x86":
        return True
    disasms = [ins.get("disasm") or ins.get("opcode") or "" for ins in instructions]
    idx = -1
    for j, ins in enumerate(instructions):
        if ins.get("addr", ins.get("offset", 0)) < insert_addr:
            idx = j
        else:
            break
    return flags_live_after(disasms, idx)


def get_equivalents(
    instruction: dict[str, Any],
    arch: str,
    pattern_to_group: dict[str, dict[str, int]],
    equivalence_groups: dict[str, list[list[str]]],
    bits: int | None = None,
) -> tuple[str, list[str], int | None]:
    """Return the equivalence group for an instruction if one exists."""
    if arch not in pattern_to_group:
        return ("", [], None)

    disasm = instruction.get("disasm") or instruction.get("opcode") or ""
    normalized = normalize_instruction(disasm)

    if normalized in pattern_to_group[arch]:
        group_idx = pattern_to_group[arch][normalized]
        equivalents = equivalence_groups[arch][group_idx]
        if arch == "x86" and normalized == "nop":
            safe_exchange = (
                "xchg eax, eax" if bits == _X86_32_BITS else "xchg rax, rax" if bits == _X86_64_BITS else None
            )
            equivalents = [
                pattern
                for pattern in equivalents
                if pattern not in {"xchg eax, eax", "xchg rax, rax"} or pattern == safe_exchange
            ]
        return (normalized, equivalents, group_idx)

    return ("", [], None)


def select_candidates(
    binary: Any,
    functions: list[dict[str, Any]],
    arch_family: str,
    pattern_to_group: dict[str, dict[str, int]],
    equivalence_groups: dict[str, list[list[str]]],
) -> list[tuple[dict[str, Any], list[dict[str, Any]]]]:
    """Select functions that contain substitution candidates."""
    try:
        bits = binary.get_arch_family()[1]
    except AttributeError:
        bits = None
    result = []
    for func in functions:
        if func.get("size", 0) < MINIMUM_FUNCTION_SIZE:
            continue

        try:
            func_addr = func.get("offset", func.get("addr", 0))
            instructions = binary.get_function_disasm(func_addr)
        except (ValueError, OSError, BrokenPipeError, RuntimeError) as e:
            logger.debug(f"Failed to get disasm for {func.get('name')}: {e}")
            continue

        disasms = [(insn.get("disasm") or insn.get("opcode") or "").lower() for insn in instructions]
        candidates = []
        for index, insn in enumerate(instructions):
            _original_pattern, equivalents, _group_idx = get_equivalents(
                insn, arch_family, pattern_to_group, equivalence_groups, bits
            )
            if equivalents and len(equivalents) > 1:
                insn["flags_live_after"] = flags_live_after(disasms, index)
                candidates.append(insn)
        if candidates:
            result.append((func, candidates))
    return result


__all__ = [
    "equivalent_flags_written",
    "flag_effects_compatible",
    "flags_live_after",
    "flags_live_at",
    "get_equivalents",
    "init_substitution_rules",
    "instruction_flags_written",
    "normalize_instruction",
    "select_candidates",
]
