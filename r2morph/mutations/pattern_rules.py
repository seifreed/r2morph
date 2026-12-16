"""
Pattern-matching rules for instruction mutation.

Each ``match_*`` scans a list of instructions and returns the
:class:`~r2morph.mutations.pattern_types.MatchResult` positions a generator can
rewrite. Rules are pure leaf functions depending only on
:mod:`r2morph.mutations.pattern_types` and core register metadata.
"""

from r2morph.core.register_tracker import REG_8H, REG_8L, REG_16, REG_32, REG_64, REG_SIZES_MAP
from r2morph.mutations.pattern_types import Instruction, MatchResult

_MAX_SMALL_IMMEDIATE = 8
_REGISTER_IMMEDIATE_WIDTHS = ((REG_64, 64), (REG_32, 32), (REG_16, 16), (REG_8H | REG_8L, 8))


def _parse_small_signed_immediate(register: str, operand: str) -> int | None:
    try:
        value = int(operand, 0) if operand.startswith("0x") else int(operand)
    except ValueError:
        return None

    register_size = REG_SIZES_MAP.get(register.lower(), 0)
    for size_flag, width in _REGISTER_IMMEDIATE_WIDTHS:
        if register_size & size_flag and value >= 1 << (width - 1) and value < 1 << width:
            return value - (1 << width)
    return value


def match_mov_reg_reg_reg64_reg16(instructions: list[Instruction]) -> list[MatchResult]:
    matches = []

    for idx, ins in enumerate(instructions):
        if not hasattr(ins, "mnemonic") or ins.mnemonic != "mov":
            continue

        if not hasattr(ins, "operand_1") or not hasattr(ins, "operand_2"):
            continue

        op1 = ins.operand_1
        op2 = ins.operand_2

        op1_size = REG_SIZES_MAP.get(op1.lower() if op1 else "", 0)
        op2_size = REG_SIZES_MAP.get(op2.lower() if op2 else "", 0)

        if (op1_size & REG_64) and (op2_size & REG_64):
            matches.append(MatchResult(index=idx, length=1, operands=[op1, op2]))

    return matches


def _match_reg_zero_imm(instructions: list[Instruction], mnemonic: str) -> list[MatchResult]:
    matches = []

    for idx in range(len(instructions) - 1):
        ins = instructions[idx]
        next_ins = instructions[idx + 1]

        if not hasattr(ins, "mnemonic") or ins.mnemonic != mnemonic:
            continue

        op1 = getattr(ins, "operand_1", "")
        op2 = getattr(ins, "operand_2", "")

        if not isinstance(op1, str) or not isinstance(op2, str):
            continue

        if not REG_SIZES_MAP.get(op1.lower() if op1 else "", 0):
            continue

        if op2 != "0":
            continue

        if hasattr(next_ins, "type") and next_ins.type == "cjmp":
            continue

        matches.append(MatchResult(index=idx, length=1, operands=[op1]))

    return matches


def _match_reg_self_op(instructions: list[Instruction], mnemonic: str) -> list[MatchResult]:
    matches = []

    for idx in range(len(instructions) - 1):
        ins = instructions[idx]
        next_ins = instructions[idx + 1]

        if not hasattr(ins, "mnemonic") or ins.mnemonic != mnemonic:
            continue

        op1 = getattr(ins, "operand_1", "")
        op2 = getattr(ins, "operand_2", "")

        if not isinstance(op1, str) or not isinstance(op2, str):
            continue

        if not REG_SIZES_MAP.get(op1.lower() if op1 else "", 0):
            continue

        if op1.lower() != op2.lower():
            continue

        if hasattr(next_ins, "type") and next_ins.type == "cjmp":
            continue

        matches.append(MatchResult(index=idx, length=1, operands=[op1]))

    return matches


def match_mov_reg_0_all(instructions: list[Instruction]) -> list[MatchResult]:
    return _match_reg_zero_imm(instructions, "mov")


def match_xor_reg_reg_all(instructions: list[Instruction]) -> list[MatchResult]:
    return _match_reg_self_op(instructions, "xor")


def match_and_reg_0_all(instructions: list[Instruction]) -> list[MatchResult]:
    return _match_reg_zero_imm(instructions, "and")


def match_sub_reg_same(instructions: list[Instruction]) -> list[MatchResult]:
    return _match_reg_self_op(instructions, "sub")


def _match_unary_reg(instructions: list[Instruction], mnemonic: str) -> list[MatchResult]:
    matches = []

    for idx in range(len(instructions) - 1):
        ins = instructions[idx]
        next_ins = instructions[idx + 1]

        if not hasattr(ins, "mnemonic") or ins.mnemonic != mnemonic:
            continue

        op1 = getattr(ins, "operand_1", "")

        if not isinstance(op1, str):
            continue

        reg_size = REG_SIZES_MAP.get(op1.lower() if op1 else "", 0)
        if not (reg_size & (REG_64 | REG_32)):
            continue

        if hasattr(next_ins, "type") and next_ins.type == "cjmp":
            continue

        matches.append(MatchResult(index=idx, length=1, operands=[op1]))

    return matches


def match_inc_reg(instructions: list[Instruction]) -> list[MatchResult]:
    return _match_unary_reg(instructions, "inc")


def match_dec_reg(instructions: list[Instruction]) -> list[MatchResult]:
    return _match_unary_reg(instructions, "dec")


def _match_shift_reg_imm(instructions: list[Instruction], mnemonics: tuple[str, ...]) -> list[MatchResult]:
    matches = []
    shift_values = {"1", "2", "4", "8"}

    for idx in range(len(instructions) - 1):
        ins = instructions[idx]
        next_ins = instructions[idx + 1]

        if not hasattr(ins, "mnemonic") or ins.mnemonic not in mnemonics:
            continue

        op1 = getattr(ins, "operand_1", "")
        op2 = getattr(ins, "operand_2", "")

        if not isinstance(op1, str) or not isinstance(op2, str):
            continue

        reg_size = REG_SIZES_MAP.get(op1.lower() if op1 else "", 0)
        if not (reg_size & (REG_64 | REG_32)):
            continue

        op2_clean = op2.strip().lower().lstrip("0x")
        if op2_clean not in shift_values and op2 not in shift_values:
            continue

        if hasattr(next_ins, "type") and next_ins.type == "cjmp":
            continue

        matches.append(MatchResult(index=idx, length=1, operands=[op1, op2]))

    return matches


def match_shl_reg_imm(instructions: list[Instruction]) -> list[MatchResult]:
    return _match_shift_reg_imm(instructions, ("shl", "sal"))


def match_shr_reg_imm(instructions: list[Instruction]) -> list[MatchResult]:
    return _match_shift_reg_imm(instructions, ("shr",))


def _match_binary_reg_imm_small(instructions: list[Instruction], mnemonic: str) -> list[MatchResult]:
    matches = []

    for idx in range(len(instructions) - 1):
        ins = instructions[idx]
        next_ins = instructions[idx + 1]

        if not hasattr(ins, "mnemonic") or ins.mnemonic != mnemonic:
            continue

        op1 = getattr(ins, "operand_1", "")
        op2 = getattr(ins, "operand_2", "")

        if not isinstance(op1, str) or not isinstance(op2, str):
            continue

        if not REG_SIZES_MAP.get(op1.lower() if op1 else "", 0):
            continue

        imm_val = _parse_small_signed_immediate(op1, op2)
        if imm_val is None or not -_MAX_SMALL_IMMEDIATE <= imm_val <= _MAX_SMALL_IMMEDIATE or imm_val == 0:
            continue

        if hasattr(next_ins, "type") and next_ins.type == "cjmp":
            continue

        matches.append(MatchResult(index=idx, length=1, operands=[op1, str(imm_val) if imm_val < 0 else op2]))

    return matches


def match_add_reg_imm_small(instructions: list[Instruction]) -> list[MatchResult]:
    return _match_binary_reg_imm_small(instructions, "add")


def match_sub_reg_imm_small(instructions: list[Instruction]) -> list[MatchResult]:
    return _match_binary_reg_imm_small(instructions, "sub")


def match_lea_reg_off(instructions: list[Instruction]) -> list[MatchResult]:
    matches = []

    for idx in range(len(instructions) - 1):
        ins = instructions[idx]
        next_ins = instructions[idx + 1]

        if not hasattr(ins, "mnemonic") or ins.mnemonic != "lea":
            continue

        op1 = getattr(ins, "operand_1", "")
        op2 = getattr(ins, "operand_2", "")

        if not isinstance(op1, str) or not isinstance(op2, str):
            continue

        reg_size = REG_SIZES_MAP.get(op1.lower() if op1 else "", 0)
        if not (reg_size & REG_64):
            continue

        if not op2.startswith("[") or not op2.endswith("]"):
            continue

        if hasattr(next_ins, "type") and next_ins.type == "cjmp":
            continue

        matches.append(MatchResult(index=idx, length=1, operands=[op1, op2]))

    return matches
