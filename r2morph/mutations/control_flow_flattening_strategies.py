"""Strategy helpers for control-flow flattening."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from r2morph.mutations.cff_jump_obfuscator import JumpObfuscator, write_bytes_transactionally
from r2morph.mutations.cff_opaque_predicates import OpaquePredicateGenerator
from r2morph.mutations.control_flow_flattening_helpers import assemble_bounded
from r2morph.mutations.control_flow_flattening_helpers import (
    is_conditional_jump as _is_conditional_jump,
)
from r2morph.utils.dead_code import generate_nop_sequence

_MIN_PRECEDING_INSTRUCTION_COUNT = 2
_MIN_PREDICATE_SPACE_BYTES = 2
_MIN_X86_NOP_RUN_BYTES = 2
_MAX_X86_NOP_RUN_BYTES = 64
_X86_32_BITS = 32
_X86_64_BITS = 64
_AARCH64_INSTRUCTION_SIZE_BYTES = 4
_AARCH64_MIN_BRANCH_OVER_DEAD_CODE_SIZE_BYTES = 8
_AARCH64_NOP = bytes.fromhex("1f2003d5")
_THUMB_INSTRUCTION_SIZE_BYTES = 2
_THUMB_BRANCH_IMMEDIATE_SCALE = _THUMB_INSTRUCTION_SIZE_BYTES
_THUMB_BRANCH_SIZE_BYTES = 2
_THUMB_BRANCH_MAX_FORWARD_BYTES = 2046
_THUMB_NOP = bytes.fromhex("00bf")
_THUMB_DEAD_MOV = bytes.fromhex("e446")
_X86_64_STACKLESS_DEAD_CODE = ["nop", "xchg rax, rax", "nop", "lea rax, [rax]", "nop"]
_X86_32_STACKLESS_DEAD_CODE = ["nop", "xchg eax, eax", "nop", "lea eax, [eax]", "nop"]


@dataclass(frozen=True)
class BlockStrategyContext:
    binary: Any
    arch_family: str
    bits: int
    mutations: dict[str, int]
    predicate_generator: OpaquePredicateGenerator
    jump_obfuscator: JumpObfuscator


def apply_block_strategies(
    context: BlockStrategyContext,
    blocks: list[Any],
    all_instrs: list[Any],
    predicates_to_add: int,
) -> int:
    """Apply per-block opaque-predicate and jump-obfuscation strategies."""
    predicates_added = 0
    for i, block in enumerate(blocks):
        if predicates_added >= predicates_to_add:
            break

        block_addr = block.get("addr", 0)
        block_size = block.get("size", 0)
        block_end = block_addr + block_size
        block_instrs = [ins for ins in all_instrs if block_addr <= ins.get("offset", 0) < block_end]
        if not block_instrs:
            continue

        last_insn = block_instrs[-1]
        last_addr = last_insn.get("offset", 0)
        mnemonic = last_insn.get("mnemonic", "").lower()

        if is_conditional_jump(mnemonic, context.arch_family) and try_add_opaque_predicate(
            context,
            block_instrs,
            last_addr,
        ):
            predicates_added += 1
            context.mutations["opaque_predicates"] += 1
            context.mutations["total"] += 1

        if (
            mnemonic == "jmp"
            and i < len(blocks) - 1
            and context.jump_obfuscator.obfuscate_jump(
                context.binary, last_insn, block, context.arch_family, context.bits
            )
        ):
            context.mutations["jump_obfuscations"] += 1
            context.mutations["total"] += 1

    return predicates_added


def try_add_opaque_predicate(
    context: BlockStrategyContext,
    block_instrs: list[Any],
    last_addr: int,
) -> bool:
    """Insert an opaque predicate into the slack space before a conditional jump."""
    if len(block_instrs) < _MIN_PRECEDING_INSTRUCTION_COUNT:
        return False

    prev_insn = block_instrs[-2]
    prev_addr = prev_insn.get("offset", 0)
    prev_size = prev_insn.get("size", 0)
    available_space = last_addr - (prev_addr + prev_size)

    if available_space < _MIN_PREDICATE_SPACE_BYTES:
        return False

    predicates = (
        context.predicate_generator.get_x86(context.bits)
        if context.arch_family == "x86"
        else context.predicate_generator.get_arm(context.bits)
    )
    return _write_opaque_predicate(
        context.binary,
        prev_addr + prev_size,
        available_space,
        (context.arch_family, context.bits),
        predicates,
    )


def add_opaque_predicate(
    binary: Any,
    addr: int,
    available_size: int,
    arch: str,
    bits: int,
) -> bool:
    """Add an opaque predicate at the specified address."""
    predicate_generator = OpaquePredicateGenerator()
    if arch == "x86":
        predicates = predicate_generator.get_x86(bits)
    elif arch == "arm":
        predicates = predicate_generator.get_arm(bits)
    else:
        return False
    return _write_opaque_predicate(binary, addr, available_size, (arch, bits), predicates)


def _write_opaque_predicate(
    binary: Any,
    addr: int,
    available_size: int,
    platform: tuple[str, int],
    predicates: list[list[str]],
) -> bool:
    # No current template proves preservation of all live flags, registers,
    # stack memory, and ABI state at an arbitrary insertion point.
    del binary, addr, available_size, platform, predicates
    return False


def insert_dead_code_with_predicate(binary: Any, addr: int, size: int, arch: str, bits: int) -> bool:
    """Insert dead code containing an opaque predicate into a NOP sled."""
    # These x86 sequences use only NOPs and identity operations: LEA does not
    # change flags, and XCHG of a register with itself preserves its value.
    if arch != "x86":
        return False

    if bits == _X86_64_BITS:
        dead_code = _X86_64_STACKLESS_DEAD_CODE
    elif bits == _X86_32_BITS:
        dead_code = _X86_32_STACKLESS_DEAD_CODE
    else:
        return False
    if not nop_run_has_no_interior_references(binary, addr, size):
        return False
    assembled = assemble_bounded(binary, dead_code, size)
    if not assembled:
        return False

    if len(assembled) < size:
        assembled += generate_nop_sequence(arch, bits, size - len(assembled))

    return write_bytes_transactionally(binary, addr, assembled)


def nop_run_has_no_interior_references(binary: Any, addr: int, size: int) -> bool:
    """Fail closed when an xref can enter an overwritten byte or xrefs are unavailable."""
    if size < _MIN_X86_NOP_RUN_BYTES or size > _MAX_X86_NOP_RUN_BYTES:
        return False

    try:
        r2 = binary.r2
        for offset in range(1, size):
            references = r2.cmdj(f"axtj @ {addr + offset}")
            if references is None or references:
                return False
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return False
    return True


def insert_arm64_branch_over_dead_code(binary: Any, addr: int, size: int) -> bool:  # noqa: PLR0911
    """Replace an aligned AArch64 NOP run with a state-preserving dead branch."""
    # shortcut: AArch64 only obfuscates aligned NOP runs; upgrade with a flag-preserving predicate strategy.
    if size < _AARCH64_MIN_BRANCH_OVER_DEAD_CODE_SIZE_BYTES or size % _AARCH64_INSTRUCTION_SIZE_BYTES:
        return False

    try:
        original = binary.read_bytes(addr, size)
        interior_xrefs = [
            binary.r2.cmdj(f"axtj @ {addr + offset}") or []
            for offset in range(_AARCH64_INSTRUCTION_SIZE_BYTES, size, _AARCH64_INSTRUCTION_SIZE_BYTES)
        ]
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return False
    if original != _AARCH64_NOP * (size // _AARCH64_INSTRUCTION_SIZE_BYTES) or any(interior_xrefs):
        return False

    branch = binary.assemble(f"b 0x{addr + size:x}", addr)
    if branch is None or len(branch) != _AARCH64_INSTRUCTION_SIZE_BYTES:
        return False

    dead_code = ["add x16, x16, #1"] * ((size - len(branch)) // _AARCH64_INSTRUCTION_SIZE_BYTES)
    body = assemble_bounded(binary, dead_code, size - len(branch))
    if body is None:
        return False
    if len(body) != size - len(branch):
        return False

    # The branch skips every register- and flag-clobbering instruction in the replaced NOP run.
    return write_bytes_transactionally(binary, addr, branch + body)


def insert_thumb_branch_over_dead_code(binary: Any, addr: int, size: int) -> bool:
    """Replace exact, unreferenced Thumb NOP runs with a branch over flag-neutral MOVs."""
    if (
        addr % _THUMB_INSTRUCTION_SIZE_BYTES
        or size < 2 * _THUMB_INSTRUCTION_SIZE_BYTES
        or size % _THUMB_INSTRUCTION_SIZE_BYTES
    ):
        return False
    branch_delta = size - 2 * _THUMB_INSTRUCTION_SIZE_BYTES
    if branch_delta > _THUMB_BRANCH_MAX_FORWARD_BYTES:
        return False

    try:
        sections = binary.get_sections()
        in_executable_text = any(
            section.get("name") == ".text"
            and "x" in str(section.get("perm", ""))
            and int(section.get("vaddr", 0)) <= addr
            and addr + size <= int(section.get("vaddr", 0)) + int(section.get("size", 0))
            for section in sections
        )
        original = binary.read_bytes(addr, size)
        instructions = binary.r2.cmdj(f"pdj {size // _THUMB_INSTRUCTION_SIZE_BYTES} @ {addr}") or []
        interior_xrefs = [
            binary.r2.cmdj(f"axtj @ {addr + offset}") or []
            for offset in range(_THUMB_INSTRUCTION_SIZE_BYTES, size, _THUMB_INSTRUCTION_SIZE_BYTES)
        ]
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return False
    if (
        not in_executable_text
        or original != _THUMB_NOP * (size // _THUMB_INSTRUCTION_SIZE_BYTES)
        or len(instructions) != size // _THUMB_INSTRUCTION_SIZE_BYTES
        or any(interior_xrefs)
        or not all(
            int(instruction.get("offset", instruction.get("addr", -1))) == addr + index * _THUMB_INSTRUCTION_SIZE_BYTES
            and instruction.get("size") == _THUMB_INSTRUCTION_SIZE_BYTES
            and instruction.get("reloc") is False
            and str(instruction.get("disasm", "")).lower().startswith("nop")
            for index, instruction in enumerate(instructions)
        )
    ):
        return False

    immediate = branch_delta // _THUMB_BRANCH_IMMEDIATE_SCALE
    branch = (0xE000 | immediate).to_bytes(_THUMB_BRANCH_SIZE_BYTES, "little")
    mutated = branch + _THUMB_DEAD_MOV * ((size - len(branch)) // _THUMB_INSTRUCTION_SIZE_BYTES)
    return write_bytes_transactionally(binary, addr, mutated)


def is_conditional_jump(mnemonic: str, arch: str) -> bool:
    """Check if an instruction is a conditional jump/branch."""
    return _is_conditional_jump(mnemonic, arch)


__all__ = [
    "add_opaque_predicate",
    "apply_block_strategies",
    "insert_dead_code_with_predicate",
    "insert_thumb_branch_over_dead_code",
    "is_conditional_jump",
    "try_add_opaque_predicate",
]
