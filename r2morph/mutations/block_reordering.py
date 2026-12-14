"""
Basic block reordering mutation pass.

Reorders basic blocks within functions while preserving control flow.
This is a powerful obfuscation technique that changes code layout without
affecting program semantics.
"""

from __future__ import annotations

import logging
import struct
from pathlib import Path
from typing import Any

import r2morph.core.randomness as random
from r2morph.analysis.exception_reader import ExceptionInfoReader
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.mutations.block_reordering_helpers import (
    calculate_jump_cost,
    can_reorder_function,
    generate_reordering,
    overlaps_exception_frame,
    should_consider_function,
)
from r2morph.mutations.block_reordering_relocation import reorder_function_blocks
from r2morph.platform.macho_handler import LIEF_AVAILABLE as MACHO_LIEF_AVAILABLE
from r2morph.platform.macho_handler import lief
from r2morph.platform.pe_handler import LIEF_AVAILABLE, PEHandler
from r2morph.platform.pe_handler_parsing import read_pe_base_relocation_addresses, read_pe_header

logger = logging.getLogger(__name__)
_X86_64_BITS = 64
_X86_BITS = 32
_ARM64_BITS = 64
_ELF64_HEADER_SIZE = 64
_ELF64_PROGRAM_HEADER_SIZE = 56
_ELF64_SECTION_HEADER_SIZE = 64
_ELF64_ET_EXEC = 2
_ELF64_MACHINE_AARCH64 = 183
_ELF64_PT_LOAD = 1
_ELF64_PT_DYNAMIC = 2
_ELF64_PT_INTERP = 3
_ELF64_PT_GNU_EH_FRAME = 0x6474E550
_ELF64_PT_ARM_EXIDX = 0x70000001
_ELF64_PF_X = 1
_ELF64_PF_W = 2
_ELF64_SHT_DYNAMIC = 6
_ELF64_SHT_REL = 9
_ELF64_SHT_DYNSYM = 11
_ELF64_SHT_RELA = 4
_ELF64_SHT_RELR = 19
_ELF64_SHT_NOBITS = 8
_ELF64_SHF_WRITE = 1
_ELF64_SHF_ALLOC = 2
_ELF64_SHF_EXECINSTR = 4
# shortcut: use 4 KiB pages for ELF64/AArch64; parameterize when other loaders are supported.
_ELF64_PAGE_SIZE = 0x1000
_ELF64_MAX_PROGRAM_HEADERS = 256
_ELF64_MAX_SECTION_HEADERS = 8192
_ARM32_BITS = 32
_ELF32_HEADER_SIZE = 52
_ELF32_PROGRAM_HEADER_SIZE = 32
_ELF32_SECTION_HEADER_SIZE = 40
_ELF32_ET_EXEC = 2
_ELF32_MACHINE_ARM = 40
_ELF32_PT_LOAD = 1
_ELF32_PT_DYNAMIC = 2
_ELF32_PT_INTERP = 3
_ELF32_PT_GNU_EH_FRAME = 0x6474E550
_ELF32_PT_ARM_EXIDX = 0x70000001
_ELF32_PF_X = 1
_ELF32_PF_W = 2
_ELF32_SHT_DYNAMIC = 6
_ELF32_SHT_DYNSYM = 11
_ELF32_SHT_REL = 9
_ELF32_SHT_RELA = 4
_ELF32_SHT_RELR = 19
_ELF32_SHT_NOBITS = 8
_ELF32_SHF_WRITE = 1
_ELF32_SHF_ALLOC = 2
_ELF32_SHF_EXECINSTR = 4
# shortcut: use 4 KiB pages for supported ELF32/ARM loaders; parameterize when other loaders are supported.
_ELF32_PAGE_SIZE = 0x1000
_ELF32_ADDRESS_LIMIT = 1 << 32
_ELF32_MAX_PROGRAM_HEADERS = 256
_ELF32_MAX_SECTION_HEADERS = 8192
_MACHO32_OBJECT_FILE_TYPE = 1
_MACHO32_CPU_TYPE_ARM = 12
_MACHO64_HEADER_SIZE = 32
_MACHO64_MAX_LOAD_COMMAND_BYTES = 16 * 1024 * 1024
_MACHO64_OBJECT_FILE_TYPE = 1
_MACHO64_MAGIC = 0xFEEDFACF
_MACHO64_CPU_TYPE_ARM64 = 0x0100000C
_LC_SEGMENT_64 = 0x19
_LC_DYSYMTAB = 0x0B
_MACHO64_SEGMENT_COMMAND_SIZE = 72
_MACHO64_SECTION_SIZE = 80
_MACHO_LOAD_COMMAND_HEADER_SIZE = 8
_MACHO_DYSYMTAB_COMMAND_SIZE = 80
_MACHO_RELOCATION_SIZE = 8
_ARM64_INSTRUCTION_SIZE_BYTES = 4
_ARM64_MIN_REORDER_BLOCKS = 3
_MAX_ARM64_FUNCTION_BYTES = 256
_MAX_REORDER_BLOCKS = 50
_MIN_REORDER_GROUPS = 2
_ARM64_B_MASK = 0xFC000000
_ARM64_B_OPCODE = 0x14000000
_ARM64_COND_BRANCH_MASK = 0xFF000010
_ARM64_COND_BRANCH_OPCODE = 0x54000000
_ARM64_BLOCK_PLAN = tuple[list[tuple[bytes, int | None]], int | None]
_ARM64_SAFE_MNEMONICS = frozenset(
    {"add", "and", "cmp", "eor", "mov", "movk", "movn", "movz", "nop", "ret", "sub", "tst"}
)
_ARM32_INSTRUCTION_SIZE_BYTES = 4
_ARM32_MIN_REORDER_BLOCKS = 3
_ARM32_MAX_FUNCTION_BYTES = 256
_ARM32_BRANCH_MASK = 0x0E000000
_ARM32_BRANCH_OPCODE = 0x0A000000
_ARM32_ALWAYS_CONDITION = 0xE
_ARM32_SVC_MASK = 0x0F000000
_ARM32_SVC_OPCODE = 0x0F000000
_ARM32_LINK_MASK = 0x01000000
_ARM32_RETURN = bytes.fromhex("1eff2fe1")
_ARM32_SAFE_MNEMONICS = frozenset({"add", "and", "cmp", "eor", "lsl", "lsr", "mov", "mvn", "nop", "orr", "sub", "tst"})
_PE_ARMNT_MACHINE = 0x1C4
_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_ARMNT_ARCH_BITS = 16
_ARMNT_INSTRUCTION_SIZE_BYTES = 2
_ARMNT_BRANCH_SIZE_MASK = 0xF800
_ARMNT_BRANCH_OPCODE = 0xE000
_ARMNT_COND_BRANCH_MASK = 0xF000
_ARMNT_COND_BRANCH_OPCODE = 0xD000
_ARMNT_RETURN = 0x4770
_ARMNT_NOP = 0xBF00
_ARMNT_LAST_CONDITION = 0xD
_ARMNT_B_MIN_IMMEDIATE = -1024
_ARMNT_B_MAX_IMMEDIATE = 1023
_ARMNT_B_COND_MIN_IMMEDIATE = -128
_ARMNT_B_COND_MAX_IMMEDIATE = 127
_ARMNT_MIN_REORDER_BLOCKS = 3
_ARMNT_MAX_FUNCTION_BYTES = 256
_ARMNT_SAFE_HALFWORD_MASKS = ((0xE000, 0x2000), (0xFC00, 0x0000), (0xFC00, 0x4000), (0xF800, 0x1800))
_ARMNT_BLOCK_PLAN = tuple[list[tuple[bytes, int | None]], int | None, str]


class _Arm64ReorderRejectedError(Exception):
    """The bounded PE ARM64 block profile cannot relocate this function safely."""


class _ArmNTReorderRejectedError(Exception):
    """The bounded PE ARMNT Thumb block profile cannot relocate this function safely."""


class _MachOArm32ReorderRejectedError(Exception):
    """The bounded Mach-O ARM32/A32 block profile cannot relocate this function safely."""


def _armnt_branch_target(instruction: bytes, address: int) -> int:
    word = int.from_bytes(instruction, "little")
    if word & _ARMNT_BRANCH_SIZE_MASK == _ARMNT_BRANCH_OPCODE:
        immediate, bits = word & 0x7FF, 11
    elif word & _ARMNT_COND_BRANCH_MASK == _ARMNT_COND_BRANCH_OPCODE and (word >> 8) & 0xF <= _ARMNT_LAST_CONDITION:
        immediate, bits = word & 0xFF, 8
    else:
        raise _ArmNTReorderRejectedError("unsupported Thumb branch encoding")
    sign = 1 << (bits - 1)
    displacement = immediate - (1 << bits) if immediate & sign else immediate
    return address + 4 + displacement * 2


def _armnt_encode_branch(instruction: bytes, address: int, target: int) -> bytes:
    if len(instruction) != _ARMNT_INSTRUCTION_SIZE_BYTES or (target - address - 4) % 2:
        raise _ArmNTReorderRejectedError("unaligned Thumb branch")
    word = int.from_bytes(instruction, "little")
    displacement = (target - address - 4) // 2
    if word & _ARMNT_BRANCH_SIZE_MASK == _ARMNT_BRANCH_OPCODE:
        if not _ARMNT_B_MIN_IMMEDIATE <= displacement <= _ARMNT_B_MAX_IMMEDIATE:
            raise _ArmNTReorderRejectedError("Thumb B target is out of range")
        word = _ARMNT_BRANCH_OPCODE | (displacement & 0x7FF)
    elif word & _ARMNT_COND_BRANCH_MASK == _ARMNT_COND_BRANCH_OPCODE and (word >> 8) & 0xF <= _ARMNT_LAST_CONDITION:
        if not _ARMNT_B_COND_MIN_IMMEDIATE <= displacement <= _ARMNT_B_COND_MAX_IMMEDIATE:
            raise _ArmNTReorderRejectedError("conditional Thumb B target is out of range")
        word = _ARMNT_COND_BRANCH_OPCODE | (word & 0x0F00) | (displacement & 0xFF)
    else:
        raise _ArmNTReorderRejectedError("unsupported Thumb branch encoding")
    return struct.pack("<H", word)


def _classify_pe_armnt_instruction(instruction: dict[str, Any]) -> tuple[bytes, int | None, str]:
    try:
        raw = bytes.fromhex(instruction.get("bytes", ""))
    except (TypeError, ValueError) as exc:
        raise _ArmNTReorderRejectedError("invalid Thumb instruction bytes") from exc
    if (
        len(raw) != _ARMNT_INSTRUCTION_SIZE_BYTES
        or instruction.get("reloc")
        or instruction.get("ptr")
        or instruction.get("refptr")
    ):
        raise _ArmNTReorderRejectedError("instruction contains relocation or PC-relative data")

    word = int.from_bytes(raw, "little")
    instruction_type = instruction.get("type")
    if word & _ARMNT_BRANCH_SIZE_MASK == _ARMNT_BRANCH_OPCODE:
        kind = "branch"
    elif word & _ARMNT_COND_BRANCH_MASK == _ARMNT_COND_BRANCH_OPCODE and (word >> 8) & 0xF <= _ARMNT_LAST_CONDITION:
        kind = "conditional"
    elif word == _ARMNT_RETURN and str(instruction.get("disasm", "")).strip().lower() == "bx lr":
        return raw, None, "return"
    else:
        if instruction_type in {"jmp", "cjmp", "call", "ret"}:
            raise _ArmNTReorderRejectedError("unsupported Thumb control transfer")
        if word != _ARMNT_NOP and not any(word & mask == opcode for mask, opcode in _ARMNT_SAFE_HALFWORD_MASKS):
            raise _ArmNTReorderRejectedError("instruction is outside the register-only Thumb subset")
        return raw, None, "normal"

    expected_type = "cjmp" if kind == "conditional" else "jmp"
    target = instruction.get("jump")
    address = instruction.get("addr")
    if instruction_type != expected_type or not isinstance(target, int) or not isinstance(address, int):
        raise _ArmNTReorderRejectedError("Thumb branch destination is unavailable")
    if _armnt_branch_target(raw, address) != target:
        raise _ArmNTReorderRejectedError("decoded and encoded Thumb branch targets disagree")
    return raw, target, kind


def _plan_pe_armnt_block(
    binary: Any,
    block: dict[str, Any],
    next_address: int | None,
) -> _ARMNT_BLOCK_PLAN:
    address = int(block["addr"])
    size = int(block["size"])
    if address & 1 or size <= 0 or size & 1:
        raise _ArmNTReorderRejectedError("unaligned or empty basic block")
    instructions = binary.r2.cmdj(f"pdbj @ 0x{address:x}")
    if (
        not isinstance(instructions, list)
        or not instructions
        or any(item.get("size") != _ARMNT_INSTRUCTION_SIZE_BYTES for item in instructions)
        or sum(item["size"] for item in instructions) != size
    ):
        raise _ArmNTReorderRejectedError("basic-block instruction layout is incomplete")
    items = [_classify_pe_armnt_instruction(item) for item in instructions]
    if any(kind != "normal" for _raw, _target, kind in items[:-1]):
        raise _ArmNTReorderRejectedError("control transfer is not the final block instruction")

    last_kind = items[-1][2]
    if last_kind in {"branch", "return"}:
        fallthrough = None
    elif last_kind == "conditional":
        fallthrough = instructions[-1].get("fail")
        if not isinstance(fallthrough, int) or fallthrough != next_address:
            raise _ArmNTReorderRejectedError("conditional fallthrough is not the next block")
    elif next_address is not None:
        fallthrough = next_address
    else:
        raise _ArmNTReorderRejectedError("final block falls through outside the function")
    return [(raw, target) for raw, target, _kind in items], fallthrough, last_kind


def _plan_pe_armnt_function(
    binary: Any,
    func: dict[str, Any],
    ordered: list[dict[str, Any]],
    start: int,
) -> tuple[dict[int, _ARMNT_BLOCK_PLAN], int]:
    plans: dict[int, _ARMNT_BLOCK_PLAN] = {}
    expected_address = start
    for index, block in enumerate(ordered):
        address = int(block["addr"])
        if address != expected_address:
            raise _ArmNTReorderRejectedError("function blocks are not contiguous")
        next_address = int(ordered[index + 1]["addr"]) if index + 1 < len(ordered) else None
        plans[address] = _plan_pe_armnt_block(binary, block, next_address)
        expected_address += int(block["size"])
    budget = expected_address - start
    if int(func.get("size", 0)) != budget or budget > _ARMNT_MAX_FUNCTION_BYTES:
        raise _ArmNTReorderRejectedError("function size is outside the bounded Thumb span")
    block_addresses = set(plans)
    for items, _fallthrough, _kind in plans.values():
        if any(target is not None and target not in block_addresses for _raw, target in items):
            raise _ArmNTReorderRejectedError("branch target is outside a basic-block entry")
    for target in range(start, expected_address, _ARMNT_INSTRUCTION_SIZE_BYTES):
        try:
            xrefs = binary.r2.cmdj(f"axtj @ 0x{target:x}")
        except (OSError, RuntimeError, ValueError) as exc:
            raise _ArmNTReorderRejectedError("block references could not be inspected") from exc
        if not isinstance(xrefs, list):
            raise _ArmNTReorderRejectedError("block references could not be inspected")
        if target != start and xrefs and target not in block_addresses:
            raise _ArmNTReorderRejectedError("reference enters the middle of an instruction")
        if target != start and any(
            not isinstance(xref.get("from"), int) or not start <= xref["from"] < expected_address for xref in xrefs
        ):
            raise _ArmNTReorderRejectedError("block has an external reference")
    return plans, budget


def _group_pe_armnt_blocks(
    ordered: list[dict[str, Any]], plans: dict[int, _ARMNT_BLOCK_PLAN]
) -> list[list[dict[str, Any]]]:
    groups: list[list[dict[str, Any]]] = []
    group: list[dict[str, Any]] = []
    for index, block in enumerate(ordered):
        group.append(block)
        next_address = int(ordered[index + 1]["addr"]) if index + 1 < len(ordered) else None
        if next_address is None or plans[int(block["addr"])][1] != next_address:
            groups.append(group)
            group = []
    if group or len(groups) < _MIN_REORDER_GROUPS:
        raise _ArmNTReorderRejectedError("no independent fallthrough groups can be reordered")
    return groups


def _encode_pe_armnt_layout(
    new_order: list[dict[str, Any]],
    plans: dict[int, _ARMNT_BLOCK_PLAN],
    start: int,
    budget: int,
) -> bytes:
    address_map: dict[int, int] = {}
    cursor = start
    for block in new_order:
        address_map[int(block["addr"])] = cursor
        cursor += int(block["size"])
    output = bytearray()
    for block in new_order:
        old_block_address = int(block["addr"])
        cursor = address_map[old_block_address]
        for raw, old_target in plans[old_block_address][0]:
            if old_target is None:
                output.extend(raw)
            else:
                output.extend(_armnt_encode_branch(raw, cursor, address_map[old_target]))
            cursor += _ARMNT_INSTRUCTION_SIZE_BYTES
    if len(output) != budget:
        raise _ArmNTReorderRejectedError("reordered code exceeds the original byte span")
    return bytes(output)


def _reorder_pe_armnt_function(binary: Any, func: dict[str, Any], blocks: list[dict[str, Any]], rng: Any) -> int:
    if not _ARMNT_MIN_REORDER_BLOCKS <= len(blocks) <= _MAX_REORDER_BLOCKS:
        return 0
    ordered = sorted(blocks, key=lambda block: int(block["addr"]))
    start = int(func["addr"])
    if int(ordered[0]["addr"]) != start or start & 1:
        return 0
    try:
        plans, budget = _plan_pe_armnt_function(binary, func, ordered, start)
        groups = _group_pe_armnt_blocks(ordered, plans)
        tail = groups[1:]
        shuffled = list(tail)
        rng.shuffle(shuffled)
        if shuffled == tail:
            return 0
        new_order = [block for run in (groups[0], *shuffled) for block in run]
        encoded = _encode_pe_armnt_layout(new_order, plans, start, budget)
    except _ArmNTReorderRejectedError as exc:
        logger.debug("Skipping ARMNT Thumb block reordering for %s: %s", func.get("name"), exc)
        return 0

    original_bytes = binary.read_bytes(start, budget)
    if not isinstance(original_bytes, bytes) or len(original_bytes) != budget:
        logger.warning("Skipping ARMNT Thumb block reordering for %s: original bytes are unavailable", func.get("name"))
        return 0
    return _write_reordered_pe_armnt_function(binary, func, encoded, original_bytes, len(new_order))


def _write_reordered_pe_armnt_function(
    binary: Any,
    func: dict[str, Any],
    encoded: bytes,
    original_bytes: bytes,
    reordered_count: int,
) -> int:
    start = int(func["addr"])
    try:
        write_succeeded = bool(binary.write_bytes(start, encoded))
        mutated_bytes = binary.read_bytes(start, len(original_bytes))
    except Exception as exc:
        if not _restore_failed_pe_armnt_write(binary, start, original_bytes):
            raise MutationRollbackError(f"PE ARMNT Thumb block reordering could not restore 0x{start:x}") from exc
        raise

    if write_succeeded and mutated_bytes == encoded:
        return reordered_count
    if not _restore_failed_pe_armnt_write(binary, start, original_bytes):
        raise MutationRollbackError(f"PE ARMNT Thumb block reordering could not restore 0x{start:x}")
    logger.warning(
        "PE ARMNT Thumb block reordering write was incomplete for %s and has been rolled back at 0x%x",
        func.get("name"),
        start,
    )
    return 0


def _restore_failed_pe_armnt_write(binary: Any, start: int, original_bytes: bytes) -> bool:
    try:
        binary.write_bytes(start, original_bytes)
    except Exception:
        logger.exception("PE ARMNT Thumb block-reordering rollback write failed at 0x%x", start)
    try:
        restored_bytes = binary.read_bytes(start, len(original_bytes))
        return isinstance(restored_bytes, bytes) and restored_bytes == original_bytes
    except Exception:
        logger.exception("PE ARMNT Thumb block-reordering rollback readback failed at 0x%x", start)
        return False


def _pe_armnt_unwind_sections_present(binary: Any) -> bool | None:
    try:
        sections = binary.get_sections()
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return None
    if not isinstance(sections, list):
        return None
    try:
        return any(
            str(section.get("name", "")).lower() in {".pdata", ".xdata", ".arm.exidx"}
            and int(section.get("size", 0)) > 0
            for section in sections
        )
    except (AttributeError, TypeError, ValueError):
        return None


def _pe_armnt_code_range_is_file_backed(binary: Any, start: int, size: int) -> bool:
    try:
        sections = PEHandler(Path(binary.path)).get_sections()
        file_size = Path(binary.path).stat().st_size
        header = read_pe_header(Path(binary.path)) or {}
        image_base = int(header.get("image_base", 0))
        # radare2 versions differ on whether PE section/function addresses are
        # reported as RVAs or image VAs. PEHandler always reports section RVAs.
        start_rva = start - image_base if image_base and start >= image_base else start
        for section in sections:
            if str(section.get("name", "")).lower() != ".text":
                continue
            section_start = int(section["virtual_address"])
            virtual_size = int(section["virtual_size"])
            raw_size = int(section["raw_size"])
            raw_offset = int(section["offset"])
            backed_size = min(virtual_size, raw_size)
            return (
                bool(int(section["characteristics"]) & _IMAGE_SCN_MEM_EXECUTE)
                and raw_offset >= 0
                and raw_size > 0
                and raw_offset + raw_size <= file_size
                and section_start <= start_rva
                and start_rva + size <= section_start + backed_size
            )
    except (AttributeError, KeyError, OSError, TypeError, ValueError):
        return False
    return False


def _is_pe_armnt_thumb_target(binary: Any, arch_info: dict[str, Any]) -> bool:
    if (
        str(arch_info.get("format", "")).upper() != "PE32"
        or str(arch_info.get("arch", "")).lower() != "arm"
        or arch_info.get("bits") != _ARMNT_ARCH_BITS
        or str(arch_info.get("endian", "")).lower() != "little"
    ):
        return False
    try:
        header = read_pe_header(Path(binary.path))
    except (OSError, TypeError, ValueError):
        return False
    return (header or {}).get("machine") == _PE_ARMNT_MACHINE


def _reorder_pe_armnt_blocks(binary: Any, func: dict[str, Any], blocks: list[dict[str, Any]]) -> int:
    if (
        not LIEF_AVAILABLE
        or _pe_armnt_unwind_sections_present(binary) is not False
        or not _pe_armnt_code_range_is_file_backed(binary, int(func["addr"]), int(func.get("size", 0)))
    ):
        return 0
    return _reorder_pe_armnt_function(binary, func, blocks, random)


def _arm64_encode_branch(instruction: bytes, address: int, target: int) -> bytes:
    if len(instruction) != _ARM64_INSTRUCTION_SIZE_BYTES:
        raise _Arm64ReorderRejectedError("ARM64 instruction is not four bytes")
    word = int.from_bytes(instruction, "little")
    displacement = target - address
    if displacement & 3:
        raise _Arm64ReorderRejectedError("unaligned ARM64 branch target")
    immediate = displacement // 4

    if word & _ARM64_B_MASK == _ARM64_B_OPCODE:
        if not -(1 << 25) <= immediate < (1 << 25):
            raise _Arm64ReorderRejectedError("ARM64 B target is out of range")
        word = _ARM64_B_OPCODE | (immediate & 0x03FFFFFF)
    elif word & _ARM64_COND_BRANCH_MASK == _ARM64_COND_BRANCH_OPCODE:
        if not -(1 << 18) <= immediate < (1 << 18):
            raise _Arm64ReorderRejectedError("ARM64 conditional branch target is out of range")
        word = (word & ~0x00FFFFE0) | ((immediate & 0x7FFFF) << 5)
    else:
        raise _Arm64ReorderRejectedError("unsupported ARM64 control-transfer encoding")
    return struct.pack("<I", word)


def _classify_pe_arm64_instruction(instruction: dict[str, Any]) -> tuple[bytes, int | None]:
    raw_hex = instruction.get("bytes")
    disasm = str(instruction.get("disasm", "")).strip().lower()
    mnemonic = disasm.split(None, 1)[0] if disasm else ""
    try:
        raw = bytes.fromhex(raw_hex) if isinstance(raw_hex, str) else b""
    except ValueError as exc:
        raise _Arm64ReorderRejectedError("invalid instruction bytes") from exc
    if (
        len(raw) != _ARM64_INSTRUCTION_SIZE_BYTES
        or instruction.get("reloc")
        or instruction.get("ptr")
        or instruction.get("refptr")
    ):
        raise _Arm64ReorderRejectedError("instruction contains a relocation or PC-relative reference")

    instruction_type = instruction.get("type")
    if instruction_type == "call":
        raise _Arm64ReorderRejectedError("calls are outside the leaf-function profile")
    if instruction_type in {"jmp", "cjmp"}:
        word = int.from_bytes(raw, "little")
        branch_mask, branch_opcode = (
            (_ARM64_B_MASK, _ARM64_B_OPCODE)
            if instruction_type == "jmp"
            else (_ARM64_COND_BRANCH_MASK, _ARM64_COND_BRANCH_OPCODE)
        )
        if word & branch_mask != branch_opcode:
            raise _Arm64ReorderRejectedError("indirect or unsupported ARM64 branch")
        target = instruction.get("jump")
        instruction_address = instruction.get("addr")
        if not isinstance(target, int) or not isinstance(instruction_address, int):
            raise _Arm64ReorderRejectedError("branch destination is unavailable")
        if instruction_address + _ARM64_INSTRUCTION_SIZE_BYTES * _arm64_branch_immediate(raw) != target:
            raise _Arm64ReorderRejectedError("decoded and encoded branch destinations disagree")
        return raw, target
    if mnemonic not in _ARM64_SAFE_MNEMONICS:
        raise _Arm64ReorderRejectedError(f"unsupported ARM64 instruction: {mnemonic}")
    return raw, None


def _plan_pe_arm64_block(
    binary: Any,
    block: dict[str, Any],
    next_address: int | None,
) -> _ARM64_BLOCK_PLAN:
    address = int(block["addr"])
    size = int(block["size"])
    if address & 3 or size <= 0 or size & 3:
        raise _Arm64ReorderRejectedError("unaligned or empty basic block")
    instructions = binary.r2.cmdj(f"pdbj @ 0x{address:x}")
    if (
        not isinstance(instructions, list)
        or not instructions
        or any(item.get("size") != _ARM64_INSTRUCTION_SIZE_BYTES for item in instructions)
        or sum(item["size"] for item in instructions) != size
    ):
        raise _Arm64ReorderRejectedError("basic-block instruction layout is incomplete")

    items = [_classify_pe_arm64_instruction(instruction) for instruction in instructions]
    last_type = instructions[-1].get("type", "")
    if last_type in {"jmp", "ret"}:
        fallthrough = None
    elif last_type == "cjmp":
        fallthrough = instructions[-1].get("fail")
        if not isinstance(fallthrough, int) or fallthrough != next_address:
            raise _Arm64ReorderRejectedError("conditional fallthrough is not the next block")
    elif next_address is not None:
        fallthrough = next_address
    else:
        raise _Arm64ReorderRejectedError("final block falls through outside the function")
    return items, fallthrough


def _plan_pe_arm64_function(
    binary: Any,
    func: dict[str, Any],
    ordered: list[dict[str, Any]],
    start: int,
) -> tuple[dict[int, _ARM64_BLOCK_PLAN], int]:
    plans: dict[int, _ARM64_BLOCK_PLAN] = {}
    expected_address = start
    for index, block in enumerate(ordered):
        address = int(block["addr"])
        if address != expected_address:
            raise _Arm64ReorderRejectedError("function blocks are not contiguous")
        next_address = int(ordered[index + 1]["addr"]) if index + 1 < len(ordered) else None
        plans[address] = _plan_pe_arm64_block(binary, block, next_address)
        expected_address += int(block["size"])

    budget = expected_address - start
    if int(func.get("size", 0)) != budget:
        raise _Arm64ReorderRejectedError("function size differs from the decoded block span")
    if budget > _MAX_ARM64_FUNCTION_BYTES:
        raise _Arm64ReorderRejectedError("function exceeds the bounded PE ARM64 code span")
    for target in range(start + _ARM64_INSTRUCTION_SIZE_BYTES, expected_address, _ARM64_INSTRUCTION_SIZE_BYTES):
        try:
            xrefs = binary.r2.cmdj(f"axtj @ 0x{target:x}")
        except (OSError, RuntimeError, ValueError) as exc:
            raise _Arm64ReorderRejectedError("block references could not be inspected") from exc
        if not isinstance(xrefs, list) or any(
            not isinstance(xref.get("from"), int) or not start <= xref["from"] < expected_address for xref in xrefs
        ):
            raise _Arm64ReorderRejectedError("block has an external reference")
    return plans, budget


def _group_pe_arm64_blocks(
    ordered: list[dict[str, Any]], plans: dict[int, _ARM64_BLOCK_PLAN]
) -> list[list[dict[str, Any]]]:
    groups: list[list[dict[str, Any]]] = []
    group: list[dict[str, Any]] = []
    for index, block in enumerate(ordered):
        group.append(block)
        next_address = int(ordered[index + 1]["addr"]) if index + 1 < len(ordered) else None
        if next_address is None or plans[int(block["addr"])][1] != next_address:
            groups.append(group)
            group = []
    if group or len(groups) < _MIN_REORDER_GROUPS:
        raise _Arm64ReorderRejectedError("no independent fallthrough groups can be reordered")
    return groups


def _encode_pe_arm64_layout(
    new_order: list[dict[str, Any]],
    plans: dict[int, _ARM64_BLOCK_PLAN],
    start: int,
    budget: int,
) -> bytes:
    address_map: dict[int, int] = {}
    cursor = start
    for block in new_order:
        address_map[int(block["addr"])] = cursor
        cursor += int(block["size"])

    output = bytearray()
    function_end = start + budget
    for block in new_order:
        old_block_address = int(block["addr"])
        cursor = address_map[old_block_address]
        for raw, old_target in plans[old_block_address][0]:
            if old_target is None:
                output.extend(raw)
            else:
                target = old_target
                if start <= target < function_end:
                    if target not in address_map:
                        raise _Arm64ReorderRejectedError("branch targets the middle of a basic block")
                    target = address_map[target]
                output.extend(_arm64_encode_branch(raw, cursor, target))
            cursor += _ARM64_INSTRUCTION_SIZE_BYTES
    if len(output) != budget:
        raise _Arm64ReorderRejectedError("reordered code exceeds the original byte span")
    return bytes(output)


def _reorder_pe_arm64_function(binary: Any, func: dict[str, Any], blocks: list[dict[str, Any]], rng: Any) -> int:
    """Reorder a closed, leaf ARM64 CFG whose instructions have bounded encodings."""
    if not _ARM64_MIN_REORDER_BLOCKS <= len(blocks) <= _MAX_REORDER_BLOCKS:
        return 0
    ordered = sorted(blocks, key=lambda block: int(block["addr"]))
    start = int(func["addr"])
    if int(ordered[0]["addr"]) != start or start & 3:
        return 0

    try:
        plans, budget = _plan_pe_arm64_function(binary, func, ordered, start)
        groups = _group_pe_arm64_blocks(ordered, plans)
        tail = groups[1:]
        shuffled = list(tail)
        rng.shuffle(shuffled)
        if shuffled == tail:
            return 0
        new_order = [block for run in (groups[0], *shuffled) for block in run]
        encoded = _encode_pe_arm64_layout(new_order, plans, start, budget)
    except _Arm64ReorderRejectedError as exc:
        logger.debug("Skipping ARM64 PE block reordering for %s: %s", func.get("name"), exc)
        return 0

    original_bytes = binary.read_bytes(start, budget)
    if not isinstance(original_bytes, bytes) or len(original_bytes) != budget:
        logger.warning("Skipping ARM64 PE block reordering for %s: original bytes are unavailable", func.get("name"))
        return 0

    return _write_reordered_pe_arm64_function(binary, func, encoded, original_bytes, len(new_order))


def _write_reordered_pe_arm64_function(
    binary: Any,
    func: dict[str, Any],
    encoded: bytes,
    original_bytes: bytes,
    reordered_count: int,
) -> int:
    start = int(func["addr"])
    try:
        write_succeeded = bool(binary.write_bytes(start, encoded))
        mutated_bytes = binary.read_bytes(start, len(original_bytes))
    except Exception as exc:
        if not _restore_failed_pe_arm64_write(binary, start, original_bytes):
            raise MutationRollbackError(f"PE ARM64 block reordering could not restore 0x{start:x}") from exc
        raise

    if write_succeeded and mutated_bytes == encoded:
        return reordered_count
    if not _restore_failed_pe_arm64_write(binary, start, original_bytes):
        raise MutationRollbackError(f"PE ARM64 block reordering could not restore 0x{start:x}")
    logger.warning(
        "PE ARM64 block reordering write was incomplete for %s and has been rolled back at 0x%x",
        func.get("name"),
        start,
    )
    return 0


def _restore_failed_pe_arm64_write(binary: Any, start: int, original_bytes: bytes) -> bool:
    try:
        binary.write_bytes(start, original_bytes)
    except Exception:
        logger.exception("PE ARM64 block-reordering rollback write failed at 0x%x", start)
    try:
        restored_bytes = binary.read_bytes(start, len(original_bytes))
        return isinstance(restored_bytes, bytes) and restored_bytes == original_bytes
    except Exception:
        logger.exception("PE ARM64 block-reordering rollback readback failed at 0x%x", start)
        return False


def _is_macho_arm64_target(arch_info: dict[str, Any]) -> bool:
    return (
        str(arch_info.get("format", "")).upper() == "MACH064"
        and str(arch_info.get("arch", "")).lower() in {"arm", "arm64", "aarch64"}
        and arch_info.get("bits") == _ARM64_BITS
        and str(arch_info.get("endian", "")).lower() == "little"
    )


def _is_elf_arm64_target(arch_info: dict[str, Any]) -> bool:
    return (
        str(arch_info.get("format", "")).upper().startswith("ELF")
        and str(arch_info.get("arch", "")).lower() in {"arm", "arm64", "aarch64"}
        and arch_info.get("bits") == _ARM64_BITS
        and str(arch_info.get("endian", "")).lower() == "little"
    )


def _is_elf_arm32_target(arch_info: dict[str, Any]) -> bool:
    return (
        str(arch_info.get("format", "")).upper().startswith("ELF")
        and str(arch_info.get("arch", "")).lower() == "arm"
        and arch_info.get("bits") == _ARM32_BITS
        and str(arch_info.get("endian", "")).lower() == "little"
    )


def _macho_arm64_has_unwind_sections(binary: Any) -> bool | None:
    """Reject Mach-O unwind sections because relocating their function ranges is unsupported."""
    try:
        sections = binary.get_sections()
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return None
    if not isinstance(sections, list):
        return None
    unwind_suffixes = ("__unwind_info", "__eh_frame", "__compact_unwind", "__gcc_except_tab")
    try:
        return any(
            str(section.get("name", "")).lower().endswith(unwind_suffixes) and int(section.get("size", 0)) > 0
            for section in sections
        )
    except (AttributeError, TypeError, ValueError):
        return None


def _macho_arm64_has_relocations(binary: Any) -> bool | None:  # noqa: PLR0911, PLR0912
    """Treat unreadable, unsupported, or present Mach-O object relocations as unsafe."""
    try:
        path = Path(binary.path)
        file_size = path.stat().st_size
        with path.open("rb") as source:
            header = source.read(_MACHO64_HEADER_SIZE)
    except (AttributeError, OSError, TypeError, ValueError):
        return None
    if len(header) < _MACHO64_HEADER_SIZE:
        return None
    try:
        magic = struct.unpack_from("<I", header, 0)[0]
        cpu_type = struct.unpack_from("<I", header, 4)[0]
        file_type = struct.unpack_from("<I", header, 12)[0]
        command_count = struct.unpack_from("<I", header, 16)[0]
        command_bytes = struct.unpack_from("<I", header, 20)[0]
    except struct.error:
        return None
    if magic != _MACHO64_MAGIC or cpu_type != _MACHO64_CPU_TYPE_ARM64 or file_type != _MACHO64_OBJECT_FILE_TYPE:
        return None
    command_end = _MACHO64_HEADER_SIZE + command_bytes
    if (
        command_end > file_size
        or command_bytes > _MACHO64_MAX_LOAD_COMMAND_BYTES
        or command_count > command_bytes // _MACHO_LOAD_COMMAND_HEADER_SIZE
    ):
        return None
    try:
        with path.open("rb") as source:
            source.seek(_MACHO64_HEADER_SIZE)
            data = header + source.read(command_bytes)
    except OSError:
        return None
    if len(data) != command_end:
        return None

    has_relocations = False
    has_segment = False
    command_offset = _MACHO64_HEADER_SIZE
    for _ in range(command_count):
        if command_offset + 8 > command_end:
            return None
        command, command_size = struct.unpack_from("<II", data, command_offset)
        if (
            command_size < _MACHO_LOAD_COMMAND_HEADER_SIZE
            or command_size % 8
            or command_offset + command_size > command_end
        ):
            return None
        if command == _LC_SEGMENT_64:
            has_segment = True
            if command_size < _MACHO64_SEGMENT_COMMAND_SIZE:
                return None
            section_count = struct.unpack_from("<I", data, command_offset + 64)[0]
            required_size = _MACHO64_SEGMENT_COMMAND_SIZE + section_count * _MACHO64_SECTION_SIZE
            if required_size > command_size:
                return None
            for index in range(section_count):
                section_offset = command_offset + _MACHO64_SEGMENT_COMMAND_SIZE + index * _MACHO64_SECTION_SIZE
                relocation_offset, relocation_count = struct.unpack_from("<II", data, section_offset + 56)
                if relocation_count:
                    relocation_end = relocation_offset + relocation_count * _MACHO_RELOCATION_SIZE
                    if relocation_offset == 0 or relocation_end > file_size:
                        return None
                    has_relocations = True
        elif command == _LC_DYSYMTAB:
            if command_size < _MACHO_DYSYMTAB_COMMAND_SIZE:
                return None
            for relocation_offset_field in (64, 72):
                relocation_offset, relocation_count = struct.unpack_from(
                    "<II", data, command_offset + relocation_offset_field
                )
                if relocation_count:
                    relocation_end = relocation_offset + relocation_count * _MACHO_RELOCATION_SIZE
                    if relocation_offset == 0 or relocation_end > file_size:
                        return None
                    has_relocations = True
        command_offset += command_size
    return has_relocations if has_segment and command_offset == command_end else None


def _plan_macho_arm64_function(
    binary: Any,
    func: dict[str, Any],
    ordered: list[dict[str, Any]],
    start: int,
) -> tuple[dict[int, _ARM64_BLOCK_PLAN], int]:
    """Reuse the fixed-width AArch64 plan while rejecting open branch targets."""
    plans, budget = _plan_pe_arm64_function(binary, func, ordered, start)
    block_addresses = set(plans)
    for items, _fallthrough in plans.values():
        if any(target is not None and target not in block_addresses for _raw, target in items):
            raise _Arm64ReorderRejectedError("branch target is outside a basic-block entry")
    return plans, budget


def _reorder_macho_arm64_function(  # noqa: PLR0911
    binary: Any, func: dict[str, Any], blocks: list[dict[str, Any]], rng: Any
) -> int:
    """Reorder only contiguous, relocation-free Mach-O AArch64 leaf CFGs."""
    if not _ARM64_MIN_REORDER_BLOCKS <= len(blocks) <= _MAX_REORDER_BLOCKS:
        return 0
    ordered = sorted(blocks, key=lambda block: int(block["addr"]))
    start = int(func["addr"])
    if int(ordered[0]["addr"]) != start or start & 3:
        return 0

    try:
        plans, budget = _plan_macho_arm64_function(binary, func, ordered, start)
        groups = _group_pe_arm64_blocks(ordered, plans)
        tail = groups[1:]
        shuffled = list(tail)
        rng.shuffle(shuffled)
        if shuffled == tail:
            return 0
        new_order = [block for run in (groups[0], *shuffled) for block in run]
        encoded = _encode_pe_arm64_layout(new_order, plans, start, budget)
    except _Arm64ReorderRejectedError as exc:
        logger.debug("Skipping Mach-O ARM64 block reordering for %s: %s", func.get("name"), exc)
        return 0

    try:
        original = binary.read_bytes(start, budget)
    except Exception as exc:
        logger.debug("Skipping Mach-O ARM64 block reordering at 0x%x: original bytes unavailable: %s", start, exc)
        return 0
    if len(original) != budget:
        return 0

    write_error: Exception | None = None
    try:
        if binary.write_bytes(start, encoded) and binary.read_bytes(start, budget) == encoded:
            return len(new_order)
    except Exception as exc:
        write_error = exc

    try:
        restored = bool(binary.write_bytes(start, original))
        restored = restored and binary.read_bytes(start, budget) == original
    except Exception as rollback_error:
        raise MutationRollbackError(
            f"Mach-O ARM64 block reordering could not restore function bytes at 0x{start:x}"
        ) from rollback_error
    if not restored:
        raise MutationRollbackError(
            f"Mach-O ARM64 block reordering could not verify rollback at 0x{start:x}"
        ) from write_error
    logger.warning("Mach-O ARM64 block reordering write failed at 0x%x; original bytes restored", start)
    return 0


def _macho_arm64_metadata_is_safe(binary: Any) -> bool:
    has_unwind = _macho_arm64_has_unwind_sections(binary)
    has_relocations = _macho_arm64_has_relocations(binary)
    if has_unwind is False and has_relocations is False:
        return True
    logger.warning("Mach-O ARM64 block reordering skipped because unwind or relocation data is present or unreadable")
    return False


def _reorder_elf_arm64_function(  # noqa: PLR0911
    binary: Any,
    func: dict[str, Any],
    blocks: list[dict[str, Any]],
    text_range: tuple[int, int] | None,
    rng: Any,
) -> int:
    if text_range is None or not _ARM64_MIN_REORDER_BLOCKS <= len(blocks) <= _MAX_REORDER_BLOCKS:
        return 0
    ordered = sorted(blocks, key=lambda block: int(block["addr"]))
    start = int(func["addr"])
    size = int(func.get("size", 0))
    text_start, text_size = text_range
    if (
        int(ordered[0]["addr"]) != start
        or start & 3
        or size <= 0
        or start < text_start
        or start + size > text_start + text_size
    ):
        return 0
    try:
        plans, budget = _plan_macho_arm64_function(binary, func, ordered, start)
        groups = _group_pe_arm64_blocks(ordered, plans)
        tail = groups[1:]
        shuffled = list(tail)
        rng.shuffle(shuffled)
        if shuffled == tail:
            return 0
        new_order = [block for run in (groups[0], *shuffled) for block in run]
        encoded = _encode_pe_arm64_layout(new_order, plans, start, budget)
    except _Arm64ReorderRejectedError as exc:
        logger.debug("Skipping ELF AArch64 block reordering for %s: %s", func.get("name"), exc)
        return 0
    original = binary.read_bytes(start, budget)
    if len(original) != budget:
        return 0
    if binary.write_bytes(start, encoded):
        return len(new_order)
    if not binary.write_bytes(start, original) or binary.read_bytes(start, budget) != original:
        logger.critical("Failed to restore ELF AArch64 code after a rejected block-reordering write")
    return 0


def _elf_arm64_text_range_if_safe(binary: Any) -> tuple[int, int] | None:  # noqa: PLR0911, PLR0912, PLR0915
    """Return the unique file-backed .text range for static, relocation-free ELF64."""
    try:
        path = Path(binary.path)
        file_size = path.stat().st_size
        with path.open("rb") as source:
            header = source.read(_ELF64_HEADER_SIZE)
            if (
                len(header) != _ELF64_HEADER_SIZE
                or header[:6] != b"\x7fELF\x02\x01"
                or struct.unpack_from("<H", header, 16)[0] != _ELF64_ET_EXEC
                or struct.unpack_from("<H", header, 18)[0] != _ELF64_MACHINE_AARCH64
            ):
                return None
            program_offset = struct.unpack_from("<Q", header, 32)[0]
            section_offset = struct.unpack_from("<Q", header, 40)[0]
            program_entry_size, program_count = struct.unpack_from("<HH", header, 54)
            section_entry_size, section_count, string_index = struct.unpack_from("<HHH", header, 58)
            if (
                program_entry_size < _ELF64_PROGRAM_HEADER_SIZE
                or not program_count
                or program_count > _ELF64_MAX_PROGRAM_HEADERS
                or program_offset + program_entry_size * program_count > file_size
                or section_entry_size < _ELF64_SECTION_HEADER_SIZE
                or not section_count
                or section_count > _ELF64_MAX_SECTION_HEADERS
                or string_index >= section_count
                or section_offset + section_entry_size * section_count > file_size
            ):
                return None

            segments: list[tuple[int, int, int, int, int]] = []
            executable_segment = False
            for index in range(program_count):
                source.seek(program_offset + index * program_entry_size)
                program = source.read(_ELF64_PROGRAM_HEADER_SIZE)
                if len(program) != _ELF64_PROGRAM_HEADER_SIZE:
                    return None
                kind, flags, offset, address, _physical, file_bytes, memory_bytes, alignment = struct.unpack(
                    "<IIQQQQQQ", program
                )
                if kind in {_ELF64_PT_DYNAMIC, _ELF64_PT_INTERP, _ELF64_PT_GNU_EH_FRAME, _ELF64_PT_ARM_EXIDX}:
                    return None
                if kind != _ELF64_PT_LOAD:
                    continue
                if (
                    offset + file_bytes > file_size
                    or file_bytes > memory_bytes
                    or flags & (_ELF64_PF_W | _ELF64_PF_X) == (_ELF64_PF_W | _ELF64_PF_X)
                    or (
                        alignment not in {0, 1}
                        and (alignment & (alignment - 1) or address % alignment != offset % alignment)
                    )
                ):
                    return None
                segments.append((address, memory_bytes, offset, file_bytes, flags))
                executable_segment |= bool(flags & _ELF64_PF_X)
            if not executable_segment:
                return None

            section_headers = []
            for index in range(section_count):
                source.seek(section_offset + index * section_entry_size)
                section = source.read(_ELF64_SECTION_HEADER_SIZE)
                if len(section) != _ELF64_SECTION_HEADER_SIZE:
                    return None
                name, kind, flags, address, offset, size, *_tail = struct.unpack("<IIQQQQIIQQ", section)
                if kind in {_ELF64_SHT_DYNAMIC, _ELF64_SHT_DYNSYM, _ELF64_SHT_REL, _ELF64_SHT_RELA, _ELF64_SHT_RELR}:
                    return None
                if kind != _ELF64_SHT_NOBITS and offset + size > file_size:
                    return None
                section_headers.append((name, kind, flags, address, offset, size))

            names_header = section_offset + string_index * section_entry_size
            source.seek(names_header)
            names_section = source.read(_ELF64_SECTION_HEADER_SIZE)
            names_offset, names_size = struct.unpack_from("<QQ", names_section, 24)
            if names_offset + names_size > file_size:
                return None
            source.seek(names_offset)
            names = source.read(names_size)
            text_sections = []
            for name_offset, kind, flags, address, offset, size in section_headers:
                if name_offset >= len(names):
                    return None
                name_end = names.find(b"\0", name_offset)
                if name_end < 0:
                    return None
                name = names[name_offset:name_end]
                if (
                    name
                    in {
                        b".eh_frame",
                        b".eh_frame_hdr",
                        b".gcc_except_table",
                        b".ARM.exidx",
                        b".ARM.extab",
                    }
                    and size
                ):
                    return None
                if name != b".text":
                    continue
                if (
                    kind != 1
                    or flags & (_ELF64_SHF_ALLOC | _ELF64_SHF_EXECINSTR) != (_ELF64_SHF_ALLOC | _ELF64_SHF_EXECINSTR)
                    or flags & _ELF64_SHF_WRITE
                    or not size
                    or not any(
                        segment_address <= address
                        and address + size <= segment_address + file_size_segment
                        and segment_offset <= offset
                        and offset + size <= segment_offset + file_size_segment
                        and address - segment_address == offset - segment_offset
                        and segment_flags & _ELF64_PF_X
                        for segment_address, _memory_size, segment_offset, file_size_segment, segment_flags in segments
                    )
                ):
                    return None
                text_sections.append((address, offset, size))
            if len(text_sections) != 1:
                return None
            text_address, text_offset, text_size = text_sections[0]
            for segment_address, memory_size, segment_offset, file_size_segment, _segment_flags in segments:
                file_start = max(text_offset, segment_offset)
                file_end = min(text_offset + text_size, segment_offset + file_size_segment)
                if (
                    file_start < file_end
                    and segment_address + file_start - segment_offset != text_address + file_start - text_offset
                ):
                    return None
                virtual_start = max(text_address, segment_address)
                virtual_end = min(text_address + text_size, segment_address + memory_size)
                if virtual_start < virtual_end:
                    if virtual_end - segment_address > file_size_segment:
                        return None
                    if segment_offset + virtual_start - segment_address != text_offset + virtual_start - text_address:
                        return None
                page_mask = _ELF64_PAGE_SIZE - 1
                if file_size_segment:
                    file_page_start = segment_offset & ~page_mask
                    file_page_end = (segment_offset + file_size_segment + page_mask) & ~page_mask
                    text_file_page_start = text_offset & ~page_mask
                    text_file_page_end = (text_offset + text_size + page_mask) & ~page_mask
                    common_file_page = max(file_page_start, text_file_page_start)
                    if common_file_page < min(file_page_end, text_file_page_end):
                        mapped_page = (segment_address & ~page_mask) + common_file_page - file_page_start
                        expected_page = (text_address & ~page_mask) + common_file_page - text_file_page_start
                        if mapped_page != expected_page:
                            return None
                segment_page_start = segment_address & ~page_mask
                segment_page_end = (segment_address + memory_size + page_mask) & ~page_mask
                text_page_start = text_address & ~page_mask
                text_page_end = (text_address + text_size + page_mask) & ~page_mask
                common_page = max(segment_page_start, text_page_start)
                if common_page < min(segment_page_end, text_page_end):
                    mapped_page = (segment_offset & ~page_mask) + common_page - segment_page_start
                    expected_page = (text_offset & ~page_mask) + common_page - text_page_start
                    backed_page_end = (segment_address + file_size_segment + page_mask) & ~page_mask
                    if mapped_page != expected_page or common_page >= backed_page_end:
                        return None
        sections = binary.r2.cmdj("iSj")
        if not isinstance(sections, list):
            return None
        matches = [
            section
            for section in sections
            if isinstance(section, dict)
            and section.get("name") == ".text"
            and section.get("paddr") == text_offset
            and section.get("size") == text_size
            and isinstance(section.get("vaddr"), int)
        ]
        if len(matches) != 1:
            return None
        runtime_text_address = int(matches[0]["vaddr"])
        if text_address - runtime_text_address < 0:
            return None
        if (
            binary.read_bytes(runtime_text_address, text_size)
            != path.read_bytes()[text_offset : text_offset + text_size]
        ):
            return None
        return runtime_text_address, text_size
    except (AttributeError, OSError, struct.error, TypeError, ValueError):
        return None


def _elf_arm32_text_range_if_safe(binary: Any) -> tuple[int, int] | None:  # noqa: PLR0911, PLR0912, PLR0915
    """Return the unique file-backed .text range for static, relocation-free ELF32 ARM."""
    try:
        path = Path(binary.path)
        file_size = path.stat().st_size
        with path.open("rb") as source:
            header = source.read(_ELF32_HEADER_SIZE)
            if (
                len(header) != _ELF32_HEADER_SIZE
                or header[:6] != b"\x7fELF\x01\x01"
                or struct.unpack_from("<HH", header, 16) != (_ELF32_ET_EXEC, _ELF32_MACHINE_ARM)
            ):
                return None
            entry = struct.unpack_from("<I", header, 24)[0]
            program_offset, section_offset = struct.unpack_from("<II", header, 28)
            program_entry_size, program_count, section_entry_size, section_count, string_index = struct.unpack_from(
                "<HHHHH", header, 42
            )
            if (
                program_entry_size < _ELF32_PROGRAM_HEADER_SIZE
                or not program_count
                or program_count > _ELF32_MAX_PROGRAM_HEADERS
                or program_offset + program_entry_size * program_count > file_size
                or section_entry_size < _ELF32_SECTION_HEADER_SIZE
                or not section_count
                or section_count > _ELF32_MAX_SECTION_HEADERS
                or string_index >= section_count
                or section_offset + section_entry_size * section_count > file_size
            ):
                return None

            segments: list[tuple[int, int, int, int, int]] = []
            executable_entry = False
            for index in range(program_count):
                source.seek(program_offset + index * program_entry_size)
                program = source.read(_ELF32_PROGRAM_HEADER_SIZE)
                if len(program) != _ELF32_PROGRAM_HEADER_SIZE:
                    return None
                kind, offset, address, _physical, file_bytes, memory_bytes, flags, alignment = struct.unpack(
                    "<IIIIIIII", program
                )
                if kind in {_ELF32_PT_DYNAMIC, _ELF32_PT_INTERP, _ELF32_PT_GNU_EH_FRAME, _ELF32_PT_ARM_EXIDX}:
                    return None
                if kind != _ELF32_PT_LOAD:
                    continue
                if (
                    offset > file_size
                    or file_bytes > file_size - offset
                    or file_bytes > memory_bytes
                    or address + memory_bytes > _ELF32_ADDRESS_LIMIT
                    or address % _ELF32_PAGE_SIZE != offset % _ELF32_PAGE_SIZE
                    or flags & (_ELF32_PF_W | _ELF32_PF_X) == (_ELF32_PF_W | _ELF32_PF_X)
                    or (
                        alignment not in {0, 1}
                        and (alignment & (alignment - 1) or address % alignment != offset % alignment)
                    )
                ):
                    return None
                segments.append((address, memory_bytes, offset, file_bytes, flags))
                executable_entry |= bool(flags & _ELF32_PF_X and address <= entry < address + file_bytes)
            if not executable_entry:
                return None

            section_headers = []
            for index in range(section_count):
                source.seek(section_offset + index * section_entry_size)
                section = source.read(_ELF32_SECTION_HEADER_SIZE)
                if len(section) != _ELF32_SECTION_HEADER_SIZE:
                    return None
                name, kind, flags, address, offset, size, *_tail = struct.unpack("<IIIIIIIIII", section)
                if kind in {_ELF32_SHT_DYNAMIC, _ELF32_SHT_DYNSYM, _ELF32_SHT_REL, _ELF32_SHT_RELA, _ELF32_SHT_RELR}:
                    return None
                if kind != _ELF32_SHT_NOBITS and (offset > file_size or size > file_size - offset):
                    return None
                section_headers.append((name, kind, flags, address, offset, size))

            names_header = section_offset + string_index * section_entry_size
            source.seek(names_header)
            names_section = source.read(_ELF32_SECTION_HEADER_SIZE)
            names_offset, names_size = struct.unpack_from("<II", names_section, 16)
            if names_offset > file_size or names_size > file_size - names_offset:
                return None
            source.seek(names_offset)
            names = source.read(names_size)
            text_sections = []
            unwind_sections = {
                b".eh_frame",
                b".eh_frame_hdr",
                b".gcc_except_table",
                b".ARM.exidx",
                b".ARM.extab",
            }
            for name_offset, kind, flags, address, offset, size in section_headers:
                if name_offset >= len(names):
                    return None
                name_end = names.find(b"\0", name_offset)
                if name_end < 0:
                    return None
                name = names[name_offset:name_end]
                if name in unwind_sections and size:
                    return None
                if name != b".text":
                    continue
                if (
                    kind != 1
                    or flags & (_ELF32_SHF_ALLOC | _ELF32_SHF_EXECINSTR) != (_ELF32_SHF_ALLOC | _ELF32_SHF_EXECINSTR)
                    or flags & _ELF32_SHF_WRITE
                    or not size
                    or not any(
                        segment_address <= address
                        and address + size <= segment_address + segment_file_size
                        and segment_offset <= offset
                        and offset + size <= segment_offset + segment_file_size
                        and address - segment_address == offset - segment_offset
                        and segment_flags & _ELF32_PF_X
                        for segment_address, _memory_size, segment_offset, segment_file_size, segment_flags in segments
                    )
                ):
                    return None
                text_sections.append((address, offset, size))
            if len(text_sections) != 1:
                return None
            text_address, text_offset, text_size = text_sections[0]
            page_mask = _ELF32_PAGE_SIZE - 1
            for segment_address, memory_size, segment_offset, segment_file_size, _segment_flags in segments:
                if segment_file_size:
                    file_page_start = segment_offset & ~page_mask
                    file_page_end = (segment_offset + segment_file_size + page_mask) & ~page_mask
                    text_file_page_start = text_offset & ~page_mask
                    text_file_page_end = (text_offset + text_size + page_mask) & ~page_mask
                    common_file_page = max(file_page_start, text_file_page_start)
                    if common_file_page < min(file_page_end, text_file_page_end):
                        mapped_page = (segment_address & ~page_mask) + common_file_page - file_page_start
                        expected_page = (text_address & ~page_mask) + common_file_page - text_file_page_start
                        if mapped_page != expected_page:
                            return None
                segment_page_start = segment_address & ~page_mask
                segment_page_end = (segment_address + memory_size + page_mask) & ~page_mask
                text_page_start = text_address & ~page_mask
                text_page_end = (text_address + text_size + page_mask) & ~page_mask
                common_page = max(segment_page_start, text_page_start)
                if common_page < min(segment_page_end, text_page_end):
                    mapped_page = (segment_offset & ~page_mask) + common_page - segment_page_start
                    expected_page = (text_offset & ~page_mask) + common_page - text_page_start
                    backed_page_end = (segment_address + segment_file_size + page_mask) & ~page_mask
                    if mapped_page != expected_page or common_page >= backed_page_end:
                        return None

        sections = binary.r2.cmdj("iSj")
        if not isinstance(sections, list):
            return None
        matches = [
            section
            for section in sections
            if isinstance(section, dict)
            and section.get("name") == ".text"
            and section.get("paddr") == text_offset
            and section.get("size") == text_size
            and isinstance(section.get("vaddr"), int)
        ]
        if len(matches) != 1:
            return None
        runtime_text_address = int(matches[0]["vaddr"])
        if text_address < runtime_text_address:
            return None
        on_disk_text = path.read_bytes()[text_offset : text_offset + text_size]
        if binary.read_bytes(runtime_text_address, text_size) != on_disk_text:
            return None
        return runtime_text_address, text_size
    except (AttributeError, OSError, struct.error, TypeError, ValueError):
        return None


def _is_macho_arm32_target(arch_info: dict[str, Any]) -> bool:
    return (
        str(arch_info.get("format", "")).upper() in {"MACH0", "MACH032"}
        and str(arch_info.get("arch", "")).lower() == "arm"
        and arch_info.get("bits") == _ARM32_BITS
        and str(arch_info.get("endian", "")).lower() == "little"
    )


def _macho_arm32_metadata_is_safe(binary: Any) -> bool:
    if not MACHO_LIEF_AVAILABLE or lief is None:
        return False
    try:
        image = lief.parse(str(binary.path))
        if (
            not isinstance(image, lief.MachO.Binary)
            or str(image.header.file_type).split(".")[-1] != "OBJECT"
            or str(image.header.cpu_type).split(".")[-1] != "ARM"
        ):
            return False
        for section in image.sections:
            name = str(section.name).lower()
            if name in {"__unwind_info", "__eh_frame", "__compact_unwind", "__gcc_except_tab"} and section.size:
                return False
            if section.relocations:
                return False
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return False
    return True


def _arm32_branch_target(instruction: bytes, address: int) -> int:
    word = int.from_bytes(instruction, "little")
    if word & _ARM32_BRANCH_MASK != _ARM32_BRANCH_OPCODE or word & _ARM32_LINK_MASK:
        raise _MachOArm32ReorderRejectedError("unsupported A32 branch encoding")
    immediate = word & 0x00FFFFFF
    if immediate & 0x00800000:
        immediate -= 1 << 24
    return address + 8 + immediate * _ARM32_INSTRUCTION_SIZE_BYTES


def _arm32_encode_branch(instruction: bytes, address: int, target: int) -> bytes:
    displacement = target - address - 8
    if len(instruction) != _ARM32_INSTRUCTION_SIZE_BYTES or displacement % 4:
        raise _MachOArm32ReorderRejectedError("unaligned A32 branch")
    immediate = displacement // 4
    if not -(1 << 23) <= immediate < (1 << 23):
        raise _MachOArm32ReorderRejectedError("A32 branch target is out of range")
    word = int.from_bytes(instruction, "little")
    if word & _ARM32_BRANCH_MASK != _ARM32_BRANCH_OPCODE or word & _ARM32_LINK_MASK:
        raise _MachOArm32ReorderRejectedError("unsupported A32 branch encoding")
    return struct.pack("<I", (word & 0xFF000000) | (immediate & 0x00FFFFFF))


def _classify_macho_arm32_instruction(instruction: dict[str, Any]) -> tuple[bytes, int | None, str]:
    try:
        raw = bytes.fromhex(instruction.get("bytes", ""))
    except (TypeError, ValueError) as exc:
        raise _MachOArm32ReorderRejectedError("invalid A32 instruction bytes") from exc
    if (
        len(raw) != _ARM32_INSTRUCTION_SIZE_BYTES
        or instruction.get("reloc")
        or instruction.get("ptr")
        or instruction.get("refptr")
    ):
        raise _MachOArm32ReorderRejectedError("instruction contains relocation or PC-relative data")

    word = int.from_bytes(raw, "little")
    kind = instruction.get("type")
    if kind in {"jmp", "cjmp"}:
        target = instruction.get("jump")
        address = instruction.get("addr")
        if not isinstance(target, int) or not isinstance(address, int):
            raise _MachOArm32ReorderRejectedError("A32 branch target is unavailable")
        if _arm32_branch_target(raw, address) != target:
            raise _MachOArm32ReorderRejectedError("decoded and encoded A32 branch targets disagree")
        conditional = word >> 28 != _ARM32_ALWAYS_CONDITION
        if (kind == "cjmp") != conditional:
            raise _MachOArm32ReorderRejectedError("A32 branch condition does not match the decoded control flow")
        return raw, target, "conditional" if conditional else "branch"
    if kind == "ret" and raw == _ARM32_RETURN and str(instruction.get("disasm", "")).strip().lower() == "bx lr":
        return raw, None, "return"
    if kind in {"jmp", "cjmp", "call", "ret"}:
        raise _MachOArm32ReorderRejectedError("unsupported A32 control transfer")
    disasm = str(instruction.get("disasm", "")).strip().lower()
    mnemonic = disasm.split(None, 1)[0] if disasm else ""
    if mnemonic not in _ARM32_SAFE_MNEMONICS or word & _ARM32_SVC_MASK == _ARM32_SVC_OPCODE:
        raise _MachOArm32ReorderRejectedError(f"unsupported A32 instruction: {mnemonic}")
    return raw, None, "normal"


def _plan_macho_arm32_block(
    binary: Any,
    block: dict[str, Any],
    next_address: int | None,
) -> tuple[list[tuple[bytes, int | None]], int | None]:
    address = int(block["addr"])
    size = int(block["size"])
    if address & 3 or size <= 0 or size & 3:
        raise _MachOArm32ReorderRejectedError("unaligned or empty basic block")
    instructions = binary.r2.cmdj(f"pdbj @ 0x{address:x}")
    if (
        not isinstance(instructions, list)
        or not instructions
        or any(item.get("size") != _ARM32_INSTRUCTION_SIZE_BYTES for item in instructions)
        or sum(item["size"] for item in instructions) != size
    ):
        raise _MachOArm32ReorderRejectedError("basic-block instruction layout is incomplete")
    items = [_classify_macho_arm32_instruction(item) for item in instructions]
    if any(kind != "normal" for _raw, _target, kind in items[:-1]):
        raise _MachOArm32ReorderRejectedError("control transfer is not the final block instruction")

    last_kind = items[-1][2]
    if last_kind in {"branch", "return"}:
        fallthrough = None
    elif last_kind == "conditional":
        fallthrough = instructions[-1].get("fail")
        if not isinstance(fallthrough, int) or fallthrough != next_address:
            raise _MachOArm32ReorderRejectedError("conditional fallthrough is not the next block")
    elif last_kind == "normal" and next_address is not None:
        fallthrough = next_address
    else:
        raise _MachOArm32ReorderRejectedError("final block falls through outside the function")
    return [(raw, target) for raw, target, _kind in items], fallthrough


def _plan_macho_arm32_function(
    binary: Any,
    func: dict[str, Any],
    ordered: list[dict[str, Any]],
    start: int,
) -> tuple[dict[int, tuple[list[tuple[bytes, int | None]], int | None]], int]:
    plans: dict[int, tuple[list[tuple[bytes, int | None]], int | None]] = {}
    expected_address = start
    for index, block in enumerate(ordered):
        address = int(block["addr"])
        if address != expected_address:
            raise _MachOArm32ReorderRejectedError("function blocks are not contiguous")
        next_address = int(ordered[index + 1]["addr"]) if index + 1 < len(ordered) else None
        plans[address] = _plan_macho_arm32_block(binary, block, next_address)
        expected_address += int(block["size"])
    budget = expected_address - start
    if int(func.get("size", 0)) != budget or budget > _ARM32_MAX_FUNCTION_BYTES:
        raise _MachOArm32ReorderRejectedError("function size is outside the bounded A32 span")

    entries = set(plans)
    for items, _fallthrough in plans.values():
        if any(target is not None and target not in entries for _raw, target in items):
            raise _MachOArm32ReorderRejectedError("branch target is outside a basic-block entry")
    for target in range(start + _ARM32_INSTRUCTION_SIZE_BYTES, expected_address, _ARM32_INSTRUCTION_SIZE_BYTES):
        try:
            xrefs = binary.r2.cmdj(f"axtj @ 0x{target:x}")
        except (OSError, RuntimeError, ValueError) as exc:
            raise _MachOArm32ReorderRejectedError("block references could not be inspected") from exc
        if not isinstance(xrefs, list) or any(
            not isinstance(xref.get("from"), int) or not start <= xref["from"] < expected_address for xref in xrefs
        ):
            raise _MachOArm32ReorderRejectedError("block has an external reference")
    return plans, budget


def _encode_macho_arm32_layout(
    new_order: list[dict[str, Any]],
    plans: dict[int, tuple[list[tuple[bytes, int | None]], int | None]],
    start: int,
    budget: int,
) -> bytes:
    address_map: dict[int, int] = {}
    cursor = start
    for block in new_order:
        address_map[int(block["addr"])] = cursor
        cursor += int(block["size"])
    output = bytearray()
    for block in new_order:
        old_block_address = int(block["addr"])
        cursor = address_map[old_block_address]
        for raw, old_target in plans[old_block_address][0]:
            output.extend(raw if old_target is None else _arm32_encode_branch(raw, cursor, address_map[old_target]))
            cursor += _ARM32_INSTRUCTION_SIZE_BYTES
    if len(output) != budget:
        raise _MachOArm32ReorderRejectedError("reordered code exceeds the original byte span")
    return bytes(output)


def _reorder_macho_arm32_function(
    binary: Any,
    func: dict[str, Any],
    blocks: list[dict[str, Any]],
    rng: Any,
) -> int:
    if not _ARM32_MIN_REORDER_BLOCKS <= len(blocks) <= _MAX_REORDER_BLOCKS:
        return 0
    ordered = sorted(blocks, key=lambda block: int(block["addr"]))
    start = int(func["addr"])
    if not ordered or int(ordered[0]["addr"]) != start or start & 3:
        return 0
    try:
        plans, budget = _plan_macho_arm32_function(binary, func, ordered, start)
        groups = _group_pe_arm64_blocks(ordered, plans)
        tail = groups[1:]
        shuffled = list(tail)
        rng.shuffle(shuffled)
        if shuffled == tail:
            return 0
        new_order = [block for run in (groups[0], *shuffled) for block in run]
        encoded = _encode_macho_arm32_layout(new_order, plans, start, budget)
    except _MachOArm32ReorderRejectedError as exc:
        logger.debug("Skipping Mach-O ARM32/A32 block reordering for %s: %s", func.get("name"), exc)
        return 0
    original_bytes = binary.read_bytes(start, budget)
    if not isinstance(original_bytes, bytes) or len(original_bytes) != budget:
        logger.warning(
            "Skipping Mach-O ARM32/A32 block reordering for %s: could not read the full original function",
            func.get("name"),
        )
        return 0
    return _write_reordered_macho_arm32_function(binary, func, encoded, original_bytes, len(new_order))


def _write_reordered_macho_arm32_function(
    binary: Any,
    func: dict[str, Any],
    encoded: bytes,
    original_bytes: bytes,
    reordered_count: int,
) -> int:
    start = int(func["addr"])
    try:
        write_succeeded = bool(binary.write_bytes(start, encoded))
        mutated_bytes = binary.read_bytes(start, len(original_bytes))
    except Exception as exc:
        if not _restore_failed_macho_arm32_write(binary, start, original_bytes):
            raise MutationRollbackError(f"Mach-O ARM32/A32 block reordering could not restore 0x{start:x}") from exc
        raise

    if write_succeeded and mutated_bytes == encoded:
        return reordered_count
    if not _restore_failed_macho_arm32_write(binary, start, original_bytes):
        raise MutationRollbackError(f"Mach-O ARM32/A32 block reordering could not restore 0x{start:x}")
    logger.warning(
        "Mach-O ARM32/A32 block reordering write was incomplete for %s and has been rolled back at 0x%x",
        func.get("name"),
        start,
    )
    return 0


def _restore_failed_macho_arm32_write(binary: Any, start: int, original_bytes: bytes) -> bool:
    try:
        binary.write_bytes(start, original_bytes)
    except Exception:
        logger.exception("Mach-O ARM32/A32 block-reordering rollback write failed at 0x%x", start)
    try:
        restored_bytes = binary.read_bytes(start, len(original_bytes))
        return isinstance(restored_bytes, bytes) and restored_bytes == original_bytes
    except Exception:
        logger.exception("Mach-O ARM32/A32 block-reordering rollback readback failed at 0x%x", start)
        return False


def _reorder_elf_arm32_function(  # noqa: PLR0911
    binary: Any,
    func: dict[str, Any],
    blocks: list[dict[str, Any]],
    text_range: tuple[int, int] | None,
    rng: Any,
) -> int:
    if text_range is None or not _ARM32_MIN_REORDER_BLOCKS <= len(blocks) <= _MAX_REORDER_BLOCKS:
        return 0
    ordered = sorted(blocks, key=lambda block: int(block["addr"]))
    start = int(func["addr"])
    text_start, text_size = text_range
    if (
        not ordered
        or int(ordered[0]["addr"]) != start
        or start & 3
        or start < text_start
        or int(func.get("size", 0)) <= 0
        or int(func["size"]) > text_start + text_size - start
    ):
        return 0
    try:
        plans, budget = _plan_macho_arm32_function(binary, func, ordered, start)
        groups = _group_pe_arm64_blocks(ordered, plans)
        tail = groups[1:]
        shuffled = list(tail)
        rng.shuffle(shuffled)
        if shuffled == tail:
            return 0
        new_order = [block for run in (groups[0], *shuffled) for block in run]
        encoded = _encode_macho_arm32_layout(new_order, plans, start, budget)
    except _MachOArm32ReorderRejectedError as exc:
        logger.debug("Skipping ELF ARM32/A32 block reordering for %s: %s", func.get("name"), exc)
        return 0

    original = binary.read_bytes(start, budget)
    if original is None or len(original) != budget:
        return 0
    write_error: Exception | None = None
    try:
        if binary.write_bytes(start, encoded) and binary.read_bytes(start, budget) == encoded:
            return len(new_order)
    except Exception as exc:
        write_error = exc

    try:
        restored = bool(binary.write_bytes(start, original))
        restored = restored and binary.read_bytes(start, budget) == original
    except Exception as rollback_error:
        raise MutationRollbackError(
            f"ELF ARM32/A32 block reordering could not restore function bytes at 0x{start:x}"
        ) from rollback_error
    if not restored:
        raise MutationRollbackError(
            f"ELF ARM32/A32 block reordering could not verify rollback at 0x{start:x}"
        ) from write_error
    logger.warning("ELF ARM32/A32 block reordering write failed at 0x%x; original bytes restored", start)
    return 0


def _reorder_function_for_target(  # noqa: PLR0913, PLR0917, RUF100
    binary: Any,
    func: dict[str, Any],
    blocks: list[dict[str, Any]],
    is_arm64_pe: bool,
    is_arm64_macho: bool,
    is_armnt_thumb: bool,
    is_arm32_macho: bool,
) -> int:
    if is_arm64_pe:
        return _reorder_pe_arm64_function(binary, func, blocks, random)
    if is_arm64_macho:
        return _reorder_macho_arm64_function(binary, func, blocks, random)
    if is_armnt_thumb:
        return _reorder_pe_armnt_blocks(binary, func, blocks)
    if is_arm32_macho:
        return _reorder_macho_arm32_function(binary, func, blocks, random)
    return reorder_function_blocks(binary, func, blocks, random)


def _arm64_branch_immediate(instruction: bytes) -> int:
    """Decode the signed PC-relative immediate of the supported ARM64 branches."""
    if len(instruction) != _ARM64_INSTRUCTION_SIZE_BYTES:
        raise _Arm64ReorderRejectedError("ARM64 instruction is not four bytes")
    word = int.from_bytes(instruction, "little")
    if word & _ARM64_B_MASK in {_ARM64_B_OPCODE, 0x94000000}:
        immediate, bits = word & 0x03FFFFFF, 26
    elif word & _ARM64_COND_BRANCH_MASK == _ARM64_COND_BRANCH_OPCODE:
        immediate, bits = (word >> 5) & 0x7FFFF, 19
    else:
        raise _Arm64ReorderRejectedError("unsupported ARM64 control-transfer encoding")
    sign = 1 << (bits - 1)
    return immediate - (1 << bits) if immediate & sign else immediate


def _contains_pe_base_relocation(start: int, size: int, addresses: set[int]) -> bool:
    return any(start <= address < start + size for address in addresses)


def _read_pe_relocation_addresses(binary: Any, binary_format: str) -> set[int] | None:
    if not binary_format.startswith("PE"):
        return set()
    relocation_info = read_pe_base_relocation_addresses(Path(binary.path))
    if relocation_info is None:
        return None
    image = binary.r2.cmdj("ij") or {}
    parsed_image_base = relocation_info[1]
    image_base = int((image.get("bin") or {}).get("baddr") or parsed_image_base)
    addresses = set(relocation_info[0])
    addresses.update(address + image_base for address in relocation_info[0])
    return addresses


def _read_exception_frames(binary: Any) -> tuple[dict[int, Any] | None, str | None]:
    """Read exception metadata before relocating any function blocks."""
    try:
        reader = ExceptionInfoReader(binary)
        frames = reader.read_exception_frames()
        return frames, reader.read_error
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError) as exc:
        logger.debug("Failed to read exception metadata before block reordering: %s", exc)
        return None, "failed to read exception metadata"


def _is_supported_target(arch_info: dict[str, Any]) -> tuple[bool, bool]:
    binary_format = str(arch_info.get("format", "")).upper()
    architecture = str(arch_info.get("arch", "")).lower()
    bits = arch_info.get("bits")
    supported_format = (
        binary_format.startswith("ELF")
        or binary_format.startswith("MACH")
        or (binary_format.startswith("PE") and bits in {_X86_BITS, _X86_64_BITS})
    )
    return (
        supported_format and architecture == "x86" and bits in {_X86_BITS, _X86_64_BITS},
        binary_format.startswith("PE")
        and arch_info.get("machine") == "ARM64"
        and architecture in {"arm", "arm64", "aarch64"}
        and bits == _X86_64_BITS,
    )


def _pe_arm64_unwind_sections_present(binary: Any) -> bool | None:
    try:
        sections = binary.get_sections()
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return None
    return any(
        str(section.get("name", "")).lower() in {".pdata", ".xdata"} and int(section.get("size", 0)) > 0
        for section in sections
    )


def _empty_result(function_count: int) -> dict[str, int]:
    return {
        "mutations_applied": 0,
        "functions_mutated": 0,
        "total_blocks_reordered": 0,
        "total_functions": function_count,
        "functions_processed": 0,
    }


def _read_reordering_metadata(
    binary: Any, binary_format: str, is_arm64_pe: bool
) -> tuple[set[int], dict[int, Any] | None] | None:
    if is_arm64_pe and _pe_arm64_unwind_sections_present(binary) is not False:
        logger.warning("Block reordering skipped because PE ARM64 unwind sections cannot be relocated")
        return None
    relocation_addresses = _read_pe_relocation_addresses(binary, binary_format)
    if relocation_addresses is None:
        logger.warning("Block reordering skipped because PE relocations could not be inspected")
        return None
    exception_frames, exception_read_error = _read_exception_frames(binary)
    if exception_read_error is not None:
        logger.warning("Block reordering skipped because exception metadata is unavailable: %s", exception_read_error)
        return None
    return relocation_addresses, exception_frames


class BlockReorderingPass(MutationPass):
    """
    Mutation pass that reorders basic blocks within functions.

    This mutation changes the physical layout of code by reordering basic
    blocks and adding unconditional jumps to maintain control flow.

    Example:
        Original:       After reordering:
        BB1             BB3
        BB2             JMP BB1
        BB3             BB1
                        JMP BB2
                        BB2

    Config options:
        - probability: Probability of reordering a function (default: 0.3)
        - max_functions: Maximum functions to reorder (default: 10)
        - preserve_fallthrough: Try to preserve fall-through edges (default: True)
    """

    def __init__(self, config: dict[str, Any] | None = None):
        """
        Initialize block reordering pass.

        Args:
            config: Configuration dictionary
        """
        super().__init__(name="BlockReordering", config=config)
        self.probability = self.config.get("probability", 0.3)
        self.max_functions = self.config.get("max_functions", 10)
        self.preserve_fallthrough = self.config.get("preserve_fallthrough", True)
        self.set_support(
            formats=("ELF", "Mach-O", "PE"),
            architectures=("x86_64", "x86", "arm64", "arm"),
            validators=("structural", "runtime"),
            stability="stable",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("ELF", "arm64"),
                ("ELF", "arm"),
                ("Mach-O", "x86_64"),
                ("Mach-O", "x86"),
                ("PE", "x86_64"),
                ("PE", "x86"),
                ("PE", "arm64"),
                ("PE", "arm"),
                ("Mach-O", "arm64"),
                ("Mach-O", "arm"),
            ),
            notes=(
                "ELF x86-32 is bounded to the native-tested i386 fixture profile.",
                "ELF AArch64 is bounded stable for relocation-free leaf functions in static ET_EXEC images.",
                "ELF ARM32/A32 is limited to static ET_EXEC files with relocation-free, aligned leaf functions.",
                "Mach-O x86_64 remains preview pending broader native corpus evidence.",
                "Mach-O i386 evidence is limited to object-level emulation.",
                "PE x86_64 remains preview pending broader native corpus evidence.",
                "PE x86-32 remains preview pending broader native corpus evidence.",
                "PE ARM64 is limited to closed leaf functions with direct in-range branches and no unwind metadata.",
                "PE ARMNT Thumb is limited to direct-branch CFGs with register-only 16-bit instructions "
                "and no unwind metadata.",
                "Mach-O ARM64 is experimental: contiguous relocation-free leaf functions "
                "with internal direct branches only.",
                "Mach-O ARM32/A32 evidence is limited to relocation-free MH_OBJECT leaf functions "
                "with internal direct branches and register-only instructions.",
            ),
        )

    def _can_reorder_function(self, func: dict[str, Any], blocks: list[dict[str, Any]]) -> bool:
        return can_reorder_function(func, blocks)

    def _generate_reordering(self, blocks: list[dict[str, Any]]) -> list[int]:
        return generate_reordering(blocks)

    def _calculate_jump_cost(self, original_order: list[int], new_order: list[int]) -> int:
        return calculate_jump_cost(original_order, new_order)

    def _representative_instruction(
        self, binary: Any, blocks: list[dict[str, Any]]
    ) -> tuple[int, int, bytes, str] | None:
        """Capture one instruction for the relocation evidence record."""
        evidence = None
        if blocks:
            first_block = min(blocks, key=lambda block: int(block["addr"]))
            instructions = binary.r2.cmdj(f"pdbj @ 0x{int(first_block['addr']):x}")
            if isinstance(instructions, list) and instructions and isinstance(instruction := instructions[0], dict):
                address = instruction.get("addr")
                size = instruction.get("size")
                disassembly = instruction.get("disasm")
                raw_bytes = instruction.get("bytes")
                if (
                    isinstance(address, int)
                    and isinstance(size, int)
                    and size > 0
                    and isinstance(disassembly, str)
                    and bool(disassembly)
                    and isinstance(raw_bytes, str)
                ):
                    try:
                        evidence = address, size, bytes.fromhex(raw_bytes), disassembly
                    except ValueError:
                        evidence = None
        return evidence

    def _restore_reordered_function(
        self,
        binary: Any,
        function_address: int,
        original_bytes: bytes,
        mutation_checkpoint: str | None,
    ) -> None:
        """Restore and verify a rejected function reorder."""
        restored = False
        if self._session is not None and mutation_checkpoint is not None:
            try:
                self._session.rollback_to(mutation_checkpoint)
                binary.reload()
                restored = binary.read_bytes(function_address, len(original_bytes)) == original_bytes
            except Exception:
                logger.exception("Session rollback failed for reordered function at 0x%x", function_address)

        if not restored:
            try:
                restored = bool(binary.write_bytes(function_address, original_bytes))
                restored = restored and binary.read_bytes(function_address, len(original_bytes)) == original_bytes
            except Exception:
                logger.exception("Direct rollback failed for reordered function at 0x%x", function_address)
                restored = False

        if not restored:
            raise MutationRollbackError(
                f"Block reordering could not restore rejected function bytes at 0x{function_address:x}"
            )

    def apply(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0911, PLR0912, PLR0915
        """
        Apply block reordering mutations to the binary.

        Blocks are relocated as whole units with every control transfer
        re-encoded for the new layout (see ``block_reordering_relocation``).
        Fall-through edges are always preserved with an explicit jump when the
        successor is no longer physically adjacent; a function that cannot be
        relocated byte-correctly is left untouched.

        Args:
            binary: Any instance to mutate

        Returns:
            Dictionary with mutation statistics
        """
        self._ensure_analyzed(binary)
        self._reset_random()

        functions = binary.get_functions()
        arch_info = binary.get_arch_info()
        binary_format = str(arch_info.get("format", "")).upper()
        architecture = str(arch_info.get("arch", "")).lower()
        bits = arch_info.get("bits")
        is_x86_target, is_arm64_pe = _is_supported_target(arch_info)
        is_arm64_macho = _is_macho_arm64_target(arch_info)
        is_elf_arm64 = _is_elf_arm64_target(arch_info)
        is_elf_arm32 = _is_elf_arm32_target(arch_info)
        is_armnt_thumb = _is_pe_armnt_thumb_target(binary, arch_info)
        is_arm32_macho = _is_macho_arm32_target(arch_info)
        if not (
            is_x86_target
            or is_arm64_pe
            or is_arm64_macho
            or is_elf_arm64
            or is_elf_arm32
            or is_armnt_thumb
            or is_arm32_macho
        ):
            logger.warning(
                "Block reordering skipped for unsupported target: format=%s arch=%s bits=%s",
                binary_format,
                architecture,
                bits,
            )
            return _empty_result(len(functions))

        if is_arm64_macho and not _macho_arm64_metadata_is_safe(binary):
            return _empty_result(len(functions))
        elf_text_range = _elf_arm64_text_range_if_safe(binary) if is_elf_arm64 else None
        if is_elf_arm64 and elf_text_range is None:
            logger.warning("ELF AArch64 block reordering skipped because its fixed-image contract is unsafe")
            return _empty_result(len(functions))
        elf_arm32_text_range = _elf_arm32_text_range_if_safe(binary) if is_elf_arm32 else None
        if is_elf_arm32 and elf_arm32_text_range is None:
            logger.warning("ELF ARM32/A32 block reordering skipped because its fixed-image contract is unsafe")
            return _empty_result(len(functions))
        if is_arm32_macho and not _macho_arm32_metadata_is_safe(binary):
            return _empty_result(len(functions))

        metadata = _read_reordering_metadata(binary, binary_format, is_arm64_pe)
        if metadata is None:
            return _empty_result(len(functions))
        pe_relocation_addresses, exception_frames = metadata
        functions_mutated = 0
        total_blocks_reordered = 0
        functions_processed = 0

        logger.info(f"Block reordering: processing {len(functions)} functions")

        for func in functions:
            if functions_processed >= self.max_functions:
                break

            try:
                blocks = binary.get_basic_blocks(func["addr"])
            except (ValueError, OSError, BrokenPipeError, RuntimeError) as e:
                logger.debug(f"Failed to get blocks for {func.get('name')}: {e}")
                continue

            if not should_consider_function(func, blocks):
                continue

            if exception_frames and overlaps_exception_frame(func, exception_frames):
                logger.debug(
                    "Skipping function at 0x%x because it has LSDA-backed exception metadata",
                    int(func["addr"]),
                )
                continue

            start = int(func["addr"])
            if _contains_pe_base_relocation(start, int(func.get("size", 0)), pe_relocation_addresses):
                logger.debug(
                    "Skipping function at 0x%x because it contains a PE base relocation",
                    start,
                )
                continue

            functions_processed += 1

            if not random.chance(self.probability):
                continue

            validation_original: bytes | None = None
            validation_baseline = None
            mutation_checkpoint = None
            if self._validation_manager is not None:
                function_address = int(func["addr"])
                function_size = func.get("size")
                if isinstance(function_size, bool) or not isinstance(function_size, int) or function_size <= 0:
                    logger.warning("Skipping block reorder at 0x%x: function size is unavailable", function_address)
                    continue
                validation_original = binary.read_bytes(function_address, function_size)
                if not isinstance(validation_original, bytes) or len(validation_original) != function_size:
                    logger.warning(
                        "Skipping block reorder at 0x%x: original function bytes are unavailable", function_address
                    )
                    continue
                mutation_checkpoint = self._create_mutation_checkpoint("block_reordering", force=True)
                validation_baseline = self._validation_manager.capture_structural_baseline(binary, function_address)

            evidence = self._representative_instruction(binary, blocks)
            if is_elf_arm64:
                blocks_reordered = _reorder_elf_arm64_function(binary, func, blocks, elf_text_range, random)
            elif is_elf_arm32:
                blocks_reordered = _reorder_elf_arm32_function(binary, func, blocks, elf_arm32_text_range, random)
            else:
                blocks_reordered = _reorder_function_for_target(
                    binary, func, blocks, is_arm64_pe, is_arm64_macho, is_armnt_thumb, is_arm32_macho
                )
            if blocks_reordered:
                if self._validation_manager is not None and evidence is None:
                    if not isinstance(validation_original, bytes):
                        raise MutationRollbackError("Original block-reordering bytes are unavailable for rollback")
                    self._restore_reordered_function(
                        binary,
                        int(func["addr"]),
                        validation_original,
                        mutation_checkpoint,
                    )
                    continue
                if evidence is not None:
                    address, size, original_bytes, disassembly = evidence
                    mutated_bytes = binary.read_bytes(address, size)
                    record = self._record_mutation(
                        function_address=int(func["addr"]),
                        start_address=address,
                        end_address=address + size - 1,
                        original_bytes=original_bytes,
                        mutated_bytes=mutated_bytes or original_bytes,
                        original_disasm=disassembly,
                        mutated_disasm=disassembly,
                        mutation_kind="basic_block_reordering",
                        metadata={
                            "blocks_reordered": blocks_reordered,
                            **({"structural_baseline": validation_baseline} if validation_baseline is not None else {}),
                        },
                    )
                    if self._validation_manager is not None:
                        if not isinstance(validation_original, bytes):
                            raise MutationRollbackError("Original block-reordering bytes are unavailable for rollback")
                        try:
                            outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
                        except Exception:
                            try:
                                self._restore_reordered_function(
                                    binary,
                                    int(func["addr"]),
                                    validation_original,
                                    mutation_checkpoint,
                                )
                            finally:
                                self._records.pop()
                            raise
                        if not outcome.passed:
                            try:
                                self._restore_reordered_function(
                                    binary,
                                    int(func["addr"]),
                                    validation_original,
                                    mutation_checkpoint,
                                )
                            finally:
                                self._records.pop()
                            if self._rollback_policy == "fail-fast":
                                raise RuntimeError("Block-reordering mutation-level validation failed")
                            continue

                functions_mutated += 1
                total_blocks_reordered += blocks_reordered

        logger.info(
            f"Block reordering complete: {functions_mutated} functions reordered, "
            f"{total_blocks_reordered} blocks relocated"
        )

        return {
            "mutations_applied": functions_mutated,
            "functions_mutated": functions_mutated,
            "total_blocks_reordered": total_blocks_reordered,
            "total_functions": len(functions),
            "functions_processed": functions_processed,
        }
