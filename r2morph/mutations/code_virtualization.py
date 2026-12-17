"""
Code Virtualization - replace native register code with custom VM bytecode.

Selected straight-line runs of 64-bit general-purpose register instructions
are translated into bytecode for a small stack-context virtual machine. The
native run is overwritten with a trampoline into a generated interpreter
(injected into an extended executable segment); the interpreter spills the
registers to a private stack frame, executes the bytecode against that
context, reloads the registers, and jumps back to the instruction following
the run. The architectural effect is identical, but the original opcodes no
longer appear linearly in the code.

Correctness is enforced by hard gates (see
:mod:`r2morph.mutations.code_virtualization_engine` and
:mod:`r2morph.mutations.code_virtualization_inject`): only provably
reproducible runs on injectable ELF64 binaries are virtualized; every other
case leaves the function untouched. Zero virtualizations always beats a
corrupt one.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from typing import Any, cast

import r2morph.core.randomness as random
from r2morph.core.constants import MAX_FUNCTION_ANALYSIS_COUNT
from r2morph.mutations import code_virtualization_region_classification as classification
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.mutations.code_virtualization_aarch64 import build_branch as build_aarch64_branch
from r2morph.mutations.code_virtualization_aarch64 import build_vm_blob as build_aarch64_vm_blob
from r2morph.mutations.code_virtualization_aarch64 import decode_leaf_run as decode_aarch64_leaf_run
from r2morph.mutations.code_virtualization_aarch64_target import AArch64LeafCandidate
from r2morph.mutations.code_virtualization_aarch64_target import (
    build_and_install_candidate as install_aarch64_candidate,
)
from r2morph.mutations.code_virtualization_aarch64_target import (
    find_complete_leaf_candidate as find_aarch64_candidate,
)
from r2morph.mutations.code_virtualization_aarch64_target import (
    predict_cave as predict_aarch64_cave,
)
from r2morph.mutations.code_virtualization_aarch64_target import (
    restore_installation as restore_aarch64_installation,
)
from r2morph.mutations.code_virtualization_aarch64_target import (
    validate_target_image as validate_aarch64_target,
)
from r2morph.mutations.code_virtualization_apply import (
    _DEFAULT_MAX_FUNCTION_SIZE,
    _target_diagnostic,
    apply_code_virtualization,
)
from r2morph.mutations.code_virtualization_arm32 import (
    apply_thumb_vm_patch,
    build_thumb_vm_patch,
)
from r2morph.mutations.code_virtualization_arm32_macho import (
    build_vm_blob as build_macho_arm32_vm_blob,
)
from r2morph.mutations.code_virtualization_arm32_macho import (
    find_candidate as find_macho_arm32_candidate,
)
from r2morph.mutations.code_virtualization_arm32_macho import (
    find_cave as find_macho_arm32_cave,
)
from r2morph.mutations.code_virtualization_arm32_macho import (
    install as install_macho_arm32_candidate,
)
from r2morph.mutations.code_virtualization_arm32_macho import (
    restore as restore_macho_arm32_installation,
)
from r2morph.mutations.code_virtualization_dispatch_lifting import (
    RegionOptions,
    block_ops,
    complete_direct_branch_ops,
    gather_cfg_ops,
    gather_dispatch_ops,
    reachable_blocks,
    virtualize_dispatch_function,
)
from r2morph.mutations.code_virtualization_engine import (
    VirtualizedFpArithMemOp,
    VirtualizedFpArithOp,
    VirtualizedFpConvertOp,
    VirtualizedFpMemOp,
    VirtualizedFpPackedImmediateOp,
    VirtualizedFpPackedMemOp,
    VirtualizedFpPackedOp,
    VirtualizedFpScalarVexOp,
    VirtualizedMemOp,
    VirtualizedOp,
    build_vm_blob,
    build_vm_scheme,
    decode_instruction,
    inject_junk_ops,
)
from r2morph.mutations.code_virtualization_engine_models import VirtualizedAddress
from r2morph.mutations.code_virtualization_inject import (
    ELFInjectionTransaction,
    inject_blob,
    is_macho_x64_fixed_image_preview_target,
    is_pe_fixed_base_preview_target,
    macho_x64_fixed_image_runtime_bias,
    predict_blob_vaddr,
)
from r2morph.mutations.code_virtualization_region import (
    _is_syscall_instruction,
    _trim_after_unreferenced_terminal_syscall,
    _trim_trailing_padding,
    build_region_scheme,
    extract_region,
    region_supports_unwind_contract,
)
from r2morph.mutations.code_virtualization_region_codegen import (
    build_region_blob,
    call_unwind_ranges,
    call_unwind_ranges_with_sites,
    region_entry_vaddrs,
)
from r2morph.mutations.code_virtualization_region_fp_decoders import (
    FpIndexedItem,
    FpIndexedNoBaseItem,
    _decode_fp_arith,
    _decode_fp_arith_idx,
    _decode_fp_arith_mem,
    _decode_fp_arith_riprel,
    _decode_fp_convert,
    _decode_fp_indexed,
    _decode_fp_mem,
    _decode_fp_packed_arith,
    _decode_fp_packed_immediate,
    _decode_fp_packed_indexed,
    _decode_fp_packed_mem,
    _decode_fp_packed_riprel,
    _decode_fp_riprel,
    _decode_fp_vex_packed_arith,
    _decode_fp_vex_scalar_arith,
)
from r2morph.mutations.code_virtualization_region_fp_extra_decoders import _decode_fp_vex_extra
from r2morph.mutations.code_virtualization_region_fp_packed_extra import _decode_fp_packed_arith_extra
from r2morph.mutations.code_virtualization_region_handlers import frame_size_for_seed
from r2morph.mutations.code_virtualization_region_memory_decoders import (
    _decode_lea,
    _decode_lea_indexed,
    _decode_memory_mov,
    _decode_memory_mov_indexed,
    _decode_movx,
    _decode_op_mem,
    _decode_op_mem_indexed,
    _decode_riprel_mov,
)
from r2morph.mutations.code_virtualization_region_nesting import build_nested_region_blob
from r2morph.mutations.code_virtualization_x86_32 import build_x86_32_blob
from r2morph.mutations.code_virtualization_x86_32 import (
    find_fixed_image_cave as find_x86_32_fixed_image_cave,
)
from r2morph.mutations.code_virtualization_x86_32 import (
    fixed_image_runtime_bias as x86_32_fixed_image_runtime_bias,
)
from r2morph.mutations.code_virtualization_x86_32 import install_blob as install_x86_32_blob
from r2morph.mutations.code_virtualization_x86_32 import restore_installation as restore_x86_32_installation
from r2morph.mutations.instruction_substitution_helpers import flags_live_after
from r2morph.platform.elf_handler import ELFHandler
from r2morph.platform.elf_structs import (
    PT_DYNAMIC,
    PT_GNU_EH_FRAME,
    PT_INTERP,
    PT_LOAD,
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHF_WRITE,
    SHT_DYNAMIC,
    SHT_DYNSYM,
    SHT_PROGBITS,
    SHT_REL,
    SHT_RELA,
    SHT_STRTAB,
    SHT_SYMTAB,
)
from r2morph.platform.elf_unwind import VmEhFrameSpec, build_vm_eh_frame, build_vm_eh_frame_with_lsda
from r2morph.platform.pe_handler import PEHandler
from r2morph.platform.pe_handler_parsing import read_pe_header

logger = logging.getLogger(__name__)

_FP_INDEXED_TUPLE_SIZE = 7
_FP_INDEXED_NO_BASE_TUPLE_SIZE = 6
_FP_PACKED_INDEXED_TUPLE_SIZE = 6
_FP_PACKED_INDEXED_NO_BASE_TUPLE_SIZE = 5
PackedIndexedItem = tuple[str, int, int, int, int, int]
PackedIndexedNoBaseItem = tuple[str, int, int, int, int]
_FP_SINGLE_WIDTH_BITS = 32
_BYTE_WIDTH_BITS = 8
_WORD_WIDTH_BITS = 16
_DWORD_WIDTH_BITS = 32
_MIN_NESTING_DEPTH = 2
_REPEAT_PREFIXES = ("rep ", "repe ", "repne ", "repz ", "repnz ")
_INSTRUCTION_ENCODING_PREFIXES = (
    "rex ",
    "rex.w ",
    "rex.r ",
    "rex.x ",
    "rex.b ",
    "data16 ",
    "addr32 ",
)
_CONTROL_TRANSFER_PREFIXES = (
    *_REPEAT_PREFIXES,
    *_INSTRUCTION_ENCODING_PREFIXES,
    "notrack ",
    "bnd ",
)
_DIAGNOSTIC_PREFIXES = (*_REPEAT_PREFIXES, *_INSTRUCTION_ENCODING_PREFIXES)
_SYNC_PREFIXES = ("xacquire ", "xrelease ")


def _strip_opcode_prefixes(opcode: str, prefixes: tuple[str, ...]) -> str:
    stripped = opcode
    while True:
        next_opcode = stripped
        for prefix in prefixes:
            next_opcode = next_opcode.removeprefix(prefix)
        if next_opcode == stripped:
            return stripped
        stripped = next_opcode


def _strip_control_transfer_prefixes(opcode: str) -> str:
    return _strip_opcode_prefixes(opcode, _CONTROL_TRANSFER_PREFIXES)


@dataclass(frozen=True, slots=True)
class _UnwindPayload:
    """Unwind data paired with an injected VM blob."""

    frame_size: int | None
    call_ranges: tuple[tuple[int, int, int], ...]
    lsda_template: (
        tuple[
            int,
            int,
            int | None,
            int,
            bytes,
            int,
            int | None,
        ]
        | None
    ) = None
    lsda_call_sites: tuple[tuple[int, int, int, int], ...] = ()
    personality: int | None = None


def _remap_lsda_call_sites(
    frame: Any,
    site_ranges: tuple[tuple[int, int, int, int, int], ...],
    landing_pad_targets: dict[int, int] | None = None,
) -> (
    tuple[
        tuple[int, int, int | None, int, bytes, int, int | None],
        tuple[tuple[int, int, int, int], ...],
        int,
    ]
    | None
):
    """Map protected native call-sites to VM handler ranges and native pads."""
    template = getattr(frame, "lsda_template", None)
    personality = getattr(frame, "personality", None)
    if template is None or not isinstance(personality, int):
        return None
    mapped: set[tuple[int, int, int, int]] = set()
    call_sites = tuple(getattr(frame, "lsda_call_sites", ()))
    native_sites = (
        tuple((site.start_address, site.end_address, site.landing_pad, site.action_index) for site in call_sites)
        if call_sites
        else _legacy_lsda_call_sites(frame)
    )
    for native_start, native_end, landing_pad, action_index in native_sites:
        if (
            not isinstance(native_start, int)
            or not isinstance(native_end, int)
            or native_end <= native_start
            or not isinstance(landing_pad, int)
            or not isinstance(action_index, int)
            or action_index < 0
        ):
            return None
        for vm_start, vm_end, _cfa, source_start, source_end in site_ranges:
            if source_start < native_end and native_start < source_end:
                target = landing_pad
                if landing_pad_targets is not None:
                    # Isolated landing-pad regions may be emitted one at a time.
                    # Keep sibling LSDA targets at their native addresses until
                    # their own trampoline is installed; those addresses remain
                    # valid exception entries throughout the sequence.
                    target = landing_pad_targets.get(landing_pad, landing_pad)
                mapped.add((vm_start, vm_end, target, action_index))
    if not mapped:
        return None
    return (
        (
            template.landing_pad_encoding,
            template.type_encoding,
            template.type_table_offset,
            template.action_table_offset,
            template.action_and_type_bytes,
            _LSDA_REMAP_CALL_SITE_ENCODING,
            template.type_table_delta,
        ),
        tuple(sorted(mapped)),
        personality,
    )


def _legacy_lsda_call_sites(frame: Any) -> tuple[tuple[int, int, int, int], ...]:
    """Adapt synthetic frames created before the full LSDA row model existed."""
    sites: list[tuple[int, int, int, int]] = []
    for landing_pad in getattr(frame, "landing_pads", ()):
        if not isinstance(landing_pad.address, int):
            return ()
        metadata = landing_pad.metadata
        for site in (metadata, *metadata.get("call_sites", [])):
            if not isinstance(site, dict):
                return ()
            native_start = site.get("call_site_start")
            native_end = site.get("call_site_end")
            action_index = site.get("action_index")
            if (
                not isinstance(native_start, int)
                or not isinstance(native_end, int)
                or not isinstance(action_index, int)
            ):
                return ()
            sites.append((native_start, native_end, landing_pad.address, action_index))
    return tuple(sites)


_LANDING_PAD_TERMINATORS = frozenset(
    {"ret", "jmp", "ujmp", "rjmp", "ijmp", "mjmp", "irjmp", "swi", "trap", "invalid", "udf"}
)
_LANDING_PAD_CALLS = frozenset({"call", "rcall", "ucall", "icall"})


def _landing_pad_native_ranges(
    instructions: list[dict[str, Any]], frame: Any | None
) -> tuple[tuple[int, int], ...] | None:
    """Return the instruction ranges that must remain native for LSDA handlers."""
    landing_pads = tuple(getattr(frame, "landing_pads", ())) if frame is not None else ()
    if not landing_pads:
        return ()
    by_address = {int(instruction["addr"]): instruction for instruction in instructions}
    native_addresses: set[int] = set()
    for landing_pad in landing_pads:
        start = getattr(landing_pad, "address", None)
        if not isinstance(start, int):
            return None
        if start not in by_address:
            continue
        pending = [start]
        while pending:
            address = pending.pop()
            if address in native_addresses:
                continue
            instruction = by_address.get(address)
            if instruction is None:
                return None
            native_addresses.add(address)
            kind = str(instruction.get("type", "")).lower()
            if kind not in _LANDING_PAD_CALLS:
                for key in ("jump", "fail"):
                    target = instruction.get(key)
                    if isinstance(target, int) and target in by_address:
                        pending.append(target)
            if kind in _LANDING_PAD_TERMINATORS:
                continue
            next_address = address + int(instruction.get("size", 0))
            if next_address in by_address:
                pending.append(next_address)
    return tuple(
        sorted(
            (
                address,
                address + int(by_address[address].get("size", 0)),
            )
            for address in native_addresses
            if int(by_address[address].get("size", 0)) > 0
        )
    )


def _landing_pad_ops(
    instructions: list[dict[str, Any]], landing_pad_address: int, other_pad_addresses: frozenset[int]
) -> list[dict[str, Any]] | None:
    """Collect one landing-pad path without crossing into a sibling pad."""
    by_address = {int(instruction["addr"]): instruction for instruction in instructions}
    if landing_pad_address not in by_address:
        return None
    selected: set[int] = set()
    pending = [landing_pad_address]
    while pending:
        address = pending.pop()
        if address in selected or address not in by_address:
            continue
        if address != landing_pad_address and address in other_pad_addresses:
            continue
        instruction = by_address[address]
        selected.add(address)
        kind = str(instruction.get("type", "")).lower()
        if kind == "cjmp":
            for key in ("jump", "fail"):
                target = instruction.get(key)
                if isinstance(target, int):
                    pending.append(target)
        elif kind not in _LANDING_PAD_TERMINATORS:
            next_address = address + int(instruction.get("size", 0))
            if next_address in by_address:
                pending.append(next_address)
    return [by_address[address] for address in sorted(selected)]


def _extend_landing_pad_ops(
    binary: Any,
    instructions: list[dict[str, Any]],
    frame: Any | None,
    function_range: tuple[int, int] | None,
) -> list[dict[str, Any]] | None:
    """Add exception-only blocks omitted by radare2's function disassembly."""
    landing_pads = tuple(getattr(frame, "landing_pads", ())) if frame is not None else ()
    if not landing_pads:
        return instructions
    if function_range is None:
        return None
    by_address = {int(instruction["addr"]): instruction for instruction in instructions}
    for landing_pad in landing_pads:
        address = getattr(landing_pad, "address", None)
        if not isinstance(address, int) or not function_range[0] <= address < function_range[1]:
            return None
        try:
            disassembled = binary.r2.cmdj(f"pdj {_LANDING_PAD_DISASSEMBLY_LIMIT} @ {address}")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if not isinstance(disassembled, list):
            return None
        for instruction in disassembled:
            if not isinstance(instruction, dict):
                continue
            instruction_address = instruction.get("addr")
            instruction_size = instruction.get("size")
            if (
                isinstance(instruction_address, int)
                and isinstance(instruction_size, int)
                and instruction_size > 0
                and function_range[0] <= instruction_address < function_range[1]
            ):
                by_address[instruction_address] = instruction
    return [by_address[address] for address in sorted(by_address)]


def _region_has_protected_call_site(region: Any, frame: Any) -> bool:
    call_sites = tuple(getattr(frame, "lsda_call_sites", ()))
    native_ranges = (
        tuple((site.start_address, site.end_address) for site in call_sites)
        if call_sites
        else tuple((start, end) for start, end, _pad, _action in _legacy_lsda_call_sites(frame))
    )
    return any(
        native_start < call_end and native_end > call_start
        for native_start, native_end in native_ranges
        for call_start, call_end, _item_index in region.call_site_items
    )


def _build_unwind_payload(
    blob: bytes,
    scheme: Any,
    region: Any,
    frame: Any,
    landing_pad_targets: dict[int, int] | None = None,
) -> _UnwindPayload | None:
    frame_size = frame_size_for_seed(scheme.junk_seed)
    if getattr(frame, "lsda_template", None) is None:
        call_ranges = call_unwind_ranges(blob, scheme, region)
        return None if call_ranges is None else _UnwindPayload(frame_size, call_ranges)
    ranges_with_sites = call_unwind_ranges_with_sites(blob, scheme, region)
    if ranges_with_sites is None:
        return None
    call_ranges = tuple(item[:3] for item in ranges_with_sites)
    lsda_info = _remap_lsda_call_sites(frame, ranges_with_sites, landing_pad_targets)
    if lsda_info is None:
        if _region_has_protected_call_site(region, frame):
            return None
        return _UnwindPayload(frame_size, call_ranges)
    template, call_sites, personality = lsda_info
    return _UnwindPayload(frame_size, call_ranges, template, call_sites, personality)


# Minimum instructions in a run worth virtualizing.
_MIN_RUN_LENGTH = 2
_PE_MIN_TARGET_FUNCTION_SIZE = 10
# A relative trampoline jump needs 5 bytes in the run's byte span.
_TRAMPOLINE_SIZE = 5
_X86_32_BITS = 32
_X86_32_MOV_IMM_SIZE = 5
_X86_32_MOV_EAX_IMM_OPCODE = 0xB8
_X86_32_RET_SIZE = 1
_X86_32_MIN_FUNCTION_SIZE = _X86_32_MOV_IMM_SIZE + _X86_32_RET_SIZE
_X86_32_MIN_DISASM_INSTRUCTIONS = 2
_PE_ARMNT_MACHINE = 0x01C4
_PE32_MAGIC = 0x010B
_PE_RELOCS_STRIPPED = 0x0001
_PE_DLL_DYNAMIC_BASE = 0x0040
_PE_DIRECTORY_RELOCATIONS = 5
_PE32_OPTIONAL_HEADER_MIN_SIZE = 96
_ARM32_THUMB_BITS = 16
_ARM64_BITS = 64
_ARM32_MOVS_R0_MASK = 0xFF00
_ARM32_MOVS_R0_OPCODE = 0x2000
_ARM32_INSTRUCTION_SIZE = 2
_ARM32_ENTRY_SIZE = 4
_ARM32_FUNCTION_SIZE = 6
_ARM32_FUNCTION_INSTRUCTION_COUNT = 3
_ARM32_MAX_CAVE_SIZE = 1 << 20
_ARM32_NOP = bytes.fromhex("00bf")
_ARM32_BX_LR = bytes.fromhex("7047")
_ARM32_VM_PATCH_SIZE = 36
_ELF32_ET_EXEC = 2
_ELF32_EM_ARM = 40
_ELF32_PT_ARM_EXIDX = 0x70000001
_ELF32_SHT_RELR = 19
_ELF32_BITS = 32
_ELF32_PAGE_SIZE = 0x1000
_ELF32_PF_X = 1
_ELF32_PF_W = 2
_ELF32_MAX_ADDRESS = 1 << 32
_ELF64_ET_EXEC = 2
_ELF64_EM_AARCH64 = 183
_ELF64_PAGE_SIZE = 0x1000
_ELF64_MAX_ADDRESS = 1 << 64
_ELF64_PF_X = 1
_ELF64_PF_W = 2
_ELF64_SHT_RELR = 19
_ELF64_SYMBOL_SIZE = 24
_ELF64_MAX_SYMBOLS = 100000
_A64_NOP_BYTES = bytes.fromhex("1f2003d5")
_A64_RET_BYTES = bytes.fromhex("c0035fd6")
_A64_RET_WORD = 0xD65F03C0
_AARCH64_INSTRUCTION_SIZE = 4
_AARCH64_MIN_LEAF_INSTRUCTIONS = 3
_AARCH64_MAX_LEAF_INSTRUCTIONS = 65
_ELF64_TEXT_MIN_SIZE = 12
_ELF64_MAX_CAVE_SIZE = 0x10000
_A32_NOP = bytes.fromhex("0000a0e1")
_A32_BX_LR = bytes.fromhex("1eff2fe1")
_A32_MOV_R0_IMM8_MASK = 0xFFFFFF00
_A32_MOV_R0_IMM8_OPCODE = 0xE3A00000
_A32_INSTRUCTION_SIZE = 4
_A32_FUNCTION_INSTRUCTION_COUNT = 2
_A32_BASIC_BLOCK_COUNT = 1
_A32_IMMEDIATE_MAX = 0xFF
_A32_VM_MAX_CAVE_SIZE = 1 << 20
_A32_FUNCTION_SIZE = 8
_FUNCTION_RNG_MIX = 0x9E3779B97F4A7C15
_EH_FRAME_ALIGNMENT = 4
# Signed absolute offsets keep native landing pads below the injected blob valid.
_LSDA_REMAP_CALL_SITE_ENCODING = 0x0B
_LANDING_PAD_DISASSEMBLY_LIMIT = 256
# Upper bound on instructions read when gathering a dispatch-shaped function
# linearly (its analysis stops at the computed jump, so there is no function size).
_MAX_DISPATCH_INSNS = 256
_MAX_UNSUPPORTED_RECORDS = 256
_MAX_DIAGNOSTIC_OPCODE_CHARS = 96
_COMPUTED_JUMP_TYPES = frozenset({"ujmp", "rjmp", "ijmp", "mjmp", "irjmp"})


def _is_stack_guard_tls_access(opcode: str) -> bool:
    """Keep stack-canary landing pads native until their ABI bridge is proven."""
    lowered = opcode.lower()
    for segment, offset in (("fs:", "0x28"), ("gs:", "0x14")):
        if segment not in lowered:
            continue
        operand = lowered.split(segment, 1)[1].lstrip(" [")
        if operand.split("]", 1)[0].split(",", 1)[0].strip() in {offset, f"+{offset}"}:
            return True
    return False


_MEM_ARITH_MNEMONICS = ("add", "sub", "xor", "and", "or")
_MOVX_MEMORY_SUFFIXES = {
    ("z", _BYTE_WIDTH_BITS): "b",
    ("z", _WORD_WIDTH_BITS): "w",
    ("s", _BYTE_WIDTH_BITS): "b",
    ("s", _WORD_WIDTH_BITS): "w",
    ("s", _DWORD_WIDTH_BITS): "d",
}

VirtualizedRunItem = (
    VirtualizedOp
    | VirtualizedMemOp
    | VirtualizedFpMemOp
    | VirtualizedFpArithOp
    | VirtualizedFpScalarVexOp
    | VirtualizedFpConvertOp
    | VirtualizedFpArithMemOp
    | VirtualizedFpPackedOp
    | VirtualizedFpPackedImmediateOp
    | VirtualizedFpPackedMemOp
)


def _movx_memory_kind(extension: str, source_size: int, indexed: bool) -> str | None:
    suffix = _MOVX_MEMORY_SUFFIXES.get((extension, source_size))
    if suffix is None:
        return None
    return f"mov{extension}x{suffix}{'idx' if indexed else ''}"


def _decode_fp_memory_item(text: str, insn_addr: int, insn_size: int) -> VirtualizedFpMemOp | None:
    decoded = _decode_fp_mem(text)
    if decoded is not None:
        kind, xmm_index, base_slot, disp, width = decoded
        return VirtualizedFpMemOp(kind, xmm_index, VirtualizedAddress(base_slot, disp), width)
    rip_relative = _decode_fp_riprel(text, insn_addr, insn_size)
    if rip_relative is not None:
        kind, xmm_index, target, width = rip_relative
        return VirtualizedFpMemOp(kind, xmm_index, VirtualizedAddress(-1, target), width)
    indexed = _decode_fp_indexed(text)
    if indexed is not None and len(indexed) == _FP_INDEXED_TUPLE_SIZE:
        kind, xmm_index, base_slot, index_slot, shift, disp, width = cast(FpIndexedItem, indexed)
        return VirtualizedFpMemOp(
            kind,
            xmm_index,
            VirtualizedAddress(base_slot, disp, index_slot, shift),
            width,
        )
    if indexed is not None and len(indexed) == _FP_INDEXED_NO_BASE_TUPLE_SIZE:
        kind, xmm_index, index_slot, shift, disp, width = cast(FpIndexedNoBaseItem, indexed)
        return VirtualizedFpMemOp(
            kind,
            xmm_index,
            VirtualizedAddress(-1, disp, index_slot, shift),
            width,
        )
    return None


def _decode_fp_arithmetic_item(text: str, insn_addr: int, insn_size: int) -> VirtualizedRunItem | None:
    decoded = _decode_fp_arith(text)
    if decoded is not None:
        _kind, operation, destination, source, width = decoded
        return VirtualizedFpArithOp(operation, destination, source, width)
    converted = _decode_fp_convert(text)
    if converted is not None:
        direction, fp_width, gp_width, first, second = converted
        xmm_index, gp_slot = (first, second) if direction == "cvti2f" else (second, first)
        return VirtualizedFpConvertOp(direction, fp_width, gp_width, xmm_index, gp_slot)
    memory = _decode_fp_arith_mem(text)
    if memory is not None:
        _kind, operation, xmm_index, base_slot, disp, width = memory
        return VirtualizedFpArithMemOp(operation, xmm_index, VirtualizedAddress(base_slot, disp, -1), width)
    rip_relative = _decode_fp_arith_riprel(text, insn_addr, insn_size)
    if rip_relative is not None:
        _kind, operation, xmm_index, target, width = rip_relative
        return VirtualizedFpArithMemOp(operation, xmm_index, VirtualizedAddress(-1, target, -1), width)
    indexed = _decode_fp_arith_idx(text)
    if indexed is not None:
        _kind, operation, xmm_index, base_slot, index_slot, shift, disp, width = indexed
        return VirtualizedFpArithMemOp(
            operation,
            xmm_index,
            VirtualizedAddress(base_slot, disp, index_slot, shift),
            width,
        )
    return None


def _decode_fp_scalar_vex_item(text: str) -> VirtualizedFpScalarVexOp | None:
    decoded = _decode_fp_vex_scalar_arith(text)
    if decoded is None:
        return None
    _kind, operation, destination, first_source, second_source, width = decoded
    suffix = "ss" if width == _FP_SINGLE_WIDTH_BITS else "sd"
    return VirtualizedFpScalarVexOp(f"v{operation}{suffix}", destination, first_source, second_source)


def _decode_fp_vex_extra_item(text: str) -> VirtualizedFpPackedOp | None:
    extra = _decode_fp_vex_extra(text)
    if extra is None or extra[0] != "fppackedvex":
        return None
    _kind, mnemonic, destination, first_source, second_source = extra
    return VirtualizedFpPackedOp(
        f"v{mnemonic}",
        destination,
        second_source,
        vex=True,
        src1_index=first_source,
    )


def _decode_fp_packed_item(text: str, insn_addr: int, insn_size: int) -> VirtualizedRunItem | None:
    extra = _decode_fp_vex_extra_item(text)
    if extra is not None:
        return extra
    vex = _decode_fp_vex_packed_arith(text)
    if vex is not None:
        _kind, mnemonic, destination, first_source, second_source = vex
        return VirtualizedFpPackedOp(
            f"v{mnemonic}",
            destination,
            second_source,
            vex=True,
            src1_index=first_source,
        )
    immediate = _decode_fp_packed_immediate(text)
    if immediate is not None and immediate[1] != "pshufd":
        _kind, mnemonic, destination, immediate_value = immediate
        return VirtualizedFpPackedImmediateOp(mnemonic, destination, immediate_value)
    return _decode_fp_packed_non_immediate_item(text, insn_addr, insn_size)


def _decode_fp_packed_non_immediate_item(text: str, insn_addr: int, insn_size: int) -> VirtualizedRunItem | None:
    decoded = _decode_fp_packed_arith(text) or _decode_fp_packed_arith_extra(text)
    if decoded is not None:
        _kind, mnemonic, destination, source = decoded
        return VirtualizedFpPackedOp(mnemonic, destination, source)
    memory = _decode_fp_packed_mem(text)
    if memory is not None:
        kind, xmm_index, base_slot, disp = memory
        return VirtualizedFpPackedMemOp(kind, xmm_index, VirtualizedAddress(base_slot, disp))
    rip_relative = _decode_fp_packed_riprel(text, insn_addr, insn_size)
    if rip_relative is not None:
        kind, xmm_index, target = rip_relative
        return VirtualizedFpPackedMemOp(kind, xmm_index, VirtualizedAddress(-1, target))
    return _decode_fp_packed_indexed_item(text)


def _decode_fp_packed_indexed_item(text: str) -> VirtualizedFpPackedMemOp | None:
    indexed = _decode_fp_packed_indexed(text)
    if indexed is None:
        return None
    if len(indexed) == _FP_PACKED_INDEXED_TUPLE_SIZE:
        kind, xmm_index, base_slot, index_slot, shift, disp = cast(PackedIndexedItem, indexed)
        return VirtualizedFpPackedMemOp(kind, xmm_index, VirtualizedAddress(base_slot, disp, index_slot, shift))
    if len(indexed) == _FP_PACKED_INDEXED_NO_BASE_TUPLE_SIZE:
        kind, xmm_index, index_slot, shift, disp = cast(PackedIndexedNoBaseItem, indexed)
        return VirtualizedFpPackedMemOp(kind, xmm_index, VirtualizedAddress(-1, disp, index_slot, shift))
    return None


def _decode_indexed_gp_memory_item(text: str) -> VirtualizedMemOp | None:
    indexed = _decode_memory_mov_indexed(text)
    if indexed is None:
        return None
    kind = indexed[0]
    if kind.endswith("nb"):
        _, register_slot, index_slot, shift, disp, width = indexed
        return VirtualizedMemOp(kind, register_slot, VirtualizedAddress(-1, disp, index_slot, shift), width)
    _, register_slot, base_slot, index_slot, shift, disp, width = indexed
    return VirtualizedMemOp(kind, register_slot, VirtualizedAddress(base_slot, disp, index_slot, shift), width)


def _decode_gp_movx_item(text: str) -> VirtualizedMemOp | None:
    extended = _decode_movx(text)
    if extended is None:
        return None
    if extended[0] == "movx":
        _, extension, source_size, width, register_slot, base_slot, disp = extended
        kind = _movx_memory_kind(extension, source_size, indexed=False)
        if kind is None:
            return None
        return VirtualizedMemOp(kind, register_slot, VirtualizedAddress(base_slot, disp), width)
    if extended[0] == "movxidx":
        _, extension, source_size, width, register_slot, base_slot, index_slot, shift, disp = extended
        kind = _movx_memory_kind(extension, source_size, indexed=True)
        if kind is None:
            return None
        return VirtualizedMemOp(
            kind,
            register_slot,
            VirtualizedAddress(base_slot, disp, index_slot, shift),
            width,
        )
    return None


def _decode_gp_memory_item(text: str, insn_addr: int, insn_size: int) -> VirtualizedMemOp | None:
    indexed = _decode_indexed_gp_memory_item(text)
    if indexed is not None and (indexed.width in (32, 64) or indexed.kind.startswith(("load", "store"))):
        return indexed
    decoded = _decode_memory_mov(text)
    if decoded is not None and (decoded[-1] in (32, 64) or decoded[0] in ("load", "store")):
        kind, register_slot, base_slot, disp, width = decoded
        return VirtualizedMemOp(kind, register_slot, VirtualizedAddress(base_slot, disp), width)
    movx = _decode_gp_movx_item(text)
    if movx is not None:
        return movx
    rip_relative = _decode_riprel_mov(text, insn_addr, insn_size)
    if rip_relative is not None:
        kind, register_slot, target, width = rip_relative
        return VirtualizedMemOp(
            "loadrip" if kind == "riprel_load" else "storerip",
            register_slot,
            VirtualizedAddress(-1, target),
            width,
        )
    return None


def _decode_memory_arithmetic_item(text: str, mnemonic: str, insn_addr: int, insn_size: int) -> VirtualizedMemOp | None:
    if mnemonic not in _MEM_ARITH_MNEMONICS:
        return None
    decoded = _decode_op_mem(text, mnemonic, insn_addr, insn_size)
    if decoded is not None and decoded[0] == "opmem" and decoded[-1] in (32, 64):
        _, _mnemonic, register_slot, base_slot, disp, width = decoded
        return VirtualizedMemOp(f"mem{mnemonic}", register_slot, VirtualizedAddress(base_slot, disp), width)
    if decoded is not None and decoded[0] == "opriprel" and decoded[-1] in (32, 64):
        _, _mnemonic, register_slot, target, width = decoded
        return VirtualizedMemOp(f"mem{mnemonic}rip", register_slot, VirtualizedAddress(-1, target), width)
    indexed = _decode_op_mem_indexed(text, mnemonic)
    if indexed is not None and indexed[0] == "opmemidx" and indexed[-1] in (32, 64):
        _, _mnemonic, register_slot, base_slot, index_slot, shift, disp, width = indexed
        return VirtualizedMemOp(
            f"mem{mnemonic}idx",
            register_slot,
            VirtualizedAddress(base_slot, disp, index_slot, shift),
            width,
        )
    return None


def _decode_lea_item(text: str, mnemonic: str, insn_addr: int, insn_size: int) -> VirtualizedMemOp | None:
    if mnemonic != "lea":
        return None
    decoded = _decode_lea(text, insn_addr, insn_size)
    if decoded is not None and decoded[0] == "lea":
        _, register_slot, base_slot, disp, width = decoded
        return VirtualizedMemOp("lea", register_slot, VirtualizedAddress(base_slot, disp), width)
    if decoded is not None and decoded[0] == "learip":
        _, register_slot, target, width = decoded
        return VirtualizedMemOp("learip", register_slot, VirtualizedAddress(-1, target), width)
    indexed = _decode_lea_indexed(text)
    if indexed is not None and indexed[0] == "leaidx":
        _, register_slot, base_slot, index_slot, shift, disp, width = indexed
        return VirtualizedMemOp(
            "leaidx",
            register_slot,
            VirtualizedAddress(base_slot, disp, index_slot, shift),
            width,
        )
    return None


def _decode_run_item(text: str, insn_addr: int = 0, insn_size: int = 0) -> VirtualizedRunItem | None:
    """Decode one instruction into a VM item: a register/immediate op, a memory
    load/store ``mov``, a scalar ``movsd``/``movss`` xmm<->[base+disp], an ``<op>
    reg, [base+disp]``, a ``mov reg, [rip+disp]``, or ``None`` if the VM cannot
    reproduce it (ends the run)."""
    op = decode_instruction(text)
    if op is not None:
        return op
    mnemonic = text.split(None, 1)[0].lower() if text.strip() else ""
    decoded_items = (
        _decode_fp_memory_item(text, insn_addr, insn_size),
        _decode_fp_scalar_vex_item(text),
        _decode_fp_arithmetic_item(text, insn_addr, insn_size),
        _decode_fp_packed_item(text, insn_addr, insn_size),
        _decode_gp_memory_item(text, insn_addr, insn_size),
        _decode_memory_arithmetic_item(text, mnemonic, insn_addr, insn_size),
        _decode_lea_item(text, mnemonic, insn_addr, insn_size),
    )
    return next((item for item in decoded_items if item is not None), None)


class _Run:
    """A virtualizable straight-line run inside one basic block."""

    __slots__ = ("continuation", "ops", "start")

    def __init__(
        self,
        start: int,
        continuation: int,
        ops: list[VirtualizedRunItem],
    ) -> None:
        self.start = start
        self.continuation = continuation
        self.ops = ops


@dataclass(frozen=True)
class _RunBuild:
    blob_vaddr: int
    blob: bytes
    original_bytes: bytes
    span: int


@dataclass(frozen=True, slots=True)
class _Ia32Run:
    """Complete single-block IA-32 function body proven safe for replacement."""

    start: int
    continuation: int
    immediates: tuple[int, ...]
    original_bytes: bytes


@dataclass(frozen=True, slots=True)
class _ElfArm32Image:
    text_address: int
    text_size: int
    text_offset: int
    text_bytes: bytes


@dataclass(frozen=True, slots=True)
class _ElfArm32Candidate:
    entry: int
    continuation: int
    immediate: int
    original: bytes


@dataclass(frozen=True, slots=True)
class _ElfArm32Installation:
    entry: int
    cave: int
    original_entry: bytes
    original_cave: bytes
    trampoline: bytes
    blob: bytes


@dataclass(frozen=True, slots=True)
class _ElfAArch64Image:
    text_address: int
    text_size: int
    text_offset: int
    text_bytes: bytes
    entry_address: int
    symbol_ranges: tuple[tuple[int, int], ...]


@dataclass(frozen=True, slots=True)
class _ElfAArch64Installation:
    entry: int
    cave: int
    continuation: int
    original_entry: bytes
    original_cave: bytes
    trampoline: bytes
    blob: bytes


@dataclass(frozen=True, slots=True)
class _ElfAArch64Ownership:
    references: set[int]
    function_ranges: tuple[tuple[int, int], ...]


class CodeVirtualizationPass(MutationPass):
    """
    Mutation pass that virtualizes register runs into custom VM bytecode.

    Config options:
        - probability: Probability of virtualizing each function (default: 0.3)
        - max_functions: Maximum functions to virtualize (default: 5)
        - vm_nesting_depth: VM layers per function; 2 wraps the region in a
          second, independently-keyed inner VM (default: 2, nested when a
          peelable register-op run exists, single-layer otherwise)
        - reject_partial_virtualization: Reject a function when only a
          straight-line region can be proven (default: True)
        - max_function_size: Maximum native function size sent to static
          virtualization preflight (default: 65536 bytes)
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="CodeVirtualization", config=config)
        self.probability = self.config.get("probability", 0.3)
        self.max_functions = self.config.get("max_functions", 5)
        self.vm_nesting_depth = self.config.get("vm_nesting_depth", 2)
        self.reject_partial_virtualization = self.config.get("reject_partial_virtualization", True)
        self.max_function_size = self.config.get("max_function_size", _DEFAULT_MAX_FUNCTION_SIZE)
        if not isinstance(self.max_function_size, int) or self.max_function_size < 1:
            raise ValueError("max_function_size must be a positive integer")
        self.max_function_analysis_count = self.config.get("max_function_analysis_count", MAX_FUNCTION_ANALYSIS_COUNT)
        if not isinstance(self.max_function_analysis_count, int) or self.max_function_analysis_count < 1:
            raise ValueError("max_function_analysis_count must be a positive integer")
        # Dispatch-shaped functions are inferred automatically; an explicit False
        # remains available for debugging and regression reproduction.
        self.virtualize_dispatch = self.config.get("virtualize_dispatch", True)
        self.set_support(
            formats=("ELF", "PE", "Mach-O"),
            architectures=("x86_64", "x86", "arm", "arm64"),
            target_cells=(
                ("ELF", "x86_64"),
                ("PE", "x86_64"),
                ("Mach-O", "x86_64"),
                ("PE", "x86"),
                ("Mach-O", "x86"),
                ("ELF", "x86"),
                ("PE", "arm"),
                ("PE", "arm64"),
                ("Mach-O", "arm64"),
                ("Mach-O", "arm"),
                ("ELF", "arm"),
                ("ELF", "arm64"),
            ),
            validators=("structural",),
            stability="stable",
            notes=(
                "translates 64-bit register runs to VM bytecode",
                "injects a generated interpreter into an extended segment",
                (
                    "PE/Mach-O x86-64 bounded stable profiles require fixed-base images and a file-backed, "
                    "unreferenced executable code cave; unsupported images are left unchanged"
                ),
                (
                    "PE32/Mach-O i386 previews only virtualize complete one-block functions of MOV EAX, imm32 "
                    "instructions and RET in fixed-base/non-PIE images; unsupported images are left unchanged"
                ),
                (
                    "PE ARMNT Thumb preview only virtualizes complete MOVS r0,#imm8; NOP; BX LR functions in "
                    "fixed-base images with file-backed executable NOP caves; all other forms are rejected"
                ),
                (
                    "PE32+ ARM64 and Mach-O arm64 previews accept only complete entry leaf functions of "
                    "supported W0 immediate operations ending in RET X30; loader metadata, cave, xref, "
                    "and installation rollback checks are fail-closed"
                ),
                (
                    "Mach-O ARM32/A32 preview accepts only static non-PIE MH_EXECUTE functions of "
                    "MOV r0,#imm8; BX LR with a file-backed unreferenced NOP cave"
                ),
                (
                    "ELF ARM32/A32 preview accepts only static ET_EXEC functions of "
                    "MOV r0,#imm8; BX LR with a file-backed unreferenced NOP cave"
                ),
                "leaves functions untouched when correctness cannot be proven",
            ),
        )

    def _find_run(self, binary: Any, block: dict[str, Any]) -> _Run | None:
        """Find the first virtualizable run inside a basic block.

        ``pdbj`` disassembles exactly the basic block, so a run never spans a
        block boundary - its interior can hold no jump target, and the
        trampoline cannot orphan an instruction reached by another edge.
        """
        try:
            insns = binary.r2.cmdj(f"pdbj @ {block['addr']}")
        except Exception:
            return None
        if not insns:
            return None

        disasms = [insn.get("opcode", "") for insn in insns]
        decoded = [_decode_run_item(insn.get("opcode", ""), insn.get("addr", 0), insn.get("size", 0)) for insn in insns]

        index = 0
        count = len(insns)
        while index < count:
            if decoded[index] is None:
                index += 1
                continue
            end = index
            while end < count and decoded[end] is not None:
                end += 1
            # A run must be followed by another instruction in the block to
            # supply the continuation address; the block's terminator (which
            # decode_instruction never accepts) provides it.
            if end < count and (end - index) >= _MIN_RUN_LENGTH and not flags_live_after(disasms, end - 1):
                start = insns[index]["addr"]
                continuation = insns[end]["addr"]
                if continuation - start >= _TRAMPOLINE_SIZE:
                    return _Run(start, continuation, [op for op in decoded[index:end] if op is not None])
            index = end
        return None

    def _rng_for_address(self, address: int) -> random.Random:
        """Derive one stable stream for a function or region address."""
        if self._active_seed is None:
            return random.Random(random.getrandbits(64))
        return random.Random((self._active_seed ^ address ^ _FUNCTION_RNG_MIX) & ((1 << 64) - 1))

    def _build_run(self, binary: Any, run: _Run) -> _RunBuild | None:
        blob_vaddr = predict_blob_vaddr(binary)
        if blob_vaddr is None:
            return None
        info = binary.get_arch_info()
        runtime_bias = 0
        if str(info.get("format", "")).lower().startswith("mach"):
            image_runtime_bias = macho_x64_fixed_image_runtime_bias(binary)
            if image_runtime_bias is None:
                return None
            runtime_bias = image_runtime_bias
        rng = self._rng_for_address(run.start)
        ops = inject_junk_ops(run.ops, rng)
        blob = build_vm_blob(ops, blob_vaddr + runtime_bias, run.continuation + runtime_bias, build_vm_scheme(rng))
        if blob is None:
            return None
        span = run.continuation - run.start
        original_bytes = binary.read_bytes(run.start, span)
        if not original_bytes or len(original_bytes) != span:
            return None
        return _RunBuild(blob_vaddr, blob, bytes(original_bytes), span)

    def _install_run(  # noqa: PLR0911, PLR0912, PLR0915
        self, binary: Any, run: _Run, build: _RunBuild
    ) -> dict[str, Any] | None:
        checkpoint = self._create_mutation_checkpoint("virtualize")
        binary_format = str(binary.get_arch_info().get("format", "")).lower()
        is_pe = binary_format.startswith("pe")
        is_macho = binary_format.startswith("mach")
        transaction = ELFInjectionTransaction(binary) if binary_format.startswith("elf") else None
        is_preview = is_pe or is_macho
        if self._validation_manager is not None and checkpoint is None and transaction is None:
            return None
        cave_before = binary.read_bytes(build.blob_vaddr, len(build.blob)) if is_preview else None
        preview_target = (
            is_pe_fixed_base_preview_target(binary) if is_pe else is_macho_x64_fixed_image_preview_target(binary)
        )
        if is_preview and (cave_before is None or len(cave_before) != len(build.blob) or not preview_target):
            return None
        relative = build.blob_vaddr - (run.start + _TRAMPOLINE_SIZE)
        if not -(1 << 31) <= relative < (1 << 31):
            if transaction is not None:
                transaction.rollback()
            return None
        record = None
        try:
            if transaction is None:
                injected_vaddr = inject_blob(binary, build.blob, expected_vaddr=build.blob_vaddr)
            else:
                injected_vaddr = inject_blob(
                    binary,
                    build.blob,
                    expected_vaddr=build.blob_vaddr,
                    transaction=transaction,
                )
            if injected_vaddr is None:
                if transaction is not None:
                    transaction.rollback()
                return None
            if injected_vaddr != build.blob_vaddr:
                self._rollback_uncommitted(binary, checkpoint, reason="VM blob landed at an unexpected vaddr; aborting")
                if transaction is not None:
                    transaction.rollback()
                return None
            trampoline = b"\xe9" + struct.pack("<i", relative) + b"\x90" * (build.span - _TRAMPOLINE_SIZE)
            if transaction is None:
                trampoline_written = binary.write_bytes(run.start, trampoline)
            else:
                try:
                    transaction.write_virtual(run.start, trampoline)
                    trampoline_written = True
                except OSError:
                    trampoline_written = False
            if not trampoline_written:
                if (
                    is_preview
                    and cave_before is not None
                    and not self._restore_preview_run(binary, run, build, cave_before)
                ):
                    raise RuntimeError("CodeVirtualization rollback verification failed")
                self._rollback_uncommitted(binary, checkpoint, reason="failed to write VM trampoline; aborting")
                if transaction is not None:
                    transaction.rollback()
                return None
            if is_preview and binary.read_bytes(run.start, build.span) != trampoline:
                if cave_before is not None and not self._restore_preview_run(binary, run, build, cave_before):
                    raise RuntimeError("CodeVirtualization rollback verification failed")
                self._rollback_uncommitted(binary, checkpoint, reason="Preview trampoline read-back mismatch; aborting")
                if transaction is not None:
                    transaction.rollback()
                return None
            record = self._record_mutation(
                function_address=run.start,
                start_address=run.start,
                end_address=run.continuation - 1,
                original_bytes=build.original_bytes,
                mutated_bytes=binary.read_bytes(run.start, build.span),
                original_disasm=f"; {len(run.ops)} instructions",
                mutated_disasm=f"; trampoline -> VM ({len(build.blob)} bytes)",
                mutation_kind="code_virtualization",
                metadata={
                    "instructions_count": len(run.ops),
                    "affected_instruction_mnemonics": sorted(
                        {mnemonic for op in run.ops if isinstance(mnemonic := getattr(op, "mnemonic", None), str)}
                    ),
                    "bytecode_size": len(build.blob),
                },
            )
            if transaction is None:
                if self._validate_mutation_or_rollback(binary, record, checkpoint):
                    return None
            elif self._validation_manager is not None:
                outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
                if not outcome.passed:
                    if self._records and self._records[-1] is record:
                        self._records.pop()
                    transaction.rollback()
                    return None
            if transaction is not None:
                if not transaction.verify():
                    if self._records and self._records[-1] is record:
                        self._records.pop()
                    transaction.rollback()
                    return None
                transaction.commit()
            return {
                "instructions": len(run.ops),
                "bytecode": len(build.blob),
                "body_ranges": ((run.start, build.span),),
            }
        except BaseException as error:
            if transaction is not None:
                try:
                    transaction.rollback()
                except MutationRollbackError as rollback_error:
                    raise rollback_error from error
                except Exception as rollback_error:
                    raise MutationRollbackError("CodeVirtualization rollback verification failed") from rollback_error
            elif checkpoint is not None:
                self._rollback_mutation(binary, checkpoint)
            if record is not None and self._records and self._records[-1] is record:
                self._records.pop()
            raise

    @staticmethod
    def _restore_preview_run(binary: Any, run: _Run, build: _RunBuild, cave_before: bytes) -> bool:
        """Restore and verify both fixed-image write sites after a partial installation."""
        try:
            if not binary.write_bytes(run.start, build.original_bytes):
                raise OSError("entry range restore write failed")
            if binary.read_bytes(run.start, len(build.original_bytes)) != build.original_bytes:
                raise OSError("entry range restore read-back mismatch")
            if not binary.write_bytes(build.blob_vaddr, cave_before):
                raise OSError("code cave restore write failed")
            if binary.read_bytes(build.blob_vaddr, len(cave_before)) != cave_before:
                raise OSError("code cave restore read-back mismatch")
        except Exception:
            logger.exception("CodeVirtualization rollback verification failed at RVA 0x%x", run.start)
            return False
        return True

    def _virtualize_run(self, binary: Any, run: _Run) -> dict[str, Any] | None:
        """Inject the VM for ``run`` and install the trampoline."""
        build = self._build_run(binary, run)
        return None if build is None else self._install_run(binary, run, build)

    def _emit_region_with_landing_pad_contract(
        self,
        binary: Any,
        func: dict[str, Any],
        region: Any,
        landing_pad_addresses: tuple[int, ...],
        options: RegionOptions,
    ) -> dict[str, Any] | None:
        """Emit a complete region only when every LSDA entry is represented."""
        if landing_pad_addresses and not set(landing_pad_addresses).issubset(getattr(region, "entry_map", {})):
            return None
        return self._emit_region(binary, func, region, options)

    def _virtualize_function(
        self, binary: Any, func: dict[str, Any], unwind_frame: Any | None = None
    ) -> dict[str, Any] | None:
        """Virtualize a whole single-exit function via the control-flow VM."""
        try:
            disasm = binary.r2.cmdj(f"pdfj @ {func['addr']}")
        except Exception:
            disasm = None
        if not disasm or "ops" not in disasm:
            return None
        function_start = func.get("addr")
        rng = self._rng_for_address(int(func["addr"]))
        function_size = func.get("size")
        function_min = func.get("minaddr", function_start)
        function_max = func.get("maxaddr")
        function_range = (
            (int(function_min), int(function_max))
            if isinstance(function_min, int) and isinstance(function_max, int) and function_max >= function_min
            else (
                (int(function_start), int(function_start) + int(function_size))
                if isinstance(function_start, int) and isinstance(function_size, int) and function_size > 0
                else None
            )
        )
        if unwind_frame is not None:
            frame_start = getattr(unwind_frame, "function_start", None)
            frame_end = getattr(unwind_frame, "function_end", None)
            if isinstance(frame_start, int) and isinstance(frame_end, int) and frame_end > frame_start:
                if function_range is None:
                    function_range = (frame_start, frame_end)
                else:
                    function_range = (
                        min(function_range[0], frame_start),
                        max(function_range[1], frame_end),
                    )
        complete_ops = complete_direct_branch_ops(binary, disasm["ops"], function_range)
        extended_ops = _extend_landing_pad_ops(binary, complete_ops, unwind_frame, function_range)
        if extended_ops is None:
            return None
        complete_ops = extended_ops
        try:
            known_function_ranges = tuple(
                (int(candidate["addr"]), int(candidate["addr"]) + int(candidate["size"]))
                for candidate in binary.get_functions()
                if isinstance(candidate.get("addr"), int)
                and isinstance(candidate.get("size"), int)
                and candidate["size"] > 0
            )
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            known_function_ranges = None
        landing_pad_addresses = tuple(
            landing_pad.address
            for landing_pad in getattr(unwind_frame, "landing_pads", ())
            if isinstance(landing_pad.address, int)
        )
        landing_pad_stack_sources = tuple(
            (landing_pad.address, landing_pad.metadata["call_site_start"])
            for landing_pad in getattr(unwind_frame, "landing_pads", ())
            if isinstance(landing_pad.address, int)
            and isinstance(landing_pad.metadata, dict)
            and isinstance(landing_pad.metadata.get("call_site_start"), int)
        )
        native_ranges = () if landing_pad_addresses else _landing_pad_native_ranges(complete_ops, unwind_frame)
        if native_ranges is None:
            return None
        region = extract_region(
            complete_ops,
            rng,
            function_range=function_range,
            known_function_ranges=known_function_ranges,
            native_ranges=native_ranges,
            entry_addresses=landing_pad_addresses,
            entry_stack_sources=landing_pad_stack_sources,
        )
        if region is not None:
            result = self._emit_region_with_landing_pad_contract(
                binary,
                func,
                region,
                landing_pad_addresses,
                RegionOptions(rng, True, unwind_frame),
            )
            if result is not None:
                return result
        if landing_pad_addresses:
            return self._virtualize_landing_pads(
                binary,
                func,
                complete_ops,
                landing_pad_addresses,
                RegionOptions(rng, False, unwind_frame, False),
            )
        return None

    def _virtualize_landing_pads(
        self,
        binary: Any,
        func: dict[str, Any],
        instructions: list[dict[str, Any]],
        landing_pad_addresses: tuple[int, ...],
        options: RegionOptions,
    ) -> dict[str, Any] | None:
        """Virtualize each exception entry while retaining its native LSDA address."""
        pad_addresses = frozenset(landing_pad_addresses)
        if len(pad_addresses) > 1 and self._session is None:
            return None

        regions: list[Any] = []
        for address in landing_pad_addresses:
            pad_ops = _landing_pad_ops(instructions, address, pad_addresses)
            if not pad_ops or any(_is_stack_guard_tls_access(str(item.get("opcode", ""))) for item in pad_ops):
                return None
            region = extract_region(
                pad_ops,
                options.rng,
                function_range=None,
                known_function_ranges=None,
                native_ranges=(),
                entry_addresses=(address,),
                standalone_entry=True,
            )
            if region is None or address not in region.entry_map:
                return None
            regions.append(region)

        checkpoint = self._create_mutation_checkpoint("virtualize_landing_pads", force=len(pad_addresses) > 1)
        records_start = len(self._records)

        def rollback_batch() -> None:
            del self._records[records_start:]
            if checkpoint is not None:
                self._rollback_uncommitted(
                    binary,
                    checkpoint,
                    reason="failed to virtualize every landing pad; aborting the batch",
                )

        total_instructions = 0
        total_bytecode = 0
        body_ranges: list[tuple[int, int]] = []
        for region in regions:
            result = self._emit_region(binary, func, region, options)
            if result is None:
                rollback_batch()
                return None
            total_instructions += result["instructions"]
            total_bytecode += result["bytecode"]
            body_ranges.extend(result.get("body_ranges", ()))
        return {
            "instructions": total_instructions,
            "bytecode": total_bytecode,
            "body_ranges": tuple(body_ranges),
        }

    def _gather_dispatch_ops(self, binary: Any, func: dict[str, Any]) -> list[dict[str, Any]] | None:
        """Linear instruction list of a dispatch-shaped function.

        A computed-goto loop's function analysis stops at the register-indirect
        jump (r2 cannot follow it), so ``pdfj`` returns a truncated body. Read the
        function linearly from its entry to the first terminator instead.
        """
        return gather_dispatch_ops(binary, func)

    def _reachable_blocks(self, by_addr: dict[int, dict[str, Any]], entry: int) -> set[int]:
        """Block addresses reachable from ``entry`` over r2's resolved edges.

        Follows each block's static ``jump``/``fail`` successors and, for a resolved
        switch block, its ``switch_op`` case targets and default - so every case block
        r2 discovered is gathered without reading or guessing the jump table.
        """
        return reachable_blocks(by_addr, entry)

    def _block_ops(
        self, binary: Any, entry: int, by_addr: dict[int, dict[str, Any]], reachable: set[int]
    ) -> list[dict[str, Any]]:
        """Materialize the instructions of the reachable blocks, address-sorted.

        Prefers ``pdfj`` (one call covering a fully-resolved function) and fills any
        reachable block it did not cover with a per-block ``pdbj``.
        """
        return block_ops(binary, entry, by_addr, reachable)

    def _gather_cfg_ops(self, binary: Any, func: dict[str, Any]) -> list[dict[str, Any]] | None:
        """Gather a function's full CFG closure from r2's block analysis.

        Returns an entry-first, address-sorted op list covering every block reachable
        from the entry over static and resolved-switch edges, or ``None`` when the
        function is not a resolved switch (the caller then falls back to the linear
        dispatch gather). Gating on a resolved ``switch_op`` keeps the whole-function
        ``pdfj`` path responsible for ordinary multi-block functions and never guesses
        an extent for an unresolved computed jump.
        """
        return gather_cfg_ops(binary, func)

    def _virtualize_dispatch_function(
        self, binary: Any, func: dict[str, Any], unwind_frame: Any | None = None
    ) -> dict[str, Any] | None:
        """Virtualize a dispatch-shaped function (opt-in), lowering its computed
        jump to an ijmp that re-enters the VM at the virtualized target."""
        return virtualize_dispatch_function(self, binary, func, unwind_frame)

    def _has_computed_jump(self, binary: Any, func: dict[str, Any]) -> bool:
        """Detect dispatch-shaped functions before the ordinary region path."""
        return self._find_computed_jump(binary, func) is not None

    def _find_computed_jump(self, binary: Any, func: dict[str, Any]) -> dict[str, Any] | None:
        """Return the first computed jump that blocks the default VM path."""
        try:
            blocks = binary.r2.cmdj(f"afbj @ {func['addr']}") or []
        except (ValueError, OSError, BrokenPipeError, RuntimeError):
            return None
        block_ranges = tuple(
            (int(block["addr"]), int(block["size"]))
            for block in blocks
            if isinstance(block, dict)
            and isinstance(block.get("addr"), int)
            and isinstance(block.get("size"), int)
            and block["size"] > 0
        )
        if block_ranges:
            try:
                ops = [
                    op
                    for address, size in block_ranges
                    for op in (binary.r2.cmdj(f"pdj {size} @ {address}") or [])
                    if isinstance(op, dict)
                ]
            except (ValueError, OSError, BrokenPipeError, RuntimeError):
                return None
        else:
            try:
                ops = binary.r2.cmdj(f"pdj {_MAX_DISPATCH_INSNS} @ {func['addr']}") or []
            except (ValueError, OSError, BrokenPipeError, RuntimeError):
                return None
        start = func.get("addr")
        size = func.get("size")
        end = start + size if isinstance(start, int) and isinstance(size, int) and size > 0 else None
        return next(
            (
                op
                for op in ops
                if op.get("type") in _COMPUTED_JUMP_TYPES and (end is None or start <= op.get("addr", -1) < end)
            ),
            None,
        )

    def _find_first_unvirtualizable_instruction(self, binary: Any, func: dict[str, Any]) -> dict[str, Any] | None:
        """Find the first instruction rejected by the whole-function classifier."""
        try:
            disasm = binary.r2.cmdj(f"pdfj @ {func['addr']}")
        except (ValueError, OSError, BrokenPipeError, RuntimeError):
            return None
        if not isinstance(disasm, dict):
            return None
        instructions = _trim_trailing_padding(
            [instruction for instruction in disasm.get("ops", []) if isinstance(instruction, dict)]
        )
        instructions = _trim_after_unreferenced_terminal_syscall(instructions)
        for instruction in instructions:
            kind = instruction.get("type")
            opcode_parts = str(instruction.get("opcode", "")).lower().split(maxsplit=1)
            opcode_mnemonic = opcode_parts[0] if opcode_parts else ""
            if kind == "ret" and (
                not opcode_mnemonic
                or (
                    opcode_mnemonic in {"ret", "retq", "retn", "retl", "retw"}
                    and (
                        len(opcode_parts) == 1
                        or classification._decode_ret_cleanup(str(instruction.get("opcode", ""))) is not None
                    )
                )
            ):
                continue
            if _is_syscall_instruction(instruction):
                continue
            if classification._classify(instruction, allow_computed_jump=self.virtualize_dispatch) is None:
                return instruction
        return None

    @staticmethod
    def _unsupported_instruction_diagnostic(
        instruction: dict[str, Any] | None,
        virtualize_dispatch: bool = False,
    ) -> tuple[str, str]:
        """Map a rejected instruction to a stable capability label and reason."""
        if instruction is None:
            return "ssa_liveness", "CFG, SSA, and liveness coverage were not proven"
        kind = str(instruction.get("type", ""))
        opcode = str(
            instruction.get("opcode") or instruction.get("disasm") or instruction.get("mnemonic") or ""
        ).lower()
        opcode_terms = opcode.replace(",", " ").replace("[", " ").replace("]", " ").split()
        opcode_without_repeat = _strip_opcode_prefixes(opcode, _REPEAT_PREFIXES)
        opcode_without_encoding_prefix = _strip_opcode_prefixes(opcode, _DIAGNOSTIC_PREFIXES)
        opcode_without_sync_prefix = _strip_opcode_prefixes(opcode, (*_DIAGNOSTIC_PREFIXES, *_SYNC_PREFIXES))
        mnemonic_parts = opcode_without_encoding_prefix.split(maxsplit=1)
        mnemonic = mnemonic_parts[0] if mnemonic_parts else ""
        control_opcode = _strip_control_transfer_prefixes(opcode_without_repeat)
        control_mnemonic_parts = control_opcode.split(maxsplit=1)
        control_mnemonic = control_mnemonic_parts[0] if control_mnemonic_parts else ""
        if (
            kind in _COMPUTED_JUMP_TYPES
            or control_mnemonic.startswith(("loop", "jcxz", "jecxz", "jrcxz"))
            or control_opcode.startswith(("jmpf", "ljmp"))
            or (
                control_mnemonic in {"jmp", "jmpq"}
                and len(control_mnemonic_parts) > 1
                and ("[" in opcode or not control_mnemonic_parts[1].startswith(("0x", "$")))
            )
        ):
            capability = "computed_control_flow"
            reason = (
                "computed control flow could not be proven for this function"
                if virtualize_dispatch
                else "computed control flow is not enabled for this pass"
            )
        elif (
            "fs:" in opcode
            or "gs:" in opcode
            or any(term in {"fs", "gs"} for term in opcode_terms)
            or opcode_without_encoding_prefix.startswith(("lfs", "lgs"))
            or opcode_without_encoding_prefix.startswith(("rdfsbase", "rdgsbase", "swapgs", "wrfsbase", "wrgsbase"))
        ):
            capability, reason = "thread_local_storage", "thread-local storage addressing semantics were not proven"
        elif (
            (
                opcode_without_sync_prefix.startswith(
                    (
                        "cmpxchg",
                        "xadd",
                    )
                )
                and "[" in opcode
            )
            or opcode_without_sync_prefix.startswith(
                (
                    "mfence",
                    "lfence",
                    "monitor",
                    "monitorx",
                    "mwait",
                    "mwaitx",
                    "pause",
                    "sfence",
                    "tpause",
                    "umonitor",
                    "umwait",
                    "xabort",
                    "xbegin",
                    "xend",
                    "xresldtrk",
                    "xsusldtrk",
                    "xtest",
                    "lock ",
                )
            )
            or (opcode_without_sync_prefix.startswith("xchg") and "[" in opcode)
        ):
            capability, reason = "thread_synchronization", "atomic synchronization semantics were not proven"
        elif kind in ("swi", "syscall") or opcode_without_encoding_prefix.startswith(
            (
                "clui",
                "int ",
                "int1",
                "int3",
                "into",
                "icebp",
                "iret",
                "senduipi",
                "stui",
                "syscall",
                "sysenter",
                "sysret",
                "sysexit",
                "testui",
                "ud0",
                "ud1",
                "ud2",
                "uiret",
            )
        ):
            capability, reason = "signals_and_system_calls", "system-call and interrupt semantics were not proven"
        elif "call" in kind or control_opcode.startswith(("call", "callf", "lcall")):
            capability, reason = "calls", "call semantics were not proven for whole-function virtualization"
        elif (
            (kind == "ret" and len(mnemonic_parts) > 1)
            or (mnemonic == "ret" and len(mnemonic_parts) > 1)
            or (mnemonic in {"retq", "retn", "retl", "retw"} and len(mnemonic_parts) > 1)
            or mnemonic in {"retf", "retfq", "lret", "lretq"}
            or mnemonic in {"pop", "popq", "popl", "popw"}
            or opcode_without_encoding_prefix.startswith(
                (
                    "cld",
                    "clc",
                    "cmc",
                    "clrssbsy",
                    "enter",
                    "incssp",
                    "lahf",
                    "leave",
                    "pop ",
                    "popa",
                    "popf",
                    "push",
                    "rdssp",
                    "rstorssp",
                    "saveprevssp",
                    "sahf",
                    "setssbsy",
                    "stc",
                    "std",
                    "wrss",
                    "wruss",
                )
            )
        ):
            capability, reason = "stack_and_abi", "stack frame and ABI semantics were not proven"
        elif (
            opcode_without_encoding_prefix.startswith(
                (
                    "bnd",
                    "bound",
                    "clac",
                    "cldemote",
                    "clflush",
                    "clflushopt",
                    "clgi",
                    "clzero",
                    "clwb",
                    "cli",
                    "cpuid",
                    "enqcmd",
                    "enqcmds",
                    "endbr32",
                    "endbr64",
                    "encls",
                    "enclu",
                    "enclv",
                    "getsec",
                    "hlt",
                    "in ",
                    "invd",
                    "invept",
                    "invlpg",
                    "invlpga",
                    "invpcid",
                    "invvpid",
                    "insb",
                    "insd",
                    "insw",
                    "lar",
                    "lds",
                    "les",
                    "lgdt",
                    "lidt",
                    "lmsw",
                    "lldt",
                    "lsl",
                    "lss",
                    "ltr",
                    "mcommit",
                    "movdir64b",
                    "movdiri",
                    "out ",
                    "outsb",
                    "outsd",
                    "outsw",
                    "pcommit",
                    "pconfig",
                    "prefetch",
                    "psmash",
                    "ptwrite",
                    "pvalidate",
                    "rdmsr",
                    "rdpid",
                    "rdpkru",
                    "rdpmc",
                    "rdpru",
                    "rdrand",
                    "rdseed",
                    "rmpadjust",
                    "rmpupdate",
                    "rdtsc",
                    "rdtscp",
                    "rsm",
                    "seamcall",
                    "seamops",
                    "seamret",
                    "serialize",
                    "sgdt",
                    "sidt",
                    "skinit",
                    "sldt",
                    "smsw",
                    "stac",
                    "stgi",
                    "sti",
                    "str",
                    "tdcall",
                    "verr",
                    "verw",
                    "vmcall",
                    "vmclear",
                    "vmlaunch",
                    "vmload",
                    "vmmcall",
                    "vmfunc",
                    "vmptrld",
                    "vmptrst",
                    "vmread",
                    "vmresume",
                    "vmrun",
                    "vmsave",
                    "vmwrite",
                    "vmxon",
                    "vmxoff",
                    "wbnoinvd",
                    "wbinvd",
                    "xgetbv",
                    "xsetbv",
                    "wrmsr",
                    "wrpkru",
                )
            )
            or any(
                token in opcode
                for token in (
                    " cr0",
                    " cr1",
                    " cr2",
                    " cr3",
                    " cr4",
                    " cr8",
                    " dr0",
                    " dr1",
                    " dr2",
                    " dr3",
                    " dr6",
                    " dr7",
                )
            )
            or any(term in {"cs", "ds", "es", "ss"} for term in opcode_terms)
        ):
            capability, reason = "cpu_environment", "CPU environment semantics were not proven"
        elif (
            mnemonic.startswith(
                (
                    "f2xm1",
                    "fabs",
                    "fadd",
                    "fbld",
                    "fbstp",
                    "fcmov",
                    "fchs",
                    "fcom",
                    "fcos",
                    "fdecstp",
                    "fdiv",
                    "ffree",
                    "fiadd",
                    "ficom",
                    "fidiv",
                    "fild",
                    "fimul",
                    "fincstp",
                    "fist",
                    "fisub",
                    "fld",
                    "fmul",
                    "fnop",
                    "fpatan",
                    "fprem",
                    "fptan",
                    "frndint",
                    "fscale",
                    "fsin",
                    "fsqrt",
                    "fst",
                    "fsub",
                    "fucom",
                    "fxam",
                    "fxch",
                    "fxtract",
                    "fyl2x",
                )
            )
            or opcode_without_encoding_prefix.startswith(
                (
                    "emms",
                    "femms",
                    "fclex",
                    "finit",
                    "fldcw",
                    "fnclex",
                    "fninit",
                    "fnsave",
                    "fnstcw",
                    "fnstenv",
                    "fnstsw",
                    "frstor",
                    "fsave",
                    "fstcw",
                    "fstenv",
                    "fstsw",
                    "fwait",
                    "fxrstor",
                    "fxsave",
                    "ldmxcsr",
                    "ldtilecfg",
                    "stmxcsr",
                    "sttilecfg",
                    "tileloadd",
                    "tileloaddt1",
                    "tilerelease",
                    "tilestored",
                    "tilezero",
                    "vzero",
                    "wait",
                    "xrstor",
                    "xsave",
                )
            )
            or any(
                token in opcode
                for token in (
                    "xmm",
                    "ymm",
                    "zmm",
                    "mm0",
                    "mm1",
                    "mm2",
                    "mm3",
                    "mm4",
                    "mm5",
                    "mm6",
                    "mm7",
                    "k0",
                    "k1",
                    "k2",
                    "k3",
                    "k4",
                    "k5",
                    "k6",
                    "k7",
                    "tmm0",
                    "tmm1",
                    "tmm2",
                    "tmm3",
                    "tmm4",
                    "tmm5",
                    "tmm6",
                    "tmm7",
                    "st0",
                    "st1",
                    "st2",
                    "st3",
                    "st4",
                    "st5",
                    "st6",
                    "st7",
                )
            )
        ):
            capability, reason = "floating_point_and_simd", "floating-point or SIMD semantics were not proven"
        elif opcode_without_encoding_prefix.startswith(("cmps", "lods", "movs", "scas", "stos", "xlat")):
            capability, reason = (
                "memory_operands",
                "implicit memory operand semantics were not proven for whole-function virtualization",
            )
        elif "[" in opcode:
            capability, reason = (
                "memory_operands",
                "memory operand semantics were not proven for whole-function virtualization",
            )
        else:
            capability, reason = (
                "instruction_semantics",
                "instruction semantics were not proven for whole-function virtualization",
            )
        return capability, reason

    @staticmethod
    def _unsupported_record(
        func: dict[str, Any],
        instruction: dict[str, Any] | None,
        capability: str,
        reason: str,
        severity: str,
    ) -> dict[str, Any]:
        """Build a stable, actionable record for a rejected function."""
        instruction_data = instruction or {}
        instruction_size = instruction_data.get("size", 0)
        instruction_opcode = str(
            instruction_data.get("opcode") or instruction_data.get("disasm") or instruction_data.get("mnemonic") or ""
        )[:_MAX_DIAGNOSTIC_OPCODE_CHARS]
        instruction_address = instruction_data.get("addr", instruction_data.get("offset", func.get("addr", 0)))
        return {
            "function_address": int(func.get("addr", 0)),
            "instruction_address": int(instruction_address),
            "instruction_type": str(instruction_data.get("type", "")),
            "instruction_mnemonic": instruction_opcode.split(maxsplit=1)[0] if instruction_opcode else "",
            "instruction_opcode": instruction_opcode,
            "instruction_size": instruction_size if isinstance(instruction_size, int) and instruction_size > 0 else 0,
            "capability": capability,
            "reason": reason,
            "severity": severity,
        }

    def _record_diagnostic(
        self,
        records: list[dict[str, Any]],
        func: dict[str, Any],
        instruction: dict[str, Any] | None,
        diagnostic: tuple[str, str, str],
    ) -> None:
        """Keep actionable rejection evidence bounded per pass run."""
        severity, capability, reason = diagnostic
        if len(records) < _MAX_UNSUPPORTED_RECORDS:
            records.append(self._unsupported_record(func, instruction, capability, reason, severity))

    def _record_partial_virtualization(
        self,
        records: list[dict[str, Any]],
        func: dict[str, Any],
        instruction: dict[str, Any] | None,
        enabled: bool,
    ) -> int:
        """Record a warning when only a straight-line region was transformed."""
        if not enabled:
            return 0
        capability, reason = self._unsupported_instruction_diagnostic(instruction, self.virtualize_dispatch)
        self._record_diagnostic(
            records,
            func,
            instruction,
            (
                "warning",
                capability,
                f"only a straight-line region was proven; {reason}",
            ),
        )
        return 1

    def _record_unsupported_function(
        self,
        records: list[dict[str, Any]],
        func: dict[str, Any],
        instruction: dict[str, Any] | None,
        reason_prefix: str = "",
    ) -> None:
        """Record one bounded rejection with the best available capability."""
        capability, reason = self._unsupported_instruction_diagnostic(instruction, self.virtualize_dispatch)
        self._record_diagnostic(
            records,
            func,
            instruction,
            ("error", capability, f"{reason_prefix}{reason}"),
        )

    def _virtualize_fallback_run(
        self,
        binary: Any,
        func: dict[str, Any],
        unsupported_instruction: dict[str, Any] | None,
        partial_records: list[dict[str, Any]],
    ) -> tuple[dict[str, Any] | None, int]:
        """Virtualize one proven straight-line run, if a function has one."""
        try:
            blocks = binary.get_basic_blocks(func["addr"])
        except Exception as exc:
            logger.debug("Failed to get blocks for 0x%x: %s", func["addr"], exc)
            return None, 0
        for block in blocks:
            run = self._find_run(binary, block)
            if run is None:
                continue
            result = self._virtualize_run(binary, run)
            if result is not None:
                partial = self._record_partial_virtualization(partial_records, func, unsupported_instruction, True)
                return result, partial
        return None, 0

    def _build_region_payload(
        self,
        binary: Any,
        region: Any,
        rng: random.Random,
        use_nesting: bool,
        unwind_frame: Any | None = None,
    ) -> tuple[int, bytes, bytes, _UnwindPayload, bool] | None:
        complete_unwind = unwind_frame is not None
        if complete_unwind and not region_supports_unwind_contract(region, unwind_frame):
            return None
        blob_vaddr = predict_blob_vaddr(binary, allow_inline=not complete_unwind)
        if blob_vaddr is None:
            return None
        blob = None
        scheme: Any | None = None
        nested = False
        if use_nesting and self.vm_nesting_depth >= _MIN_NESTING_DEPTH and not complete_unwind:
            blob = build_nested_region_blob(region, blob_vaddr, rng, depth=self.vm_nesting_depth)
            nested = blob is not None
        if blob is None:
            scheme = build_region_scheme(region, rng)
            blob = build_region_blob(region, blob_vaddr, scheme)
        if blob is None:
            return None
        if complete_unwind:
            if scheme is None:
                raise RuntimeError("complete unwind payload was built without a region scheme")
            landing_pad_targets = region_entry_vaddrs(blob, blob_vaddr, region, scheme)
            unwind = _build_unwind_payload(blob, scheme, region, unwind_frame, landing_pad_targets or None)
            if unwind is None:
                return None
        else:
            unwind = _UnwindPayload(None, ())
        original_bytes = binary.read_bytes(region.entry_vaddr, _TRAMPOLINE_SIZE)
        if not original_bytes or len(original_bytes) != _TRAMPOLINE_SIZE:
            return None
        return (
            blob_vaddr,
            blob,
            bytes(original_bytes),
            unwind,
            nested,
        )

    def _build_unwind_metadata(self, blob_vaddr: int, blob: bytes, unwind: _UnwindPayload) -> bytes | None:
        if unwind.frame_size is None:
            return None
        metadata_vaddr = (blob_vaddr + len(blob) + _EH_FRAME_ALIGNMENT - 1) & ~(_EH_FRAME_ALIGNMENT - 1)
        if unwind.lsda_template is not None:
            lsda_call_sites = tuple(
                (blob_vaddr + start, blob_vaddr + end, landing_pad, action_index)
                for start, end, landing_pad, action_index in unwind.lsda_call_sites
            )
            return build_vm_eh_frame_with_lsda(
                VmEhFrameSpec(
                    blob_vaddr,
                    len(blob),
                    unwind.frame_size,
                    metadata_vaddr,
                    unwind.call_ranges,
                    unwind.lsda_template,
                    lsda_call_sites,
                    unwind.personality,
                )
            )
        return build_vm_eh_frame(blob_vaddr, len(blob), unwind.frame_size, metadata_vaddr, unwind.call_ranges)

    def _install_region_payload(  # noqa: PLR0912
        self,
        binary: Any,
        region: Any,
        blob_vaddr: int,
        blob: bytes,
        unwind: _UnwindPayload,
    ) -> tuple[Any, ELFInjectionTransaction | None] | None:
        checkpoint = self._create_mutation_checkpoint("virtualize_function")
        binary_format = str(binary.get_arch_info().get("format", "")).lower()
        transaction = ELFInjectionTransaction(binary) if binary_format.startswith("elf") else None
        if self._validation_manager is not None and checkpoint is None and transaction is None:
            return None
        unwind_metadata = self._build_unwind_metadata(blob_vaddr, blob, unwind)
        try:
            if transaction is None:
                injected_vaddr = inject_blob(binary, blob, unwind_metadata=unwind_metadata)
            else:
                injected_vaddr = inject_blob(
                    binary,
                    blob,
                    unwind_metadata=unwind_metadata,
                    transaction=transaction,
                )
            if injected_vaddr is None:
                if transaction is not None:
                    transaction.rollback()
                return None
            if injected_vaddr != blob_vaddr:
                self._rollback_uncommitted(binary, checkpoint, reason="VM blob landed at an unexpected vaddr; aborting")
                if transaction is not None:
                    transaction.rollback()
                return None
            relative = injected_vaddr - (region.entry_vaddr + _TRAMPOLINE_SIZE)
            trampoline = b"\xe9" + struct.pack("<i", relative)
            if transaction is None:
                if not binary.write_bytes(region.entry_vaddr, trampoline):
                    self._rollback_uncommitted(binary, checkpoint, reason="failed to write VM trampoline; aborting")
                    return None
            else:
                try:
                    transaction.write_virtual(region.entry_vaddr, trampoline)
                except OSError:
                    self._rollback_uncommitted(binary, checkpoint, reason="failed to write VM trampoline; aborting")
                    transaction.rollback()
                    return None
            return checkpoint, transaction
        except BaseException as error:
            if transaction is not None:
                try:
                    transaction.rollback()
                except MutationRollbackError as rollback_error:
                    raise rollback_error from error
            elif checkpoint is not None:
                self._rollback_uncommitted(binary, checkpoint, reason="CodeVirtualization region installation failed")
            raise

    def _overwrite_region_body(
        self,
        binary: Any,
        region: Any,
        checkpoint: Any,
        transaction: ELFInjectionTransaction | None,
    ) -> bool:
        trampoline_end = region.entry_vaddr + _TRAMPOLINE_SIZE
        for address, size in region.body_ranges:
            fill_start = max(address, trampoline_end)
            fill_size = address + size - fill_start
            if fill_size <= 0:
                continue
            junk = bytes(random.randrange(256) for _ in range(fill_size))
            try:
                if transaction is None:
                    if not binary.write_bytes(fill_start, junk):
                        raise OSError("virtualization body write failed")
                else:
                    transaction.write_virtual(fill_start, junk)
            except OSError:
                self._rollback_uncommitted(binary, checkpoint, reason="failed to overwrite dead body; aborting")
                return False
        return True

    def _emit_region(  # noqa: PLR0911, PLR0912
        self,
        binary: Any,
        func: dict[str, Any],
        region: Any,
        options: RegionOptions,
    ) -> dict[str, Any] | None:
        """Build the interpreter for a lowered region, inject it, patch the
        trampoline, and overwrite the dead body. Shared by the whole-function and
        dispatch paths; ``use_nesting`` requests the nested-layer blob."""
        payload = self._build_region_payload(binary, region, options.rng, options.use_nesting, options.unwind_frame)
        if payload is None:
            return None
        blob_vaddr, blob, original_bytes, unwind, nested = payload
        installed = self._install_region_payload(binary, region, blob_vaddr, blob, unwind)
        if installed is None:
            return None
        checkpoint, transaction = installed
        record = None
        try:
            if options.overwrite_body and not self._overwrite_region_body(binary, region, checkpoint, transaction):
                if transaction is not None:
                    transaction.rollback()
                return None

            instruction_count = sum(1 for item in region.instructions if item[0] != "exit")
            record = self._record_mutation(
                function_address=func["addr"],
                start_address=region.entry_vaddr,
                end_address=region.entry_vaddr + _TRAMPOLINE_SIZE - 1,
                original_bytes=original_bytes,
                mutated_bytes=binary.read_bytes(region.entry_vaddr, _TRAMPOLINE_SIZE),
                original_disasm=f"; {instruction_count} instructions (control-flow region)",
                mutated_disasm=f"; trampoline -> VM ({len(blob)} bytes)",
                mutation_kind="code_virtualization",
                metadata={
                    "instructions_count": instruction_count,
                    "affected_instruction_mnemonics": list(region.source_mnemonics),
                    "bytecode_size": len(blob),
                    "nested_vm": nested,
                    "landing_pad_entries": sorted(region.entry_map),
                },
            )
            if transaction is None:
                if self._validate_mutation_or_rollback(binary, record, checkpoint):
                    return None
            elif self._validation_manager is not None:
                outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
                if not outcome.passed:
                    if self._records and self._records[-1] is record:
                        self._records.pop()
                    transaction.rollback()
                    return None
            if transaction is not None:
                if not transaction.verify():
                    if self._records and self._records[-1] is record:
                        self._records.pop()
                    transaction.rollback()
                    return None
                transaction.commit()
            return {
                "blob_vaddr": blob_vaddr,
                "instructions": instruction_count,
                "bytecode": len(blob),
                "body_ranges": tuple(region.body_ranges),
            }
        except BaseException as error:
            if transaction is not None:
                try:
                    transaction.rollback()
                except MutationRollbackError as rollback_error:
                    raise rollback_error from error
            elif checkpoint is not None:
                self._rollback_mutation(binary, checkpoint)
            if record is not None and self._records and self._records[-1] is record:
                self._records.pop()
            raise

    def apply(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0911
        """Apply code virtualization to provable register runs."""
        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            arch_info = {}
        image_format = str(arch_info.get("format", "")).lower()
        architecture = str(arch_info.get("arch", "")).lower()
        if (
            image_format.startswith("elf")
            and arch_info.get("bits") == _ARM64_BITS
            and architecture in {"arm", "arm64", "aarch64"}
            and "aarch64" in str(arch_info.get("machine", "")).lower()
            and str(arch_info.get("endian", "little")).lower() == "little"
        ):
            return self._apply_elf_aarch64_preview(binary)
        if (
            image_format.startswith(("pe", "mach"))
            and arch_info.get("bits") == _ARM64_BITS
            and architecture in {"arm", "arm64", "aarch64"}
        ):
            return self._apply_aarch64_preview(binary)
        if (
            image_format.startswith(("pe", "mach", "elf"))
            and arch_info.get("bits") == _X86_32_BITS
            and str(arch_info.get("arch", "")).lower() in {"x86", "i386"}
        ):
            return self._apply_x86_32_fixed_image_preview(binary)
        if (
            image_format.startswith("elf")
            and arch_info.get("bits") == _ELF32_BITS
            and str(arch_info.get("arch", "")).lower() == "arm"
            and str(arch_info.get("machine", "")).lower() == "arm"
            and str(arch_info.get("endian", "")).lower() == "little"
        ):
            return self._apply_elf_arm32_a32_preview(binary)
        if (
            image_format == "pe32"
            and arch_info.get("bits") == _ARM32_THUMB_BITS
            and str(arch_info.get("arch", "")).lower() == "arm"
        ):
            return self._apply_pe_armnt_thumb_preview(binary)
        if (
            image_format.startswith("mach")
            and arch_info.get("bits") == _X86_32_BITS
            and str(arch_info.get("arch", "")).lower() == "arm"
        ):
            return self._apply_macho_arm32_a32_preview(binary)
        if _target_diagnostic(self, binary) is not None:
            return apply_code_virtualization(self, binary)
        try:
            target_format = str(binary.get_arch_info().get("format", ""))
        except Exception:
            target_format = ""
        if target_format.lower().startswith("pe"):
            return self._apply_fixed_base_cave_preview(binary)
        if target_format.lower().startswith("mach"):
            return self._apply_fixed_base_cave_preview(binary)
        return apply_code_virtualization(self, binary)

    @staticmethod
    def _elf_aarch64_text_image(binary: Any) -> _ElfAArch64Image | None:  # noqa: PLR0911, PLR0912, PLR0915
        """Accept only static little-endian ELF64 AArch64 ET_EXEC images."""
        try:
            handler = ELFHandler(binary.path)
            header = handler._parse_elf_header()
            sections = handler.get_sections()
            segments = handler.get_segments()
            file_size = handler.binary_path.stat().st_size
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError, struct.error):
            return None
        if (
            header is None
            or not header.get("is_64bit")
            or not header.get("is_little_endian")
            or header.get("e_type") != _ELF64_ET_EXEC
            or header.get("e_machine") != _ELF64_EM_AARCH64
            or not sections
            or not segments
            or any(
                section.get("type") in {SHT_DYNAMIC, SHT_DYNSYM, SHT_REL, SHT_RELA, _ELF64_SHT_RELR}
                for section in sections
            )
            or any(
                section.get("name") in {".eh_frame", ".eh_frame_hdr", ".gcc_except_table", ".ARM.exidx", ".ARM.extab"}
                and isinstance(section.get("size"), int)
                and section.get("size", 0) > 0
                for section in sections
            )
        ):
            return None
        loads: list[dict[str, Any]] = []
        for segment in segments:
            kind = segment.get("type")
            if kind in {PT_DYNAMIC, PT_INTERP, PT_GNU_EH_FRAME}:
                return None
            if kind != PT_LOAD:
                continue
            values = tuple(segment.get(key) for key in ("vaddr", "offset", "filesz", "memsz", "flags", "align"))
            if not all(isinstance(value, int) for value in values):
                return None
            address, offset, file_bytes, memory_bytes, flags, alignment = cast(
                tuple[int, int, int, int, int, int], values
            )
            if (
                min(address, offset, file_bytes, memory_bytes) < 0
                or file_bytes > memory_bytes
                or address + memory_bytes > _ELF64_MAX_ADDRESS
                or offset + file_bytes > file_size
                or address % _ELF64_PAGE_SIZE != offset % _ELF64_PAGE_SIZE
                or flags & (_ELF64_PF_W | _ELF64_PF_X) == (_ELF64_PF_W | _ELF64_PF_X)
                or (
                    alignment not in {0, 1}
                    and (alignment & (alignment - 1) or address % alignment != offset % alignment)
                )
            ):
                return None
            loads.append(segment)
        text_sections = [section for section in sections if section.get("name") == ".text"]
        symbol_tables = [section for section in sections if section.get("type") == SHT_SYMTAB]
        if not loads or len(text_sections) != 1 or len(symbol_tables) != 1:
            return None
        symtab = symbol_tables[0]
        symtab_values = tuple(symtab.get(key) for key in ("offset", "size", "entsize", "link"))
        if not all(isinstance(value, int) for value in symtab_values):
            return None
        symtab_offset, symtab_size, symbol_size, string_index = cast(tuple[int, int, int, int], symtab_values)
        if (
            symtab_offset < 0
            or symtab_size < 0
            or symbol_size != _ELF64_SYMBOL_SIZE
            or symtab_size % symbol_size
            or symtab_size // symbol_size > _ELF64_MAX_SYMBOLS
            or symtab_offset + symtab_size > file_size
        ):
            return None
        string_tables = [
            section
            for section in sections
            if section.get("index") == string_index and section.get("type") == SHT_STRTAB
        ]
        if len(string_tables) != 1:
            return None
        string_offset, string_size = string_tables[0].get("offset"), string_tables[0].get("size")
        if (
            not isinstance(string_offset, int)
            or not isinstance(string_size, int)
            or string_offset < 0
            or string_size < 1
            or string_offset + string_size > file_size
        ):
            return None
        try:
            with handler.binary_path.open("rb") as source:
                source.seek(symtab_offset)
                raw_symbols = source.read(symtab_size)
                source.seek(string_offset)
                string_data = source.read(string_size)
        except OSError:
            return None
        if len(raw_symbols) != symtab_size or len(string_data) != string_size:
            return None
        symbol_ranges: list[tuple[int, int]] = []
        for symbol_offset in range(0, symtab_size, symbol_size):
            try:
                name_offset, _info, _other, section_index, value, symbol_bytes = struct.unpack_from(
                    "<IBBHQQ", raw_symbols, symbol_offset
                )
            except struct.error:
                return None
            if name_offset >= string_size:
                return None
            if section_index != 0:
                if value + symbol_bytes > _ELF64_MAX_ADDRESS:
                    return None
                symbol_ranges.append((value, symbol_bytes))
        text = text_sections[0]
        values = tuple(text.get(key) for key in ("vaddr", "offset", "size", "flags"))
        if not all(isinstance(value, int) for value in values):
            return None
        address, offset, size, flags = cast(tuple[int, int, int, int], values)
        if (
            text.get("type") != SHT_PROGBITS
            or not flags & SHF_ALLOC
            or not flags & SHF_EXECINSTR
            or flags & SHF_WRITE
            or address & (_AARCH64_INSTRUCTION_SIZE - 1)
            or offset & (_AARCH64_INSTRUCTION_SIZE - 1)
            or size < _ELF64_TEXT_MIN_SIZE
            or offset + size > file_size
        ):
            return None
        mapping = [
            segment
            for segment in loads
            if segment["flags"] & _ELF64_PF_X
            and segment["offset"] <= offset
            and offset + size <= segment["offset"] + segment["filesz"]
            and segment["vaddr"] + offset - segment["offset"] == address
        ]
        if len(mapping) != 1 or not any(
            segment["flags"] & _ELF64_PF_X
            and segment["vaddr"] <= header["e_entry"] < segment["vaddr"] + segment["filesz"]
            for segment in loads
        ):
            return None
        mask = _ELF64_PAGE_SIZE - 1
        text_file_start, text_file_end = offset & ~mask, (offset + size + mask) & ~mask
        text_vaddr_start, text_vaddr_end = address & ~mask, (address + size + mask) & ~mask
        for segment in loads:
            if segment is mapping[0]:
                continue
            segment_file_start = segment["offset"] & ~mask
            segment_file_end = (segment["offset"] + segment["filesz"] + mask) & ~mask
            segment_vaddr_start = segment["vaddr"] & ~mask
            segment_vaddr_end = (segment["vaddr"] + segment["memsz"] + mask) & ~mask
            if max(text_file_start, segment_file_start) < min(text_file_end, segment_file_end):
                return None
            if max(text_vaddr_start, segment_vaddr_start) < min(text_vaddr_end, segment_vaddr_end):
                return None
            if max(address, segment["vaddr"]) < min(address + size, segment["vaddr"] + segment["memsz"]):
                return None
        try:
            mapped_text = next(section for section in binary.get_sections() if section.get("name") == ".text")
            content = binary.read_bytes(address, size)
            with handler.binary_path.open("rb") as source:
                source.seek(offset)
                file_text = source.read(size)
        except (AttributeError, OSError, RuntimeError, StopIteration, TypeError, ValueError):
            return None
        if (
            mapped_text.get("vaddr") != address
            or mapped_text.get("paddr") != offset
            or mapped_text.get("size") != size
            or "x" not in str(mapped_text.get("perm", ""))
            or len(content) != size
            or content != file_text
        ):
            return None
        return _ElfAArch64Image(address, size, offset, bytes(content), int(header["e_entry"]), tuple(symbol_ranges))

    @staticmethod
    def _elf_arm32_a32_text_image(binary: Any) -> _ElfArm32Image | None:  # noqa: PLR0911, PLR0912
        """Accept only static, little-endian ELF32 ARM text with no loader aliases."""
        try:
            handler = ELFHandler(binary.path)
            header = handler._parse_elf_header()
            sections = handler.get_sections()
            segments = handler.get_segments()
            file_size = handler.binary_path.stat().st_size
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if (
            header is None
            or header.get("is_64bit")
            or not header.get("is_little_endian")
            or header.get("e_type") != _ELF32_ET_EXEC
            or header.get("e_machine") != _ELF32_EM_ARM
            or not sections
            or not segments
            or any(
                section.get("type") in {SHT_DYNAMIC, SHT_DYNSYM, SHT_REL, SHT_RELA, _ELF32_SHT_RELR}
                for section in sections
            )
            or any(
                section.get("name") in {".eh_frame", ".eh_frame_hdr", ".gcc_except_table", ".ARM.exidx", ".ARM.extab"}
                and section.get("size", 0) > 0
                for section in sections
            )
        ):
            return None
        loads: list[dict[str, Any]] = []
        for segment in segments:
            kind = segment.get("type")
            if kind in {PT_DYNAMIC, PT_INTERP, PT_GNU_EH_FRAME, _ELF32_PT_ARM_EXIDX}:
                return None
            if kind != PT_LOAD:
                continue
            address, offset = segment.get("vaddr"), segment.get("offset")
            file_bytes, memory_bytes = segment.get("filesz"), segment.get("memsz")
            flags, alignment = segment.get("flags"), segment.get("align")
            values = (address, offset, file_bytes, memory_bytes, flags, alignment)
            if not all(isinstance(value, int) for value in values):
                return None
            address, offset, file_bytes, memory_bytes, flags, alignment = cast(
                tuple[int, int, int, int, int, int], values
            )
            if (
                address < 0
                or offset < 0
                or file_bytes < 0
                or file_bytes > memory_bytes
                or address + memory_bytes > _ELF32_MAX_ADDRESS
                or offset + file_bytes > file_size
                or address % _ELF32_PAGE_SIZE != offset % _ELF32_PAGE_SIZE
                or flags & (_ELF32_PF_W | _ELF32_PF_X) == (_ELF32_PF_W | _ELF32_PF_X)
                or (
                    alignment not in {0, 1}
                    and (alignment & (alignment - 1) or address % alignment != offset % alignment)
                )
            ):
                return None
            loads.append(segment)
        text_sections = [section for section in sections if section.get("name") == ".text"]
        if not loads or len(text_sections) != 1:
            return None
        text = text_sections[0]
        text_values = tuple(text.get(key) for key in ("vaddr", "offset", "size", "flags"))
        if not all(isinstance(value, int) for value in text_values):
            return None
        address, offset, size, flags = cast(tuple[int, int, int, int], text_values)
        if (
            text.get("type") != SHT_PROGBITS
            or not flags & SHF_ALLOC
            or not flags & SHF_EXECINSTR
            or flags & SHF_WRITE
            or address & (_A32_INSTRUCTION_SIZE - 1)
            or offset & (_A32_INSTRUCTION_SIZE - 1)
            or size < _A32_FUNCTION_SIZE
            or offset + size > file_size
        ):
            return None
        mapping = [
            segment
            for segment in loads
            if segment["flags"] & _ELF32_PF_X
            and segment["offset"] <= offset
            and offset + size <= segment["offset"] + segment["filesz"]
            and segment["vaddr"] + offset - segment["offset"] == address
        ]
        if len(mapping) != 1 or not any(
            segment["flags"] & _ELF32_PF_X
            and segment["vaddr"] <= header["e_entry"] < segment["vaddr"] + segment["filesz"]
            for segment in loads
        ):
            return None
        mask = _ELF32_PAGE_SIZE - 1
        text_file_start, text_file_end = offset & ~mask, (offset + size + mask) & ~mask
        text_vaddr_start = address & ~mask
        for segment in loads:
            if segment is mapping[0]:
                continue
            segment_file_start = segment["offset"] & ~mask
            segment_file_end = (segment["offset"] + segment["filesz"] + mask) & ~mask
            if max(text_file_start, segment_file_start) < min(text_file_end, segment_file_end):
                return None
            if max(address, segment["vaddr"]) < min(address + size, segment["vaddr"] + segment["memsz"]):
                return None
            if segment["vaddr"] & ~mask == text_vaddr_start and segment["offset"] & ~mask != text_file_start:
                return None
        try:
            mapped_text = next(section for section in binary.get_sections() if section.get("name") == ".text")
            content = binary.read_bytes(address, size)
            with handler.binary_path.open("rb") as source:
                source.seek(offset)
                file_text = source.read(size)
        except (AttributeError, OSError, RuntimeError, StopIteration, TypeError, ValueError):
            return None
        if (
            mapped_text.get("vaddr") != address
            or mapped_text.get("paddr") != offset
            or mapped_text.get("size") != size
            or "x" not in str(mapped_text.get("perm", ""))
            or len(content) != size
            or content != file_text
        ):
            return None
        return _ElfArm32Image(address, size, offset, bytes(content))

    @staticmethod
    def _elf_aarch64_references(binary: Any) -> set[int] | None:
        try:
            references = binary.r2.cmdj("axlj")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if not isinstance(references, list):
            return None
        targets: set[int] = set()
        for reference in references:
            if not isinstance(reference, dict):
                return None
            target = reference.get("to", reference.get("addr"))
            if not isinstance(target, int):
                return None
            targets.add(target)
        return targets

    @staticmethod
    def _elf_aarch64_candidate(  # noqa: PLR0911, PLR0912
        image: _ElfAArch64Image, binary: Any, entry: int, references: set[int]
    ) -> AArch64LeafCandidate | None:
        if (
            entry & (_AARCH64_INSTRUCTION_SIZE - 1)
            or entry < image.text_address
            or entry >= image.text_address + image.text_size
        ):
            return None
        try:
            functions = binary.r2.cmdj(f"afij @ 0x{entry:x}")
            disassembly = binary.r2.cmdj(f"pdfj @ 0x{entry:x}")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if not isinstance(functions, list) or len(functions) != 1 or not isinstance(disassembly, dict):
            return None
        function, operations = functions[0], disassembly.get("ops")
        if (
            not isinstance(function, dict)
            or not isinstance(operations, list)
            or not _AARCH64_MIN_LEAF_INSTRUCTIONS <= len(operations) <= _AARCH64_MAX_LEAF_INSTRUCTIONS
        ):
            return None
        text_end = image.text_address + image.text_size
        if entry + len(operations) * _AARCH64_INSTRUCTION_SIZE > text_end:
            return None
        try:
            if (
                int(function["addr"]) != entry
                or int(function["size"]) != len(operations) * 4
                or int(function["ninstrs"]) != len(operations)
                or int(function["nbbs"]) != 1
                or int(function.get("edges", -1)) != 0
                or str(function.get("type", "")).lower() != "fcn"
                or not function.get("is-lineal", False)
                or int(function.get("stackframe", -1)) != 0
                or int(function.get("bits", 0)) != _ARM64_BITS
                or int(disassembly["addr"]) != entry
                or int(disassembly["size"]) != len(operations) * 4
            ):
                return None
        except (KeyError, TypeError, ValueError):
            return None
        words: list[int] = []
        cursor = entry
        for index, operation in enumerate(operations):
            if not isinstance(operation, dict):
                return None
            try:
                address, size = int(operation["addr"]), int(operation["size"])
                raw = bytes.fromhex(str(operation["bytes"]))
                actual = binary.read_bytes(address, 4)
            except (KeyError, OSError, RuntimeError, TypeError, ValueError):
                return None
            if (
                address != cursor
                or size != _AARCH64_INSTRUCTION_SIZE
                or len(raw) != _AARCH64_INSTRUCTION_SIZE
                or actual != raw
            ):
                return None
            if index == len(operations) - 1:
                if int.from_bytes(raw, "little") != _A64_RET_WORD or str(operation.get("type", "")).lower() != "ret":
                    return None
            else:
                words.append(int.from_bytes(raw, "little"))
            cursor += 4
        if any(entry < target < cursor for target in references):
            return None
        ops = decode_aarch64_leaf_run(words, _A64_RET_WORD)
        if ops is None:
            return None
        continuation = cursor - _AARCH64_INSTRUCTION_SIZE
        if continuation < image.text_address or continuation >= text_end:
            return None
        return AArch64LeafCandidate(
            entry,
            continuation,
            b"".join(struct.pack("<I", word) for word in words),
            tuple(ops),
        )

    @staticmethod
    def _elf_aarch64_function_ranges(functions: list[Any]) -> tuple[tuple[int, int], ...] | None:
        ranges: list[tuple[int, int]] = []
        for function in functions:
            if not isinstance(function, dict):
                return None
            address, size = function.get("addr"), function.get("size")
            if not isinstance(address, int) or not isinstance(size, int) or address < 0 or size < 0:
                return None
            if size:
                if address + size > _ELF64_MAX_ADDRESS:
                    return None
                ranges.append((address, size))
        return tuple(ranges)

    @staticmethod
    def _elf_aarch64_cave(
        image: _ElfAArch64Image,
        candidate: AArch64LeafCandidate,
        references: set[int],
        function_ranges: tuple[tuple[int, int], ...],
        size: int,
    ) -> tuple[int, bytes] | None:
        if size <= 0 or size > _ELF64_MAX_CAVE_SIZE or size & (_AARCH64_INSTRUCTION_SIZE - 1):
            return None
        best: tuple[int, bytes] | None = None
        best_size = 0
        index = 4
        while index + 4 <= image.text_size:
            if (
                image.text_bytes[index - 4 : index] != _A64_RET_BYTES
                or image.text_bytes[index : index + 4] != _A64_NOP_BYTES
            ):
                index += 4
                continue
            start = index
            while index + 4 <= image.text_size and image.text_bytes[index : index + 4] == _A64_NOP_BYTES:
                index += 4
            address, end = image.text_address + start, image.text_address + index
            if (
                end - address >= size
                and not address <= image.entry_address < end
                and not any(address <= target < end for target in references)
                and not any(candidate.entry <= target < candidate.continuation for target in references)
                and not any(
                    (symbol_size and max(address, symbol) < min(end, symbol + symbol_size))
                    or (not symbol_size and address <= symbol < end)
                    for symbol, symbol_size in image.symbol_ranges
                )
                and not any(max(address, start) < min(end, start + length) for start, length in function_ranges)
            ):
                try:
                    build_aarch64_branch(candidate.entry, address)
                    best = (address, image.text_bytes[start : start + size])
                    best_size = end - address
                except ValueError:
                    pass
        return best if best is not None and best_size >= size else None

    @staticmethod
    def _elf_aarch64_restore(binary: Any, installation: _ElfAArch64Installation) -> None:
        failures: list[Exception] = []
        for address, original in (
            (installation.entry, installation.original_entry),
            (installation.cave, installation.original_cave),
        ):
            try:
                if not binary.write_bytes(address, original) or binary.read_bytes(address, len(original)) != original:
                    failures.append(RuntimeError(f"rollback mismatch at 0x{address:x}"))
            except Exception as error:
                failures.append(error)
        if failures:
            raise RuntimeError("ELF AArch64 CodeVirtualization rollback verification failed") from failures[0]

    def _install_elf_aarch64_candidate(  # noqa: PLR0911
        self,
        binary: Any,
        image: _ElfAArch64Image,
        candidate: AArch64LeafCandidate,
        ownership: _ElfAArch64Ownership,
        *,
        expected_cave: int,
    ) -> _ElfAArch64Installation | None:
        try:
            provisional = build_aarch64_vm_blob(list(candidate.ops), candidate.entry, candidate.continuation)
            cave = self._elf_aarch64_cave(
                image, candidate, ownership.references, ownership.function_ranges, len(provisional)
            )
            if cave is None or cave[0] != expected_cave:
                return None
            cave_address, cave_original = cave
            blob = build_aarch64_vm_blob(list(candidate.ops), cave_address, candidate.continuation)
            branch = build_aarch64_branch(candidate.entry, cave_address)
            trampoline = branch + _A64_NOP_BYTES * ((len(candidate.original_bytes) - 4) // 4)
            if len(trampoline) != len(candidate.original_bytes) or len(cave_original) != len(blob):
                return None
            if binary.read_bytes(candidate.entry, len(candidate.original_bytes)) != candidate.original_bytes:
                return None
            if binary.read_bytes(cave_address, len(blob)) != cave_original:
                return None
            installation = _ElfAArch64Installation(
                candidate.entry,
                cave_address,
                candidate.continuation,
                candidate.original_bytes,
                cave_original,
                trampoline,
                blob,
            )
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        try:
            if (
                not binary.write_bytes(installation.cave, blob)
                or binary.read_bytes(installation.cave, len(blob)) != blob
            ):
                self._elf_aarch64_restore(binary, installation)
                return None
            if (
                not binary.write_bytes(candidate.entry, trampoline)
                or binary.read_bytes(candidate.entry, len(trampoline)) != trampoline
            ):
                self._elf_aarch64_restore(binary, installation)
                return None
        except Exception:
            self._elf_aarch64_restore(binary, installation)
            return None
        return installation

    def _apply_elf_aarch64_preview(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0912, PLR0915
        """Virtualize complete static ELF64 AArch64 W0 immediate leaf functions."""
        self._reset_random()
        image = self._elf_aarch64_text_image(binary)
        if image is None:
            return self._bounded_preview_result(skipped=1)
        try:
            binary.analyze("aaa")
            functions = binary.get_functions()
            references = self._elf_aarch64_references(binary)
        except (AttributeError, BrokenPipeError, OSError, RuntimeError, TypeError, ValueError):
            return self._bounded_preview_result(skipped=1)
        if not isinstance(functions, list) or references is None:
            return self._bounded_preview_result(skipped=1)
        function_ranges = self._elf_aarch64_function_ranges(functions)
        if function_ranges is None:
            return self._bounded_preview_result(skipped=1)
        ownership = _ElfAArch64Ownership(references, function_ranges)
        virtualized = skipped = instructions_total = bytecode_total = 0
        for function in sorted(
            (item for item in functions if isinstance(item, dict) and isinstance(item.get("addr"), int)),
            key=lambda item: int(item["addr"]),
        ):
            if virtualized >= self.max_functions:
                break
            entry = int(function["addr"])
            if int(function.get("size", 0)) > self.max_function_size:
                continue
            if self._rng_for_address(entry).random() > self.probability:
                skipped += 1
                continue
            candidate = self._elf_aarch64_candidate(image, binary, entry, references)
            if candidate is None:
                skipped += 1
                continue
            try:
                provisional = build_aarch64_vm_blob(list(candidate.ops), candidate.entry, candidate.continuation)
            except ValueError:
                skipped += 1
                continue
            cave = self._elf_aarch64_cave(image, candidate, references, function_ranges, len(provisional))
            if cave is None:
                skipped += 1
                continue
            checkpoint = self._create_mutation_checkpoint("virtualize_elf_aarch64")
            if self._validation_manager is not None and checkpoint is None:
                skipped += 1
                continue
            installation = self._install_elf_aarch64_candidate(
                binary, image, candidate, ownership, expected_cave=cave[0]
            )
            if installation is None:
                skipped += 1
                continue
            record = self._record_mutation(
                function_address=candidate.entry,
                start_address=candidate.entry,
                end_address=candidate.continuation - 1,
                original_bytes=candidate.original_bytes,
                mutated_bytes=installation.trampoline,
                original_disasm=f"; complete ELF AArch64 W0 leaf: {len(candidate.ops)} operations + RET X30",
                mutated_disasm=f"; ELF AArch64 VM trampoline -> 0x{installation.cave:x}",
                mutation_kind="code_virtualization",
                metadata={
                    "instructions_count": len(candidate.ops),
                    "affected_instruction_mnemonics": sorted(
                        {
                            name
                            for opcode, name in ((1, "movz"), (2, "movk"), (3, "add"), (4, "sub"))
                            if any(op.opcode == opcode for op in candidate.ops)
                        }
                    ),
                    "bytecode_size": len(installation.blob),
                    "architecture": "aarch64",
                    "candidate_proof": "complete_single_block_w0_leaf_return_x30",
                    "function_instruction_count": len(candidate.ops) + 1,
                    "function_terminator": "ret x30",
                    "loader_contract": "static_elf64_et_exec_no_dynamic_no_relocations_no_unwind",
                },
            )
            try:
                rejected = self._validate_mutation_or_rollback(binary, record, checkpoint)
            except Exception:
                try:
                    self._elf_aarch64_restore(binary, installation)
                finally:
                    if self._records and self._records[-1] is record:
                        self._records.pop()
                raise
            if rejected:
                self._elf_aarch64_restore(binary, installation)
                skipped += 1
                continue
            virtualized += 1
            instructions_total += len(candidate.ops)
            bytecode_total += len(installation.blob)
        return self._bounded_preview_result(
            virtualized=virtualized,
            skipped=skipped,
            instructions=instructions_total,
            bytecode=bytecode_total,
        )

    @staticmethod
    def _elf_arm32_references(binary: Any) -> set[int] | None:
        try:
            references = binary.r2.cmdj("axlj")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if not isinstance(references, list):
            return None
        targets = set()
        for reference in references:
            if not isinstance(reference, dict):
                return None
            target = reference.get("to", reference.get("addr"))
            if not isinstance(target, int):
                return None
            targets.add(target)
        return targets

    def _elf_arm32_candidate(  # noqa: PLR0911, PLR0912
        self, binary: Any, entry: int, references: set[int]
    ) -> _ElfArm32Candidate | None:
        if entry & 3:
            return None
        try:
            functions = binary.r2.cmdj(f"afij @ 0x{entry:x}")
            disassembly = binary.r2.cmdj(f"pdfj @ 0x{entry:x}")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if not isinstance(functions, list) or len(functions) != 1 or not isinstance(disassembly, dict):
            return None
        function, operations = functions[0], disassembly.get("ops")
        if (
            not isinstance(function, dict)
            or not isinstance(operations, list)
            or len(operations) != _A32_FUNCTION_INSTRUCTION_COUNT
        ):
            return None
        try:
            if (
                function.get("addr") != entry
                or function.get("size") != _A32_FUNCTION_SIZE
                or function.get("ninstrs") != _A32_FUNCTION_INSTRUCTION_COUNT
                or function.get("nbbs") != _A32_BASIC_BLOCK_COUNT
                or function.get("edges") != 0
                or function.get("type") != "fcn"
                or function.get("stackframe") != 0
                or int(disassembly.get("addr", -1)) != entry
                or int(disassembly.get("size", -1)) != _A32_FUNCTION_SIZE
            ):
                return None
        except (TypeError, ValueError):
            return None
        original = bytearray()
        immediate: int | None = None
        cursor = entry
        for index, operation in enumerate(operations):
            if not isinstance(operation, dict):
                return None
            try:
                address, size = int(operation["addr"]), int(operation["size"])
                raw = bytes.fromhex(str(operation["bytes"]))
                actual = binary.read_bytes(address, 4)
            except (KeyError, OSError, RuntimeError, TypeError, ValueError):
                return None
            if address != cursor or size != _A32_INSTRUCTION_SIZE or len(raw) != _A32_INSTRUCTION_SIZE or actual != raw:
                return None
            if index == 0:
                word = int.from_bytes(raw, "little")
                if word & _A32_MOV_R0_IMM8_MASK != _A32_MOV_R0_IMM8_OPCODE:
                    return None
                immediate = word & 0xFF
            elif raw != _A32_BX_LR or str(operation.get("type", "")).lower() != "ret":
                return None
            original.extend(raw)
            cursor += 4
        if (
            immediate is None
            or cursor != entry + _A32_FUNCTION_SIZE
            or any(entry < target < cursor for target in references)
        ):
            return None
        return _ElfArm32Candidate(entry, entry + 4, immediate, bytes(original))

    @staticmethod
    def _elf_arm32_branch(source: int, target: int) -> bytes | None:
        displacement = target - (source + 8)
        if displacement & 3 or not -(1 << 25) <= displacement < (1 << 25):
            return None
        return struct.pack("<I", 0xEA000000 | ((displacement >> 2) & 0xFFFFFF))

    @classmethod
    def _build_elf_arm32_vm_blob(cls, cave: int, continuation: int, immediate: int) -> bytes | None:
        if (
            cave & (_A32_INSTRUCTION_SIZE - 1)
            or continuation & (_A32_INSTRUCTION_SIZE - 1)
            or not 0 <= immediate <= _A32_IMMEDIATE_MAX
            or cave + 40 > _ELF32_MAX_ADDRESS
        ):
            return None
        try:
            return build_macho_arm32_vm_blob(cave, continuation, immediate)
        except ValueError:
            return None

    def _elf_arm32_cave(
        self, image: _ElfArm32Image, candidate: _ElfArm32Candidate, references: set[int], blob_size: int
    ) -> tuple[int, bytes] | None:
        if not 0 < blob_size <= _A32_VM_MAX_CAVE_SIZE or blob_size % 4:
            return None
        best: tuple[int, bytes] | None = None
        best_size = 0
        offset = 0
        while offset + blob_size <= image.text_size:
            if image.text_bytes[offset : offset + 4] != _A32_NOP:
                offset += 4
                continue
            start = offset
            while offset + 4 <= image.text_size and image.text_bytes[offset : offset + 4] == _A32_NOP:
                offset += 4
            address = image.text_address + start
            end = image.text_address + offset
            if (
                end - address >= blob_size
                and not any(address <= target < end for target in references)
                and self._elf_arm32_branch(candidate.entry, address) is not None
                and self._elf_arm32_branch(address + 28, candidate.continuation) is not None
                and end - address > best_size
            ):
                best = (address, image.text_bytes[start : start + blob_size])
                best_size = end - address
        return best

    @staticmethod
    def _elf_arm32_restore(binary: Any, installation: _ElfArm32Installation) -> None:
        errors: list[Exception] = []
        for address, original in (
            (installation.entry, installation.original_entry),
            (installation.cave, installation.original_cave),
        ):
            try:
                if not binary.write_bytes(address, original) or binary.read_bytes(address, len(original)) != original:
                    errors.append(RuntimeError(f"rollback mismatch at 0x{address:x}"))
            except Exception as error:
                errors.append(error)
        if errors:
            raise RuntimeError("ELF ARM32/A32 CodeVirtualization rollback verification failed") from errors[0]

    def _install_elf_arm32_candidate(  # noqa: PLR0911
        self,
        binary: Any,
        image: _ElfArm32Image,
        candidate: _ElfArm32Candidate,
        references: set[int],
        expected_cave: int,
    ) -> _ElfArm32Installation | None:
        try:
            provisional = self._build_elf_arm32_vm_blob(candidate.entry, candidate.continuation, candidate.immediate)
            if provisional is None:
                return None
            cave = self._elf_arm32_cave(image, candidate, references, len(provisional))
            if cave is None or cave[0] != expected_cave:
                return None
            cave_address, cave_original = cave
            blob = self._build_elf_arm32_vm_blob(cave_address, candidate.continuation, candidate.immediate)
            if blob is None:
                return None
            branch = self._elf_arm32_branch(candidate.entry, cave_address)
            if branch is None or len(cave_original) != len(blob):
                return None
            if binary.read_bytes(candidate.entry, 4) != candidate.original[:4]:
                return None
            if binary.read_bytes(cave_address, len(blob)) != cave_original:
                return None
            installation = _ElfArm32Installation(
                candidate.entry,
                cave_address,
                candidate.original[:4],
                cave_original,
                branch,
                blob,
            )
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        try:
            if not binary.write_bytes(cave_address, blob) or binary.read_bytes(cave_address, len(blob)) != blob:
                self._elf_arm32_restore(binary, installation)
                return None
            if (
                not binary.write_bytes(candidate.entry, branch)
                or binary.read_bytes(candidate.entry, _A32_INSTRUCTION_SIZE) != branch
            ):
                self._elf_arm32_restore(binary, installation)
                return None
        except Exception:
            self._elf_arm32_restore(binary, installation)
            return None
        return installation

    def _apply_elf_arm32_a32_preview(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0912, PLR0915
        """Virtualize only complete static ELF32 ARM A32 MOV-immediate leaf functions."""
        self._reset_random()
        image = self._elf_arm32_a32_text_image(binary)
        if image is None:
            return self._bounded_preview_result(skipped=1)
        try:
            binary.analyze("aaa")
            functions = binary.get_functions()
            references = self._elf_arm32_references(binary)
        except (AttributeError, BrokenPipeError, OSError, RuntimeError, TypeError, ValueError):
            return self._bounded_preview_result(skipped=1)
        if not isinstance(functions, list) or references is None:
            return self._bounded_preview_result(skipped=1)
        virtualized = skipped = bytecode_total = 0
        for function in sorted(
            (item for item in functions if isinstance(item, dict) and isinstance(item.get("addr"), int)),
            key=lambda item: int(item["addr"]),
        ):
            if virtualized >= self.max_functions:
                break
            entry = int(function["addr"])
            if int(function.get("size", 0)) > self.max_function_size:
                continue
            if self._rng_for_address(entry).random() > self.probability:
                skipped += 1
                continue
            candidate = self._elf_arm32_candidate(binary, entry, references)
            if candidate is None:
                skipped += 1
                continue
            provisional = self._build_elf_arm32_vm_blob(candidate.entry, candidate.continuation, candidate.immediate)
            if provisional is None:
                skipped += 1
                continue
            cave = self._elf_arm32_cave(image, candidate, references, len(provisional))
            if cave is None:
                skipped += 1
                continue
            checkpoint = self._create_mutation_checkpoint("virtualize_elf_arm32_a32")
            if self._validation_manager is not None and checkpoint is None:
                skipped += 1
                continue
            installation = self._install_elf_arm32_candidate(binary, image, candidate, references, cave[0])
            if installation is None:
                skipped += 1
                continue
            record = self._record_mutation(
                function_address=candidate.entry,
                start_address=candidate.entry,
                end_address=candidate.entry + 3,
                original_bytes=installation.original_entry,
                mutated_bytes=installation.trampoline,
                original_disasm="mov r0, #imm8; bx lr (complete A32 leaf)",
                mutated_disasm=f"b 0x{installation.cave:x} (ELF A32 VM preview)",
                mutation_kind="code_virtualization",
                metadata={
                    "instructions_count": 1,
                    "affected_instruction_mnemonics": ["mov"],
                    "bytecode_size": len(installation.blob),
                    "architecture": "arm32_a32",
                    "candidate_proof": "complete_single_block_mov_r0_imm8_bx_lr",
                    "function_instruction_count": 2,
                    "function_terminator": "bx lr",
                    "loader_contract": "static_elf_et_exec_no_dynamic_no_relocations_no_unwind",
                },
            )
            try:
                rejected = self._validate_mutation_or_rollback(binary, record, checkpoint)
            except Exception:
                self._elf_arm32_restore(binary, installation)
                raise
            if rejected:
                self._elf_arm32_restore(binary, installation)
                skipped += 1
                continue
            virtualized += 1
            bytecode_total += len(installation.blob)
        return self._bounded_preview_result(
            virtualized=virtualized,
            skipped=skipped,
            instructions=virtualized,
            bytecode=bytecode_total,
        )

    def _apply_aarch64_preview(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0912, PLR0915
        """Virtualize only complete AArch64 leaf functions admitted by the target contract."""
        self._reset_random()
        if validate_aarch64_target(binary) is None:
            return self._bounded_preview_result(skipped=1)
        try:
            binary.analyze("aaa")
            references = binary.r2.cmdj("axlj")
            functions = binary.get_functions()
        except (AttributeError, BrokenPipeError, OSError, RuntimeError, TypeError, ValueError):
            return self._bounded_preview_result(skipped=1)
        if not isinstance(references, list) or not isinstance(functions, list):
            return self._bounded_preview_result(skipped=1)
        reference_targets: set[int] = set()
        for reference in references:
            if not isinstance(reference, dict):
                return self._bounded_preview_result(skipped=1)
            target = reference.get("to", reference.get("addr"))
            if not isinstance(target, int):
                return self._bounded_preview_result(skipped=1)
            reference_targets.add(target)

        virtualized = skipped = instructions_total = bytecode_total = 0
        for function in sorted(
            (item for item in functions if isinstance(item, dict) and isinstance(item.get("addr"), int)),
            key=lambda item: int(item["addr"]),
        ):
            if virtualized >= self.max_functions:
                break
            entry = int(function["addr"])
            if int(function.get("size", 0)) > self.max_function_size:
                continue
            if self._rng_for_address(entry).random() > self.probability:
                skipped += 1
                continue
            candidate = find_aarch64_candidate(binary, entry)
            if candidate is None or any(
                candidate.entry < target < candidate.continuation for target in reference_targets
            ):
                skipped += 1
                continue
            try:
                provisional = build_aarch64_vm_blob(list(candidate.ops), candidate.entry, candidate.continuation)
            except ValueError:
                skipped += 1
                continue
            cave = predict_aarch64_cave(binary, candidate, len(provisional))
            if cave is None:
                skipped += 1
                continue
            checkpoint = self._create_mutation_checkpoint("virtualize_aarch64")
            if self._validation_manager is not None and checkpoint is None:
                skipped += 1
                continue
            installation = install_aarch64_candidate(binary, candidate)
            if installation is None or installation.cave != cave[0]:
                if installation is not None:
                    restore_aarch64_installation(binary, installation)
                skipped += 1
                continue
            try:
                mutated = binary.read_bytes(candidate.entry, len(installation.trampoline))
                cave_after = binary.read_bytes(installation.cave, len(installation.blob))
            except Exception:
                restore_aarch64_installation(binary, installation)
                skipped += 1
                continue
            if mutated != installation.trampoline or cave_after != installation.blob:
                restore_aarch64_installation(binary, installation)
                skipped += 1
                continue
            mnemonic_names = {1: "movz", 2: "movk", 3: "add", 4: "sub"}
            record = self._record_mutation(
                function_address=candidate.entry,
                start_address=candidate.entry,
                end_address=candidate.continuation - 1,
                original_bytes=candidate.original_bytes,
                mutated_bytes=mutated,
                original_disasm=f"; complete AArch64 W0 leaf: {len(candidate.ops)} operations + RET X30",
                mutated_disasm=f"; AArch64 VM trampoline -> 0x{installation.cave:x}",
                mutation_kind="code_virtualization",
                metadata={
                    "instructions_count": len(candidate.ops),
                    "affected_instruction_mnemonics": sorted({mnemonic_names[op.opcode] for op in candidate.ops}),
                    "bytecode_size": len(installation.blob),
                    "architecture": "aarch64",
                    "candidate_proof": "complete_single_block_w0_leaf_return_x30",
                    "function_instruction_count": len(candidate.ops) + 1,
                    "function_terminator": "ret x30",
                },
            )
            try:
                rejected = self._validate_mutation_or_rollback(binary, record, checkpoint)
            except Exception:
                restore_aarch64_installation(binary, installation)
                if self._records and self._records[-1] is record:
                    self._records.pop()
                raise
            if rejected:
                restore_aarch64_installation(binary, installation)
                skipped += 1
                continue
            virtualized += 1
            instructions_total += len(candidate.ops)
            bytecode_total += len(installation.blob)
        return self._bounded_preview_result(
            virtualized=virtualized,
            skipped=skipped,
            instructions=instructions_total,
            bytecode=bytecode_total,
        )

    def _apply_macho_arm32_a32_preview(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0912, PLR0915
        """Virtualize only complete static Mach-O A32 MOV-immediate leaf functions."""
        self._reset_random()
        try:
            binary.analyze("aaa")
            functions = binary.get_functions()
        except (AttributeError, BrokenPipeError, OSError, RuntimeError, TypeError, ValueError):
            return self._bounded_preview_result(skipped=1)
        if not isinstance(functions, list):
            return self._bounded_preview_result(skipped=1)

        virtualized = skipped = bytecode_total = 0
        for function in sorted(
            (item for item in functions if isinstance(item, dict) and isinstance(item.get("addr"), int)),
            key=lambda item: int(item["addr"]),
        ):
            if virtualized >= self.max_functions:
                break
            entry = int(function["addr"])
            if int(function.get("size", 0)) > self.max_function_size:
                continue
            if self._rng_for_address(entry).random() > self.probability:
                skipped += 1
                continue
            candidate = find_macho_arm32_candidate(binary, entry)
            if candidate is None:
                skipped += 1
                continue
            try:
                provisional = build_macho_arm32_vm_blob(
                    candidate.entry, candidate.continuation, candidate.immediate, candidate.runtime_bias
                )
            except ValueError:
                skipped += 1
                continue
            cave = find_macho_arm32_cave(binary, candidate, len(provisional))
            if cave is None:
                skipped += 1
                continue
            checkpoint = self._create_mutation_checkpoint("virtualize_macho_arm32_a32")
            if self._validation_manager is not None and checkpoint is None:
                skipped += 1
                continue
            installation = install_macho_arm32_candidate(binary, candidate, expected_cave=cave[0])
            if installation is None:
                skipped += 1
                continue
            try:
                entry_after = binary.read_bytes(candidate.entry, len(installation.trampoline))
                cave_after = binary.read_bytes(installation.cave, len(installation.blob))
            except Exception:
                restore_macho_arm32_installation(binary, installation)
                skipped += 1
                continue
            if entry_after != installation.trampoline or cave_after != installation.blob:
                restore_macho_arm32_installation(binary, installation)
                skipped += 1
                continue
            record = self._record_mutation(
                function_address=candidate.entry,
                start_address=candidate.entry,
                end_address=candidate.entry + 3,
                original_bytes=installation.original_entry,
                mutated_bytes=entry_after,
                original_disasm="mov r0, #imm8; bx lr (complete A32 leaf)",
                mutated_disasm=f"b 0x{installation.cave:x} (Mach-O A32 VM preview)",
                mutation_kind="code_virtualization",
                metadata={
                    "instructions_count": 1,
                    "affected_instruction_mnemonics": ["mov"],
                    "bytecode_size": len(installation.blob),
                    "architecture": "arm32_a32",
                    "candidate_proof": "complete_single_block_mov_r0_imm8_bx_lr",
                    "function_instruction_count": 2,
                    "function_terminator": "bx lr",
                    "loader_contract": "static_macho_execute_non_pie_no_dyld_fixups",
                },
            )
            try:
                rejected = self._validate_mutation_or_rollback(binary, record, checkpoint)
            except Exception:
                restore_macho_arm32_installation(binary, installation)
                if self._records and self._records[-1] is record:
                    self._records.pop()
                raise
            if rejected:
                restore_macho_arm32_installation(binary, installation)
                skipped += 1
                continue
            virtualized += 1
            bytecode_total += len(installation.blob)
        return self._bounded_preview_result(
            virtualized=virtualized,
            skipped=skipped,
            instructions=virtualized,
            bytecode=bytecode_total,
        )

    @staticmethod
    def _pe_armnt_fixed_image_base(binary: Any) -> int | None:  # noqa: PLR0911
        """Validate the PE32 ARMNT fixed-base loader assumptions for absolute VM literals."""
        try:
            header = read_pe_header(binary.path)
            if (
                header is None
                or header["machine"] != _PE_ARMNT_MACHINE
                or header["is_pe32_plus"]
                or not int(header["characteristics"]) & _PE_RELOCS_STRIPPED
                or int(header["size_optional"]) < _PE32_OPTIONAL_HEADER_MIN_SIZE + (_PE_DIRECTORY_RELOCATIONS + 1) * 8
            ):
                return None
            image = binary.path.read_bytes()
            optional_offset = int(header["optional_header_offset"])
            optional_size = int(header["size_optional"])
            optional = image[optional_offset : optional_offset + optional_size]
            if len(optional) != optional_size or int.from_bytes(optional[:2], "little") != _PE32_MAGIC:
                return None
            dll_characteristics = int.from_bytes(optional[70:72], "little")
            if dll_characteristics & _PE_DLL_DYNAMIC_BASE:
                return None
            directory_count = int.from_bytes(optional[92:96], "little")
            directory_end = _PE32_OPTIONAL_HEADER_MIN_SIZE + directory_count * 8
            if directory_count <= _PE_DIRECTORY_RELOCATIONS or directory_end > optional_size:
                return None
            reloc_offset = _PE32_OPTIONAL_HEADER_MIN_SIZE + _PE_DIRECTORY_RELOCATIONS * 8
            if any(optional[reloc_offset : reloc_offset + 8]):
                return None
            image_base = int.from_bytes(optional[28:32], "little")
            image_size = int.from_bytes(optional[56:60], "little")
            if not image_base or image_base & 0xFFFF or image_base + image_size > 1 << 32:
                return None
            return image_base
        except (AttributeError, OSError, TypeError, ValueError, KeyError):
            return None

    @staticmethod
    def _pe_armnt_rva(address: int, image_base: int) -> int:
        """Normalize radare2's RVA or preferred-base VA coordinates."""
        return address - image_base if address >= image_base else address

    @staticmethod
    def _pe_armnt_r2_address_bias(binary: Any, image_base: int) -> int | None:
        """Resolve whether radare2 addresses this PE as RVAs or preferred-base VAs."""
        try:
            r2_text = [section for section in binary.r2.cmdj("iSj") or [] if str(section.get("name", "")) == ".text"]
            pe_text = [
                section for section in PEHandler(binary.path).get_sections() if str(section.get("name", "")) == ".text"
            ]
            if len(r2_text) != 1 or len(pe_text) != 1:
                return None
            r2_address = int(r2_text[0]["vaddr"])
            section_rva = int(pe_text[0]["virtual_address"])
        except (AttributeError, OSError, TypeError, ValueError, KeyError):
            return None
        bias = r2_address - section_rva
        if bias not in {0, image_base} or CodeVirtualizationPass._pe_armnt_rva(r2_address, image_base) != section_rva:
            return None
        return bias

    @staticmethod
    def _prove_armnt_thumb_complete_function(  # noqa: PLR0911, PLR0913
        binary: Any,
        function: dict[str, Any],
        blocks: list[dict[str, Any]],
        xrefs: list[dict[str, Any]],
        *,
        image_base: int,
        r2_address_bias: int,
    ) -> tuple[int, bytes] | None:
        """Accept only the complete one-block MOVS r0,#imm8; NOP; BX LR function."""
        raw_start = function.get("addr")
        start = CodeVirtualizationPass._pe_armnt_rva(raw_start, image_base) if isinstance(raw_start, int) else None
        if (
            not isinstance(start, int)
            or raw_start != start + r2_address_bias
            or function.get("size") != _ARM32_FUNCTION_SIZE
            or len(blocks) != 1
            or not isinstance(blocks[0].get("addr"), int)
            or CodeVirtualizationPass._pe_armnt_rva(int(blocks[0]["addr"]), image_base) != start
            or blocks[0].get("size") != _ARM32_FUNCTION_SIZE
        ):
            return None
        try:
            disassembly = binary.r2.cmdj(f"pdfj @ {raw_start}") or {}
        except (AttributeError, BrokenPipeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        instructions = disassembly.get("ops", []) if isinstance(disassembly, dict) else []
        if not isinstance(instructions, list) or len(instructions) != _ARM32_FUNCTION_INSTRUCTION_COUNT:
            return None
        mov, nop, ret = instructions
        if not all(isinstance(item, dict) for item in (mov, nop, ret)):
            return None
        if (
            not isinstance(mov.get("addr"), int)
            or CodeVirtualizationPass._pe_armnt_rva(int(mov["addr"]), image_base) != start
            or mov.get("size") != _ARM32_INSTRUCTION_SIZE
            or mov.get("type") != "mov"
            or not str(mov.get("opcode", "")).lower().startswith("movs r0,")
            or not isinstance(nop.get("addr"), int)
            or CodeVirtualizationPass._pe_armnt_rva(int(nop["addr"]), image_base) != start + 2
            or nop.get("size") != _ARM32_INSTRUCTION_SIZE
            or nop.get("bytes") != _ARM32_NOP.hex()
            or nop.get("type") != "null"
            or not isinstance(ret.get("addr"), int)
            or CodeVirtualizationPass._pe_armnt_rva(int(ret["addr"]), image_base) != start + 4
            or ret.get("size") != _ARM32_INSTRUCTION_SIZE
            or ret.get("bytes") != _ARM32_BX_LR.hex()
            or ret.get("type") != "ret"
            or str(ret.get("opcode", "")).lower() != "bx lr"
        ):
            return None
        try:
            mov_bytes = bytes.fromhex(mov.get("bytes", ""))
        except (TypeError, ValueError):
            return None
        if (
            len(mov_bytes) != _ARM32_INSTRUCTION_SIZE
            or int.from_bytes(mov_bytes, "little") & _ARM32_MOVS_R0_MASK != _ARM32_MOVS_R0_OPCODE
        ):
            return None
        if binary.read_bytes(raw_start, _ARM32_FUNCTION_SIZE) != mov_bytes + _ARM32_NOP + _ARM32_BX_LR:
            return None
        for reference in xrefs:
            target = reference.get("to", reference.get("addr"))
            if not isinstance(target, int):
                return None
            target_rva = CodeVirtualizationPass._pe_armnt_rva(target, image_base)
            if start < target_rva < start + _ARM32_FUNCTION_SIZE:
                return None
        return start, mov_bytes + _ARM32_NOP + _ARM32_BX_LR

    @staticmethod
    def _find_pe_armnt_thumb_cave(
        binary: Any, image_base: int, xrefs: list[dict[str, Any]], r2_address_bias: int
    ) -> tuple[int, int] | None:
        """Find aligned file-backed executable Thumb NOP padding immediately after BX LR."""
        image = binary.path.read_bytes()
        targets: set[int] = set()
        for reference in xrefs:
            target = reference.get("to", reference.get("addr"))
            if not isinstance(target, int):
                return None
            targets.add(CodeVirtualizationPass._pe_armnt_rva(target, image_base))
        candidates: list[tuple[int, int]] = []
        try:
            sections = PEHandler(binary.path).get_sections()
            for section in sections:
                characteristics = int(section.get("characteristics", 0))
                raw_size = int(section.get("raw_size", 0))
                file_offset = int(section.get("offset", -1))
                section_rva = int(section.get("virtual_address", -1))
                virtual_size = int(section.get("virtual_size", 0))
                if (
                    not characteristics & 0x20000000
                    or raw_size < _ARM32_VM_PATCH_SIZE
                    or file_offset < 0
                    or section_rva < 0
                    or file_offset + raw_size > len(image)
                    or section_rva + raw_size > 1 << 32
                ):
                    continue
                raw = image[file_offset : file_offset + raw_size]
                for offset in range(0, len(raw) - 2, 2):
                    if raw[offset : offset + 2] != _ARM32_BX_LR:
                        continue
                    cave_rva = (section_rva + offset + 2 + 3) & ~3
                    cave_offset = cave_rva - section_rva
                    cave_end = cave_offset
                    while raw[cave_end : cave_end + 2] == _ARM32_NOP:
                        cave_end += 2
                    cave_size = min(cave_end - cave_offset, _ARM32_MAX_CAVE_SIZE)
                    if (
                        cave_offset < offset + 2
                        or cave_size < _ARM32_VM_PATCH_SIZE
                        or cave_rva + cave_size > section_rva + max(virtual_size, raw_size)
                        or any(cave_rva <= target < cave_rva + cave_size for target in targets)
                    ):
                        continue
                    if binary.read_bytes(cave_rva + r2_address_bias, cave_size) != raw[cave_offset:cave_end]:
                        continue
                    candidates.append((cave_rva, cave_size))
        except (AttributeError, OSError, TypeError, ValueError, KeyError):
            return None
        return max(candidates, key=lambda item: (item[1], -item[0])) if candidates else None

    @staticmethod
    def _restore_pe_armnt_thumb_patch(binary: Any, start: int, original: bytes, patch: Any) -> None:
        """Restore and verify entry and cave independently, collecting every failure."""
        sites = (
            (start, original, "entry"),
            (patch.cave_address, patch.cave_original, "cave"),
        )
        errors: list[Exception] = []
        for address, expected, description in sites:
            try:
                write_ok = bool(binary.write_bytes(address, expected))
            except Exception as error:
                write_ok = False
                errors.append(error)
            if not write_ok:
                errors.append(OSError(f"ARMNT Thumb {description} rollback write failed"))
            try:
                actual = binary.read_bytes(address, len(expected))
                if actual != expected:
                    errors.append(OSError(f"ARMNT Thumb {description} rollback read-back mismatch"))
            except Exception as error:
                errors.append(error)
        if errors:
            raise RuntimeError(f"ARMNT Thumb rollback could not verify both sites: {errors}") from errors[0]

    def _apply_pe_armnt_thumb_preview(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0911, PLR0912, PLR0915
        """Virtualize only complete fixed-base ARMNT Thumb MOVS/NOP/return functions."""
        self._reset_random()
        image_base = self._pe_armnt_fixed_image_base(binary)
        if image_base is None:
            return self._bounded_preview_result(skipped=1)
        try:
            binary.analyze("aaa")
            xrefs = binary.r2.cmdj("axlj")
            functions = binary.get_functions()
        except (AttributeError, BrokenPipeError, OSError, RuntimeError, TypeError, ValueError):
            return self._bounded_preview_result(skipped=1)
        if not isinstance(xrefs, list) or not isinstance(functions, list):
            return self._bounded_preview_result(skipped=1)
        r2_address_bias = self._pe_armnt_r2_address_bias(binary, image_base)
        if r2_address_bias is None:
            return self._bounded_preview_result(skipped=1)
        if any(
            not isinstance(reference, dict) or not isinstance(reference.get("to", reference.get("addr")), int)
            for reference in xrefs
        ):
            return self._bounded_preview_result(skipped=1)
        cave = self._find_pe_armnt_thumb_cave(binary, image_base, xrefs, r2_address_bias)
        if cave is None:
            return self._bounded_preview_result(skipped=1)
        virtualized = skipped = 0
        instructions_total = bytecode_total = 0
        valid_functions = [item for item in functions if isinstance(item, dict) and isinstance(item.get("addr"), int)]
        for raw_function in sorted(
            valid_functions,
            key=lambda item: self._pe_armnt_rva(int(item["addr"]), image_base),
        ):
            address = self._pe_armnt_rva(int(raw_function["addr"]), image_base)
            function = {**raw_function, "addr": address}
            r2_address = int(raw_function["addr"])
            if int(function.get("size", 0)) > self.max_function_size:
                continue
            if self._rng_for_address(address).random() > self.probability:
                skipped += 1
                continue
            try:
                blocks = binary.get_basic_blocks(r2_address)
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                skipped += 1
                continue
            if not isinstance(blocks, list):
                skipped += 1
                continue
            proved = self._prove_armnt_thumb_complete_function(
                binary,
                raw_function,
                blocks,
                xrefs,
                image_base=image_base,
                r2_address_bias=r2_address_bias,
            )
            if proved is None:
                skipped += 1
                continue
            start, original = proved
            if start < cave[0] + cave[1] and cave[0] < start + len(original):
                skipped += 1
                continue
            checkpoint = self._create_mutation_checkpoint("virtualize_pe_armnt_thumb")
            if self._validation_manager is not None and checkpoint is None:
                skipped += 1
                continue
            patch = build_thumb_vm_patch(
                entry_address=start + r2_address_bias,
                continuation_address=start + r2_address_bias + _ARM32_ENTRY_SIZE,
                cave_address=cave[0] + r2_address_bias,
                runtime_bias=image_base - r2_address_bias,
                entry_original=original[:_ARM32_ENTRY_SIZE],
                cave_original=binary.read_bytes(cave[0] + r2_address_bias, _ARM32_VM_PATCH_SIZE),
            )
            if patch is None or not apply_thumb_vm_patch(binary, patch):
                skipped += 1
                continue
            trampoline = patch.entry_replacement + original[_ARM32_ENTRY_SIZE:]
            try:
                mutated = binary.read_bytes(patch.entry_address, len(original))
                cave_after_install = binary.read_bytes(patch.cave_address, len(patch.cave_replacement))
            except Exception:
                self._restore_pe_armnt_thumb_patch(binary, patch.entry_address, original, patch)
                skipped += 1
                continue
            if mutated != trampoline or cave_after_install != patch.cave_replacement:
                self._restore_pe_armnt_thumb_patch(binary, patch.entry_address, original, patch)
                skipped += 1
                continue
            record = self._record_mutation(
                function_address=start,
                start_address=start,
                end_address=start + len(original) - 1,
                original_bytes=original,
                mutated_bytes=mutated,
                original_disasm="; complete function: MOVS r0,#imm8; NOP; BX LR",
                mutated_disasm=f"; Thumb VM trampoline -> 0x{cave[0]:x}",
                mutation_kind="code_virtualization",
                metadata={
                    "instructions_count": 1,
                    "affected_instruction_mnemonics": ["movs"],
                    "bytecode_size": 3,
                    "architecture": "arm32-thumb",
                    "candidate_proof": "complete_single_block_movs_nop_bx_lr",
                    "function_instruction_count": 3,
                    "function_terminator": "bx lr",
                    "runtime_base": image_base,
                },
            )
            try:
                rejected = self._validate_mutation_or_rollback(binary, record, checkpoint)
            except Exception:
                self._restore_pe_armnt_thumb_patch(binary, patch.entry_address, original, patch)
                if self._records and self._records[-1] is record:
                    self._records.pop()
                raise
            if rejected:
                try:
                    entry_after_rollback = binary.read_bytes(patch.entry_address, len(original))
                    cave_after_rollback = binary.read_bytes(patch.cave_address, len(patch.cave_original))
                except Exception:
                    self._restore_pe_armnt_thumb_patch(binary, patch.entry_address, original, patch)
                    skipped += 1
                    continue
                if entry_after_rollback != original or cave_after_rollback != patch.cave_original:
                    self._restore_pe_armnt_thumb_patch(binary, patch.entry_address, original, patch)
                skipped += 1
                continue
            virtualized += 1
            instructions_total += 1
            bytecode_total += 3
            break
        return self._bounded_preview_result(
            virtualized=virtualized,
            skipped=skipped,
            instructions=instructions_total,
            bytecode=bytecode_total,
        )

    @staticmethod
    def _prove_x86_32_complete_function(  # noqa: PLR0911
        binary: Any,
        function: dict[str, Any],
        blocks: list[dict[str, Any]],
        xrefs: list[dict[str, Any]],
    ) -> _Ia32Run | None:
        """Accept only a whole one-block ``mov eax, imm32`` function plus ``ret``."""
        start = function.get("addr")
        function_size = function.get("size")
        if (
            not isinstance(start, int)
            or not isinstance(function_size, int)
            or function_size < _X86_32_MIN_FUNCTION_SIZE
            or len(blocks) != 1
            or blocks[0].get("addr") != start
            or blocks[0].get("size") != function_size
        ):
            return None
        try:
            disassembly = binary.r2.cmdj(f"pdfj @ {start}") or {}
        except (AttributeError, BrokenPipeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        instructions = disassembly.get("ops", []) if isinstance(disassembly, dict) else []
        if not isinstance(instructions, list) or len(instructions) < _X86_32_MIN_DISASM_INSTRUCTIONS:
            return None
        terminal = instructions[-1]
        if (
            not isinstance(terminal, dict)
            or terminal.get("addr") != start + function_size - 1
            or terminal.get("size") != _X86_32_RET_SIZE
            or terminal.get("type") != "ret"
            or terminal.get("bytes") != "c3"
        ):
            return None
        immediates: list[int] = []
        body = bytearray()
        cursor = start
        for instruction in instructions[:-1]:
            if (
                not isinstance(instruction, dict)
                or instruction.get("addr") != cursor
                or instruction.get("type") != "mov"
                or instruction.get("size") != _X86_32_MOV_IMM_SIZE
                or not isinstance(instruction.get("opcode"), str)
                or not instruction["opcode"].lower().startswith("mov eax,")
            ):
                return None
            encoded = instruction.get("bytes")
            try:
                raw = bytes.fromhex(encoded) if isinstance(encoded, str) else b""
            except ValueError:
                return None
            if len(raw) != _X86_32_MOV_IMM_SIZE or raw[0] != _X86_32_MOV_EAX_IMM_OPCODE:
                return None
            immediates.append(int.from_bytes(raw[1:], "little"))
            body.extend(raw)
            cursor += _X86_32_MOV_IMM_SIZE
        if not immediates or cursor != terminal["addr"] or cursor - start < _TRAMPOLINE_SIZE:
            return None
        if binary.read_bytes(start, len(body)) != bytes(body):
            return None
        for reference in xrefs:
            target = reference.get("to", reference.get("addr"))
            if not isinstance(target, int) or start < target <= cursor:
                return None
        return _Ia32Run(start, cursor, tuple(immediates), bytes(body))

    def _apply_x86_32_fixed_image_preview(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0911, PLR0912, PLR0915
        """Apply only after proving the whole target function and install sites."""
        self._reset_random()
        cave = find_x86_32_fixed_image_cave(binary)
        runtime_bias = x86_32_fixed_image_runtime_bias(binary)
        if cave is None or runtime_bias is None:
            return self._bounded_preview_result(skipped=1)
        try:
            binary.analyze("aaa")
            entrypoints = binary.r2.cmdj("iej")
            xrefs = binary.r2.cmdj("axlj")
            functions = binary.get_functions()
        except (AttributeError, BrokenPipeError, OSError, RuntimeError, TypeError, ValueError):
            return self._bounded_preview_result(skipped=1)
        if not isinstance(entrypoints, list) or not isinstance(xrefs, list) or not isinstance(functions, list):
            return self._bounded_preview_result(skipped=1)
        for reference in xrefs:
            if not isinstance(reference, dict):
                return self._bounded_preview_result(skipped=1)
            target = reference.get("to", reference.get("addr"))
            if not isinstance(target, int):
                return self._bounded_preview_result(skipped=1)
            if cave[0] <= target < cave[0] + cave[1]:
                return self._bounded_preview_result(skipped=1)
        entry_addresses = {
            item.get("vaddr") for item in entrypoints if isinstance(item, dict) and isinstance(item.get("vaddr"), int)
        }
        virtualized = instructions_total = bytecode_total = skipped = 0
        for function in sorted(functions, key=lambda item: int(item.get("addr", 0))):
            if virtualized >= self.max_functions:
                break
            address = function.get("addr")
            if (
                not isinstance(address, int)
                or address in entry_addresses
                or int(function.get("size", 0)) > self.max_function_size
            ):
                continue
            if self._rng_for_address(address).random() > self.probability:
                skipped += 1
                continue
            try:
                blocks = binary.get_basic_blocks(address)
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                skipped += 1
                continue
            if not isinstance(blocks, list):
                skipped += 1
                continue
            run = self._prove_x86_32_complete_function(binary, function, blocks, xrefs)
            if run is None or not (run.continuation - run.start >= _TRAMPOLINE_SIZE):
                skipped += 1
                continue
            if not (cave[0] + cave[1] <= run.start or run.continuation <= cave[0]):
                skipped += 1
                continue
            try:
                blob = build_x86_32_blob(
                    cave[0] + runtime_bias,
                    run.continuation + runtime_bias,
                    run.immediates,
                )
            except ValueError:
                skipped += 1
                continue
            checkpoint = self._create_mutation_checkpoint("virtualize_x86_32")
            if self._validation_manager is not None and checkpoint is None:
                skipped += 1
                continue
            if not install_x86_32_blob(binary, run.start, run.original_bytes, cave, blob):
                skipped += 1
                continue
            trampoline = b"\xe9" + struct.pack("<i", cave[0] - (run.start + _TRAMPOLINE_SIZE))
            trampoline += b"\x90" * (len(run.original_bytes) - _TRAMPOLINE_SIZE)
            try:
                mutated = binary.read_bytes(run.start, len(run.original_bytes))
                if mutated != trampoline:
                    raise OSError("IA-32 post-install trampoline read-back mismatch")
            except Exception as exc:
                try:
                    restore_x86_32_installation(binary, run.start, run.original_bytes, cave, blob)
                except Exception as rollback_exc:
                    raise RuntimeError("IA-32 post-install rollback verification failed") from rollback_exc
                logger.warning("IA-32 installation did not pass post-install verification: %s", exc)
                skipped += 1
                continue
            record = self._record_mutation(
                function_address=run.start,
                start_address=run.start,
                end_address=run.continuation - 1,
                original_bytes=run.original_bytes,
                mutated_bytes=mutated,
                original_disasm=f"; complete function: {len(run.immediates)} MOV EAX immediates + RET",
                mutated_disasm=f"; IA-32 VM trampoline -> 0x{cave[0]:x}",
                mutation_kind="code_virtualization",
                metadata={
                    "instructions_count": len(run.immediates),
                    "affected_instruction_mnemonics": ["mov"],
                    "bytecode_size": len(blob) - 44,
                    "architecture": "x86-32",
                    "candidate_proof": "complete_single_block_mov_eax_imm32_return",
                    "function_instruction_count": len(run.immediates) + 1,
                    "function_terminator": "ret",
                    "runtime_base": runtime_bias,
                },
            )
            try:
                rejected = self._validate_mutation_or_rollback(binary, record, checkpoint)
            except Exception as validation_error:
                try:
                    self._rollback_mutation(binary, checkpoint)
                except Exception as rollback_error:
                    raise rollback_error from validation_error
                if self._records and self._records[-1] is record:
                    self._records.pop()
                raise
            if rejected:
                skipped += 1
                continue
            virtualized += 1
            instructions_total += len(run.immediates)
            bytecode_total += len(blob) - 44
        return self._bounded_preview_result(
            virtualized=virtualized,
            skipped=skipped,
            instructions=instructions_total,
            bytecode=bytecode_total,
        )

    def _apply_fixed_base_cave_preview(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0912
        """Apply one straight-line non-entry run to a strict fixed-image profile."""
        self._reset_random()
        image_format = str(binary.get_arch_info().get("format", "")).lower()
        supported_image = (
            is_pe_fixed_base_preview_target(binary)
            if image_format.startswith("pe")
            else is_macho_x64_fixed_image_preview_target(binary)
        )
        if not supported_image:
            return self._bounded_preview_result(skipped=1)
        binary.analyze("aaa")
        entrypoints = binary.r2.cmdj("iej")
        xrefs = binary.r2.cmdj("axlj")
        if not isinstance(entrypoints, list) or not isinstance(xrefs, list):
            return self._bounded_preview_result(skipped=1)
        entry_addresses = {
            item.get("vaddr") for item in entrypoints if isinstance(item, dict) and isinstance(item.get("vaddr"), int)
        }
        try:
            functions = binary.get_functions()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return self._bounded_preview_result(skipped=1)

        virtualized = instructions_total = bytecode_total = skipped = 0
        for function in sorted(functions, key=lambda item: int(item.get("addr", 0))):
            if virtualized >= self.max_functions:
                break
            address = function.get("addr")
            if (
                not isinstance(address, int)
                or address in entry_addresses
                or int(function.get("size", 0)) < _PE_MIN_TARGET_FUNCTION_SIZE
            ):
                continue
            rng = self._rng_for_address(address)
            if rng.random() > self.probability:
                skipped += 1
                continue
            try:
                blocks = binary.get_basic_blocks(address)
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                skipped += 1
                continue
            selected = None
            for block in blocks:
                run = self._find_run(binary, block)
                if run is None or run.start != address:
                    continue
                if any(
                    not isinstance(ref, dict) or not isinstance(ref.get("to", ref.get("addr")), int) for ref in xrefs
                ):
                    selected = None
                    break
                if any(run.start < int(ref.get("to", ref.get("addr"))) < run.continuation for ref in xrefs):
                    continue
                selected = run
                break
            if selected is None:
                skipped += 1
                continue
            result = self._virtualize_run(binary, selected)
            if result is None:
                skipped += 1
                continue
            virtualized += 1
            instructions_total += int(result["instructions"])
            bytecode_total += int(result["bytecode"])
        return self._bounded_preview_result(
            virtualized=virtualized,
            skipped=skipped,
            instructions=instructions_total,
            bytecode=bytecode_total,
        )

    @staticmethod
    def _bounded_preview_result(
        *, virtualized: int = 0, skipped: int = 0, instructions: int = 0, bytecode: int = 0
    ) -> dict[str, Any]:
        return {
            "functions_virtualized": virtualized,
            "functions_skipped": skipped,
            "total_instructions": instructions,
            "total_bytecode_bytes": bytecode,
            "unsupported_functions": [],
            "unsupported_functions_total": 0,
            "unsupported_function_capabilities": {},
            "unsupported_function_severities": {},
            "partial_virtualization": [],
            "partial_virtualization_total": 0,
            "partial_virtualization_capabilities": {},
            "partial_virtualization_severities": {},
            "target_diagnostic": None,
        }
