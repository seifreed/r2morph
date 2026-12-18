"""Patching helpers for full control-flow flattening."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from r2morph.analysis.cfg import ControlFlowGraph
from r2morph.analysis.exception_reader import ExceptionInfoReader
from r2morph.core.constants import ARCH_BITS_64, SIGNED_32_MAX, SIGNED_32_MIN, X86_RELATIVE_BRANCH_SIZE_BYTES
from r2morph.mutations.base import MutationRollbackError
from r2morph.relocations.cave_injector import CodeCaveInjector

logger = logging.getLogger(__name__)

_X86_SHORT_JCC_SIZE = 2
_X86_NEAR_JCC_SIZE = 6
_X86_SHORT_JCC_MIN = 0x70
_X86_SHORT_JCC_MAX = 0x7F
_X86_NEAR_JCC_MIN = 0x80
_X86_NEAR_JCC_MAX = 0x8F
_X86_NEAR_JCC_PREFIX = b"\x0f"
_X86_CONDITIONAL_SUCCESSOR_COUNT = 2
_MAX_DISPATCH_STATE = 0x7FFFFFFF
_U32_MAX = 0xFFFFFFFF
_ENDBR64 = b"\xf3\x0f\x1e\xfa"
_HEX_ADDRESS = re.compile(r"\b0x[0-9a-f]+\b")
_DISPATCH_REGISTERS = frozenset(f"r{register}{suffix}" for register in (10, 11) for suffix in ("", "d", "w", "b"))
_STACK_POINTER_REGISTERS = frozenset(("rsp", "esp", "sp", "spl"))
_IMPLICIT_MEMORY_PREFIXES = ("movs", "cmps", "scas", "lods", "stos", "ins", "outs")


@dataclass(frozen=True)
class PatchFunctionRequest:
    binary: Any
    cfg: ControlFlowGraph
    dispatcher_blocks: list[Any]
    dispatcher_addr: int
    validation_manager: Any | None
    create_mutation_checkpoint: Callable[[str], Any | None]
    record_mutation: Callable[..., Any]
    session: Any | None
    records: list[Any]
    rollback_policy: str


def _instruction_mnemonic(instruction: dict[str, Any]) -> str:
    text = str(instruction.get("disasm") or instruction.get("opcode") or "")
    return text.split(maxsplit=1)[0].lower() if text else ""


def _references_moved_block(rendered: str, cfg: ControlFlowGraph, block_addresses: set[int]) -> bool:
    for value in _HEX_ADDRESS.findall(rendered):
        target = int(value, 16)
        if target == cfg.function_address:
            continue
        if any(start <= target < start + cfg.blocks[start].size for start in block_addresses):
            return True
    return False


def _x86_condition_code(binary: Any, instruction: dict[str, Any]) -> int | None:
    address = instruction.get("offset", instruction.get("addr"))
    size = instruction.get("size")
    if not isinstance(address, int) or not isinstance(size, int):
        return None
    try:
        encoded = binary.read_bytes(address, size)
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return None
    if len(encoded) != size:
        return None
    if size == _X86_SHORT_JCC_SIZE and _X86_SHORT_JCC_MIN <= encoded[0] <= _X86_SHORT_JCC_MAX:
        return int(encoded[0] & 0x0F)
    if (
        size >= _X86_NEAR_JCC_SIZE
        and encoded[:1] == _X86_NEAR_JCC_PREFIX
        and _X86_NEAR_JCC_MIN <= encoded[1] <= _X86_NEAR_JCC_MAX
    ):
        return int(encoded[1] & 0x0F)
    return None


def _signed_rel32(source_end: int, target: int) -> bytes | None:
    displacement = target - source_end
    if not SIGNED_32_MIN <= displacement <= SIGNED_32_MAX:
        return None
    return displacement.to_bytes(4, "little", signed=True)


def _emit_rel32(
    code: bytearray,
    opcode: bytes,
    target: str,
    fixups: list[tuple[int, str]],
) -> None:
    code.extend(opcode)
    fixups.append((len(code), target))
    code.extend(b"\x00" * 4)


def _resolve_rel32_fixups(code: bytearray, base: int, labels: dict[str, int], fixups: list[tuple[int, str]]) -> bool:
    for displacement_offset, label in fixups:
        target_offset = labels.get(label)
        if target_offset is None:
            return False
        displacement = _signed_rel32(base + displacement_offset + 4, base + target_offset)
        if displacement is None:
            return False
        code[displacement_offset : displacement_offset + 4] = displacement
    return True


def _unwind_overlaps_ranges(binary: Any, sections: list[dict[str, Any]], ranges: list[tuple[int, int]]) -> bool:
    """Fail closed unless parsed unwind ranges are disjoint from all moved code."""
    unwind_names = {".eh_frame", ".eh_frame_hdr", ".gcc_except_table"}
    if not any(str(section.get("name", "")) in unwind_names for section in sections):
        return False
    if not any(str(section.get("name", "")) == ".eh_frame" for section in sections):
        return True
    try:
        reader = ExceptionInfoReader(binary)
        frames = reader.read_exception_frames()
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return True
    overlaps = any(
        not isinstance(start := getattr(frame, "function_start", None), int)
        or not isinstance(end := getattr(frame, "function_end", None), int)
        or end <= start
        or any(start < range_end and range_start < end for range_start, range_end in ranges)
        for frame in frames.values()
    )
    return bool(reader.read_error or overlaps)


def _transition(code: bytearray, state: int, fixups: list[tuple[int, str]]) -> None:
    # r10/r11 are volatile in the x86-64 ABI. Save EFLAGS while the dispatcher
    # compares states, then restore them before the successor block executes.
    code.extend(b"\x9c\x41\xbb" + state.to_bytes(4, "little", signed=False))
    _emit_rel32(code, b"\xe9", "cff_dispatcher", fixups)


def _build_x86_64_dispatcher_payload(  # noqa: PLR0911, PLR0912, PLR0915
    binary: Any,
    cfg: ControlFlowGraph,
) -> tuple[bytes, dict[str, int], list[tuple[int, str]]] | None:
    """Copy a closed, memory-free leaf CFG behind a real state dispatcher.

    Restricting code to position-independent arithmetic and control flow lets
    this backend relocate blocks without rewriting data relocations. Calls,
    memory operands, indirect edges, and external interior references fail
    closed. EFLAGS are saved on each edge because the dispatcher comparisons
    would otherwise change them.
    """
    if not cfg.entry_block or not cfg.blocks or cfg.entry_block.address != cfg.function_address:
        return None

    blocks = sorted(cfg.blocks.values(), key=lambda block: block.address)
    block_addresses = {block.address for block in blocks}
    state_by_address = {block.address: index for index, block in enumerate(blocks)}
    if len(blocks) > _MAX_DISPATCH_STATE or cfg.exception_edges or cfg.tail_calls:
        return None

    function_instructions = binary.get_function_disasm(cfg.function_address)
    if not function_instructions:
        return None
    all_instruction_addresses: set[int] = set()
    block_instructions: dict[int, list[dict[str, Any]]] = {}
    block_bytes: dict[int, bytes] = {}

    for block in blocks:
        if block.address < cfg.function_address or block.size <= 0:
            return None
        instructions = sorted(
            [
                instruction
                for instruction in function_instructions
                if isinstance(instruction.get("offset"), int)
                and block.address <= instruction["offset"] < block.address + block.size
            ],
            key=lambda instruction: instruction["offset"],
        )
        if not instructions:
            return None
        cursor = block.address
        for instruction in instructions:
            address = instruction.get("offset")
            size = instruction.get("size")
            if not isinstance(address, int) or not isinstance(size, int) or size <= 0 or address != cursor:
                return None
            cursor += size
            all_instruction_addresses.add(address)
            rendered = str(instruction.get("disasm") or instruction.get("opcode") or "").lower()
            mnemonic = _instruction_mnemonic(instruction)
            instruction_type = str(instruction.get("type", "")).lower()
            if "[" in rendered or "(" in rendered or "rip" in rendered or "eip" in rendered:
                return None
            is_direct_branch = instruction_type in {"cjmp", "jmp", "ujmp"} or mnemonic.startswith("j")
            if not is_direct_branch and _references_moved_block(rendered, cfg, block_addresses):
                return None
            register_tokens = {
                token.lstrip("%") for token in rendered.replace(",", " ").replace("+", " ").replace("-", " ").split()
            }
            if register_tokens & _DISPATCH_REGISTERS or register_tokens & _STACK_POINTER_REGISTERS:
                return None
            rendered_tokens = {token.strip(",;:") for token in rendered.split()}
            if any(
                token.startswith(("push", "pop", "iret", *_IMPLICIT_MEMORY_PREFIXES)) for token in rendered_tokens
            ) or mnemonic in {
                "enter",
                "leave",
                "xlat",
            }:
                return None
            if mnemonic.startswith("call") or mnemonic in {"syscall", "sysenter", "int", "int3"}:
                return None
        if cursor != block.address + block.size:
            return None
        for instruction in instructions[:-1]:
            if str(instruction.get("type", "")).lower() in {"cjmp", "jmp", "ujmp", "call", "ret"}:
                return None
            if _instruction_mnemonic(instruction).startswith(("j", "loop")):
                return None
        try:
            raw = binary.read_bytes(block.address, block.size)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if len(raw) != block.size:
            return None
        block_instructions[block.address] = instructions
        block_bytes[block.address] = raw

    if not block_addresses <= all_instruction_addresses:
        return None

    for target in all_instruction_addresses:
        if target == cfg.function_address:
            continue
        try:
            xrefs = binary.r2.cmdj(f"axtj @ {target}")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if not isinstance(xrefs, list):
            return None
        for xref in xrefs:
            if not isinstance(xref, dict):
                return None
            source = xref.get("from")
            if not isinstance(source, int) or source not in all_instruction_addresses:
                return None

    labels: dict[str, int] = {}
    fixups: list[tuple[int, str]] = []
    code = bytearray()
    dispatcher = "cff_dispatcher"
    code.extend(b"\x41\x53")  # Preserve caller-saved r11 until each return.
    code.extend(b"\x9c")  # Preserve entry EFLAGS across the initial dispatcher compare.
    code.extend(b"\x41\xbb" + _U32_MAX.to_bytes(4, "little"))  # r11d = initial sentinel
    _emit_rel32(code, b"\xe9", dispatcher, fixups)

    labels[dispatcher] = len(code)
    code.extend(b"\x41\x81\xfb" + _U32_MAX.to_bytes(4, "little"))  # cmp r11d, -1
    _emit_rel32(code, b"\x0f\x85", "cff_state_table", fixups)
    _emit_rel32(code, b"\xe9", "cff_initial_restore", fixups)

    labels["cff_state_table"] = len(code)
    for block in blocks:
        state = state_by_address[block.address]
        code.extend(b"\x41\x81\xfb" + state.to_bytes(4, "little"))  # cmp r11d, state
        _emit_rel32(code, b"\x0f\x84", f"cff_restore_{block.address:x}", fixups)
    code.extend(b"\x0f\x0b")  # Invalid dispatcher state is unreachable.

    for block in blocks:
        block_label = f"cff_block_{block.address:x}"
        labels[block_label] = len(code)
        instructions = block_instructions[block.address]
        terminal = instructions[-1]
        terminal_type = str(terminal.get("type", "")).lower()
        terminal_mnemonic = _instruction_mnemonic(terminal)
        successors = list(block.successors)

        if terminal_mnemonic.startswith("ret"):
            if successors:
                return None
            return_size = terminal.get("size")
            if not isinstance(return_size, int) or return_size <= 0 or return_size > block.size:
                return None
            code.extend(block_bytes[block.address][:-return_size])
            code.extend(b"\x41\x5b")  # Restore incoming r11 before returning.
            code.extend(block_bytes[block.address][-return_size:])
            continue

        if terminal_type == "cjmp" or (terminal_mnemonic.startswith("j") and terminal_mnemonic != "jmp"):
            if len(successors) != _X86_CONDITIONAL_SUCCESSOR_COUNT:
                return None
            condition = _x86_condition_code(binary, terminal)
            if condition is None:
                return None
            direct_target = terminal.get("jump")
            true_targets = [
                successor
                for successor, edge in block.edge_types.items()
                if getattr(edge, "value", edge) == "conditional_true"
            ]
            taken = true_targets[0] if len(true_targets) == 1 else direct_target
            if not isinstance(taken, int) or taken not in successors:
                return None
            fallthroughs = [successor for successor in successors if successor != taken]
            if len(fallthroughs) != 1 or any(successor not in block_addresses for successor in successors):
                return None
            prefix_size = block.size - int(terminal.get("size", 0))
            code.extend(block_bytes[block.address][:prefix_size])
            _emit_rel32(code, bytes((0x0F, 0x80 | condition)), f"cff_edge_{block.address:x}_taken", fixups)
            _transition(code, state_by_address[fallthroughs[0]], fixups)
            labels[f"cff_edge_{block.address:x}_taken"] = len(code)
            _transition(code, state_by_address[taken], fixups)
            continue

        if terminal_type in {"jmp", "ujmp"} or terminal_mnemonic == "jmp":
            if len(successors) != 1 or successors[0] not in block_addresses:
                return None
            prefix_size = block.size - int(terminal.get("size", 0))
            code.extend(block_bytes[block.address][:prefix_size])
            _transition(code, state_by_address[successors[0]], fixups)
            continue

        if len(successors) != 1 or successors[0] not in block_addresses:
            return None
        code.extend(block_bytes[block.address])
        _transition(code, state_by_address[successors[0]], fixups)

    for block in blocks:
        labels[f"cff_restore_{block.address:x}"] = len(code)
        code.extend(b"\x9d")  # popfq
        _emit_rel32(code, b"\xe9", f"cff_block_{block.address:x}", fixups)

    labels["cff_initial_restore"] = len(code)
    code.extend(b"\x9d")  # popfq
    _emit_rel32(code, b"\xe9", f"cff_block_{cfg.entry_block.address:x}", fixups)

    return bytes(code), labels, fixups


def _apply_x86_64_leaf_dispatcher(request: PatchFunctionRequest) -> int:  # noqa: PLR0911, PLR0912, PLR0915
    binary = request.binary
    try:
        info = binary.get_arch_info()
        sections = binary.get_sections()
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return 0
    if (
        info.get("bits") != ARCH_BITS_64
        or info.get("arch") not in {"x86", "x86_64"}
        or not str(info.get("format", "")).startswith("ELF")
    ):
        return 0

    built = _build_x86_64_dispatcher_payload(binary, request.cfg)
    if built is None:
        return 0
    payload_template, labels, fixups = built
    entry = request.cfg.function_address
    try:
        entry_original = binary.read_bytes(entry, X86_RELATIVE_BRANCH_SIZE_BYTES)
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return 0
    if len(entry_original) != X86_RELATIVE_BRANCH_SIZE_BYTES:
        return 0
    if entry_original.startswith(_ENDBR64):
        logger.debug("Skipping full CFF for 0x%x: entry uses ENDBR64", entry)
        return 0

    entry_section = next(
        (
            section
            for section in sections
            if int(section.get("vaddr", 0)) <= entry
            and entry + X86_RELATIVE_BRANCH_SIZE_BYTES <= int(section.get("vaddr", 0)) + int(section.get("size", 0))
            and "x" in str(section.get("perm", ""))
        ),
        None,
    )
    if entry_section is None:
        return 0
    try:
        caves = CodeCaveInjector(binary, min_cave_size=len(payload_template)).find_executable_caves(
            len(payload_template)
        )
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return 0
    matching_caves = [
        cave for cave in caves if cave.section == entry_section.get("name") and cave.size >= len(payload_template)
    ]
    matching_caves.sort(key=lambda cave: abs(cave.address - entry))
    allocation = None
    payload = bytearray(payload_template)
    for cave in matching_caves:
        if cave.address <= entry < cave.address + len(payload_template):
            continue
        if not _resolve_rel32_fixups(payload, cave.address, labels, fixups):
            continue
        branch_displacement = _signed_rel32(entry + X86_RELATIVE_BRANCH_SIZE_BYTES, cave.address)
        if branch_displacement is None:
            continue
        try:
            cave_original = binary.read_bytes(cave.address, len(payload))
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            continue
        if len(cave_original) != len(payload):
            continue
        allocation = (cave.address, cave_original, bytes(payload), branch_displacement)
        break
    if allocation is None:
        return 0

    cave_address, cave_original, cave_payload, branch_displacement = allocation
    moved_ranges = [(block.address, block.address + block.size) for block in request.cfg.blocks.values()]
    moved_ranges.append((cave_address, cave_address + len(cave_payload)))
    if _unwind_overlaps_ranges(binary, sections, moved_ranges):
        logger.debug("Skipping full CFF for 0x%x: unwind metadata overlaps moved code or is unavailable", entry)
        return 0
    if _has_relocations_in_ranges(binary, moved_ranges):
        logger.debug("Skipping full CFF for 0x%x: relocation intersects moved bytes or metadata is unavailable", entry)
        return 0
    entry_patch = b"\xe9" + branch_displacement
    writes = [
        (cave_address, cave_payload, cave_original, "dispatcher"),
        (entry, entry_patch, entry_original, "function entry"),
    ]
    baseline = {}
    if request.validation_manager is not None:
        baseline = request.validation_manager.capture_structural_baseline(binary, entry)
    record_start = len(request.records)
    if not _write_transaction(binary, writes):
        return 0

    try:
        request.record_mutation(
            function_address=entry,
            start_address=cave_address,
            end_address=cave_address + len(cave_payload) - 1,
            original_bytes=cave_original,
            mutated_bytes=cave_payload,
            original_disasm="executable code cave",
            mutated_disasm="dispatcher and relocated basic blocks",
            mutation_kind="full_cff",
            metadata={"dispatcher_addr": cave_address, "blocks_flattened": len(request.cfg.blocks)},
        )
        request.record_mutation(
            function_address=entry,
            start_address=entry,
            end_address=entry + len(entry_patch) - 1,
            original_bytes=entry_original,
            mutated_bytes=entry_patch,
            original_disasm="function entry",
            mutated_disasm=f"jmp 0x{cave_address:x}",
            mutation_kind="full_cff",
            metadata={"dispatcher_addr": cave_address, "structural_baseline": baseline},
        )
        if request.validation_manager is not None:
            for record in request.records[record_start:]:
                outcome = request.validation_manager.validate_mutation(binary, record.to_dict())
                if not outcome.passed:
                    _restore_transaction(binary, writes)
                    del request.records[record_start:]
                    return 0
    except Exception:
        _restore_transaction(binary, writes)
        del request.records[record_start:]
        raise
    return len(request.cfg.blocks)


def _write_transaction(binary: Any, writes: list[tuple[int, bytes, bytes, str]]) -> bool:
    for address, payload, original, label in writes:
        if len(payload) != len(original) or not payload:
            return False
        try:
            current = binary.read_bytes(address, len(original))
        except Exception as error:
            logger.debug("Skipping full CFF %s preflight at 0x%x: %s", label, address, error)
            return False
        if current != original:
            logger.debug("Skipping stale full CFF %s snapshot at 0x%x", label, address)
            return False
    attempted: list[tuple[int, bytes, str]] = []
    for address, payload, original, label in writes:
        attempted.append((address, original, label))
        try:
            written = binary.write_bytes(address, payload)
            verified = binary.read_bytes(address, len(payload)) == payload
        except Exception:
            written = False
            verified = False
        if not written or not verified:
            _restore_transaction(binary, [(item[0], item[1], item[1], item[2]) for item in attempted])
            return False
    return True


def _restore_transaction(binary: Any, writes: list[tuple[int, bytes, bytes, str]]) -> None:
    failures: list[str] = []
    for address, _payload, original, label in reversed(writes):
        try:
            written = binary.write_bytes(address, original)
            verified = binary.read_bytes(address, len(original)) == original
        except Exception:
            written = False
            verified = False
        if not written or not verified:
            failures.append(f"{label} at 0x{address:x}")
    if failures:
        raise MutationRollbackError("Full CFF rollback could not verify " + ", ".join(failures))


def _has_relocations_in_ranges(binary: Any, ranges: list[tuple[int, int]]) -> bool:
    """Fail closed when relocation metadata is unavailable or intersects moved bytes."""
    try:
        relocations = binary.r2.cmdj("irj")
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return True
    if not isinstance(relocations, list):
        return True
    for relocation in relocations:
        if not isinstance(relocation, dict):
            return True
        addresses: list[int] = []
        for field in ("vaddr", "paddr", "offset"):
            value = relocation.get(field)
            if isinstance(value, str):
                try:
                    value = int(value, 0)
                except ValueError:
                    continue
            if isinstance(value, int):
                addresses.append(value)
        if not addresses:
            return True
        if any(start <= address < end for address in addresses for start, end in ranges):
            return True
    return False


def patch_function_blocks(request: PatchFunctionRequest) -> int:
    """Rewrite an eligible ELF x86-64 leaf CFG as a state-dispatched machine."""
    return _apply_x86_64_leaf_dispatcher(request)


__all__ = ["PatchFunctionRequest", "patch_function_blocks"]
