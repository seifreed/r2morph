"""
Short jump patching for control flow instructions.

Patches control flow instructions that exclusively support
short jumps to support wider jump ranges. This is necessary when injecting
generated code that may push targets beyond the ±128 byte limit.

Transformations preserve flags by decrementing with LEA and using the original
count-branch instruction to skip a near jump when the count reaches zero.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import r2morph.core.randomness as random
from r2morph.mutations.base import MutationPass
from r2morph.platform.pe_handler_parsing import read_pe_header

logger = logging.getLogger(__name__)

_RIP_RELATIVE_PREVIEW_COUNT = 5
_SHORT_BRANCH_SIZE = 2
_NEAR_JUMP_SIZE = 5
_X86_BITS = 32
_X86_64_BITS = 64
_REL32_MIN = -(1 << 31)
_REL32_MAX = (1 << 31) - 1
_ARM64_BRANCHES = frozenset(("cbz", "cbnz", "tbz", "tbnz"))
_ARM64_BITS = 64
_ARM64_INSTRUCTION_SIZE = 4
_ARM64_PATCH_SIZE = 8
_ARM64_NOP = bytes.fromhex("1f2003d5")
_ARM64_CB_BRANCH_CLASS = 0x34000000
_ARM64_TB_BRANCH_CLASS = 0x36000000
_ARM64_B_OPCODE = 0x14000000
_PE_ARMNT_MACHINE = 0x1C4
_MACHO_ARM_THUMB_DEF = 0x0008
_MACHO32_HEADER_SIZE = 28
_MACHO32_LOAD_COMMAND_SIZE = 8
_MACHO32_SEGMENT_COMMAND = 1
_MACHO32_SEGMENT_HEADER_SIZE = 56
_MACHO32_SECTION_SIZE = 68
_MACHO32_SYMTAB_COMMAND = 2
_MACHO32_NLIST_SIZE = 12
_MACHO32_SYMTAB_COMMAND_SIZE = 24
_MACHO32_BITS = 32
_MACHO32_N_SECT = 0x0E
_MACHO32_SECTION_PURE_INSTRUCTIONS = 0x80000000
_MACHO32_SECTION_SOME_INSTRUCTIONS = 0x00000400
_THUMB_BITS = 16
_THUMB_BRANCH_SIZE = 2
_THUMB_PATCH_SIZE = 6
_THUMB_NOP = bytes.fromhex("00bf")
_THUMB_CONDITIONAL_BRANCH_OPCODE = 0xD
_THUMB_RESERVED_CONDITION = 0xE
_THUMB_CONDITIONS = {
    "beq": 0,
    "bne": 1,
    "bcs": 2,
    "bhs": 2,
    "bcc": 3,
    "blo": 3,
    "bmi": 4,
    "bpl": 5,
    "bvs": 6,
    "bvc": 7,
    "bhi": 8,
    "bls": 9,
    "bge": 10,
    "blt": 11,
    "bgt": 12,
    "ble": 13,
}
_THUMB_CONDITION_NAMES = (
    "beq",
    "bne",
    "bcs",
    "bcc",
    "bmi",
    "bpl",
    "bvs",
    "bvc",
    "bhi",
    "bls",
    "bge",
    "blt",
    "bgt",
    "ble",
)

SHORT_JUMP_EXCLUSIVE = {
    "loop": ("jrcxz", "jmp"),
    "loopne": ("jrcxz", "jnz"),
    "loopnz": ("jrcxz", "jnz"),
    "loope": ("jrcxz", "jz"),
    "loopz": ("jrcxz", "jz"),
    "jcxz": ("jcxz", "jmp"),
    "jecxz": ("jecxz", "jmp"),
    "jrcxz": ("jrcxz", "jmp"),
}


def _encode_near_jump(binary: Any, address: int, target: int) -> bytes | None:
    try:
        bits = int(binary.get_arch_info().get("bits", 0))
    except (AttributeError, TypeError, ValueError):
        return None

    displacement = target - (address + _NEAR_JUMP_SIZE)
    if bits == _X86_BITS:
        displacement &= 0xFFFFFFFF
        encoded_displacement = displacement.to_bytes(4, "little")
    elif bits == _X86_64_BITS and _REL32_MIN <= displacement <= _REL32_MAX:
        encoded_displacement = displacement.to_bytes(4, "little", signed=True)
    else:
        return None
    return b"\xe9" + encoded_displacement


class ShortJumpPatchingPass(MutationPass):
    """
    Mutation pass that patches short-jump-exclusive instructions.

    These instructions can only jump within ±128 bytes. When code is
    injected or blocks are reordered, targets may be pushed beyond
    this limit, causing assembly errors.

    This pass converts them to two-instruction equivalents that support
    near jumps (±32KB or full address space depending on mode).
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="ShortJumpPatching", config=config)
        self.patch_probability = self.config.get("probability", 1.0)
        self.set_support(
            formats=("ELF", "PE", "Mach-O"),
            architectures=("x86_64", "x86", "arm64", "arm"),
            validators=("structural", "runtime"),
            stability="experimental",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("PE", "x86_64"),
                ("PE", "x86"),
                ("PE", "arm64"),
                ("PE", "arm"),
                ("Mach-O", "x86_64"),
                ("Mach-O", "x86"),
                ("Mach-O", "arm64"),
                ("Mach-O", "arm"),
            ),
        )

    @staticmethod
    def _instruction_mnemonic(instruction: dict[str, Any]) -> str:
        mnemonic = instruction.get("mnemonic")
        if isinstance(mnemonic, str) and mnemonic:
            return mnemonic.lower()
        opcode = instruction.get("opcode") or instruction.get("disasm") or ""
        return str(opcode).split(maxsplit=1)[0].lower()

    def _get_replacement(self, mnemonic: str) -> tuple[str, str] | None:
        """
        Get replacement instruction pair for a short-jump-exclusive mnemonic.

        Args:
            mnemonic: Original instruction mnemonic

        Returns:
            Tuple of (prefix_instruction, jump_instruction) or None
        """
        return SHORT_JUMP_EXCLUSIVE.get(mnemonic.lower())

    @staticmethod
    def _get_blocks(binary: Any, function: dict[str, Any]) -> list[dict[str, Any]]:
        try:
            raw_blocks = binary.get_basic_blocks(function["addr"])
            return [block for block in raw_blocks if isinstance(block, dict)]
        except (ValueError, OSError, BrokenPipeError, RuntimeError) as error:
            logger.debug(f"Failed to get blocks for {function.get('name')}: {error}")
            return []

    @staticmethod
    def _disassemble_block(binary: Any, block: dict[str, Any]) -> list[dict[str, Any]]:
        block_size = block.get("size", 0)
        if block_size < 1 or binary.r2 is None:
            return []
        try:
            raw_instructions = binary.r2.cmdj(f"pdj {block_size} @ 0x{block.get('addr', 0):x}") or []
            return [instruction for instruction in raw_instructions if isinstance(instruction, dict)]
        except (ValueError, OSError, BrokenPipeError, RuntimeError) as error:
            logger.debug(f"Failed to disassemble block: {error}")
            return []

    def _assemble_patch(
        self, binary: Any, instruction_address: int, instruction: dict[str, Any]
    ) -> tuple[bytes, str, str, str] | None:
        mnemonic = self._instruction_mnemonic(instruction)
        if mnemonic in {"jcxz", "jecxz", "jrcxz"}:
            return self._assemble_count_zero_patch(binary, instruction_address, mnemonic, instruction)

        return self._assemble_standard_patch(binary, instruction_address, instruction, mnemonic)

    @staticmethod
    def _is_arm64_target(binary: Any) -> bool:
        try:
            architecture = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        is_pe_arm64 = architecture.get("format") == "PE32+" and architecture.get("machine") == "ARM64"
        is_macho_arm64 = (
            architecture.get("format") == "MACH064"
            and architecture.get("arch") in {"arm", "arm64"}
            and architecture.get("endian") == "little"
        )
        return bool((is_pe_arm64 or is_macho_arm64) and architecture.get("bits") == _ARM64_BITS)

    @staticmethod
    def _is_pe_armnt_thumb_target(binary: Any) -> bool:
        try:
            architecture = binary.get_arch_info()
            header = read_pe_header(Path(binary.path))
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return bool(
            architecture.get("format") == "PE32"
            and architecture.get("arch") == "arm"
            and architecture.get("bits") == _THUMB_BITS
            and architecture.get("endian") == "little"
            and header
            and header.get("machine") == _PE_ARMNT_MACHINE
        )

    @staticmethod
    def _macho_arm32_thumb_functions(binary: Any) -> list[int]:  # noqa: PLR0911, PLR0912, PLR0915
        """Return Thumb-marked MH_OBJECT symbols after validating the symbol table."""
        try:
            architecture = binary.get_arch_info()
            raw = Path(binary.path).read_bytes()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return []
        if (
            architecture.get("format") != "MACH0"
            or architecture.get("arch") != "arm"
            or architecture.get("bits") != _MACHO32_BITS
            or architecture.get("endian") != "little"
            or len(raw) < _MACHO32_HEADER_SIZE
            or raw[:4] != b"\xce\xfa\xed\xfe"
            or int.from_bytes(raw[12:16], "little") != 1
        ):
            return []

        command_count = int.from_bytes(raw[16:20], "little")
        commands_end = _MACHO32_HEADER_SIZE + int.from_bytes(raw[20:24], "little")
        if commands_end > len(raw):
            return []
        command_offset = _MACHO32_HEADER_SIZE
        symtab: tuple[int, int, int, int] | None = None
        section_number = 0
        executable_text_sections: dict[int, tuple[int, int]] = {}
        for _ in range(command_count):
            if command_offset + _MACHO32_LOAD_COMMAND_SIZE > commands_end:
                return []
            command = int.from_bytes(raw[command_offset : command_offset + 4], "little")
            command_size = int.from_bytes(raw[command_offset + 4 : command_offset + 8], "little")
            if command_size < _MACHO32_LOAD_COMMAND_SIZE or command_offset + command_size > commands_end:
                return []
            if command == _MACHO32_SYMTAB_COMMAND:
                if command_size < _MACHO32_SYMTAB_COMMAND_SIZE:
                    return []
                symtab = (
                    int.from_bytes(raw[command_offset + 8 : command_offset + 12], "little"),
                    int.from_bytes(raw[command_offset + 12 : command_offset + 16], "little"),
                    int.from_bytes(raw[command_offset + 16 : command_offset + 20], "little"),
                    int.from_bytes(raw[command_offset + 20 : command_offset + 24], "little"),
                )
            elif command == _MACHO32_SEGMENT_COMMAND:
                if command_size < _MACHO32_SEGMENT_HEADER_SIZE:
                    return []
                section_count = int.from_bytes(raw[command_offset + 48 : command_offset + 52], "little")
                sections_end = _MACHO32_SEGMENT_HEADER_SIZE + section_count * _MACHO32_SECTION_SIZE
                if sections_end > command_size:
                    return []
                for index in range(section_count):
                    section_offset = command_offset + _MACHO32_SEGMENT_HEADER_SIZE + index * _MACHO32_SECTION_SIZE
                    relocation_count = int.from_bytes(raw[section_offset + 52 : section_offset + 56], "little")
                    if relocation_count:
                        return []
                    section_number += 1
                    section_name = raw[section_offset : section_offset + 16].split(b"\0", 1)[0]
                    segment_name = raw[section_offset + 16 : section_offset + 32].split(b"\0", 1)[0]
                    address = int.from_bytes(raw[section_offset + 32 : section_offset + 36], "little")
                    size = int.from_bytes(raw[section_offset + 36 : section_offset + 40], "little")
                    flags = int.from_bytes(raw[section_offset + 56 : section_offset + 60], "little")
                    executable_flags = _MACHO32_SECTION_PURE_INSTRUCTIONS | _MACHO32_SECTION_SOME_INSTRUCTIONS
                    if (
                        section_name == b"__text"
                        and segment_name == b"__TEXT"
                        and flags & executable_flags
                        and size > 0
                    ):
                        executable_text_sections[section_number] = (address, address + size)
            command_offset += command_size
        if symtab is None or command_offset != commands_end:
            return []

        symbol_offset, symbol_count, string_offset, string_size = symtab
        symbol_end = symbol_offset + symbol_count * _MACHO32_NLIST_SIZE
        string_end = string_offset + string_size
        if symbol_end > len(raw) or string_end > len(raw):
            return []
        strings = raw[string_offset:string_end]
        addresses: list[int] = []
        for index in range(symbol_count):
            entry = symbol_offset + index * _MACHO32_NLIST_SIZE
            string_index = int.from_bytes(raw[entry : entry + 4], "little")
            symbol_type = raw[entry + 4]
            section_index = raw[entry + 5]
            description = int.from_bytes(raw[entry + 6 : entry + 8], "little")
            address = int.from_bytes(raw[entry + 8 : entry + 12], "little")
            if (
                symbol_type & 0x0E == _MACHO32_N_SECT
                and section_index in executable_text_sections
                and description & _MACHO_ARM_THUMB_DEF
                and string_index < len(strings)
                and strings[string_index : string_index + 1] != b"\0"
            ):
                thumb_address = address & ~1
                section_start, section_end = executable_text_sections[section_index]
                if section_start <= thumb_address < section_end:
                    addresses.append(thumb_address)
        return sorted(set(addresses))

    @staticmethod
    def _encode_thumb_wide_branch(address: int, target: int) -> bytes | None:
        """Encode a Thumb-2 B.W with an even, signed 25-bit PC-relative offset."""
        displacement = target - (address + 4)
        if address % 2 or target % 2 or displacement % 2 or not -(1 << 24) <= displacement <= (1 << 24) - 2:
            return None
        immediate = displacement & 0x01FFFFFF
        sign = (immediate >> 24) & 1
        i1 = (immediate >> 23) & 1
        i2 = (immediate >> 22) & 1
        j1 = 1 ^ i1 ^ sign
        j2 = 1 ^ i2 ^ sign
        first = 0xF000 | (sign << 10) | ((immediate >> 12) & 0x03FF)
        second = 0x9000 | (j1 << 13) | (j2 << 11) | ((immediate >> 1) & 0x07FF)
        return first.to_bytes(2, "little") + second.to_bytes(2, "little")

    @staticmethod
    def _assemble_pe_armnt_thumb_patch(
        binary: Any, address: int, instruction: dict[str, Any], mnemonic: str
    ) -> tuple[bytes, str, str, str] | None:
        """Widen one exact Thumb B<cond> through two adjacent NOP halfwords."""
        condition = _THUMB_CONDITIONS.get(mnemonic)
        if condition is None or instruction.get("size") != _THUMB_BRANCH_SIZE or instruction.get("reloc") is not False:
            return None
        try:
            target_value = instruction["jump"]
            target = int(target_value, 0) if isinstance(target_value, str) else int(target_value)
            sections = binary.get_sections()
            text = next(
                section
                for section in sections
                if section.get("name") == ".text" or str(section.get("name", "")).endswith("__text")
            )
            text_start = int(text["vaddr"])
            text_end = text_start + int(text.get("vsize") or text.get("size", 0))
            branch = binary.read_bytes(address, _THUMB_BRANCH_SIZE)
            slack = binary.read_bytes(address + _THUMB_BRANCH_SIZE, _THUMB_PATCH_SIZE - _THUMB_BRANCH_SIZE)
            word = int.from_bytes(branch, "little")
            xrefs_to = binary.get_xrefs_to
            slack_has_xref = any(xrefs_to(address + offset) for offset in (2, 4))
        except (AttributeError, KeyError, OSError, RuntimeError, StopIteration, TypeError, ValueError):
            return None

        encoded_condition = (word >> 8) & 0xF
        immediate = word & 0xFF
        if immediate & 0x80:
            immediate -= 0x100
        encoded_target = address + 4 + (immediate << 1)
        if (
            address % 2
            or not text_start <= address < address + _THUMB_PATCH_SIZE <= text_end
            or target % 2
            or not text_start <= target < text_end
            or target != encoded_target
            or word >> 12 != _THUMB_CONDITIONAL_BRANCH_OPCODE
            or encoded_condition != condition
            or condition >= _THUMB_RESERVED_CONDITION
            or slack != _THUMB_NOP * 2
            or slack_has_xref
        ):
            return None

        wide_branch = ShortJumpPatchingPass._encode_thumb_wide_branch(address + 2, target)
        if wide_branch is None:
            return None
        # Invert the original predicate and branch over B.W when it is false.
        inverse_branch = (0xD000 | ((condition ^ 1) << 8) | 1).to_bytes(2, "little")
        encoded = inverse_branch + wide_branch
        inverse_mnemonic = _THUMB_CONDITION_NAMES[condition ^ 1]
        description = f"{inverse_mnemonic} 0x{address + 6:x}; b.w 0x{target:x}"
        return encoded, description, f"b.w 0x{target:x}", f"0x{target:x}"

    @staticmethod
    def _assemble_pe_arm64_patch(
        binary: Any, address: int, instruction: dict[str, Any], mnemonic: str
    ) -> tuple[bytes, str, str, str] | None:
        """Widen a supported ARM64 conditional branch through adjacent NOP slack."""
        if (
            mnemonic not in _ARM64_BRANCHES
            or instruction.get("size") != _ARM64_INSTRUCTION_SIZE
            or instruction.get("reloc") is not False
        ):
            return None
        try:
            target_value = instruction["jump"]
            target = int(target_value, 0) if isinstance(target_value, str) else int(target_value)
            sections = binary.get_sections()
            text = next(
                section
                for section in sections
                if section.get("name") == ".text" or str(section.get("name", "")).endswith("__text")
            )
            text_start = int(text["vaddr"])
            text_end = text_start + int(text.get("vsize") or text.get("size", 0))
            word = int.from_bytes(binary.read_bytes(address, 4), "little")
        except (AttributeError, KeyError, OSError, RuntimeError, StopIteration, TypeError, ValueError):
            return None

        branch_class = word & 0x7E000000
        immediate_bits = 19 if mnemonic in {"cbz", "cbnz"} else 14
        original_immediate = (word >> 5) & ((1 << immediate_bits) - 1)
        if original_immediate & (1 << (immediate_bits - 1)):
            original_immediate -= 1 << immediate_bits
        encoded_target = address + (original_immediate << 2)
        if (
            address % 4
            or target % 4
            or not text_start <= address < address + _ARM64_PATCH_SIZE <= text_end
            or not text_start <= target < text_end
            or target != encoded_target
            or bool(word & (1 << 24)) != (mnemonic in {"cbnz", "tbnz"})
            or (mnemonic in {"cbz", "cbnz"} and branch_class != _ARM64_CB_BRANCH_CLASS)
            or (mnemonic in {"tbz", "tbnz"} and branch_class != _ARM64_TB_BRANCH_CLASS)
        ):
            return None

        displacement = target - (address + _ARM64_INSTRUCTION_SIZE)
        if displacement % 4 or not -(1 << 27) <= displacement <= (1 << 27) - 4:
            return None

        immediate_mask = ((1 << immediate_bits) - 1) << 5
        inverted_condition = ((word ^ (1 << 24)) & ~immediate_mask) | (2 << 5)
        wide_branch = _ARM64_B_OPCODE | ((displacement >> 2) & 0x03FFFFFF)
        encoded = inverted_condition.to_bytes(4, "little") + wide_branch.to_bytes(4, "little")
        description = f"{mnemonic} (inverted, skip 8 bytes); b 0x{target:x}"
        return encoded, description, f"b 0x{target:x}", f"0x{target:x}"

    def _assemble_standard_patch(
        self,
        binary: Any,
        instruction_address: int,
        instruction: dict[str, Any],
        mnemonic: str,
    ) -> tuple[bytes, str, str, str] | None:
        operand = instruction.get("jump")
        if operand is None:
            operand_text = instruction.get("opstr", "") or instruction.get("disasm", "")
            parts = operand_text.split()
            operand = parts[-1] if parts else None
        replacement = self._get_replacement(mnemonic)
        if replacement is None or operand is None:
            return None
        target = f"0x{operand:x}" if isinstance(operand, int) else operand
        guard, jump = replacement
        prefix = "lea rcx, [rcx - 1]" if mnemonic.startswith("loop") else None
        prefix_bytes = binary.assemble(prefix, function_addr=instruction_address) if prefix else b""
        if prefix and not prefix_bytes:
            return None

        guard_address = instruction_address + len(prefix_bytes)
        jump_address = guard_address + _SHORT_BRANCH_SIZE
        jump_bytes = binary.assemble(f"{jump} {target}", function_addr=jump_address)
        if not jump_bytes:
            logger.debug("Failed to assemble replacement jump at 0x%x", instruction_address)
            return None

        skip_address = jump_address + len(jump_bytes)
        guard_bytes = binary.assemble(f"{guard} 0x{skip_address:x}", function_addr=guard_address)
        if len(guard_bytes) != _SHORT_BRANCH_SIZE:
            logger.debug("Failed to assemble local short-jump guard at 0x%x", guard_address)
            return None

        assembled = prefix_bytes + guard_bytes + jump_bytes
        if not assembled:
            logger.debug(f"Failed to assemble replacement at 0x{instruction.get('addr', 0):x}")
            return None
        description = "; ".join(part for part in (prefix, f"{guard} 0x{skip_address:x}") if part)
        return assembled, description, f"{jump} {target}", target

    @staticmethod
    def _assemble_count_zero_patch(
        binary: Any, address: int, mnemonic: str, instruction: dict[str, Any]
    ) -> tuple[bytes, str, str, str] | None:
        """Use a short local trampoline so the original count-zero condition stays taken."""
        operand = instruction.get("jump")
        if operand is None:
            operand_text = instruction.get("opstr", "") or instruction.get("disasm", "")
            parts = operand_text.split()
            operand = parts[-1] if parts else None
        if operand is None:
            return None
        try:
            target = int(operand, 0) if isinstance(operand, str) else int(operand)
        except (TypeError, ValueError):
            return None

        provisional_guard = binary.assemble(f"{mnemonic} 0x{address + 4:x}", function_addr=address)
        if not provisional_guard:
            return None

        guard_size = len(provisional_guard)
        target_jump_address = address + guard_size + _SHORT_BRANCH_SIZE
        continuation_address = target_jump_address + _NEAR_JUMP_SIZE
        guard = binary.assemble(f"{mnemonic} 0x{target_jump_address:x}", function_addr=address)
        skip_target = binary.assemble(
            f"jmp 0x{continuation_address:x}",
            function_addr=address + guard_size,
        )
        near_jump = _encode_near_jump(binary, target_jump_address, target)
        if (
            not guard
            or len(guard) != guard_size
            or not skip_target
            or len(skip_target) != _SHORT_BRANCH_SIZE
            or not near_jump
        ):
            return None

        return (
            guard + skip_target + near_jump,
            f"{mnemonic} 0x{target_jump_address:x}; jmp 0x{continuation_address:x}",
            f"jmp 0x{target:x}",
            f"0x{target:x}",
        )

    @staticmethod
    def _patch_span_size(
        binary: Any,
        instruction_address: int,
        instruction_size: int,
        required_size: int,
        padding_nop: bytes = b"\x90",
    ) -> int | None:
        if required_size <= instruction_size:
            return instruction_size
        padding_size = required_size - instruction_size
        padding = binary.read_bytes(instruction_address + instruction_size, padding_size)
        if (
            padding_nop
            and padding_size % len(padding_nop) == 0
            and padding == padding_nop * (padding_size // len(padding_nop))
        ):
            return required_size
        logger.debug(
            "Replacement too large at 0x%x: %d > %d and no trailing NOP slack",
            instruction_address,
            required_size,
            instruction_size,
        )
        return None

    @staticmethod
    def _pad_patch(
        binary: Any,
        function_address: int,
        instruction_address: int,
        patch_size: int,
        assembled: bytes,
    ) -> bool:
        if len(assembled) == patch_size:
            return True
        nop_count = patch_size - len(assembled)
        nop_pad = binary.assemble("\n".join(["nop"] * nop_count), function_addr=function_address)
        if nop_pad and binary.write_bytes(instruction_address + len(assembled), nop_pad):
            return True
        logger.warning(
            "NOP padding failed at 0x%x (need %d bytes); rolling back short-jump patch",
            instruction_address + len(assembled),
            nop_count,
        )
        return False

    def _write_patch(
        self,
        binary: Any,
        function_address: int,
        instruction: dict[str, Any],
        patch: tuple[bytes, str, str, str],
        padding_nop: bytes = b"\x90",
    ) -> bool:
        assembled, prefix, jump, target = patch
        address = instruction.get("addr", 0)
        size = instruction.get("size", 0)
        patch_size = self._patch_span_size(binary, address, size, len(assembled), padding_nop)
        if patch_size is None:
            return False
        original_bytes = binary.read_bytes(address, patch_size)
        if not original_bytes:
            return False
        checkpoint = self._create_mutation_checkpoint("short_jump")
        baseline = {}
        if self._validation_manager is not None:
            baseline = self._validation_manager.capture_structural_baseline(binary, function_address)
        if not binary.write_bytes(address, assembled):
            return False
        if not self._pad_patch(binary, function_address, address, patch_size, assembled):
            self._rollback_uncommitted(
                binary,
                checkpoint,
                reason="Short-jump NOP padding failed; aborting (fail-fast)",
            )
            return False
        mnemonic = self._instruction_mnemonic(instruction)
        mutated_bytes = binary.read_bytes(address, patch_size)
        record = self._record_mutation(
            function_address=function_address,
            start_address=address,
            end_address=address + patch_size - 1,
            original_bytes=original_bytes,
            mutated_bytes=mutated_bytes if mutated_bytes else assembled,
            original_disasm=instruction.get("disasm", ""),
            mutated_disasm=f"{prefix}; {jump}",
            mutation_kind="short_jump_patching",
            metadata={
                "original_mnemonic": mnemonic,
                "replacement": f"{prefix}; {jump}",
                "structural_baseline": baseline,
            },
        )
        if self._validate_mutation_or_rollback(binary, record, checkpoint):
            return False
        logger.info(f"Patched {mnemonic} at 0x{address:x} -> {prefix}; {jump} {target}")
        return True

    def apply(self, binary: Any) -> dict[str, Any]:
        """
        Apply short jump patching to the binary.

        Args:
            binary: Any to process

        Returns:
            Dictionary with patching statistics
        """
        self._reset_random()
        thumb_entries = self._macho_arm32_thumb_functions(binary)
        r2 = getattr(binary, "r2", None)
        if not thumb_entries or r2 is None:
            return self._apply_with_mode(binary, [])
        original_asm_bits: str | None = None
        try:
            original_asm_bits = str(r2.cmd("e asm.bits")).strip()
            if not original_asm_bits.isdigit():
                return self._apply_with_mode(binary, [])
            r2.cmd("e asm.bits=16")
            if str(r2.cmd("e asm.bits")).strip() != "16":
                r2.cmd(f"e asm.bits={original_asm_bits}")
                return self._apply_with_mode(binary, [])
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            if original_asm_bits is not None:
                try:
                    r2.cmd(f"e asm.bits={original_asm_bits}")
                except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                    logger.warning("Failed to restore radare2 asm.bits after Mach-O Thumb setup")
            return self._apply_with_mode(binary, [])
        try:
            return self._apply_with_mode(binary, thumb_entries)
        finally:
            try:
                r2.cmd(f"e asm.bits={original_asm_bits}")
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                logger.warning("Failed to restore radare2 asm.bits after Mach-O Thumb analysis")

    def _apply_with_mode(self, binary: Any, macho_thumb_entries: list[int]) -> dict[str, Any]:
        self._ensure_analyzed(binary)
        if macho_thumb_entries and binary.r2 is not None:
            for entry in macho_thumb_entries:
                binary.r2.cmd(f"af @ 0x{entry:x}")
            binary._functions_cache = None

        functions = binary.get_functions()
        if macho_thumb_entries:
            thumb_entries = set(macho_thumb_entries)
            functions = [function for function in functions if function.get("addr") in thumb_entries]
        arm64_target = self._is_arm64_target(binary)
        armnt_thumb_target = self._is_pe_armnt_thumb_target(binary)
        macho_thumb_target = bool(macho_thumb_entries)
        total_patched = 0
        functions_patched = 0

        logger.info(f"Short jump patching: processing {len(functions)} functions")

        for func in functions:
            patches_in_func = 0
            for block in self._get_blocks(binary, func):
                for insn in self._disassemble_block(binary, block):
                    mnemonic = self._instruction_mnemonic(insn)
                    is_arm64_branch = arm64_target and mnemonic in _ARM64_BRANCHES
                    is_thumb_branch = (armnt_thumb_target or macho_thumb_target) and mnemonic in _THUMB_CONDITIONS
                    if (
                        (mnemonic not in SHORT_JUMP_EXCLUSIVE and not is_arm64_branch and not is_thumb_branch)
                        or random.random() > self.patch_probability
                        or insn.get("size", 0) == 0
                    ):
                        continue
                    patch = (
                        self._assemble_pe_arm64_patch(binary, insn.get("addr", 0), insn, mnemonic)
                        if is_arm64_branch
                        else (
                            self._assemble_pe_armnt_thumb_patch(binary, insn.get("addr", 0), insn, mnemonic)
                            if is_thumb_branch
                            else self._assemble_patch(binary, insn.get("addr", 0), insn)
                        )
                    )
                    padding_nop = _ARM64_NOP if is_arm64_branch else _THUMB_NOP if is_thumb_branch else b"\x90"
                    if patch is None or not self._write_patch(binary, func.get("addr", 0), insn, patch, padding_nop):
                        continue
                    patches_in_func += 1
                    total_patched += 1

            if patches_in_func > 0:
                functions_patched += 1

        logger.info(
            f"Short jump patching complete: {total_patched} instructions patched in {functions_patched} functions"
        )

        return {
            "total_patched": total_patched,
            "functions_patched": functions_patched,
            "total_functions": len(functions),
        }


def detect_rip_relative_displacement(insn: dict[str, Any]) -> bool:
    """
    Detect if an instruction uses RIP-relative addressing.

    RIP-relative instructions are problematic for
    polymorphic code because the displacement changes when code moves.

    Args:
        insn: Instruction dictionary from disassembler

    Returns:
        True if instruction uses RIP-relative addressing
    """
    disasm = insn.get("disasm", "") or insn.get("opstr", "") or ""

    if "rip" in disasm.lower():
        return True

    esil = insn.get("esil", "")
    if "rip" in esil.lower():
        return True

    return bool(insn.get("type") in ["lea", "mov"] and "[rip" in disasm.lower())


def validate_instructions_for_rip_relative(instructions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Validate instructions for RIP-relative addressing.

    Returns a list of problematic instructions that
    use RIP-relative addressing, which cannot be safely mutated.

    Args:
        instructions: List of instruction dictionaries

    Returns:
        List of instructions with RIP-relative addressing
    """
    problematic = []

    for insn in instructions:
        if detect_rip_relative_displacement(insn):
            problematic.append(
                {
                    "address": insn.get("addr", 0),
                    "disasm": insn.get("disasm", "") or insn.get("opstr", ""),
                    "mnemonic": insn.get("mnemonic", ""),
                    "reason": "RIP-relative addressing detected",
                }
            )

    return problematic


class RIPRelativeValidationPass(MutationPass):
    """
    Mutation pass that validates code for RIP-relative instructions.

    RIP-relative instructions use offsets from the instruction pointer,
    which makes them position-dependent. When code is moved or modified,
    these offsets become invalid.

    This pass detects and reports such instructions, allowing other
    passes to handle them appropriately (skip, error, or relocate).
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="RIPRelativeValidation", config=config)
        self.fail_on_detect = self.config.get("fail_on_detect", True)

    def apply(self, binary: Any) -> dict[str, Any]:
        """
        Validate binary for RIP-relative instructions.

        Args:
            binary: Any to validate

        Returns:
            Dictionary with validation results
        """
        self._reset_random()
        self._ensure_analyzed(binary)

        functions = binary.get_functions()
        rip_relative_found = []
        functions_with_rip = 0

        logger.info(f"RIP-relative validation: checking {len(functions)} functions")

        for func in functions:
            try:
                blocks = binary.get_basic_blocks(func["addr"])
            except Exception as e:
                logger.debug(f"Failed to get blocks: {e}")
                continue

            func_has_rip = False

            for block in blocks:
                block_addr = block.get("addr", 0)
                block_size = block.get("size", 0)

                try:
                    insns = binary.r2.cmdj(f"pdj {block_size} @ 0x{block_addr:x}")
                except (OSError, RuntimeError, TypeError, ValueError) as exc:
                    logger.debug("Cannot disassemble block at %#x: %s", block_addr, exc)
                    continue

                for insn in insns:
                    if detect_rip_relative_displacement(insn):
                        addr = insn.get("addr", 0)

                        if addr is None:
                            addr = 0

                        rip_relative_found.append(
                            {
                                "address": addr,
                                "function": func.get("name", f"0x{func.get('addr', 0):x}"),
                                "disasm": insn.get("disasm", "") or insn.get("opstr", ""),
                                "mnemonic": insn.get("mnemonic", ""),
                            }
                        )
                        func_has_rip = True

            if func_has_rip:
                functions_with_rip += 1

        if rip_relative_found and self.fail_on_detect:
            logger.warning(
                f"Found {len(rip_relative_found)} RIP-relative instructions in {functions_with_rip} functions"
            )
            for item in rip_relative_found[:_RIP_RELATIVE_PREVIEW_COUNT]:
                logger.debug("  0x%x: %s in %s", item["address"], item["disasm"], item["function"])
            if len(rip_relative_found) > _RIP_RELATIVE_PREVIEW_COUNT:
                logger.warning(f"  ... and {len(rip_relative_found) - _RIP_RELATIVE_PREVIEW_COUNT} more")

        return {
            "valid": len(rip_relative_found) == 0,
            "rip_relative_count": len(rip_relative_found),
            "functions_with_rip": functions_with_rip,
            "rip_relative_instructions": rip_relative_found,
            "total_functions": len(functions),
        }
