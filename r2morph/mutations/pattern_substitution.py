"""
Pattern-based instruction substitution mutation pass.

Wires the pattern-pool subsystem (``pattern_pool`` + ``pattern_generators``)
into the mutation pipeline through :class:`PatternMatchIntegration`. It detects
multi-form instruction patterns (zeroing idioms, inc/dec, small add/sub, …) and
replaces a matched instruction with a semantically equivalent alternative.

Replacements that fit within the original instruction's byte length are applied
and NOP-padded back to the original size. INC/DEC rewrites may consume verified
single-byte NOP fallthrough padding; other larger replacements are skipped.
Identity replacements (same bytes) are skipped.

Pattern-pool equivalences may diverge in condition flags. The pass checks flag
liveness before applying a rewrite, and its stable claims are limited to the
target profiles with verified parity and rollback evidence.
"""

from __future__ import annotations

import logging
import re
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

import r2morph.core.randomness as random
from r2morph.core.constants import ARCH_BITS_32, ARCH_BITS_64, MAX_FUNCTION_ANALYSIS_COUNT
from r2morph.core.register_tracker import REG_SIZES_MAP
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.mutations.instruction_substitution_helpers import (
    equivalent_flags_written,
    flags_live_after,
    instruction_flags_written,
)
from r2morph.mutations.pattern_integration import PatternMatchIntegration
from r2morph.mutations.pattern_types import Instruction
from r2morph.platform.pe_handler_parsing import read_pe_header

logger = logging.getLogger(__name__)

MINIMUM_FUNCTION_SIZE = 16
_ARM64_ZERO_MOVE_OPERANDS = re.compile(r"^([xw](?:[0-9]|[12][0-9]|30)),\s*([xw])zr$")
_ARM64_INSTRUCTION_SIZE_BYTES = 4
_A32_ZERO_MOVE_OPERANDS = re.compile(r"^mov\s+(r(?:[0-9]|1[0-2])),\s*#?0(?:x0)?$")
_A32_INSTRUCTION_SIZE_BYTES = 4
_PE_ARMNT_MACHINE = 0x1C4
_THUMB_ARCH_BITS = 16
_THUMB2_INSTRUCTION_SIZE_BYTES = 4
_THUMB2_ZERO_MOVE_OPERANDS = re.compile(r"^mov\.w\s+(r(?:[0-9]|1[0-2])),\s*#?0(?:x0)?$")
_MOV_OPERAND_COUNT = 2
_ELF_X86_64_MOV32_LEA_PROFILE = "mov32_eax_ecx_lea"
_X86_64_MOV32_LEA_ENCODING_BYTES = 2
_ELF_X86_64_MOV32_EDX_EBX_PROFILE = "mov32_ebx_edx_lea"
_ELF_X86_64_MOV32_EDX_EBX_BYTES = bytes.fromhex("89d3")


@dataclass(frozen=True)
class _PatternEdit:
    function_address: int
    address: int
    original: dict[str, Any]
    edit: dict[str, Any]
    original_bytes: bytes
    mutated_bytes: bytes
    checkpoint: str | None


class PatternSubstitutionPass(MutationPass):
    """Substitute instructions using the pattern-pool equivalence subsystem.

    Config options:
        - probability: Probability of applying a matched substitution (default 0.7)
        - max_substitutions_per_function: Cap per function (default 10)
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="PatternSubstitution", config=config)
        self.probability = self.config.get("probability", 0.7)
        self.max_substitutions = self.config.get("max_substitutions_per_function", 10)
        self._integration = PatternMatchIntegration()
        self.set_support(
            formats=("ELF", "PE", "Mach-O"),
            architectures=("x86_64", "x86", "arm", "arm64"),
            validators=("structural", "runtime"),
            stability="stable",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("PE", "x86_64"),
                ("PE", "x86"),
                ("Mach-O", "x86_64"),
                ("Mach-O", "x86"),
                ("ELF", "arm64"),
                ("PE", "arm64"),
                ("PE", "arm"),
                ("Mach-O", "arm64"),
                ("Mach-O", "arm"),
                ("ELF", "arm"),
            ),
            notes=(
                "pattern-pool equivalence substitution on evidenced x86 cells",
                "size-preserving substitutions only",
                "ELF x86-64 add_small rewrites ADD RCX, 3 to LEA RCX, [RCX + 3] only when flags are dead",
                "ELF x86-64 also rewrites only the exact two-byte MOV EBX, EDX encoding 89 D3 to LEA EBX, [RDX]",
                "AArch64 support only rewrites mov GPR, matching-width zero-register to eor GPR, GPR, GPR",
                "PE ARMNT Thumb support only rewrites non-flag-setting MOV.W zero immediates to EOR.W",
                "Mach-O ARM32 A32 support only rewrites non-condition-setting MOV zero immediates to EOR",
                "ELF ARM32 A32 support only rewrites non-condition-setting MOV zero immediates to EOR",
            ),
        )

    def apply(self, binary: Any) -> dict[str, Any]:
        """Apply size-preserving pattern substitutions across the binary."""
        self._reset_random()
        self._ensure_analyzed(binary)

        arch_family, bits = binary.get_arch_family()
        if arch_family == "arm":
            return self._apply_arm_previews(binary, bits)
        if arch_family != "x86" or bits not in {ARCH_BITS_32, ARCH_BITS_64}:
            logger.warning(f"Pattern substitution supports x86 only, got: {arch_family}/{bits}")
            return {"mutations_applied": 0, "skipped": True, "reason": "unsupported architecture"}

        arch_info = binary.get_arch_info()
        allow_elf_x86_64_mov32_lea = bits == ARCH_BITS_64 and str(arch_info.get("format", "")).upper() == "ELF64"

        functions = binary.get_functions()
        if len(functions) > MAX_FUNCTION_ANALYSIS_COUNT:
            reason = "function population exceeds the pattern substitution analysis budget"
            logger.warning("Skipping pattern substitution: %s (%d functions)", reason, len(functions))
            return {
                "mutations_applied": 0,
                "functions_mutated": 0,
                "functions_skipped": len(functions),
                "analysis_budget": MAX_FUNCTION_ANALYSIS_COUNT,
                "reason": reason,
            }
        mutations_applied = 0
        functions_mutated = 0

        logger.info(f"Pattern substitution: processing {len(functions)} functions")

        for func in functions:
            if func.get("size", 0) < MINIMUM_FUNCTION_SIZE:
                continue

            func_addr = func.get("offset", func.get("addr", 0))
            try:
                instructions = binary.get_function_disasm(func_addr)
            except (ValueError, OSError, BrokenPipeError, RuntimeError) as e:
                logger.debug(f"Failed to get disasm for {func.get('name')}: {e}")
                continue

            if not instructions:
                continue

            func_mutations = self._mutate_function(
                binary,
                func_addr,
                instructions,
                allow_elf_x86_64_mov32_lea=allow_elf_x86_64_mov32_lea,
            )
            mutations_applied += func_mutations
            if func_mutations:
                functions_mutated += 1

        return {
            "mutations_applied": mutations_applied,
            "functions_mutated": functions_mutated,
        }

    def _apply_arm_previews(self, binary: Any, bits: int) -> dict[str, Any]:
        arch_info = binary.get_arch_info()
        binary_format = str(arch_info.get("format", "")).upper()
        if bits == ARCH_BITS_64 and self._supports_arm64_format(
            binary_format,
            str(arch_info.get("machine", "")).upper(),
        ):
            return self._apply_arm64_zero_moves(binary)
        if bits == _THUMB_ARCH_BITS:
            header = read_pe_header(binary.path)
            if self._supports_armnt_thumb_format(
                binary_format,
                int(arch_info.get("bits", 0)),
                header.get("machine") if header else None,
            ):
                return self._apply_thumb2_zero_moves(binary)
        machine = str(arch_info.get("machine", "")).upper()
        endian = str(arch_info.get("endian", "")).lower()
        is_macho_a32 = bits == ARCH_BITS_32 and self._supports_macho_arm32_a32(
            binary_format, int(arch_info.get("bits", 0)), endian
        )
        is_elf_a32 = self._supports_elf_arm32_a32(binary_format, machine, endian)
        if is_macho_a32 or is_elf_a32:
            return self._apply_a32_zero_moves(binary)
        return {"mutations_applied": 0, "skipped": True, "reason": "unsupported format"}

    def _apply_arm64_zero_moves(self, binary: Any) -> dict[str, Any]:
        """Apply the one proven, flag-neutral AArch64 zeroing substitution."""
        mutations_applied = 0
        functions_mutated = 0
        functions = binary.get_functions()
        if len(functions) > MAX_FUNCTION_ANALYSIS_COUNT:
            return {
                "mutations_applied": 0,
                "functions_mutated": 0,
                "functions_skipped": len(functions),
                "analysis_budget": MAX_FUNCTION_ANALYSIS_COUNT,
                "reason": "function population exceeds the pattern substitution analysis budget",
            }
        for function in functions:
            if function.get("size", 0) < MINIMUM_FUNCTION_SIZE:
                continue
            func_addr = function.get("offset", function.get("addr", 0))
            try:
                instructions = binary.get_function_disasm(func_addr)
            except (ValueError, OSError, BrokenPipeError, RuntimeError) as error:
                logger.debug("Failed to get AArch64 disassembly for %s: %s", function.get("name"), error)
                continue
            mutated = False
            function_mutations = 0
            for original in instructions:
                if function_mutations >= self.max_substitutions:
                    break
                replacement = self._arm64_zero_move_replacement(original)
                if replacement is None or not random.chance(self.probability):
                    continue
                edit = {
                    "replacement": [
                        Instruction(
                            mnemonic="eor",
                            operand_1=replacement,
                            operand_2=replacement,
                            operand_3=replacement,
                            opcode=f"eor {replacement}, {replacement}, {replacement}",
                        )
                    ],
                    "pool": "arm64-zero-register-move",
                }
                if self._apply_edit(binary, func_addr, original, edit):
                    mutations_applied += 1
                    function_mutations += 1
                    mutated = True
            functions_mutated += int(mutated)
        return {"mutations_applied": mutations_applied, "functions_mutated": functions_mutated}

    def _apply_thumb2_zero_moves(self, binary: Any) -> dict[str, Any]:
        """Apply the one proven, non-flag-setting Thumb-2 zeroing substitution."""
        mutations_applied = 0
        functions_mutated = 0
        functions = binary.get_functions()
        if len(functions) > MAX_FUNCTION_ANALYSIS_COUNT:
            return {
                "mutations_applied": 0,
                "functions_mutated": 0,
                "functions_skipped": len(functions),
                "analysis_budget": MAX_FUNCTION_ANALYSIS_COUNT,
                "reason": "function population exceeds the pattern substitution analysis budget",
            }
        for function in functions:
            if function.get("size", 0) < MINIMUM_FUNCTION_SIZE:
                continue
            func_addr = function.get("offset", function.get("addr", 0))
            try:
                instructions = binary.get_function_disasm(func_addr)
            except (ValueError, OSError, BrokenPipeError, RuntimeError) as error:
                logger.debug("Failed to get Thumb-2 disassembly for %s: %s", function.get("name"), error)
                continue
            mutated = False
            function_mutations = 0
            for original in instructions:
                if function_mutations >= self.max_substitutions:
                    break
                register = self._thumb2_zero_move_replacement(original)
                if register is None or not random.chance(self.probability):
                    continue
                replacement = Instruction(
                    mnemonic="eor",
                    operand_1=register,
                    operand_2=register,
                    operand_3=register,
                    opcode=f"eor.w {register}, {register}, {register}",
                )
                edit = {"replacement": [replacement], "pool": "thumb2-zero-immediate"}
                if self._apply_edit(binary, func_addr, original, edit):
                    mutations_applied += 1
                    function_mutations += 1
                    mutated = True
            functions_mutated += int(mutated)
        return {"mutations_applied": mutations_applied, "functions_mutated": functions_mutated}

    def _apply_a32_zero_moves(self, binary: Any) -> dict[str, Any]:
        """Apply the one proven, non-condition-setting A32 zeroing substitution."""
        mutations_applied = 0
        functions_mutated = 0
        functions = binary.get_functions()
        if len(functions) > MAX_FUNCTION_ANALYSIS_COUNT:
            return {
                "mutations_applied": 0,
                "functions_mutated": 0,
                "functions_skipped": len(functions),
                "analysis_budget": MAX_FUNCTION_ANALYSIS_COUNT,
                "reason": "function population exceeds the pattern substitution analysis budget",
            }
        for function in functions:
            if function.get("bits") != ARCH_BITS_32 or function.get("size", 0) < MINIMUM_FUNCTION_SIZE:
                continue
            func_addr = function.get("offset", function.get("addr", 0))
            try:
                instructions = binary.get_function_disasm(func_addr)
            except (ValueError, OSError, BrokenPipeError, RuntimeError) as error:
                logger.debug("Failed to get A32 disassembly for %s: %s", function.get("name"), error)
                continue
            mutated = False
            function_mutations = 0
            for original in instructions:
                if function_mutations >= self.max_substitutions:
                    break
                register = self._a32_zero_move_replacement(original)
                if register is None or not random.chance(self.probability):
                    continue
                replacement = Instruction(
                    mnemonic="eor",
                    operand_1=register,
                    operand_2=register,
                    operand_3=register,
                    opcode=f"eor {register}, {register}, {register}",
                )
                edit = {"replacement": [replacement], "pool": "a32-zero-immediate"}
                if self._apply_edit(binary, func_addr, original, edit):
                    mutations_applied += 1
                    function_mutations += 1
                    mutated = True
            functions_mutated += int(mutated)
        return {"mutations_applied": mutations_applied, "functions_mutated": functions_mutated}

    @staticmethod
    def _supports_arm64_format(binary_format: str, machine: str) -> bool:
        return (
            binary_format.startswith("ELF")
            or (binary_format == "PE32+" and machine == "ARM64")
            or (binary_format == "MACH064" and machine in {"ALL", "ARM64"})
        )

    @staticmethod
    def _supports_armnt_thumb_format(binary_format: str, bits: int, machine: int | None) -> bool:
        return binary_format == "PE32" and bits == _THUMB_ARCH_BITS and machine == _PE_ARMNT_MACHINE

    @staticmethod
    def _supports_macho_arm32_a32(binary_format: str, bits: int, endian: str) -> bool:
        return binary_format == "MACH0" and bits == ARCH_BITS_32 and endian == "little"

    @staticmethod
    def _supports_elf_arm32_a32(binary_format: str, machine: str, endian: str) -> bool:
        return binary_format == "ELF32" and machine == "ARM" and endian == "little"

    @staticmethod
    def _arm64_zero_move_replacement(instruction: dict[str, Any]) -> str | None:
        """Return the destination only for same-width, ordinary GPR zero moves."""
        operands = str(instruction.get("disasm", "")).split(maxsplit=1)
        if not operands or operands[0].lower() != "mov":
            return None
        if len(operands) != _MOV_OPERAND_COUNT:
            return None
        match = _ARM64_ZERO_MOVE_OPERANDS.fullmatch(operands[1].lower().replace(" ", ""))
        if match is None or match.group(1)[0] != match.group(2):
            return None
        if instruction.get("size") != _ARM64_INSTRUCTION_SIZE_BYTES:
            return None
        return match.group(1)

    @staticmethod
    def _thumb2_zero_move_replacement(instruction: dict[str, Any]) -> str | None:
        """Return a low/high GPR only for a four-byte, flag-neutral MOV.W zero."""
        if instruction.get("size") != _THUMB2_INSTRUCTION_SIZE_BYTES:
            return None
        match = _THUMB2_ZERO_MOVE_OPERANDS.fullmatch(str(instruction.get("disasm", "")).lower().strip())
        return match.group(1) if match else None

    @staticmethod
    def _a32_zero_move_replacement(instruction: dict[str, Any]) -> str | None:
        """Return a GPR only for a four-byte, unconditional, flag-neutral MOV zero."""
        if instruction.get("size") != _A32_INSTRUCTION_SIZE_BYTES or instruction.get("reloc"):
            return None
        match = _A32_ZERO_MOVE_OPERANDS.fullmatch(str(instruction.get("disasm", "")).lower().strip())
        return match.group(1) if match else None

    def _mutate_function(
        self,
        binary: Any,
        func_addr: int,
        instructions: list[dict[str, Any]],
        *,
        allow_elf_x86_64_mov32_lea: bool = False,
    ) -> int:
        """Apply size-preserving substitutions within a single function."""
        applied = 0
        edited_indices: set[int] = set()
        disasms = [str(instruction.get("disasm", instruction.get("opcode", ""))) for instruction in instructions]
        edits = self._integration.enumerate_substitutions(instructions)
        if allow_elf_x86_64_mov32_lea:
            edits.extend(self._elf_x86_64_mov32_lea_edits(instructions))
        for edit in edits:
            if edit["length"] != 1:
                continue
            if applied >= self.max_substitutions:
                break
            if not random.chance(self.probability):
                continue

            idx = edit["index"]
            if idx >= len(instructions):
                continue
            if idx in edited_indices:
                continue
            replacement = edit["replacement"]
            if edit["pool"] == "shl_reg":
                replacement = self._shl_imul_replacement(instructions[idx])
                if replacement is None:
                    continue
            flags_are_live = flags_live_after(disasms, idx)
            if flags_are_live and not self._preserves_flags(instructions[idx], replacement):
                continue
            prepared = self._prepare_edit(
                binary,
                func_addr,
                instructions,
                {**edit, "replacement": replacement},
            )
            if prepared is None:
                continue
            original, selected_edit, consumed_indices = prepared
            if self._apply_edit(binary, func_addr, original, selected_edit):
                applied += 1
                edited_indices.add(idx)
                edited_indices.update(consumed_indices)
        return applied

    def _prepare_edit(
        self,
        binary: Any,
        func_addr: int,
        instructions: list[dict[str, Any]],
        edit: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any], list[int]] | None:
        index = edit["index"]
        replacement = edit["replacement"]
        assembled = self._assemble_replacement(binary, func_addr, replacement)
        if not assembled:
            return None
        original = instructions[index]
        original_size = original.get("size")
        if not isinstance(original_size, int) or original_size <= 0:
            return None
        consumed_indices: list[int] = []
        if len(assembled) > original_size and edit.get("pool") in {"inc_reg", "dec_reg"}:
            span = self._extend_over_nop_padding(binary, instructions, index, len(assembled))
            if span is None:
                return None
            original, consumed_indices = span
        elif len(assembled) > original_size:
            return None
        selected_edit = {**edit, "_assembled_bytes": assembled}
        return original, selected_edit, consumed_indices

    @staticmethod
    def _extend_over_nop_padding(
        binary: Any,
        instructions: list[dict[str, Any]],
        start_index: int,
        required_size: int,
    ) -> tuple[dict[str, Any], list[int]] | None:
        """Use only contiguous, one-byte NOPs with verified bytes and no incoming xrefs."""
        original = instructions[start_index]
        address = original.get("addr", original.get("offset"))
        original_size = original.get("size")
        if not isinstance(address, int) or not isinstance(original_size, int) or original_size <= 0:
            return None

        span_size = original_size
        consumed: list[int] = []
        for index in range(start_index + 1, len(instructions)):
            if span_size >= required_size:
                break
            instruction = instructions[index]
            nop_address = instruction.get("addr", instruction.get("offset"))
            disasm = str(instruction.get("disasm", instruction.get("opcode", ""))).strip().lower()
            if (
                not isinstance(nop_address, int)
                or nop_address != address + span_size
                or instruction.get("size") != 1
                or disasm != "nop"
            ):
                return None
            try:
                original_byte = binary.read_bytes(nop_address, 1)
                references = binary.get_xrefs_to(nop_address)
            except Exception:
                logger.debug("Could not verify NOP padding at 0x%x", nop_address)
                return None
            previous = instructions[index - 1]
            previous_address = previous.get("addr", previous.get("offset"))
            previous_size = previous.get("size")
            falls_through = (
                isinstance(previous_address, int)
                and isinstance(previous_size, int)
                and previous_address + previous_size == nop_address
            )
            if not isinstance(references, list) or original_byte != b"\x90":
                return None
            incoming = []
            for reference in references:
                source = reference.get("from") if isinstance(reference, dict) else None
                if isinstance(source, str):
                    with suppress(ValueError):
                        source = int(source, 0)
                if not (falls_through and source == previous_address):
                    incoming.append(reference)
            if incoming:
                return None
            span_size += 1
            consumed.append(index)

        return ({**original, "size": span_size}, consumed) if span_size >= required_size else None

    @staticmethod
    def _elf_x86_64_mov32_lea_edits(instructions: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Match only exact, two-byte ELF x86-64 MOV encodings with equal-size LEA forms."""
        edits: list[dict[str, Any]] = []
        for index, instruction in enumerate(instructions):
            if instruction.get("size") != _X86_64_MOV32_LEA_ENCODING_BYTES or instruction.get("reloc"):
                continue
            disasm = str(instruction.get("disasm", instruction.get("opcode", ""))).lower()
            parts = disasm.split(maxsplit=1)
            if len(parts) != _MOV_OPERAND_COUNT or parts[0] != "mov":
                continue
            operands = parts[1].replace(" ", "")
            raw_bytes = instruction.get("bytes")
            instruction_bytes = raw_bytes.hex() if isinstance(raw_bytes, bytes) else str(raw_bytes).lower()
            if operands == "eax,ecx":
                replacement = Instruction(
                    mnemonic="lea",
                    operand_1="eax",
                    operand_2="[rcx]",
                    opcode="lea eax, [rcx]",
                )
                profile = _ELF_X86_64_MOV32_LEA_PROFILE
            elif (
                operands == "ebx,edx"
                and instruction.get("reloc") is False
                and instruction_bytes == _ELF_X86_64_MOV32_EDX_EBX_BYTES.hex()
            ):
                replacement = Instruction(
                    mnemonic="lea",
                    operand_1="ebx",
                    operand_2="[rdx]",
                    opcode="lea ebx, [rdx]",
                )
                profile = _ELF_X86_64_MOV32_EDX_EBX_PROFILE
            else:
                continue
            edits.append(
                {
                    "pool": profile,
                    "index": index,
                    "length": 1,
                    "replacement": [replacement],
                }
            )
        return edits

    @staticmethod
    def _shl_imul_replacement(instruction: dict[str, Any]) -> list[Instruction] | None:
        """Use same-width IMUL for the only immediate shifts that fit in place."""
        parts = str(instruction.get("disasm", "")).lower().split(maxsplit=1)
        if len(parts) != _MOV_OPERAND_COUNT or parts[0] not in {"shl", "sal"}:
            return None
        operands = [operand.strip().lstrip("$#%") for operand in parts[1].split(",")]
        if len(operands) != _MOV_OPERAND_COUNT:
            return None
        register, shift_text = operands
        if register not in REG_SIZES_MAP:
            return None
        try:
            shift = int(shift_text, 0)
        except ValueError:
            return None
        if shift not in {2, 4} or instruction.get("size") not in {3, 4}:
            return None
        multiplier = 1 << shift
        replacement = Instruction(
            mnemonic="imul",
            operand_1=register,
            operand_2=register,
            operand_3=str(multiplier),
            opcode=f"imul {register}, {register}, {multiplier}",
        )
        return [replacement]

    @staticmethod
    def _preserves_flags(original: dict[str, Any], replacement: list[Any]) -> bool:
        """Require exact status-flag write compatibility for a substitution."""
        original_flags = instruction_flags_written(str(original.get("disasm", "")))
        replacement_text = "; ".join(str(instruction.opcode) for instruction in replacement)
        return original_flags == equivalent_flags_written(replacement_text)

    def _apply_edit(
        self,
        binary: Any,
        func_addr: int,
        original: dict[str, Any],
        edit: dict[str, Any],
    ) -> bool:
        """Assemble and write one size-preserving substitution. Returns True on success."""
        addr = original.get("addr")
        orig_size = original.get("size")
        if not isinstance(addr, int) or not isinstance(orig_size, int) or orig_size <= 0:
            return False

        assembled = edit.get("_assembled_bytes")
        if not isinstance(assembled, bytes):
            assembled = self._assemble_replacement(binary, func_addr, edit["replacement"])
        if not assembled or len(assembled) > orig_size:
            return False

        # Preserve layout by padding the freed tail with single-byte x86 NOPs.
        new_bytes = assembled + b"\x90" * (orig_size - len(assembled))

        original_bytes = self._read_original_bytes(binary, addr, orig_size)
        if original_bytes is None:
            logger.debug("Could not read the full pattern span at 0x%x", addr)
            return False
        if new_bytes == original_bytes:
            return False

        mutation_checkpoint = self._create_mutation_checkpoint("pattern_subst")
        if not self._write_pattern_bytes(binary, addr, original_bytes, new_bytes, mutation_checkpoint):
            return False

        return self._record_and_validate_edit(
            binary,
            _PatternEdit(
                function_address=func_addr,
                address=addr,
                original=original,
                edit=edit,
                original_bytes=original_bytes,
                mutated_bytes=new_bytes,
                checkpoint=mutation_checkpoint,
            ),
        )

    @staticmethod
    def _read_original_bytes(binary: Any, address: int, size: int) -> bytes | None:
        try:
            original_bytes = binary.read_bytes(address, size)
        except Exception as error:
            logger.debug("Could not read original pattern bytes at 0x%x: %s", address, error)
            return None
        return original_bytes if len(original_bytes) == size else None

    def _write_pattern_bytes(
        self,
        binary: Any,
        address: int,
        original_bytes: bytes,
        replacement_bytes: bytes,
        mutation_checkpoint: str | None,
    ) -> bool:
        try:
            write_succeeded = binary.write_bytes(address, replacement_bytes)
            mutated_bytes = binary.read_bytes(address, len(original_bytes))
        except Exception as error:
            self._restore_pattern_bytes(binary, address, original_bytes, mutation_checkpoint)
            logger.debug("Pattern substitution write failed at 0x%x: %s", address, error)
            return False
        if write_succeeded and mutated_bytes == replacement_bytes:
            return True
        self._restore_pattern_bytes(binary, address, original_bytes, mutation_checkpoint)
        logger.debug("Pattern substitution write did not verify at 0x%x", address)
        return False

    def _record_and_validate_edit(
        self,
        binary: Any,
        patch: _PatternEdit,
    ) -> bool:
        addr = patch.address
        original_bytes = patch.original_bytes
        mutation_checkpoint = patch.checkpoint
        replacement_disasm = "; ".join(ins.opcode for ins in patch.edit["replacement"])
        record = self._record_mutation(
            function_address=patch.function_address,
            start_address=addr,
            end_address=addr + len(original_bytes) - 1,
            original_bytes=original_bytes,
            mutated_bytes=patch.mutated_bytes,
            original_disasm=patch.original.get("disasm", ""),
            mutated_disasm=replacement_disasm,
            mutation_kind="pattern_substitution",
            metadata={"pattern_pool": patch.edit["pool"]},
        )

        if self._validation_manager is not None:
            try:
                outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
            except Exception:
                try:
                    self._restore_pattern_bytes(binary, addr, original_bytes, mutation_checkpoint)
                finally:
                    self._records.pop()
                raise
            if not outcome.passed:
                try:
                    self._restore_pattern_bytes(binary, addr, original_bytes, mutation_checkpoint)
                finally:
                    self._records.pop()
                if self._rollback_policy == "fail-fast":
                    raise RuntimeError("Mutation-level validation failed")
                return False

        logger.debug(
            "Pattern-substituted '%s' with '%s' at 0x%x",
            patch.original.get("disasm"),
            replacement_disasm,
            addr,
        )
        return True

    def _restore_pattern_bytes(
        self,
        binary: Any,
        address: int,
        original_bytes: bytes,
        mutation_checkpoint: str | None,
    ) -> None:
        """Restore and verify an edited span, with or without a session checkpoint."""
        if self._session is not None and mutation_checkpoint is not None:
            try:
                self._session.rollback_to(mutation_checkpoint)
                binary.reload()
            except Exception as error:
                logger.warning("Pattern substitution checkpoint rollback failed at 0x%x: %s", address, error)

        try:
            current_bytes = binary.read_bytes(address, len(original_bytes))
        except Exception:
            current_bytes = b""
        if current_bytes == original_bytes:
            return

        try:
            binary.write_bytes(address, original_bytes)
            restored_bytes = binary.read_bytes(address, len(original_bytes))
        except Exception as error:
            raise MutationRollbackError(
                f"Pattern substitution rollback could not verify bytes at 0x{address:x}"
            ) from error
        if restored_bytes != original_bytes:
            raise MutationRollbackError(f"Pattern substitution rollback could not verify bytes at 0x{address:x}")

    def _assemble_replacement(self, binary: Any, func_addr: int, replacement: list[Any]) -> bytes | None:
        """Assemble a generated instruction sequence to bytes, or None on failure."""
        all_bytes = b""
        for ins in replacement:
            if ins.type == "db":
                try:
                    inst_bytes = bytes.fromhex(ins.bytes) if isinstance(ins.bytes, str) else ins.bytes
                except ValueError:
                    logger.debug("Skipping invalid raw-byte replacement")
                    return None
            else:
                asm = ins.opcode.strip()
                if not asm:
                    return None
                inst_bytes = binary.assemble(asm, func_addr)
            if not inst_bytes:
                logger.debug("Failed to assemble replacement part: %s", getattr(ins, "opcode", ""))
                return None
            all_bytes += inst_bytes
        return all_bytes
