"""
Opaque predicate injection mutation pass.

Injects conditionals that are always true or always false,
but appear complex to analysis tools.
"""

from __future__ import annotations

import json
import logging
import re
import struct
from contextlib import suppress
from typing import Any

import r2morph.core.randomness as random
from r2morph.analysis.cfg import CFGBuilder
from r2morph.analysis.dataflow_models import Register
from r2morph.analysis.flag_effects import FLAGS_RESOURCE_NAME, FLAGS_RESOURCE_SIZE
from r2morph.analysis.liveness import LivenessAnalysis
from r2morph.core.constants import (
    ARCH_BITS_64,
    OPAQUE_PREDICATE_MAX_FUNCTIONS_PER_BINARY,
    OPAQUE_PREDICATE_MIN_FUNCTION_SIZE,
    SIGNED_32_MAX,
    SIGNED_32_MIN,
    X86_RELATIVE_BRANCH_SIZE_BYTES,
)
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.mutations.relocation_safety import (
    has_memory_operand,
    has_pc_relative_memory_operand,
    instructions_are_relocatable,
)
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.relocations.cave_injector import CodeCaveInjector

logger = logging.getLogger(__name__)
_ARM64_INSTRUCTION_SIZE_BYTES = 4
_ARM64_PREDICATE_INSTRUCTION_COUNT = 6
_ARM64_PREDICATE_CAVE_SIZE_BYTES = _ARM64_PREDICATE_INSTRUCTION_COUNT * _ARM64_INSTRUCTION_SIZE_BYTES
_ARM64_NOP_BYTES = bytes.fromhex("1f2003d5")
_ARM32_INSTRUCTION_SIZE_BYTES = 4
_ARM32_PREDICATE_INSTRUCTION_COUNT = 3
_ARM32_BITS = 32
_ARM32_OPAQUE_PREDICATE_SIZE_BYTES = _ARM32_PREDICATE_INSTRUCTION_COUNT * _ARM32_INSTRUCTION_SIZE_BYTES
_ARM32_NOP_BYTES = bytes.fromhex("00f020e3")
_ARM32_UNREACHABLE_INSTRUCTION = bytes.fromhex("0cc0a0e1")  # mov r12, r12
_ELF32_ARM_MACHINE = 40
_ELF32_HEADER_SIZE = 52
_ELF32_PROGRAM_HEADER_SIZE = 32
_ELF32_SECTION_HEADER_SIZE = 40
_ELF32_PAGE_SIZE = 0x1000
_ELF32_PF_WRITE_EXECUTE = 3
_PE_ARMNT_MACHINE = 0x1C4
_THUMB_BITS = 16
_THUMB_INSTRUCTION_SIZE_BYTES = 2
_THUMB_PREDICATE_INSTRUCTION_COUNT = 3
_THUMB_PREDICATE_SIZE_BYTES = _THUMB_PREDICATE_INSTRUCTION_COUNT * _THUMB_INSTRUCTION_SIZE_BYTES
_THUMB_NOP_BYTES = bytes.fromhex("00bf")
_THUMB_UNREACHABLE_INSTRUCTION = bytes.fromhex("e446")  # mov r12, r12; does not update flags
_THUMB_BRANCH_IMMEDIATE_MIN = -(1 << 7)
_THUMB_BRANCH_IMMEDIATE_MAX = (1 << 7) - 1


class OpaquePredicatePass(MutationPass):
    """
    Inserts opaque predicates (always-true or always-false conditions).

    Opaque predicates add complexity to control flow without changing semantics.
    Makes static analysis harder while preserving dynamic behavior.

    Examples:
        - if (x * x >= 0) { real_code; } // Always true
        - if ((x % 2 == 0) || (x % 2 == 1)) { real_code; } // Always true
        - if (x * x < 0) { fake_code; } // Always false
    """

    def __init__(self, config: dict[str, Any] | None = None):
        """
        Initialize opaque predicate pass.

        Args:
            config: Configuration dictionary
        """
        super().__init__(name="OpaquePredicates", config=config)
        self.max_predicates = self.config.get("max_predicates_per_function", 3)
        self.probability = self.config.get("probability", 0.3)
        self.set_support(
            formats=("ELF", "PE", "Mach-O"),
            architectures=("x86_64", "x86", "arm64", "arm"),
            validators=("structural", "runtime"),
            stability="stable",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("ELF", "arm64"),
                ("ELF", "arm"),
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

    def apply(self, binary: Any) -> dict[str, Any]:
        """
        Apply opaque predicate mutations.

        Args:
            binary: Any to mutate

        Returns:
            Statistics dict
        """
        self._reset_random()
        logger.info("Applying opaque predicate mutations")

        functions = binary.get_functions()
        functions = self._sample_functions(functions)
        # Failed cave probes do not write; after a successful allocation the injector reuses its cave list.
        injector = CodeCaveInjector(binary, protect_nop_instructions=True, cache_instruction_ranges=True)
        total_mutations = 0
        funcs_mutated = 0

        for func in functions:
            func.get("addr", 0)

            if func.get("size", 0) < OPAQUE_PREDICATE_MIN_FUNCTION_SIZE:
                continue

            mutations = self._insert_opaque_predicates(binary, func, injector)

            if mutations > 0:
                funcs_mutated += 1
                total_mutations += mutations

        return {
            "mutations_applied": total_mutations,
            "functions_mutated": funcs_mutated,
        }

    @staticmethod
    def _sample_functions(functions: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Select a deterministic, evenly spaced sample when functions exceed the analysis budget."""
        function_count = len(functions)
        analysis_limit = OPAQUE_PREDICATE_MAX_FUNCTIONS_PER_BINARY
        if function_count <= analysis_limit:
            return functions

        spacing = (function_count - 1) / (analysis_limit - 1)
        selected = [functions[int(index * spacing)] for index in range(analysis_limit)]
        logger.warning(
            "Opaque predicate analysis limited to %d of %d functions",
            analysis_limit,
            function_count,
        )
        return selected

    @staticmethod
    def _rollback_predicate_writes(binary: Any, writes: list[tuple[int, bytes, str]]) -> None:
        """Restore all attempted writes and verify every original byte."""
        failures: list[Exception] = []
        for address, original, label in reversed(writes):
            try:
                binary.write_bytes(address, original)
            except Exception as error:
                failures.append(error)
            try:
                restored = binary.read_bytes(address, len(original)) == original
            except Exception as error:
                restored = False
                failures.append(error)
            if not restored:
                failures.append(OSError(f"opaque predicate {label} rollback failed at 0x{address:x}"))
        if failures:
            raise MutationRollbackError(
                "Opaque predicate rollback could not verify all modified bytes; binary must not be saved"
            ) from failures[0]

    def _write_predicate_ranges(
        self,
        binary: Any,
        writes: list[tuple[int, bytes, bytes, str]],
        journal: list[tuple[int, bytes, str]],
    ) -> bool:
        """Preflight and verify a set of predicate writes, restoring partial writes."""
        attempted: list[tuple[int, bytes, str]] = []
        for address, original, replacement, _label in writes:
            if not original or len(original) != len(replacement):
                return False
            try:
                if binary.read_bytes(address, len(original)) != original:
                    return False
            except Exception:
                return False
        for address, original, replacement, label in writes:
            attempted.append((address, original, label))
            try:
                written = bool(binary.write_bytes(address, replacement))
                readback = binary.read_bytes(address, len(replacement))
            except Exception:
                written = False
                readback = b""
            if not written or readback != replacement:
                self._rollback_predicate_writes(binary, attempted)
                return False

        journal.extend(attempted)
        return True

    def _validate_predicate_batch(
        self,
        binary: Any,
        journal: list[tuple[int, bytes, str]],
        record_start: int,
    ) -> bool:
        """Validate inserted predicates and roll them back without a session checkpoint."""
        if self._validation_manager is None or record_start >= len(self._records):
            return True
        for record in self._records[record_start:]:
            try:
                outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
            except Exception as error:
                try:
                    self._rollback_predicate_writes(binary, journal)
                except MutationRollbackError as rollback_error:
                    raise rollback_error from error
                del self._records[record_start:]
                raise
            if not outcome.passed:
                self._rollback_predicate_writes(binary, journal)
                del self._records[record_start:]
                return False
        return True

    def _insert_opaque_predicates(  # noqa: PLR0911, PLR0912, PLR0915
        self, binary: Any, func: dict[str, Any], injector: CodeCaveInjector
    ) -> int:
        """
        Insert opaque predicates in a function.

        Args:
            binary: Any instance
            func: Function dict

        Returns:
            Number of mutations applied
        """
        func_addr = func.get("addr", 0)
        mutations = 0

        try:
            bb_json = binary.r2.cmd(f"afbj @ 0x{func_addr:x}")
            basic_blocks = json.loads(bb_json) if bb_json else []
        except (ValueError, OSError, BrokenPipeError, json.JSONDecodeError) as e:
            logger.debug(f"Failed to get basic blocks: {e}")
            return 0

        num_predicates = min(self.max_predicates, len(basic_blocks) // 2)
        if num_predicates == 0:
            return 0

        arch_info = binary.get_arch_info()
        architecture = str(arch_info.get("arch", "")).lower()
        binary_format = str(arch_info.get("format", "")).upper()
        is_macho_arm64 = (
            binary_format == "MACH064"
            and architecture in {"arm", "arm64", "aarch64"}
            and arch_info.get("bits") == ARCH_BITS_64
            and str(arch_info.get("endian", "")).lower() == "little"
        )
        elf_core_type = None
        if binary_format in {"ELF", "ELF64"} and architecture in {"arm", "arm64", "aarch64"}:
            with suppress(AttributeError, OSError, RuntimeError, ValueError):
                elf_core_type = (binary.r2.cmdj("ij") or {}).get("core", {}).get("type")
        is_elf_arm64 = (
            binary_format in {"ELF", "ELF64"}
            and architecture in {"arm", "arm64", "aarch64"}
            and arch_info.get("bits") == ARCH_BITS_64
            and str(arch_info.get("machine", "")).lower() in {"arm aarch64", "aarch64"}
            and str(arch_info.get("endian", "")).lower() == "little"
            and elf_core_type == "EXEC (Executable file)"
        )
        is_elf_arm32_a32 = (
            binary_format in {"ELF", "ELF32"}
            and architecture == "arm"
            and arch_info.get("bits") == _ARM32_BITS
            and str(arch_info.get("machine", "")).upper() == "ARM"
            and str(arch_info.get("endian", "")).lower() == "little"
        )
        is_macho_arm32_a32 = (
            binary_format in {"MACH0", "MACH0-32"}
            and architecture == "arm"
            and arch_info.get("bits") == _ARM32_BITS
            and str(arch_info.get("machine", "")).lower() == "v7"
            and str(arch_info.get("endian", "")).lower() == "little"
        )
        is_pe_arm64 = (
            binary_format == "PE32+"
            and architecture in {"arm", "arm64", "aarch64"}
            and arch_info.get("bits") == ARCH_BITS_64
            and str(arch_info.get("machine", "")).upper() == "ARM64"
            and str(arch_info.get("endian", "")).lower() == "little"
        )
        is_pe_armnt_thumb = (
            binary_format == "PE32"
            and architecture == "arm"
            and arch_info.get("bits") == _THUMB_BITS
            and str(arch_info.get("endian", "")).lower() == "little"
            and (read_pe_header(binary.path) or {}).get("machine") == _PE_ARMNT_MACHINE
        )
        if is_pe_armnt_thumb:
            return self._insert_pe_armnt_thumb_predicate(binary, func_addr, basic_blocks, num_predicates)
        if is_elf_arm64:
            return self._insert_elf_arm64_predicate(binary, func_addr, basic_blocks, num_predicates)
        if is_elf_arm32_a32:
            return self._insert_elf_arm32_a32_predicate(binary, func_addr, basic_blocks, num_predicates)
        if is_macho_arm32_a32:
            return self._insert_macho_arm32_a32_predicate(binary, func_addr, basic_blocks, num_predicates)
        if is_macho_arm64:
            return self._insert_macho_arm64_predicate(binary, func_addr, basic_blocks, injector, num_predicates)
        if is_pe_arm64:
            return self._insert_pe_arm64_predicate(binary, func_addr, basic_blocks, injector, num_predicates)
        if architecture not in {"x86", "x86_64", "amd64"}:
            logger.debug("Skipping opaque predicates: rel32 relocation is only implemented for x86")
            return 0
        safe_registers = self._safe_predicate_registers(binary, func_addr, basic_blocks)
        if not safe_registers:
            logger.debug("Skipping opaque predicates: no block has dead scratch-register and flag state")
            return 0

        baseline = {}
        if self._validation_manager is not None:
            baseline = self._validation_manager.capture_structural_baseline(binary, func_addr)
        journal: list[tuple[int, bytes, str]] = []
        record_start = len(self._records)

        for _ in range(num_predicates):
            if not random.chance(self.probability):
                continue

            if not basic_blocks:
                break

            safe_blocks = [block for block in basic_blocks if block.get("addr") in safe_registers]
            if not safe_blocks:
                break
            bb = random.choice(safe_blocks)
            bb_addr = bb.get("addr", 0)
            bb_size = bb.get("size", 0)

            predicate_type = random.choice(
                [
                    "always_true",
                    "always_false",
                ]
            )

            predicate = self._generate_predicate(binary, predicate_type, safe_registers[bb_addr][0])
            relocation = self._relocate_predicate(binary, injector, bb_addr, bb_size, predicate, journal=journal)
            if relocation is None:
                continue
            cave_address, original_bytes, mutated_bytes = relocation
            self._record_mutation(
                function_address=func_addr,
                start_address=bb_addr,
                end_address=bb_addr + len(original_bytes) - 1,
                original_bytes=original_bytes,
                mutated_bytes=mutated_bytes,
                original_disasm=f"block prefix at 0x{bb_addr:x}",
                mutated_disasm=f"opaque {predicate_type} predicate",
                mutation_kind="opaque_predicate",
                metadata={
                    "cave_address": cave_address,
                    "predicate_type": predicate_type,
                    "structural_baseline": baseline,
                },
            )
            mutations += 1
            logger.debug("Inserted %s predicate at 0x%x via cave 0x%x", predicate_type, bb_addr, cave_address)

        if mutations and not self._validate_predicate_batch(binary, journal, record_start):
            return 0

        return mutations

    def _insert_macho_arm32_a32_predicate(
        self,
        binary: Any,
        function_address: int,
        basic_blocks: list[dict[str, Any]],
        num_predicates: int,
    ) -> int:
        """Replace three A32 NOPs with complementary branches over unreachable code."""
        safe_blocks = self._safe_macho_arm32_a32_predicate_blocks(binary, basic_blocks)
        if not safe_blocks:
            return 0

        baseline = {}
        if self._validation_manager is not None:
            baseline = self._validation_manager.capture_structural_baseline(binary, function_address)
        journal: list[tuple[int, bytes, str]] = []
        record_start = len(self._records)
        mutations = 0
        for _ in range(num_predicates):
            if not random.chance(self.probability) or not safe_blocks:
                continue
            block_address = random.choice(safe_blocks)
            original_bytes = binary.read_bytes(block_address, _ARM32_OPAQUE_PREDICATE_SIZE_BYTES)
            mutated_bytes = self._assemble_arm32_complementary_predicate(block_address)
            if original_bytes != _ARM32_NOP_BYTES * _ARM32_PREDICATE_INSTRUCTION_COUNT or mutated_bytes is None:
                safe_blocks.remove(block_address)
                continue
            if not self._write_predicate_ranges(
                binary, [(block_address, original_bytes, mutated_bytes, "entry")], journal
            ):
                safe_blocks.remove(block_address)
                continue
            self._record_mutation(
                function_address=function_address,
                start_address=block_address,
                end_address=block_address + len(original_bytes) - 1,
                original_bytes=original_bytes,
                mutated_bytes=mutated_bytes,
                original_disasm="three A32 nops",
                mutated_disasm="BEQ/BNE opaque predicate over unreachable MOV",
                mutation_kind="opaque_predicate",
                metadata={
                    "predicate_type": "always_true",
                    "architecture_mode": "A32",
                    "structural_baseline": baseline,
                },
            )
            safe_blocks.remove(block_address)
            mutations += 1

        if mutations and not self._validate_predicate_batch(binary, journal, record_start):
            return 0
        return mutations

    @staticmethod
    def _safe_macho_arm32_a32_predicate_blocks(binary: Any, basic_blocks: list[dict[str, Any]]) -> list[int]:
        """Select only executable block entries containing three exact-width A32 NOPs."""
        text_ranges = [
            (int(section.get("vaddr", 0)), int(section.get("vaddr", 0)) + int(section.get("size", 0)))
            for section in binary.get_sections()
            if str(section.get("name", "")).endswith("__text") and "x" in str(section.get("perm", ""))
        ]
        safe: list[int] = []
        for block in basic_blocks:
            address = block.get("addr")
            if (
                not isinstance(address, int)
                or address % _ARM32_INSTRUCTION_SIZE_BYTES
                or block.get("size", 0) < _ARM32_OPAQUE_PREDICATE_SIZE_BYTES
                or not any(
                    start <= address and address + _ARM32_OPAQUE_PREDICATE_SIZE_BYTES <= end
                    for start, end in text_ranges
                )
            ):
                continue
            try:
                instructions = binary.r2.cmdj(f"pdj 3 @ {address}") or []
                # A32 branch destinations are instruction-aligned; check every
                # rewritten instruction entry after the valid block entry.
                interior_xrefs = [
                    binary.r2.cmdj(f"axtj @ {address + offset}") or []
                    for offset in range(
                        _ARM32_INSTRUCTION_SIZE_BYTES,
                        _ARM32_OPAQUE_PREDICATE_SIZE_BYTES,
                        _ARM32_INSTRUCTION_SIZE_BYTES,
                    )
                ]
                original = binary.read_bytes(address, _ARM32_OPAQUE_PREDICATE_SIZE_BYTES)
            except (AttributeError, OSError, RuntimeError, ValueError):
                continue
            if (
                not any(interior_xrefs)
                and original == _ARM32_NOP_BYTES * _ARM32_PREDICATE_INSTRUCTION_COUNT
                and len(instructions) == _ARM32_PREDICATE_INSTRUCTION_COUNT
                and all(
                    instructions[index].get("offset", instructions[index].get("addr"))
                    == address + index * _ARM32_INSTRUCTION_SIZE_BYTES
                    and instructions[index].get("size") == _ARM32_INSTRUCTION_SIZE_BYTES
                    and str(instructions[index].get("disasm", "")).split(maxsplit=1)[0].lower() == "nop"
                    for index in range(3)
                )
            ):
                safe.append(address)
        return safe

    @classmethod
    def _assemble_arm32_complementary_predicate(cls, address: int) -> bytes | None:
        """Encode BEQ and BNE branches to the same continuation, then unreachable MOV."""
        continuation = address + _ARM32_OPAQUE_PREDICATE_SIZE_BYTES
        beq = cls._arm32_branch(continuation, address, condition=0x0)
        bne = cls._arm32_branch(continuation, address + _ARM32_INSTRUCTION_SIZE_BYTES, condition=0x1)
        if beq is None or bne is None:
            return None
        return beq + bne + _ARM32_UNREACHABLE_INSTRUCTION

    @staticmethod
    def _arm32_branch(target: int, source: int, *, condition: int) -> bytes | None:
        """Encode an aligned A32 B conditional branch with a checked signed imm24."""
        delta = target - (source + 8)
        if condition not in {0x0, 0x1} or target % 4 or source % 4 or delta % 4:
            return None
        if not -(1 << 25) <= delta <= (1 << 25) - 4:
            return None
        instruction = (condition << 28) | 0x0A000000 | ((delta >> 2) & 0x00FFFFFF)
        return instruction.to_bytes(_ARM32_INSTRUCTION_SIZE_BYTES, "little")

    def _insert_pe_armnt_thumb_predicate(
        self,
        binary: Any,
        function_address: int,
        basic_blocks: list[dict[str, Any]],
        num_predicates: int,
    ) -> int:
        """Replace exactly three Thumb NOPs with complementary local branches."""
        safe_blocks = self._safe_pe_armnt_thumb_predicate_blocks(binary, basic_blocks)
        if not safe_blocks:
            return 0

        baseline = {}
        if self._validation_manager is not None:
            baseline = self._validation_manager.capture_structural_baseline(binary, function_address)
        journal: list[tuple[int, bytes, str]] = []
        record_start = len(self._records)
        mutations = 0
        for _ in range(num_predicates):
            if not random.chance(self.probability) or not safe_blocks:
                continue
            block_address = random.choice(safe_blocks)
            original_bytes = binary.read_bytes(block_address, _THUMB_PREDICATE_SIZE_BYTES)
            mutated_bytes = self._assemble_pe_armnt_thumb_complementary_predicate(block_address)
            if original_bytes != _THUMB_NOP_BYTES * _THUMB_PREDICATE_INSTRUCTION_COUNT or mutated_bytes is None:
                safe_blocks.remove(block_address)
                continue
            if not self._write_predicate_ranges(
                binary, [(block_address, original_bytes, mutated_bytes, "entry")], journal
            ):
                safe_blocks.remove(block_address)
                continue
            self._record_mutation(
                function_address=function_address,
                start_address=block_address,
                end_address=block_address + len(original_bytes) - 1,
                original_bytes=original_bytes,
                mutated_bytes=mutated_bytes,
                original_disasm="three Thumb nops",
                mutated_disasm="BEQ/BNE opaque predicate over unreachable MOV",
                mutation_kind="opaque_predicate",
                metadata={
                    "predicate_type": "always_true",
                    "architecture_mode": "Thumb",
                    "structural_baseline": baseline,
                },
            )
            safe_blocks.remove(block_address)
            mutations += 1

        if mutations and not self._validate_predicate_batch(binary, journal, record_start):
            return 0
        return mutations

    @staticmethod
    def _safe_pe_armnt_thumb_predicate_blocks(binary: Any, basic_blocks: list[dict[str, Any]]) -> list[int]:
        """Select block entries with three exact, unrelocated Thumb NOP halfwords in executable .text."""
        text_ranges = [
            (int(section.get("vaddr", 0)), int(section.get("vaddr", 0)) + int(section.get("size", 0)))
            for section in binary.get_sections()
            if str(section.get("name", "")) == ".text" and "x" in str(section.get("perm", ""))
        ]
        block_starts = {int(block["addr"]) for block in basic_blocks if isinstance(block.get("addr"), int)}
        safe: list[int] = []
        for block in basic_blocks:
            address = block.get("addr")
            size = block.get("size")
            if (
                not isinstance(address, int)
                or not isinstance(size, int)
                or address % _THUMB_INSTRUCTION_SIZE_BYTES
                or size < _THUMB_PREDICATE_SIZE_BYTES
                or any(address < start < address + _THUMB_PREDICATE_SIZE_BYTES for start in block_starts)
                or not any(
                    start <= address and address + _THUMB_PREDICATE_SIZE_BYTES <= end for start, end in text_ranges
                )
            ):
                continue
            try:
                instructions = binary.r2.cmdj(f"pdj {_THUMB_PREDICATE_INSTRUCTION_COUNT} @ {address}") or []
                original = binary.read_bytes(address, _THUMB_PREDICATE_SIZE_BYTES)
                interior_xrefs = [
                    binary.r2.cmdj(f"axtj @ {address + offset}") or []
                    for offset in range(_THUMB_INSTRUCTION_SIZE_BYTES, _THUMB_PREDICATE_SIZE_BYTES, 2)
                ]
            except (AttributeError, OSError, RuntimeError, ValueError):
                continue
            if (
                original == _THUMB_NOP_BYTES * _THUMB_PREDICATE_INSTRUCTION_COUNT
                and len(instructions) == _THUMB_PREDICATE_INSTRUCTION_COUNT
                and all(not xrefs for xrefs in interior_xrefs)
                and all(
                    instructions[index].get("offset", instructions[index].get("addr"))
                    == address + index * _THUMB_INSTRUCTION_SIZE_BYTES
                    and instructions[index].get("size") == _THUMB_INSTRUCTION_SIZE_BYTES
                    and instructions[index].get("reloc") is False
                    and str(instructions[index].get("disasm", "")).split(maxsplit=1)[0].lower() == "nop"
                    for index in range(_THUMB_PREDICATE_INSTRUCTION_COUNT)
                )
            ):
                safe.append(address)
        return safe

    @classmethod
    def _assemble_pe_armnt_thumb_complementary_predicate(cls, address: int) -> bytes | None:
        """Encode BEQ/BNE branches to the same continuation followed by unreachable MOV r12, r12."""
        continuation = address + _THUMB_PREDICATE_SIZE_BYTES
        beq = cls._thumb_conditional_branch(continuation, address, condition=0)
        bne = cls._thumb_conditional_branch(
            continuation,
            address + _THUMB_INSTRUCTION_SIZE_BYTES,
            condition=1,
        )
        if beq is None or bne is None:
            return None
        return beq + bne + _THUMB_UNREACHABLE_INSTRUCTION

    @staticmethod
    def _thumb_conditional_branch(target: int, source: int, *, condition: int) -> bytes | None:
        """Encode a Thumb-1 BEQ/BNE with checked halfword alignment and signed imm8 reach."""
        delta = target - (source + 4)
        if condition not in {0, 1} or target % 2 or source % 2 or delta % 2:
            return None
        immediate = delta // 2
        if not _THUMB_BRANCH_IMMEDIATE_MIN <= immediate <= _THUMB_BRANCH_IMMEDIATE_MAX:
            return None
        instruction = 0xD000 | (condition << 8) | (immediate & 0xFF)
        return instruction.to_bytes(_THUMB_INSTRUCTION_SIZE_BYTES, "little")

    def _insert_macho_arm64_predicate(
        self,
        binary: Any,
        function_address: int,
        basic_blocks: list[dict[str, Any]],
        injector: CodeCaveInjector,
        num_predicates: int,
    ) -> int:
        """Replace a dead-register-safe NOP with a bounded ARM64 predicate trampoline."""
        safe_blocks = self._safe_macho_arm64_predicate_blocks(binary, basic_blocks)
        if not safe_blocks:
            return 0

        baseline = {}
        if self._validation_manager is not None:
            baseline = self._validation_manager.capture_structural_baseline(binary, function_address)
        journal: list[tuple[int, bytes, str]] = []
        record_start = len(self._records)
        mutations = 0
        for _ in range(num_predicates):
            if not random.chance(self.probability) or not safe_blocks:
                continue
            block_address = random.choice(safe_blocks)
            predicate_type = random.choice(("always_true", "always_false"))
            relocation = self._relocate_macho_arm64_predicate(binary, injector, block_address, predicate_type, journal)
            if relocation is None:
                continue
            cave_address, original_bytes, mutated_bytes = relocation
            self._record_mutation(
                function_address=function_address,
                start_address=block_address,
                end_address=block_address + _ARM64_INSTRUCTION_SIZE_BYTES - 1,
                original_bytes=original_bytes,
                mutated_bytes=mutated_bytes,
                original_disasm="nop",
                mutated_disasm=f"opaque {predicate_type} predicate trampoline",
                mutation_kind="opaque_predicate",
                metadata={
                    "cave_address": cave_address,
                    "predicate_type": predicate_type,
                    "structural_baseline": baseline,
                },
            )
            safe_blocks.remove(block_address)
            mutations += 1

        if mutations and not self._validate_predicate_batch(binary, journal, record_start):
            return 0
        return mutations

    @staticmethod
    def _safe_macho_arm64_predicate_blocks(binary: Any, basic_blocks: list[dict[str, Any]]) -> list[int]:
        """Return block entries whose first instruction is a fixed-width NOP."""
        text_ranges = [
            (int(section.get("vaddr", 0)), int(section.get("vaddr", 0)) + int(section.get("size", 0)))
            for section in binary.get_sections()
            if str(section.get("name", "")).endswith("__TEXT.__text") and "x" in str(section.get("perm", ""))
        ]
        safe: list[int] = []
        for block in basic_blocks:
            address = block.get("addr")
            if (
                not isinstance(address, int)
                or block.get("size", 0) < _ARM64_INSTRUCTION_SIZE_BYTES
                or not any(
                    start <= address and address + _ARM64_INSTRUCTION_SIZE_BYTES <= end for start, end in text_ranges
                )
            ):
                continue
            try:
                instructions = binary.r2.cmdj(f"pdj 1 @ {address}") or []
            except (AttributeError, OSError, RuntimeError, ValueError):
                continue
            if (
                len(instructions) == 1
                and instructions[0].get("offset", instructions[0].get("addr")) == address
                and instructions[0].get("size") == _ARM64_INSTRUCTION_SIZE_BYTES
                and str(instructions[0].get("disasm", "")).split(maxsplit=1)[0].lower() == "nop"
                and len(binary.read_bytes(address, _ARM64_INSTRUCTION_SIZE_BYTES)) == _ARM64_INSTRUCTION_SIZE_BYTES
            ):
                safe.append(address)
        return safe

    def _insert_pe_arm64_predicate(
        self,
        binary: Any,
        function_address: int,
        basic_blocks: list[dict[str, Any]],
        injector: CodeCaveInjector,
        num_predicates: int,
    ) -> int:
        """Insert a bounded PE ARM64 predicate only at a NOP in executable .text."""
        safe_blocks = self._safe_pe_arm64_predicate_blocks(binary, basic_blocks)
        if not safe_blocks:
            return 0

        baseline = {}
        if self._validation_manager is not None:
            baseline = self._validation_manager.capture_structural_baseline(binary, function_address)
        journal: list[tuple[int, bytes, str]] = []
        record_start = len(self._records)
        mutations = 0
        for _ in range(num_predicates):
            if not random.chance(self.probability) or not safe_blocks:
                continue
            block_address = random.choice(safe_blocks)
            predicate_type = random.choice(("always_true", "always_false"))
            relocation = self._relocate_pe_arm64_predicate(binary, injector, block_address, predicate_type, journal)
            if relocation is None:
                continue
            cave_address, original_bytes, mutated_bytes = relocation
            self._record_mutation(
                function_address=function_address,
                start_address=block_address,
                end_address=block_address + _ARM64_INSTRUCTION_SIZE_BYTES - 1,
                original_bytes=original_bytes,
                mutated_bytes=mutated_bytes,
                original_disasm="nop",
                mutated_disasm=f"opaque {predicate_type} predicate trampoline",
                mutation_kind="opaque_predicate",
                metadata={
                    "cave_address": cave_address,
                    "predicate_type": predicate_type,
                    "structural_baseline": baseline,
                },
            )
            safe_blocks.remove(block_address)
            mutations += 1

        if mutations and not self._validate_predicate_batch(binary, journal, record_start):
            return 0
        return mutations

    @staticmethod
    def _safe_pe_arm64_predicate_blocks(binary: Any, basic_blocks: list[dict[str, Any]]) -> list[int]:
        """Return block entries whose first instruction is a NOP in executable PE .text."""
        text_ranges = [
            (int(section.get("vaddr", 0)), int(section.get("vaddr", 0)) + int(section.get("size", 0)))
            for section in binary.get_sections()
            if str(section.get("name", "")) == ".text" and "x" in str(section.get("perm", ""))
        ]
        safe: list[int] = []
        for block in basic_blocks:
            address = block.get("addr")
            if (
                not isinstance(address, int)
                or block.get("size", 0) < _ARM64_INSTRUCTION_SIZE_BYTES
                or not any(
                    start <= address and address + _ARM64_INSTRUCTION_SIZE_BYTES <= end for start, end in text_ranges
                )
            ):
                continue
            try:
                instructions = binary.r2.cmdj(f"pdj 1 @ {address}") or []
            except (AttributeError, OSError, RuntimeError, ValueError):
                continue
            if (
                len(instructions) == 1
                and instructions[0].get("offset", instructions[0].get("addr")) == address
                and instructions[0].get("size") == _ARM64_INSTRUCTION_SIZE_BYTES
                and str(instructions[0].get("disasm", "")).split(maxsplit=1)[0].lower() == "nop"
                and len(binary.read_bytes(address, _ARM64_INSTRUCTION_SIZE_BYTES)) == _ARM64_INSTRUCTION_SIZE_BYTES
            ):
                safe.append(address)
        return safe

    def _insert_elf_arm32_a32_predicate(
        self,
        binary: Any,
        function_address: int,
        basic_blocks: list[dict[str, Any]],
        num_predicates: int,
    ) -> int:
        """Replace exact A32 NOP triples in a static ELF32 ARM executable."""
        if not self._is_static_elf32_arm_executable(binary):
            return 0
        safe_blocks = self._safe_elf_arm32_a32_predicate_blocks(binary, basic_blocks)
        if not safe_blocks:
            return 0
        baseline = {}
        if self._validation_manager is not None:
            baseline = self._validation_manager.capture_structural_baseline(binary, function_address)
        journal: list[tuple[int, bytes, str]] = []
        record_start = len(self._records)
        mutations = 0
        for _ in range(num_predicates):
            if not random.chance(self.probability) or not safe_blocks:
                continue
            address = random.choice(safe_blocks)
            original = binary.read_bytes(address, _ARM32_OPAQUE_PREDICATE_SIZE_BYTES)
            payload = self._assemble_arm32_complementary_predicate(address)
            if original != _ARM32_NOP_BYTES * _ARM32_PREDICATE_INSTRUCTION_COUNT or payload is None:
                safe_blocks.remove(address)
                continue
            if not self._write_predicate_ranges(binary, [(address, original, payload, "entry")], journal):
                safe_blocks.remove(address)
                continue
            self._record_mutation(
                function_address=function_address,
                start_address=address,
                end_address=address + len(original) - 1,
                original_bytes=original,
                mutated_bytes=payload,
                original_disasm="three A32 nops",
                mutated_disasm="BEQ/BNE opaque predicate over unreachable MOV",
                mutation_kind="opaque_predicate",
                metadata={"predicate_type": "always_true", "architecture_mode": "A32", "structural_baseline": baseline},
            )
            safe_blocks.remove(address)
            mutations += 1
        if mutations and not self._validate_predicate_batch(binary, journal, record_start):
            return 0
        return mutations

    @staticmethod
    def _is_static_elf32_arm_executable(binary: Any) -> bool:  # noqa: PLR0911, PLR0912
        """Accept only fixed ELF32 ARM images without dynamic loader or relocation metadata."""
        path = getattr(binary, "path", None)
        if path is None:
            return False
        try:
            file_size = path.stat().st_size
            with path.open("rb") as source:
                header = source.read(_ELF32_HEADER_SIZE)
                if (
                    len(header) != _ELF32_HEADER_SIZE
                    or header[:6] != b"\x7fELF\x01\x01"
                    or struct.unpack_from("<HH", header, 16) != (2, _ELF32_ARM_MACHINE)
                ):
                    return False
                entry = struct.unpack_from("<I", header, 24)[0]
                phoff, shoff = struct.unpack_from("<II", header, 28)
                phentsize, phnum, shentsize, shnum = struct.unpack_from("<HHHH", header, 42)
                if (
                    phentsize < _ELF32_PROGRAM_HEADER_SIZE
                    or not phnum
                    or phoff > file_size
                    or phnum * phentsize > file_size - phoff
                    or shentsize < _ELF32_SECTION_HEADER_SIZE
                    or not shnum
                    or shoff > file_size
                    or shnum * shentsize > file_size - shoff
                ):
                    return False
                loads = []
                executable_entry = False
                for index in range(phnum):
                    source.seek(phoff + index * phentsize)
                    program = source.read(_ELF32_PROGRAM_HEADER_SIZE)
                    if len(program) != _ELF32_PROGRAM_HEADER_SIZE:
                        return False
                    kind, offset, address, _physical, file_bytes, memory_bytes, flags, alignment = struct.unpack(
                        "<IIIIIIII", program
                    )
                    if kind in {2, 3, 0x70000001, 0x6474E550}:
                        return False
                    if kind != 1:
                        continue
                    if (
                        offset > file_size
                        or file_bytes > file_size - offset
                        or file_bytes > memory_bytes
                        or address + memory_bytes > 1 << 32
                        or address % _ELF32_PAGE_SIZE != offset % _ELF32_PAGE_SIZE
                        or flags & _ELF32_PF_WRITE_EXECUTE == _ELF32_PF_WRITE_EXECUTE
                        or (
                            alignment not in {0, 1}
                            and (alignment & (alignment - 1) or address % alignment != offset % alignment)
                        )
                    ):
                        return False
                    loads.append((address, memory_bytes, offset, file_bytes))
                    executable_entry |= bool(flags & 1 and address <= entry < address + file_bytes)
                if not executable_entry:
                    return False
                for index, (address, memory_bytes, offset, file_bytes) in enumerate(loads):
                    for other_address, other_memory_bytes, other_offset, other_file_bytes in loads[index + 1 :]:
                        if file_bytes and other_file_bytes:
                            file_start = max(offset & ~(_ELF32_PAGE_SIZE - 1), other_offset & ~(_ELF32_PAGE_SIZE - 1))
                            file_end = min(
                                (offset + file_bytes + _ELF32_PAGE_SIZE - 1) & ~(_ELF32_PAGE_SIZE - 1),
                                (other_offset + other_file_bytes + _ELF32_PAGE_SIZE - 1) & ~(_ELF32_PAGE_SIZE - 1),
                            )
                            if file_start < file_end:
                                return False
                        virtual_start = max(address & ~(_ELF32_PAGE_SIZE - 1), other_address & ~(_ELF32_PAGE_SIZE - 1))
                        virtual_end = min(
                            (address + memory_bytes + _ELF32_PAGE_SIZE - 1) & ~(_ELF32_PAGE_SIZE - 1),
                            (other_address + other_memory_bytes + _ELF32_PAGE_SIZE - 1) & ~(_ELF32_PAGE_SIZE - 1),
                        )
                        if virtual_start < virtual_end:
                            return False
                for index in range(shnum):
                    source.seek(shoff + index * shentsize)
                    section = source.read(_ELF32_SECTION_HEADER_SIZE)
                    if len(section) != _ELF32_SECTION_HEADER_SIZE or struct.unpack_from("<I", section, 4)[0] in {
                        4,
                        9,
                        19,
                    }:
                        return False
            return True
        except (OSError, struct.error, ValueError):
            return False

    @staticmethod
    def _safe_elf_arm32_a32_predicate_blocks(binary: Any, basic_blocks: list[dict[str, Any]]) -> list[int]:
        """Find block entries with exact A32 NOPs and no interior block starts or xrefs."""
        sections = [section for section in binary.get_sections() if str(section.get("name", "")) == ".text"]
        if len(sections) != 1 or "x" not in str(sections[0].get("perm", "")):
            return []
        text_start = int(sections[0].get("vaddr", 0))
        text_end = text_start + int(sections[0].get("size", 0))
        starts = {block.get("addr") for block in basic_blocks}
        safe = []
        for block in basic_blocks:
            address, size = block.get("addr"), block.get("size")
            if (
                not isinstance(address, int)
                or address % _ARM32_INSTRUCTION_SIZE_BYTES
                or not isinstance(size, int)
                or size < _ARM32_OPAQUE_PREDICATE_SIZE_BYTES
                or address < text_start
                or address + _ARM32_OPAQUE_PREDICATE_SIZE_BYTES > text_end
                or any(
                    address < start < address + _ARM32_OPAQUE_PREDICATE_SIZE_BYTES
                    for start in starts
                    if isinstance(start, int)
                )
            ):
                continue
            try:
                instructions = binary.r2.cmdj(f"pdj {_ARM32_PREDICATE_INSTRUCTION_COUNT} @ {address}") or []
                xrefs = [
                    binary.r2.cmdj(f"axtj @ {address + offset}") or []
                    for offset in (_ARM32_INSTRUCTION_SIZE_BYTES, 2 * _ARM32_INSTRUCTION_SIZE_BYTES)
                ]
                original = binary.read_bytes(address, _ARM32_OPAQUE_PREDICATE_SIZE_BYTES)
            except (AttributeError, OSError, RuntimeError, ValueError):
                continue
            if (
                not any(xrefs)
                and original == _ARM32_NOP_BYTES * _ARM32_PREDICATE_INSTRUCTION_COUNT
                and len(instructions) == _ARM32_PREDICATE_INSTRUCTION_COUNT
                and all(
                    instruction.get("offset", instruction.get("addr"))
                    == address + index * _ARM32_INSTRUCTION_SIZE_BYTES
                    and instruction.get("size") == _ARM32_INSTRUCTION_SIZE_BYTES
                    and instruction.get("reloc") is False
                    and str(instruction.get("disasm", "")).split(maxsplit=1)[:1] == ["nop"]
                    for index, instruction in enumerate(instructions)
                )
            ):
                safe.append(address)
        return safe

    def _insert_elf_arm64_predicate(
        self,
        binary: Any,
        function_address: int,
        basic_blocks: list[dict[str, Any]],
        num_predicates: int,
    ) -> int:
        """Use an inline predicate in a reserved ELF AArch64 NOP sequence."""
        safe_blocks = self._safe_elf_arm64_predicate_blocks(binary, basic_blocks)
        if not safe_blocks:
            return 0

        baseline = {}
        if self._validation_manager is not None:
            baseline = self._validation_manager.capture_structural_baseline(binary, function_address)
        journal: list[tuple[int, bytes, str]] = []
        record_start = len(self._records)
        mutations = 0
        for _ in range(num_predicates):
            if not random.chance(self.probability) or not safe_blocks:
                continue
            block_address = random.choice(safe_blocks)
            predicate_type = random.choice(("always_true", "always_false"))
            relocation = self._mutate_elf_arm64_predicate(binary, block_address, predicate_type, journal)
            if relocation is None:
                continue
            original_bytes, mutated_bytes = relocation
            self._record_mutation(
                function_address=function_address,
                start_address=block_address,
                end_address=block_address + _ARM64_PREDICATE_CAVE_SIZE_BYTES - 1,
                original_bytes=original_bytes,
                mutated_bytes=mutated_bytes,
                original_disasm="nop",
                mutated_disasm=f"opaque {predicate_type} inline predicate",
                mutation_kind="opaque_predicate",
                metadata={
                    "predicate_type": predicate_type,
                    "structural_baseline": baseline,
                },
            )
            safe_blocks.remove(block_address)
            mutations += 1

        if mutations and not self._validate_predicate_batch(binary, journal, record_start):
            return 0
        return mutations

    @staticmethod
    def _safe_elf_arm64_predicate_blocks(binary: Any, basic_blocks: list[dict[str, Any]]) -> list[int]:
        """Return block entries with six NOPs in executable ELF .text."""
        text_sections = [section for section in binary.get_sections() if str(section.get("name", "")) == ".text"]
        if len(text_sections) != 1 or "x" not in str(text_sections[0].get("perm", "")):
            return []
        text = text_sections[0]
        text_start = int(text.get("vaddr", 0))
        text_end = text_start + int(text.get("size", 0))
        safe: list[int] = []
        block_starts = {block.get("addr") for block in basic_blocks}
        # shortcut: only six-NOP blocks without interior xrefs; add relocation-aware layouts before widening support.
        for block in basic_blocks:
            address = block.get("addr")
            size = block.get("size")
            if (
                not isinstance(address, int)
                or address % _ARM64_INSTRUCTION_SIZE_BYTES
                or not isinstance(size, int)
                or size < _ARM64_PREDICATE_CAVE_SIZE_BYTES
                or not text_start <= address
                or address + _ARM64_PREDICATE_CAVE_SIZE_BYTES > text_end
                or any(
                    address < block_start < address + _ARM64_PREDICATE_CAVE_SIZE_BYTES
                    for block_start in block_starts
                    if isinstance(block_start, int)
                )
            ):
                continue
            try:
                instructions = binary.r2.cmdj(f"pdj 6 @ {address}") or []
                interior_xrefs = [
                    binary.r2.cmdj(f"axtj @ {address + offset}") or []
                    for offset in range(
                        _ARM64_INSTRUCTION_SIZE_BYTES,
                        _ARM64_PREDICATE_CAVE_SIZE_BYTES,
                        _ARM64_INSTRUCTION_SIZE_BYTES,
                    )
                ]
            except (AttributeError, OSError, RuntimeError, ValueError):
                continue
            if (
                all(not xrefs for xrefs in interior_xrefs)
                and len(instructions) == _ARM64_PREDICATE_INSTRUCTION_COUNT
                and all(
                    instruction.get("offset", instruction.get("addr"))
                    == address + index * _ARM64_INSTRUCTION_SIZE_BYTES
                    and instruction.get("size") == _ARM64_INSTRUCTION_SIZE_BYTES
                    and instruction.get("reloc") is False
                    and str(instruction.get("disasm", "")).split(maxsplit=1)[:1] == ["nop"]
                    for index, instruction in enumerate(instructions)
                )
                and binary.read_bytes(address, _ARM64_PREDICATE_CAVE_SIZE_BYTES)
                == _ARM64_NOP_BYTES * _ARM64_PREDICATE_INSTRUCTION_COUNT
            ):
                safe.append(address)
        return safe

    def _mutate_elf_arm64_predicate(
        self,
        binary: Any,
        block_address: int,
        predicate_type: str,
        journal: list[tuple[int, bytes, str]],
    ) -> tuple[bytes, bytes] | None:
        """Replace a reserved six-NOP sequence in executable .text transactionally."""
        original_bytes = binary.read_bytes(block_address, _ARM64_PREDICATE_CAVE_SIZE_BYTES)
        text_sections = [section for section in binary.get_sections() if str(section.get("name", "")) == ".text"]
        if len(text_sections) != 1:
            return None
        text = text_sections[0]
        text_start = int(text.get("vaddr", 0))
        text_end = text_start + int(text.get("size", 0))
        if (
            original_bytes != _ARM64_NOP_BYTES * _ARM64_PREDICATE_INSTRUCTION_COUNT
            or "x" not in str(text.get("perm", ""))
            or block_address < text_start
            or block_address + _ARM64_PREDICATE_CAVE_SIZE_BYTES > text_end
        ):
            return None
        payload = self._assemble_arm64_predicate(
            block_address, block_address + _ARM64_PREDICATE_CAVE_SIZE_BYTES, predicate_type
        )
        if payload is None:
            return None
        if not self._write_predicate_ranges(binary, [(block_address, original_bytes, payload, "entry")], journal):
            return None
        return original_bytes, bytes(payload)

    def _assemble_arm64_predicate(self, address: int, return_address: int, predicate_type: str) -> bytes | None:
        """Encode a fixed-width predicate around one relocated NOP."""
        conditional = self._arm64_compare_branch_zero(address + 16, address, nonzero=predicate_type == "always_false")
        skip_fake_path = self._arm64_branch(address + 16, address + 8)
        return_branch = self._arm64_branch(return_address, address + 20)
        if conditional is None or skip_fake_path is None or return_branch is None:
            return None
        nop = _ARM64_NOP_BYTES
        return conditional + nop + skip_fake_path + nop + nop + return_branch

    @staticmethod
    def _arm64_branch(target: int, source: int) -> bytes | None:
        """Encode an aligned AArch64 B immediate when it fits imm26."""
        delta = target - source
        if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
            return None
        instruction = 0x14000000 | ((delta >> 2) & 0x03FFFFFF)
        return instruction.to_bytes(4, "little")

    @staticmethod
    def _arm64_compare_branch_zero(target: int, source: int, *, nonzero: bool) -> bytes | None:
        """Encode CBZ/CBNZ XZR with an aligned imm19 target."""
        delta = target - source
        if delta % 4 or not -(1 << 20) <= delta < (1 << 20):
            return None
        opcode = 0xB5000000 if nonzero else 0xB4000000
        instruction = opcode | (((delta >> 2) & 0x7FFFF) << 5) | 0x1F
        return instruction.to_bytes(4, "little")

    def _relocate_macho_arm64_predicate(
        self,
        binary: Any,
        injector: CodeCaveInjector,
        block_address: int,
        predicate_type: str,
        journal: list[tuple[int, bytes, str]],
    ) -> tuple[int, bytes, bytes] | None:
        """Write a 24-byte cave trampoline and a single-instruction branch transactionally."""
        original_bytes = binary.read_bytes(block_address, _ARM64_INSTRUCTION_SIZE_BYTES)
        if original_bytes != _ARM64_NOP_BYTES:
            return None
        cave = injector.find_cave_for_code(_ARM64_PREDICATE_CAVE_SIZE_BYTES, require_executable=True)
        if cave is None:
            return None
        allocation = injector.allocate_from_cave(cave, _ARM64_PREDICATE_CAVE_SIZE_BYTES, alignment=4)
        payload = self._assemble_arm64_predicate(allocation.address, block_address + 4, predicate_type)
        trampoline = self._arm64_branch(allocation.address, block_address)
        if payload is None or trampoline is None:
            return None
        cave_before = binary.read_bytes(allocation.address, len(payload))
        if len(cave_before) != len(payload):
            return None
        writes = [
            (allocation.address, cave_before, payload, "cave"),
            (block_address, original_bytes, trampoline, "entry"),
        ]
        if not self._write_predicate_ranges(binary, writes, journal):
            return None
        return allocation.address, original_bytes, bytes(trampoline)

    def _relocate_pe_arm64_predicate(
        self,
        binary: Any,
        injector: CodeCaveInjector,
        block_address: int,
        predicate_type: str,
        journal: list[tuple[int, bytes, str]],
    ) -> tuple[int, bytes, bytes] | None:
        """Write the PE trampoline only into an in-range executable .text cave."""
        original_bytes = binary.read_bytes(block_address, _ARM64_INSTRUCTION_SIZE_BYTES)
        text_sections = [section for section in binary.get_sections() if str(section.get("name", "")) == ".text"]
        if original_bytes != _ARM64_NOP_BYTES or len(text_sections) != 1:
            return None
        text = text_sections[0]
        text_start = int(text.get("vaddr", 0))
        text_end = text_start + int(text.get("size", 0))
        cave = injector.find_cave_for_code(_ARM64_PREDICATE_CAVE_SIZE_BYTES, require_executable=True)
        if (
            cave is None
            or "x" not in str(text.get("perm", ""))
            or cave.section != ".text"
            or cave.address < text_start
            or cave.address + _ARM64_PREDICATE_CAVE_SIZE_BYTES > text_end
        ):
            return None
        allocation = injector.allocate_from_cave(cave, _ARM64_PREDICATE_CAVE_SIZE_BYTES, alignment=4)
        payload = self._assemble_arm64_predicate(allocation.address, block_address + 4, predicate_type)
        trampoline = self._arm64_branch(allocation.address, block_address)
        if payload is None or trampoline is None:
            return None
        cave_before = binary.read_bytes(allocation.address, len(payload))
        if len(cave_before) != len(payload):
            return None
        writes = [
            (allocation.address, cave_before, payload, "cave"),
            (block_address, original_bytes, trampoline, "entry"),
        ]
        if not self._write_predicate_ranges(binary, writes, journal):
            return None
        return allocation.address, original_bytes, bytes(trampoline)

    @staticmethod
    def _safe_predicate_registers(
        binary: Any, function_address: int, basic_blocks: list[dict[str, Any]]
    ) -> dict[int, tuple[str, ...]]:
        """Return dead scratch registers for blocks where flags are also dead."""
        try:
            arch_info = binary.get_arch_info()
            bits = arch_info.get("bits", ARCH_BITS_64)
            abi = "sysv_amd64" if bits == ARCH_BITS_64 else "cdecl_32"
            cfg = CFGBuilder(binary).build_cfg(function_address)
            liveness = LivenessAnalysis(cfg, abi=abi)
            liveness.compute()
        except (AttributeError, KeyError, OSError, RuntimeError, ValueError):
            return {}

        scratch_registers = ("r11d",) if bits == ARCH_BITS_64 else ("edx", "ecx")
        safe: dict[int, tuple[str, ...]] = {}
        for block in basic_blocks:
            address = block.get("addr")
            if not isinstance(address, int) or liveness.get_instruction_liveness(address) is None:
                continue
            if liveness.is_live_at(Register(FLAGS_RESOURCE_NAME, FLAGS_RESOURCE_SIZE), address):
                continue
            dead_registers = tuple(
                register
                for register in scratch_registers
                if not liveness.is_live_at(Register(register.removesuffix("d"), bits), address)
            )
            if dead_registers:
                safe[address] = dead_registers
        return safe

    @staticmethod
    def _has_pc_relative_memory_operand(instruction: dict[str, Any]) -> bool | None:
        """Return whether an x86 instruction uses RIP-relative memory."""
        return has_pc_relative_memory_operand(instruction)

    @staticmethod
    def _has_memory_operand(instruction: dict[str, Any]) -> bool | None:
        """Return whether an x86 instruction accesses memory."""
        return has_memory_operand(instruction)

    @staticmethod
    def _has_interior_xrefs(binary: Any, address: int, size: int) -> bool | None:
        """Check every overwritten byte except the entry, which remains a trampoline."""
        command_json = getattr(getattr(binary, "r2", None), "cmdj", None)
        if not callable(command_json) or size < X86_RELATIVE_BRANCH_SIZE_BYTES:
            return None
        try:
            for target in range(address + 1, address + size):
                xrefs = command_json(f"axtj @ 0x{target:x}")
                if not isinstance(xrefs, list):
                    return None
                if xrefs:
                    return True
        except (AttributeError, BrokenPipeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        return False

    @staticmethod
    def _relocatable_prefix(binary: Any, address: int, block_size: int) -> tuple[bytes, int] | None:
        """Return a contiguous, branch-free prefix large enough for a trampoline."""
        try:
            instructions = binary.r2.cmdj(f"pdj {block_size} @ {address}") or []
        except (AttributeError, OSError, RuntimeError, ValueError):
            return None
        prefix: list[dict[str, Any]] = []
        prefix_size = 0
        for instruction in instructions:
            offset = instruction.get("offset", instruction.get("addr"))
            size = instruction.get("size")
            if not isinstance(offset, int) or not isinstance(size, int) or size < 1:
                return None
            if offset != address + prefix_size or prefix_size + size > block_size:
                break
            mnemonic = str(instruction.get("disasm", "")).split(maxsplit=1)[0].lower()
            pc_relative = OpaquePredicatePass._has_pc_relative_memory_operand(instruction)
            memory_operand = has_memory_operand(instruction)
            if (
                mnemonic.startswith("ret")
                or not instructions_are_relocatable([instruction])
                or pc_relative is not False
                or memory_operand is not False
            ):
                break
            prefix.append(instruction)
            prefix_size += size
            if prefix_size >= X86_RELATIVE_BRANCH_SIZE_BYTES:
                original_bytes = binary.read_bytes(address, prefix_size)
                if len(original_bytes) == prefix_size:
                    return bytes(original_bytes), prefix_size
                return None
        return None

    @staticmethod
    def _relative_jump(target: int, source: int) -> bytes | None:
        """Encode an x86 rel32 jump from ``source`` to ``target``."""
        offset = target - (source + X86_RELATIVE_BRANCH_SIZE_BYTES)
        if not SIGNED_32_MIN <= offset <= SIGNED_32_MAX:
            return None
        return b"\xe9" + offset.to_bytes(4, "little", signed=True)

    def _prepare_predicate_relocation(
        self,
        binary: Any,
        injector: CodeCaveInjector,
        block_address: int,
        block_size: int,
        predicate: list[str],
    ) -> tuple[int, int, bytes, bytes, bytes] | None:
        """Build the cave payload and original trampoline without writing bytes."""
        result: tuple[int, int, bytes, bytes, bytes] | None = None
        prefix_data = self._relocatable_prefix(binary, block_address, block_size)
        if prefix_data is not None:
            original_bytes, prefix_size = prefix_data
            interior_xrefs = self._has_interior_xrefs(binary, block_address, prefix_size)
            if interior_xrefs is not False:
                logger.debug(
                    "Skipping opaque predicate: overwritten prefix has interior xrefs or unavailable xref data"
                )
                return None
            probe = self._assemble_predicate(binary, predicate, block_address)
            if probe is not None:
                needed = len(probe) + prefix_size + X86_RELATIVE_BRANCH_SIZE_BYTES
                cave = injector.find_cave_for_code(needed, require_executable=True)
                if cave is not None:
                    allocation = injector.allocate_from_cave(cave, needed, alignment=1)
                    predicate_bytes = self._assemble_predicate(binary, predicate, allocation.address)
                    return_jump = self._relative_jump(
                        block_address + prefix_size,
                        allocation.address + len(predicate_bytes or b"") + prefix_size,
                    )
                    trampoline = self._relative_jump(allocation.address, block_address)
                    if (
                        predicate_bytes is not None
                        and len(predicate_bytes) == len(probe)
                        and return_jump is not None
                        and trampoline is not None
                    ):
                        payload = predicate_bytes + original_bytes + return_jump
                        rewritten = trampoline + b"\x90" * (prefix_size - X86_RELATIVE_BRANCH_SIZE_BYTES)
                        result = allocation.address, needed, payload, rewritten, original_bytes
        return result

    def _relocate_predicate(  # noqa: PLR0913
        self,
        binary: Any,
        injector: CodeCaveInjector,
        block_address: int,
        block_size: int,
        predicate: list[str],
        *,
        journal: list[tuple[int, bytes, str]] | None = None,
    ) -> tuple[int, bytes, bytes] | None:
        """Relocate a safe block prefix so predicate injection preserves execution."""
        plan = self._prepare_predicate_relocation(binary, injector, block_address, block_size, predicate)
        if plan is None:
            return None
        cave_address, needed, payload, rewritten, original_bytes = plan
        cave_bytes = binary.read_bytes(cave_address, needed)
        if (
            len(cave_bytes) != needed
            or len(rewritten) != len(original_bytes)
            or binary.read_bytes(block_address, len(original_bytes)) != original_bytes
        ):
            return None
        writes = [
            (cave_address, cave_bytes, payload, "cave"),
            (block_address, original_bytes, rewritten, "entry"),
        ]
        local_journal = journal if journal is not None else []
        if not self._write_predicate_ranges(binary, writes, local_journal):
            return None
        return cave_address, original_bytes, rewritten

    def _assemble_predicate(self, binary: Any, instructions: list[str], addr: int) -> bytes | None:
        """
        Assemble predicate instructions into bytes.

        Args:
            binary: Any instance
            instructions: List of assembly instructions
            addr: Address to assemble at

        Returns:
            Assembled bytes or None on failure
        """
        label_pattern = re.compile(r"^(?P<mnemonic>j[a-z]+)\s+\.(?P<label>[A-Za-z_][A-Za-z0-9_]*)$")
        sizes: dict[int, int] = {}
        labels: dict[str, int] = {}

        for _ in range(3):
            labels = {}
            current_addr = addr
            for index, insn in enumerate(instructions):
                label = insn.removesuffix(":")
                if insn.startswith("."):
                    labels[label[1:]] = current_addr
                    continue
                match = label_pattern.match(insn)
                assembly = insn
                if match:
                    target = labels.get(match.group("label"), current_addr + sizes.get(index, 2))
                    assembly = f"{match.group('mnemonic')} 0x{target:x}"
                insn_bytes = binary.assemble(assembly, current_addr)
                if insn_bytes is None:
                    return None
                sizes[index] = len(insn_bytes)
                current_addr += len(insn_bytes)

        assembled = bytearray()
        current_addr = addr
        for insn in instructions:
            if insn.startswith("."):
                continue
            match = label_pattern.match(insn)
            assembly = insn
            if match:
                resolved_target = labels.get(match.group("label"))
                if resolved_target is None:
                    return None
                assembly = f"{match.group('mnemonic')} 0x{resolved_target:x}"
            insn_bytes = binary.assemble(assembly, current_addr)
            if insn_bytes is None:
                return None
            assembled.extend(insn_bytes)
            current_addr += len(insn_bytes)

        return bytes(assembled) if assembled else None

    def _generate_predicate(self, binary: Any, predicate_type: str, scratch_register: str | None = None) -> list[str]:
        """
        Generate opaque predicate assembly code.

        Args:
            binary: Any instance
            predicate_type: "always_true" or "always_false"

        Returns:
            List of assembly instructions
        """
        arch_info = binary.get_arch_info()
        arch = arch_info.get("arch", "x86")
        bits = arch_info.get("bits", 64)

        if "x86" in arch.lower():
            return self._generate_x86_predicate(predicate_type, bits, scratch_register)
        elif "arm" in arch.lower():
            return self._generate_arm_predicate(predicate_type, bits)

        return []

    def _generate_x86_predicate(self, predicate_type: str, bits: int, scratch_register: str | None = None) -> list[str]:
        """
        Generate x86 opaque predicate.

        Args:
            predicate_type: Type of predicate
            bits: Bit width

        Returns:
            Assembly instructions
        """
        scratch32 = scratch_register or ("r11d" if bits == ARCH_BITS_64 else "edx")

        if predicate_type == "always_true":
            predicates = [
                [
                    f"xor {scratch32}, {scratch32}",
                    f"test {scratch32}, {scratch32}",
                    "jz .real_code",
                    "nop",
                    ".real_code:",
                ],
                [
                    f"xor {scratch32}, {scratch32}",
                    f"test {scratch32}, {scratch32}",
                    "jz .real_code",
                    "nop",
                    ".real_code:",
                ],
                [
                    f"xor {scratch32}, {scratch32}",
                    f"test {scratch32}, {scratch32}",
                    "jz .real_code",
                    "nop",
                    ".real_code:",
                ],
                [
                    f"xor {scratch32}, {scratch32}",
                    f"test {scratch32}, {scratch32}",
                    "jz .real_code",
                    "nop",
                    ".real_code:",
                ],
            ]

        else:
            predicates = [
                [
                    f"xor {scratch32}, {scratch32}",
                    f"test {scratch32}, {scratch32}",
                    "jnz .fake_code",
                    "jmp .real_code",
                    ".fake_code:",
                    "nop",
                    ".real_code:",
                ],
                [
                    f"xor {scratch32}, {scratch32}",
                    f"test {scratch32}, {scratch32}",
                    "jne .fake_code",
                    "jmp .real_code",
                    ".fake_code:",
                    "nop",
                    ".real_code:",
                ],
            ]

        return random.choice(predicates)

    def _generate_arm_predicate(self, predicate_type: str, bits: int) -> list[str]:
        """
        Generate ARM opaque predicate.

        Args:
            predicate_type: Type of predicate
            bits: Bit width

        Returns:
            Assembly instructions
        """
        reg = "x0" if bits == ARCH_BITS_64 else "r0"

        if predicate_type == "always_true":
            predicates = [
                [
                    f"mul {reg}, {reg}, {reg}",
                    f"cmp {reg}, #0",
                    "b.ge .real_code",
                    ".real_code:",
                ],
                [
                    f"cmp {reg}, {reg}",
                    "b.eq .real_code",
                    ".real_code:",
                ],
            ]

        else:
            predicates = [
                [
                    f"mul {reg}, {reg}, {reg}",
                    f"cmp {reg}, #0",
                    "b.lt .fake_code",
                    "b .real_code",
                    ".fake_code:",
                    "nop",
                    ".real_code:",
                ],
            ]

        return random.choice(predicates)
