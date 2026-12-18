"""
Control flow flattening mutation pass.

Transforms structured control flow into a dispatcher-based flat structure,
making reverse engineering significantly harder by obscuring the original
program logic.

Control Flow Flattening (CFF) Overview:
---------------------------------------
Control flow flattening is an obfuscation technique that transforms a program's
control flow graph (CFG) from its natural hierarchical structure into a flat
dispatcher-based structure. This technique is widely used in:

- Commercial obfuscators (VMProtect, Themida, OLLVM)
- Malware to hinder analysis
- Software protection to impede reverse engineering

The Dispatcher Pattern:
-----------------------
The core idea is to replace direct control flow (jumps, branches) with indirect
control flow mediated by a state variable and dispatcher loop:

Original:
    if (cond) { A(); } else { B(); }
    C();

Flattened:
    state = INITIAL
    while (state != EXIT):
        switch (state):
            case INITIAL: state = cond ? STATE_A : STATE_B; break
            case STATE_A: A(); state = STATE_C; break
            case STATE_B: B(); state = STATE_C; break
            case STATE_C: C(); state = EXIT; break

Why This Hinders Analysis:
--------------------------
1. Static Analysis: CFG recovery becomes difficult as all blocks appear to
   have edges to all other blocks through the dispatcher
2. Pattern Recognition: Standard decompiler patterns for if/else, loops,
   etc. are destroyed
3. Symbolic Execution: State explosion due to the switch construct
4. Data Flow: The state variable creates artificial dependencies

Research Applications:
----------------------
This module is useful for:
- Studying obfuscation techniques and their effectiveness
- Developing deobfuscation strategies
- Understanding metamorphic transformation patterns
- Testing binary analysis tool resilience

Implementation Notes:
---------------------
This implementation uses a simplified approach that works within existing
function space (doesn't expand the binary):

1. Adds opaque predicates before conditional branches - these are conditions
   that always evaluate the same way but are hard for static analysis to
   determine (e.g., x*x >= 0 is always true for integers)

2. Inserts jump redirections that add indirection to control flow

3. Reorders blocks and patches jumps to obscure the original structure

This approach is similar to block_reordering.py but focuses on adding
complexity through opaque predicates and jump obfuscation rather than
simple block reordering.
"""

from __future__ import annotations

import logging
from typing import Any

import r2morph.core.randomness as random
from r2morph.analysis.cfg import CFGBuilder
from r2morph.core.constants import ARCH_BITS_64, X86_RELATIVE_BRANCH_SIZE_BYTES
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.mutations.cff_jump_obfuscator import JumpObfuscator, write_bytes_transactionally
from r2morph.mutations.cff_opaque_predicates import OpaquePredicateGenerator
from r2morph.mutations.control_flow_flattening_helpers import (
    assemble_bounded,
    find_nop_sequences,
    is_conditional_jump,
    select_candidates,
)
from r2morph.mutations.control_flow_flattening_strategies import (
    BlockStrategyContext,
    apply_block_strategies,
    insert_arm64_branch_over_dead_code,
    insert_dead_code_with_predicate,
    insert_thumb_branch_over_dead_code,
)
from r2morph.mutations.full_cff import FullControlFlowFlatteningPass
from r2morph.mutations.full_cff_helpers import CFF_CANDIDATE_ATTEMPTS_PER_FUNCTION, sample_candidates
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.relocations.cave_injector import CodeCaveInjector

logger = logging.getLogger(__name__)
_PE_ARMNT_MACHINE = 0x1C4
_THUMB_BITS = 16
_ARM32_BITS = 32
_ARM32_MACHINE = "v7"
_ARM32_WORD_SIZE_BYTES = 4
_A32_BRANCH_BASE = 0xEA000000
_A32_BRANCH_IMMEDIATE_MIN = -(1 << 23)
_A32_BRANCH_IMMEDIATE_MAX = (1 << 23) - 1
_A32_NOP = bytes.fromhex("00f020e3")
# shortcut: A32 rewrites runs up to 256 bytes; raise after adding streaming assembly and stress coverage.
_A32_MAX_NOP_RUN_BYTES = 256


def _is_pe_armnt_thumb(binary: Any) -> bool:
    try:
        architecture = binary.get_arch_info()
        header = read_pe_header(binary.path)
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return False
    return bool(
        architecture.get("format") == "PE32"
        and architecture.get("arch") == "arm"
        and architecture.get("bits") == _THUMB_BITS
        and architecture.get("endian") == "little"
        and header is not None
        and header.get("machine") == _PE_ARMNT_MACHINE
    )


def _is_macho_arm32_a32_object(binary: Any) -> bool:
    try:
        architecture = binary.get_arch_info()
        file_type = (binary.r2.cmdj("ij") or {}).get("core", {}).get("type")
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return False
    return bool(
        architecture.get("format") in {"MACH0", "MACH032"}
        and architecture.get("arch") == "arm"
        and architecture.get("bits") == _ARM32_BITS
        and architecture.get("machine") == _ARM32_MACHINE
        and architecture.get("endian") == "little"
        and file_type == "Relocatable object"
    )


def _is_elf_arm32_a32_executable(binary: Any) -> bool:
    try:
        architecture = binary.get_arch_info()
        file_type = (binary.r2.cmdj("ij") or {}).get("core", {}).get("type", "")
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return False
    return bool(
        architecture.get("format") == "ELF32"
        and architecture.get("arch") == "arm"
        and architecture.get("bits") == _ARM32_BITS
        and architecture.get("machine") == "ARM"
        and architecture.get("endian") == "little"
        and file_type.startswith("EXEC ")
    )


def _insert_a32_branch_over_dead_code(binary: Any, addr: int, size: int) -> bool:
    displacement = size - 2 * _ARM32_WORD_SIZE_BYTES
    immediate = displacement // _ARM32_WORD_SIZE_BYTES
    if (
        addr % _ARM32_WORD_SIZE_BYTES
        or size < 2 * _ARM32_WORD_SIZE_BYTES
        or size > _A32_MAX_NOP_RUN_BYTES
        or size % _ARM32_WORD_SIZE_BYTES
        or not _A32_BRANCH_IMMEDIATE_MIN <= immediate <= _A32_BRANCH_IMMEDIATE_MAX
    ):
        return False

    try:
        sections = binary.get_sections()
        in_executable_text = any(
            (str(section.get("name", "")) == ".text" or str(section.get("name", "")).endswith("__text"))
            and "x" in str(section.get("perm", ""))
            and int(section.get("vaddr", 0)) <= addr
            and addr + size <= int(section.get("vaddr", 0)) + int(section.get("size", 0))
            for section in sections
        )
        original = binary.read_bytes(addr, size)
        instructions = binary.r2.cmdj(f"pdj {size // _ARM32_WORD_SIZE_BYTES} @ {addr}") or []
        interior_xrefs = [
            binary.r2.cmdj(f"axtj @ {addr + offset}") or []
            for offset in range(_ARM32_WORD_SIZE_BYTES, size, _ARM32_WORD_SIZE_BYTES)
        ]
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return False

    count = size // _ARM32_WORD_SIZE_BYTES
    if (
        not in_executable_text
        or original != _A32_NOP * count
        or len(instructions) != count
        or any(interior_xrefs)
        or not all(
            int(instruction.get("offset", instruction.get("addr", -1))) == addr + index * _ARM32_WORD_SIZE_BYTES
            and instruction.get("size") == _ARM32_WORD_SIZE_BYTES
            and instruction.get("reloc") is False
            and str(instruction.get("disasm", "")).lower().startswith("nop")
            for index, instruction in enumerate(instructions)
        )
    ):
        return False

    branch = (_A32_BRANCH_BASE | immediate).to_bytes(_ARM32_WORD_SIZE_BYTES, "little")
    body = assemble_bounded(
        binary,
        ["add ip, ip, #1"] * ((size - len(branch)) // _ARM32_WORD_SIZE_BYTES),
        size - len(branch),
    )
    if body is None or len(body) != size - len(branch):
        return False

    mutated = branch + body
    return write_bytes_transactionally(binary, addr, mutated)


class ControlFlowFlatteningPass(MutationPass):
    """
    Flattens control flow using opaque predicates and jump obfuscation.

    This mutation pass analyzes binary functions and applies control flow
    obfuscation techniques that hinder reverse engineering. Unlike full
    dispatcher-based flattening, this implementation works within existing
    function space using:

    1. Opaque Predicates: Conditions that always evaluate the same way but
       are hard to determine statically. Example: (x * x) >= 0 is always
       true for integers, but requires symbolic execution to prove.

    2. Jump Obfuscation: Adds indirection to jumps by inserting intermediate
       jump points or converting direct jumps to indirect calculations.

    3. Block Reordering with Fixups: Reorders blocks and patches control flow
       to obscure the original program structure.

    Transformation Techniques:
        - Insert opaque predicates before conditional branches
        - Add dead code paths that can never be taken
        - Create jump chains that obscure direct control flow
        - Modify branch targets to add indirection

    Configuration Options:
        max_functions_to_flatten: Maximum number of functions to process (default: 5)
        min_blocks_required: Minimum basic blocks for flattening (default: 3)
        probability: Probability of applying transformation (default: 0.5)
        opaque_predicate_density: How many predicates per function (default: 3)

    Research Applications:
        - Studying obfuscation effectiveness against analysis tools
        - Testing deobfuscation and symbolic execution engines
        - Understanding commercial protector techniques
        - Benchmarking disassembler and decompiler resilience

    Attributes:
        max_functions: Maximum functions to flatten per run
        min_blocks: Minimum basic block count threshold
        probability: Probability of applying to each candidate function
        opaque_density: Number of opaque predicates to insert per function

    See Also:
        - CFGBuilder: Used for control flow graph construction
        - BasicBlock: Represents individual basic blocks in the CFG
        - BlockReorderingPass: Related mutation that reorders blocks
    """

    def __init__(self, config: dict[str, Any] | None = None):
        """
        Initialize control flow flattening pass.

        Args:
            config: Configuration dictionary
        """
        super().__init__(name="ControlFlowFlattening", config=config)
        self._predicate_generator = OpaquePredicateGenerator()
        self._jump_obfuscator = JumpObfuscator()
        self.max_functions = self.config.get("max_functions_to_flatten", 5)
        self.min_blocks = self.config.get("min_blocks_required", 3)
        self.probability = self.config.get("probability", 0.5)
        self.opaque_density = self.config.get("opaque_predicate_density", 3)
        self._validation_status = "not_run"
        self.set_support(
            formats=("ELF", "PE", "Mach-O"),
            architectures=("x86_64", "x86", "arm64", "arm"),
            validators=("structural", "runtime"),
            stability="stable",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("ELF", "arm"),
                ("PE", "x86_64"),
                ("PE", "x86"),
                ("Mach-O", "x86"),
                ("Mach-O", "x86_64"),
                ("ELF", "arm64"),
                ("Mach-O", "arm64"),
                ("PE", "arm64"),
                ("PE", "arm"),
                ("Mach-O", "arm"),
            ),
            notes=(
                "Mach-O i386 evidence is limited to object-level emulation.",
                "AArch64 ELF, Mach-O, and PE32+ support is limited to aligned NOP-sled "
                "branch-over-dead-code mutations.",
                "PE ARMNT Thumb is limited to unreferenced NOP runs replaced by branches over flag-neutral MOVs.",
                "Mach-O ARM32 is limited to little-endian A32 MH_OBJECT NOP runs replaced by branches over dead code.",
                "ELF ARM32 is limited to little-endian A32 ET_EXEC .text NOP runs replaced by branches over dead code.",
            ),
        )

    def apply(self, binary: Any) -> dict[str, Any]:
        """
        Apply control flow flattening transformations.

        This method:
        1. Selects candidate functions with sufficient complexity
        2. For each function, analyzes the CFG
        3. Inserts opaque predicates at conditional branch points
        4. Adds jump obfuscation to obscure control flow
        5. Tracks and returns mutation statistics

        Args:
            binary: Any to mutate

        Returns:
            Statistics dict with mutation counts and details
        """
        self._reset_random()
        self._validation_status = "not_run"
        self._ensure_analyzed(binary)

        logger.info("Applying control flow flattening")
        pe_armnt_thumb = _is_pe_armnt_thumb(binary)
        macho_arm32_a32 = _is_macho_arm32_a32_object(binary)
        elf_arm32_a32 = _is_elf_arm32_a32_executable(binary)

        functions = binary.get_functions()
        total_mutations = 0
        funcs_mutated = 0
        opaque_predicates_added = 0
        jump_obfuscations = 0
        functions_processed = 0

        candidates = self._select_candidates(binary, functions)
        arch_info = binary.get_arch_info()
        if (
            arch_info.get("format") in {"ELF", "ELF64"}
            and arch_info.get("arch") in {"x86", "x86_64"}
            and arch_info.get("bits") == ARCH_BITS_64
        ):
            candidate_attempts = sample_candidates(candidates, self.max_functions * CFF_CANDIDATE_ATTEMPTS_PER_FUNCTION)
        else:
            candidate_attempts = candidates[: self.max_functions]

        logger.info(
            f"Control flow flattening: {len(candidates)} candidate functions "
            f"(max {self.max_functions}, min_blocks={self.min_blocks})"
        )

        for func in candidate_attempts:
            if funcs_mutated >= self.max_functions:
                break
            functions_processed += 1

            # Apply probability filter
            if not random.chance(self.probability):
                continue

            result = self._flatten_function(
                binary,
                func,
                pe_armnt_thumb=pe_armnt_thumb,
                macho_arm32_a32=macho_arm32_a32,
                elf_arm32_a32=elf_arm32_a32,
            )
            if result:
                funcs_mutated += 1
                total_mutations += result.get("total", 0)
                opaque_predicates_added += result.get("opaque_predicates", 0)
                jump_obfuscations += result.get("jump_obfuscations", 0)

        logger.info(
            f"Control flow flattening complete: {funcs_mutated} functions mutated, "
            f"{opaque_predicates_added} opaque predicates, {jump_obfuscations} jump obfuscations"
        )

        return {
            "mutations_applied": total_mutations,
            "functions_mutated": funcs_mutated,
            "opaque_predicates_added": opaque_predicates_added,
            "jump_obfuscations": jump_obfuscations,
            "total_functions": len(functions),
            "candidates_found": len(candidates),
            "functions_processed": functions_processed,
            "validation_status": self._validation_status,
        }

    def _select_candidates(self, binary: Any, functions: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return select_candidates(binary, functions, self.min_blocks)

    def _flatten_function(  # noqa: PLR0911, PLR0912, PLR0915
        self,
        binary: Any,
        func: dict[str, Any],
        *,
        pe_armnt_thumb: bool = False,
        macho_arm32_a32: bool = False,
        elf_arm32_a32: bool = False,
    ) -> dict[str, int] | None:
        """
        Apply control flow flattening transformations to a function.

        This method applies several obfuscation techniques:
        1. Opaque predicates before conditional jumps
        2. Jump table obfuscation (converting direct jumps to calculations)
        3. Dead code insertion after unconditional transfers

        The approach works within existing function space by:
        - Finding padding/slack space in blocks
        - Overwriting existing NOPs or dead code
        - Inserting small sequences that fit available space

        Args:
            binary: Any instance
            func: Function dict

        Returns:
            Dictionary with mutation counts, or None if no mutations applied
        """
        func_addr = func.get("offset", func.get("addr", 0))
        func_name = func.get("name", f"0x{func_addr:x}")
        try:
            func_size = int(func.get("size", 0))
            original_function_bytes = binary.read_bytes(func_addr, func_size) if func_size > 0 else b""
        except (OSError, RuntimeError, TypeError, ValueError):
            return None
        if func_size <= 0 or len(original_function_bytes) != func_size:
            return None

        logger.info(f"Flattening function {func_name}")

        blocks = self._collect_blocks(binary, func_addr, func_name)
        if blocks is None:
            return None

        # Get architecture info
        arch_family, bits = binary.get_arch_family()
        arch_info = binary.get_arch_info()
        if arch_info.get("format") in {"ELF", "ELF64"} and arch_family == "x86" and bits == ARCH_BITS_64:
            dispatcher_pass = FullControlFlowFlatteningPass(
                {
                    "max_functions": 1,
                    "min_blocks": self.min_blocks,
                    "probability": 1.0,
                    "create_new_section": False,
                }
            )
            dispatcher_pass.name = self.name
            dispatcher_pass._records = self._records
            dispatcher_pass._active_seed = self._active_seed
            dispatcher_pass.bind_runtime(
                validation_manager=self._validation_manager,
                session=self._session,
                rollback_policy=self._rollback_policy,
                checkpoint_per_mutation=self._checkpoint_per_mutation,
            )
            cfg = CFGBuilder(binary).build_cfg(func_addr, func_name)
            result = dispatcher_pass._flatten_function_cff(
                binary,
                cfg,
                CodeCaveInjector(binary),
                "x86_64",
                bits,
            )
            self._mutation_counter = dispatcher_pass._mutation_counter
            if result is None:
                return None
            self._validation_status = "passed" if self._validation_manager is not None else "not_run"
            return {
                "opaque_predicates": 0,
                "jump_obfuscations": result["blocks_flattened"],
                "total": result["total_mutations"],
            }
        if (
            binary.get_arch_info().get("format") == "ELF32"
            and arch_family == "arm"
            and bits == _ARM32_BITS
            and not elf_arm32_a32
        ):
            return None

        mutations = {
            "opaque_predicates": 0,
            "jump_obfuscations": 0,
            "total": 0,
        }

        baseline = {}
        if self._validation_manager is not None:
            baseline = self._validation_manager.capture_structural_baseline(binary, func_addr)

        mutation_checkpoint = self._create_mutation_checkpoint("cff")

        # Get function disassembly for instruction analysis
        try:
            all_instrs = binary.get_function_disasm(func_addr)
        except (ValueError, OSError, BrokenPipeError, RuntimeError) as e:
            logger.debug(f"Failed to get disasm for {func_name}: {e}")
            return None

        if not all_instrs:
            return None

        # Track how many predicates we've added
        predicates_to_add = min(self.opaque_density, len(blocks) - 1)
        predicates_added = 0
        if not pe_armnt_thumb and not macho_arm32_a32 and not elf_arm32_a32:
            predicates_added = apply_block_strategies(
                BlockStrategyContext(
                    binary=binary,
                    arch_family=arch_family,
                    bits=bits,
                    mutations=mutations,
                    predicate_generator=self._predicate_generator,
                    jump_obfuscator=self._jump_obfuscator,
                ),
                blocks,
                all_instrs,
                predicates_to_add,
            )

        # Strategy 3: Look for NOP sleds we can replace with dead code + opaque predicates
        nop_sequences = self._find_nop_sequences(all_instrs)
        for nop_start, nop_size in nop_sequences:
            if predicates_added >= predicates_to_add:
                break

            if pe_armnt_thumb or macho_arm32_a32 or elf_arm32_a32:
                inserted = (
                    insert_thumb_branch_over_dead_code(binary, nop_start, nop_size)
                    if pe_armnt_thumb
                    else _insert_a32_branch_over_dead_code(binary, nop_start, nop_size)
                )
                predicates_added += inserted
                mutations["jump_obfuscations"] += inserted
                mutations["total"] += inserted
            elif arch_family == "arm" and bits == ARCH_BITS_64:
                inserted = insert_arm64_branch_over_dead_code(binary, nop_start, nop_size)
                predicates_added += inserted
                mutations["jump_obfuscations"] += inserted
                mutations["total"] += inserted
            elif nop_size >= X86_RELATIVE_BRANCH_SIZE_BYTES and insert_dead_code_with_predicate(
                binary, nop_start, nop_size, arch_family, bits
            ):
                predicates_added += 1
                mutations["opaque_predicates"] += 1
                mutations["total"] += 1

        if mutations["total"] > 0:
            mutated_function_bytes = binary.read_bytes(func_addr, func_size)
            if len(mutated_function_bytes) != func_size:
                self._restore_function_bytes(binary, func_addr, original_function_bytes)
                return None
            self._record_cff_mutation(
                func_addr,
                mutations,
                baseline,
                original_function_bytes,
                mutated_function_bytes,
            )
            if not self._mutation_is_valid(
                binary,
                func_name,
                mutation_checkpoint,
                func_addr,
                original_function_bytes,
            ):
                return None

            logger.info(
                f"Flattened {func_name}: {mutations['opaque_predicates']} opaque predicates, "
                f"{mutations['jump_obfuscations']} jump obfuscations"
            )
            return mutations

        logger.debug(f"No mutations applied to {func_name}")
        return None

    def _record_cff_mutation(
        self,
        func_addr: int,
        mutations: dict[str, int],
        baseline: dict[str, Any],
        original_bytes: bytes,
        mutated_bytes: bytes,
    ) -> None:
        """Record the applied CFF mutation."""
        self._record_mutation(
            function_address=func_addr,
            start_address=func_addr,
            end_address=func_addr + len(original_bytes) - 1,
            original_bytes=original_bytes,
            mutated_bytes=mutated_bytes,
            original_disasm="function before CFF",
            mutated_disasm=f"CFF: {mutations['opaque_predicates']} predicates, {mutations['jump_obfuscations']} jumps",
            mutation_kind="control_flow_flattening",
            metadata={
                "opaque_predicates": mutations["opaque_predicates"],
                "jump_obfuscations": mutations["jump_obfuscations"],
                "structural_baseline": baseline,
            },
        )

    @staticmethod
    def _restore_function_bytes(binary: Any, func_addr: int, original_bytes: bytes) -> None:
        """Restore and verify the function snapshot after validation rejection."""
        try:
            binary.write_bytes(func_addr, original_bytes)
            restored = binary.read_bytes(func_addr, len(original_bytes)) == original_bytes
        except Exception as error:
            raise MutationRollbackError(
                f"CFF rollback could not verify function bytes at 0x{func_addr:x}; binary must not be saved"
            ) from error
        if not restored:
            raise MutationRollbackError(
                f"CFF rollback could not verify function bytes at 0x{func_addr:x}; binary must not be saved"
            )

    def _mutation_is_valid(
        self,
        binary: Any,
        func_name: str,
        mutation_checkpoint: str | None,
        func_addr: int,
        original_function_bytes: bytes,
    ) -> bool:
        """Validate the latest mutation and roll it back on rejection."""
        if not self._records:
            return True
        if self._validation_manager is None:
            self._validation_status = "not_run"
            logger.debug(f"CFF validation unavailable for {func_name}; mutation status is unverified")
            return True

        try:
            outcome = self._validation_manager.validate_mutation(binary, self._records[-1].to_dict())
        except Exception:
            self._restore_function_bytes(binary, func_addr, original_function_bytes)
            self._records.pop()
            self._validation_status = "failed"
            raise
        if outcome.passed:
            if self._validation_status not in {"rejected", "failed"}:
                self._validation_status = "passed"
            return True

        self._restore_function_bytes(binary, func_addr, original_function_bytes)
        self._records.pop()
        self._validation_status = "rejected"
        logger.debug(f"CFF validation failed for {func_name}, rolled back")
        return False

    def _collect_blocks(self, binary: Any, func_addr: int, func_name: str) -> list[Any] | None:
        """Fetch, size-guard, and address-sort the function's basic blocks."""
        try:
            blocks = binary.get_basic_blocks(func_addr)
        except (ValueError, OSError, BrokenPipeError, RuntimeError) as e:
            logger.error(f"Failed to get blocks for {func_name}: {e}")
            return None

        if not blocks or len(blocks) < self.min_blocks:
            logger.debug(f"Function {func_name} has too few blocks")
            return None

        return sorted(blocks, key=lambda b: b.get("addr", 0))

    def _is_conditional_jump(self, mnemonic: str, arch: str) -> bool:
        return is_conditional_jump(mnemonic, arch)

    def _find_nop_sequences(self, instructions: list[dict[str, Any]]) -> list[tuple[int, int]]:
        return find_nop_sequences(instructions)
