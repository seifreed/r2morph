"""
Constant unfolding mutation pass.

Unfolds constant expressions into equivalent instructions,
increasing code complexity while preserving semantics.

Examples:
    add eax, 10  ->  inc eax; inc eax; ... (10 times)
    mov eax, 0   ->  xor eax, eax
    mov eax, 1   ->  xor eax, eax; inc eax
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, ClassVar

import r2morph.core.randomness as random
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.mutations.constant_unfolding_helpers import (
    UnfoldMutation,
    apply_single_unfold,
    calculate_sequence_size,
    flags_preserved_for_unfold,
    match_unfold_pattern,
    select_candidates,
    unfold_constant_add,
    unfold_constant_sub,
    unfold_one,
    unfold_zero,
)

logger = logging.getLogger(__name__)

_MACHO_HEADER_SIZE = 16
_MACHO_BITS_32 = 32
_MACHO_BITS_64 = 64
_MACHO_MAGIC_32_LE = b"\xce\xfa\xed\xfe"
_MACHO_MAGIC_64_LE = b"\xcf\xfa\xed\xfe"
_MACHO_CPU_TYPE_ARM = 12
_MACHO_CPU_SUBTYPE_ARM_V7 = 9
_MACHO_CPU_TYPE_X86_64 = 0x01000007
_MACHO_CPU_SUBTYPE_X86_64_ALL = 3
_MACHO_CPU_SUBTYPE_X86_64_H = 8


class ConstantUnfoldingPass(MutationPass):
    """
    Mutation pass that unfolds constant expressions.

    This pass finds instructions with immediate constants and transforms
    them into equivalent sequences of instructions, making static analysis
    more difficult.

    Unfolding patterns:
    - mov reg, 0 -> xor reg, reg
    - mov reg, 1 -> xor reg, reg; inc reg
    - add reg, N -> multiple inc/add with smaller values
    - push N -> mov reg, N; push reg

    Config options:
        - probability: Probability of unfolding a constant (default: 0.3)
        - max_unfolds_per_function: Max unfolds per function (default: 5)
        - max_sequence_length: Max instructions in unfolded sequence (default: 10)
        - size_limit: Max size increase factor (default: 3.0)
    """

    UNFOLDING_PATTERNS: ClassVar[dict[str, dict[str, Any]]] = {
        "zero": {
            "patterns": [
                "xor {reg}, {reg}",
                "sub {reg}, {reg}",
                "and {reg}, 0",
            ],
            "description": "Ways to zero a register",
        },
        "one": {
            "in_x86_64": [
                "xor {reg}, {reg}; inc {reg}",
                "or {reg}, 1",
            ],
            "in_x86": [
                "xor {reg}, {reg}; inc {reg}",
                "or {reg}, 1",
            ],
            "description": "Ways to set register to 1",
        },
    }

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="ConstantUnfolding", config=config)
        self.probability = self.config.get("probability", 0.3)
        self.max_unfolds = self.config.get("max_unfolds_per_function", 5)
        self.max_sequence = self.config.get("max_sequence_length", 10)
        self.size_limit = self.config.get("size_limit", 3.0)
        self.set_support(
            formats=("ELF", "PE", "Mach-O"),
            architectures=("x86_64", "x86", "arm", "arm64"),
            validators=("structural", "runtime"),
            stability="stable",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("ELF", "arm"),
                ("ELF", "arm64"),
                ("Mach-O", "x86_64"),
                ("Mach-O", "x86"),
                ("Mach-O", "arm"),
                ("Mach-O", "arm64"),
                ("PE", "x86_64"),
                ("PE", "x86"),
                ("PE", "arm"),
                ("PE", "arm64"),
            ),
            notes=(
                "unfolds constants into sequences",
                "may increase code size",
                "preserves register semantics",
                "ARM32 and ARM64 cover zeroing and fixed-width constant moves",
                "Mach-O x86 evidence is object-only and experimental",
            ),
        )

    def _unfold_zero(self, reg: str, bits: int, binary: Any, base_addr: int) -> list[str] | None:
        return unfold_zero(reg, bits, binary, base_addr)

    def _unfold_one(self, reg: str, bits: int, binary: Any, base_addr: int) -> list[str] | None:
        """
        Unfold setting register to one.

        Args:
            reg: Register name
            bits: Architecture bits
            binary: Any instance
            base_addr: Base address

        Returns:
            List of instruction strings
        """

        return unfold_one(reg, bits, binary, base_addr)

    def _unfold_constant_add(self, reg: str, value: int, bits: int) -> list[str] | None:
        """
        Unfold add reg, value into multiple operations.

        Args:
            reg: Register name
            value: Constant value to add
            bits: Architecture bits

        Returns:
            List of instruction strings or None
        """
        return unfold_constant_add(reg, value, bits, self.max_sequence)

    def _unfold_constant_sub(self, reg: str, value: int, bits: int) -> list[str] | None:
        """
        Unfold sub reg, value into multiple operations.

        Args:
            reg: Register name
            value: Constant value to subtract
            bits: Architecture bits

        Returns:
            List of instruction strings or None
        """
        return unfold_constant_sub(reg, value, bits, self.max_sequence)

    def _calculate_sequence_size(self, instructions: list[str], binary: Any, base_addr: int) -> int:
        """
        Calculate total size of instruction sequence.

        Args:
            instructions: List of instruction strings
            binary: Any instance
            base_addr: Base address for assembly

        Returns:
            Total size in bytes
        """
        return calculate_sequence_size(instructions, binary, base_addr)

    def _select_candidates(
        self, binary: Any, functions: list[dict[str, Any]]
    ) -> list[tuple[dict[str, Any], list[dict[str, Any]]]]:
        """
        Iterate functions, get disasm, and filter candidate instructions.

        Args:
            binary: Any instance
            functions: List of function dicts

        Returns:
            List of (func, selected_candidates) tuples
        """
        return select_candidates(binary, functions, self.max_unfolds)

    def _match_unfold_pattern(
        self,
        disasm: str,
        bits: int,
        binary: Any,
        func_addr: int,
    ) -> tuple[list[str] | None, bool]:
        """Match instruction to an unfold pattern. Returns (unfolded_instructions, is_constant)."""
        return match_unfold_pattern(disasm, bits, binary, func_addr, self.max_sequence)

    def _apply_single_unfold(
        self,
        binary: Any,
        mutation: UnfoldMutation,
    ) -> bool:
        """Assemble, write, validate, and record a single unfold. Returns True on success."""
        return apply_single_unfold(self, binary, mutation)

    @staticmethod
    def _macho_header_matches_architecture(binary: Any, arch_info: dict[str, Any]) -> bool:
        """Require the Mach-O CPU header to agree with the reported bounded profile."""
        if not str(arch_info.get("format", "")).upper().startswith("MACH"):
            return True

        arch = str(arch_info.get("arch", "")).lower()
        bits = arch_info.get("bits")
        if arch == "arm" and bits == _MACHO_BITS_32:
            magic = _MACHO_MAGIC_32_LE
            cpu_type = _MACHO_CPU_TYPE_ARM
            cpu_subtypes = {_MACHO_CPU_SUBTYPE_ARM_V7}
        elif arch in {"x86", "x86_64", "amd64"} and bits == _MACHO_BITS_64:
            magic = _MACHO_MAGIC_64_LE
            cpu_type = _MACHO_CPU_TYPE_X86_64
            cpu_subtypes = {_MACHO_CPU_SUBTYPE_X86_64_ALL, _MACHO_CPU_SUBTYPE_X86_64_H}
        else:
            return True

        if str(arch_info.get("endian", "")).lower() not in {"little", "le"}:
            return False
        try:
            path = Path(binary.path)
            with path.open("rb") as stream:
                header = stream.read(_MACHO_HEADER_SIZE)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False

        return (
            len(header) == _MACHO_HEADER_SIZE
            and header[:4] == magic
            and int.from_bytes(header[4:8], "little", signed=True) == cpu_type
            and int.from_bytes(header[8:12], "little", signed=True) & 0x00FFFFFF in cpu_subtypes
        )

    def _try_unfold_instruction(
        self,
        binary: Any,
        func: dict[str, Any],
        insn: dict[str, Any],
        bits: int,
    ) -> tuple[bool, bool, int]:
        disasm = insn.get("disasm", "").lower()
        addr = insn.get("addr", insn.get("offset", 0))
        orig_size = insn.get("size", 0)
        if addr == 0 or orig_size == 0:
            return False, False, 0

        is_constant = False
        try:
            unfolded, is_constant = self._match_unfold_pattern(disasm, bits, binary, func["addr"])
            if not unfolded or not flags_preserved_for_unfold(
                disasm,
                unfolded,
                bool(insn.get("flags_live_after")),
            ):
                return False, is_constant, 0

            new_size = self._calculate_sequence_size(unfolded, binary, func["addr"])
            if new_size == 0:
                return False, is_constant, 0
            if new_size > orig_size and (
                (self.size_limit > 1 and new_size > orig_size * self.size_limit) or new_size > orig_size + 16
            ):
                return False, is_constant, 0

            baseline = {}
            if self._validation_manager is not None:
                baseline = self._validation_manager.capture_structural_baseline(binary, func["addr"])
            mutation = UnfoldMutation(
                function_address=func["addr"],
                address=addr,
                original_size=orig_size,
                original_disassembly=disasm,
                instructions=tuple(unfolded),
                baseline=baseline,
            )
            applied = self._apply_single_unfold(binary, mutation)
            if applied:
                logger.debug("Unfolded constant: '%s' -> '%s' at 0x%x", disasm, "; ".join(unfolded), addr)
            return applied, is_constant, new_size - orig_size if applied else 0
        except MutationRollbackError:
            raise
        except (ValueError, OSError, BrokenPipeError, RuntimeError) as exc:
            logger.debug("Failed to unfold constant at 0x%x: %s", addr, exc)
            return False, is_constant, 0

    def apply(self, binary: Any) -> dict[str, Any]:
        """
        Apply constant unfolding to the binary.

        Args:
            binary: Any instance to mutate

        Returns:
            Dictionary with mutation statistics
        """
        self._reset_random()

        self._ensure_analyzed(binary)

        arch_info = binary.get_arch_info()
        if not self._macho_header_matches_architecture(binary, arch_info):
            logger.warning("Skipping constant unfolding because Mach-O CPU header does not match the architecture")
            return {
                "mutations_applied": 0,
                "functions_mutated": 0,
                "constants_unfolded": 0,
                "total_functions": 0,
                "size_increase": 0,
                "max_sequence_length": self.max_sequence,
                "size_limit": self.size_limit,
                "skipped": True,
                "reason": "Mach-O CPU header mismatch",
            }
        arch = arch_info.get("arch", "unknown")
        bits = arch_info.get("bits", 64)

        if arch not in ["x86", "x86_64", "arm", "arm64"]:
            logger.warning(f"Constant unfolding supports x86, ARM32, and ARM64 architectures, got: {arch}")
            return {"mutations_applied": 0, "skipped": True, "reason": "unsupported architecture"}

        functions = binary.get_functions()
        mutations_applied = 0
        functions_mutated = 0
        constants_unfolded = 0
        size_increase = 0

        logger.info(f"Constant unfolding: processing {len(functions)} functions")

        for func, selected in self._select_candidates(binary, functions):
            func_mutations = 0

            for insn in selected:
                if not random.chance(self.probability):
                    continue

                if func_mutations >= self.max_unfolds:
                    break

                applied, is_constant, size_delta = self._try_unfold_instruction(binary, func, insn, bits)
                constants_unfolded += int(is_constant)
                if applied:
                    func_mutations += 1
                    mutations_applied += 1
                    size_increase += size_delta

            if func_mutations > 0:
                functions_mutated += 1

        logger.info(
            f"Constant unfolding complete: {mutations_applied} unfoldings in "
            f"{functions_mutated} functions, size change: {size_increase:+d} bytes"
        )

        return {
            "mutations_applied": mutations_applied,
            "functions_mutated": functions_mutated,
            "constants_unfolded": constants_unfolded,
            "total_functions": len(functions),
            "size_increase": size_increase,
            "max_sequence_length": self.max_sequence,
            "size_limit": self.size_limit,
        }
