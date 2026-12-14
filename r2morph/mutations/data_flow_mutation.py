"""
Data flow-aware mutation pass.

Uses liveness and reaching definition analysis to perform safer mutations
by understanding register and value flow through basic blocks.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

import r2morph.core.randomness as random
from r2morph.core.constants import ARCH_BITS_64, MINIMUM_FUNCTION_SIZE
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.mutations.data_flow_mutation_helpers import SAFE_INSTRUCTIONS as DATA_FLOW_SAFE_INSTRUCTIONS
from r2morph.mutations.data_flow_mutation_helpers import (
    analyze_function_liveness,
    find_safe_substitution_candidates,
    is_register_safe_to_use,
    substitute_destination_register,
)
from r2morph.platform.pe_handler_parsing import read_pe_header

logger = logging.getLogger(__name__)

_IMPLICIT_MEMORY_INSTRUCTION_PREFIXES = (
    "cmps",
    "ins",
    "lods",
    "movs",
    "outs",
    "scas",
    "stos",
    "xlat",
)
_PE_ARMNT_MACHINE = 0x1C4
_ARM32_THUMB_BITS = 16
_ARM32_THUMB_INSTRUCTION_SIZE = 2
_ARM32_A32_BITS = 32
_MACHO_ARM32_A32_MACHINE = "v7"
_ARM32_A32_INSTRUCTION_SIZE = 4


class _DataFlowValidationError(RuntimeError):
    """Keep validator failures visible to callers after rolling back a mutation."""


def _is_pe_armnt_thumb_target(binary: Any, arch: str, binary_format: str) -> bool:
    return (
        arch == "arm32_thumb"
        and binary_format.upper() == "PE32"
        and (read_pe_header(Path(binary.path)) or {}).get("machine") == _PE_ARMNT_MACHINE
    )


def _is_macho_arm32_a32_target(binary: Any, arch: str, binary_format: str) -> bool:
    info = binary.get_arch_info()
    return (
        arch == "arm"
        and binary_format.upper() in {"MACH0", "MACH0-32"}
        and str(info.get("arch", "")).lower() == "arm"
        and info.get("bits") == _ARM32_A32_BITS
        and str(info.get("machine", "")).lower() == _MACHO_ARM32_A32_MACHINE
        and str(info.get("endian", "")).lower() == "little"
    )


def _is_elf_arm32_a32_target(binary: Any, arch: str, binary_format: str) -> bool:
    info = binary.get_arch_info()
    return (
        arch == "arm"
        and binary_format.upper() == "ELF32"
        and str(info.get("arch", "")).lower() == "arm"
        and info.get("bits") == _ARM32_A32_BITS
        and str(info.get("machine", "")).upper() == "ARM"
        and str(info.get("endian", "")).lower() == "little"
    )


class DataFlowMutationPass(MutationPass):
    """
    Mutation pass that uses data flow analysis for safer transformations.

    This pass analyzes register liveness and reaching definitions to:
    - Identify dead registers (safe to mutate)
    - Find safe substitution opportunities
    - Avoid mutating critical values in transit

    Config options:
        - probability: Probability of applying mutation (default: 0.3)
        - max_mutations_per_function: Max mutations per function (default: 5)
        - use_liveness: Enable liveness-based optimization (default: True)
        - use_reaching_defs: Enable reaching definition analysis (default: True)
    """

    SAFE_INSTRUCTIONS = DATA_FLOW_SAFE_INSTRUCTIONS

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="DataFlowMutation", config=config)
        self.probability = self.config.get("probability", 0.3)
        self.max_mutations = self.config.get("max_mutations_per_function", 5)
        self.use_liveness = self.config.get("use_liveness", True)
        self.use_reaching_defs = self.config.get("use_reaching_defs", True)
        self.set_support(
            formats=("ELF", "PE", "Mach-O"),
            architectures=("x86", "x86_64", "arm64", "arm"),
            validators=("structural", "runtime"),
            stability="stable",
            target_cells=(
                ("ELF", "x86_64"),
                ("PE", "x86_64"),
                ("Mach-O", "x86_64"),
                ("PE", "x86"),
                ("ELF", "x86"),
                ("Mach-O", "x86"),
                ("Mach-O", "arm64"),
                ("ELF", "arm64"),
                ("PE", "arm64"),
                ("PE", "arm"),
                ("Mach-O", "arm"),
                ("ELF", "arm"),
            ),
            notes=(
                "requires cfg analysis",
                "uses liveness analysis for safety",
                "avoids mutating live registers",
                "ARM64 ELF and Mach-O plus PE32+ support is limited to branch-free leaf functions "
                "with register-only instructions",
                "PE ARMNT Thumb support is limited to low-register MOV-only leaf functions",
                "Mach-O ARMv7 A32 support is limited to register-only MOV leaf functions ending in BX LR",
                "ELF32 ARM A32 support is limited to little-endian ARM register-only MOV leaf functions "
                "ending in BX LR",
            ),
        )

    def _analyze_function_liveness(
        self, instructions: list[dict[str, Any]], arch: str = "x86_64"
    ) -> dict[int, set[str]]:
        return analyze_function_liveness(instructions, arch)

    def _is_register_safe_to_use(
        self,
        reg: str,
        addr: int,
        live_in: dict[int, set[str]],
        caller_saved: set[str],
    ) -> bool:
        return is_register_safe_to_use(reg, addr, live_in, caller_saved)

    def _find_safe_substitution_candidates(
        self,
        instructions: list[dict[str, Any]],
        live_in: dict[int, set[str]],
        arch: str,
    ) -> list[tuple[dict[str, Any], str, str]]:
        return find_safe_substitution_candidates(instructions, live_in, arch)

    def _analyze_candidates(
        self, binary: Any, function: dict[str, Any], arch: str
    ) -> list[tuple[dict[str, Any], str, str]] | None:
        try:
            raw_instructions = binary.get_function_disasm(function["addr"])
        except (ValueError, OSError, BrokenPipeError, RuntimeError) as error:
            logger.debug(f"Failed to get disasm for {function.get('name')}: {error}")
            return None
        instructions = []
        for index, raw_instruction in enumerate(raw_instructions):
            instruction = dict(raw_instruction)
            address = instruction.get("addr", instruction.get("offset"))
            if not isinstance(address, int):
                continue
            instruction["addr"] = address
            if not isinstance(instruction.get("next_addr"), int):
                next_instruction = raw_instructions[index + 1] if index + 1 < len(raw_instructions) else None
                next_address = next_instruction.get("addr", next_instruction.get("offset")) if next_instruction else 0
                instruction["next_addr"] = next_address if isinstance(next_address, int) else 0
            instructions.append(instruction)
        has_unsupported_arm64_instruction = arch == "arm64" and any(
            self._has_unsupported_arm64_instruction(instruction) for instruction in instructions
        )
        if has_unsupported_arm64_instruction:
            return []
        if arch == "arm32_thumb" and (
            not instructions
            or str(instructions[-1].get("disasm", "")).lower().strip() != "bx lr"
            or any(self._has_unsupported_arm32_thumb_instruction(instruction) for instruction in instructions)
        ):
            return []
        if arch == "arm32_a32" and (
            not instructions
            or function.get("bits") != _ARM32_A32_BITS
            or str(instructions[-1].get("disasm", "")).lower().strip() != "bx lr"
            or instructions[0].get("addr") != function.get("addr")
            or instructions[-1].get("addr", 0) + _ARM32_A32_INSTRUCTION_SIZE
            != function.get("addr", 0) + function.get("size", 0)
            or sum(str(instruction.get("disasm", "")).lower().strip() == "bx lr" for instruction in instructions) != 1
            or any(self._has_unsupported_arm32_a32_instruction(instruction) for instruction in instructions)
            or any(
                instructions[index + 1].get("addr") != instruction.get("addr", 0) + _ARM32_A32_INSTRUCTION_SIZE
                for index, instruction in enumerate(instructions[:-1])
            )
        ):
            return []
        if any(
            self._has_external_abi_boundary(instruction, function) or self._has_implicit_memory_boundary(instruction)
            for instruction in instructions
        ):
            return []
        live_in = self._analyze_function_liveness(instructions, arch) if self.use_liveness else {}
        return self._find_safe_substitution_candidates(instructions, live_in, arch)

    @staticmethod
    def _has_external_abi_boundary(instruction: dict[str, Any], function: dict[str, Any] | None = None) -> bool:
        """Reject functions whose call ABI is outside this pass's proof model."""
        instruction_type = str(instruction.get("type", "")).lower()
        mnemonic = str(instruction.get("disasm", "")).lower().split(maxsplit=1)[0]
        if instruction_type in {"call", "rcall", "ucall", "icall", "syscall", "swi"} or mnemonic in {
            "call",
            "bl",
            "blr",
            "syscall",
            "sysenter",
            "svc",
            "eret",
            "int",
            "int1",
            "int3",
            "into",
            "iret",
        }:
            return True
        # shortcut: ARM64 branches/calls are excluded until their full CFG/ABI effects are modeled.
        if mnemonic in {"b", "br"} or mnemonic.startswith(("b.", "cbz", "cbnz", "tbz", "tbnz")):
            return True
        if mnemonic != "jmp":
            return False
        jump = instruction.get("jump")
        start = function.get("addr") if function is not None else None
        size = function.get("size") if function is not None else None
        return not (
            isinstance(jump, int)
            and isinstance(start, int)
            and isinstance(size, int)
            and size > 0
            and start <= jump < start + size
        )

    @staticmethod
    def _has_implicit_memory_boundary(instruction: dict[str, Any]) -> bool:
        """Reject string instructions until their implicit operands are modeled."""
        instruction_type = str(instruction.get("type", "")).lower()
        tokens = str(instruction.get("disasm", "")).lower().split()
        return instruction_type in {"string", "xlat"} or any(
            token.startswith(_IMPLICIT_MEMORY_INSTRUCTION_PREFIXES) for token in tokens
        )

    @staticmethod
    def _normalize_architecture(raw_arch: str, bits: int) -> str:
        if raw_arch in {"x86", "x64"} and bits == ARCH_BITS_64:
            return "x86_64"
        if raw_arch in {"arm", "arm64", "aarch64"} and bits == ARCH_BITS_64:
            return "arm64"
        if raw_arch == "arm" and bits == _ARM32_THUMB_BITS:
            return "arm32_thumb"
        return raw_arch

    @staticmethod
    def _unsupported_target_reason(
        arch: str,
        binary_format: str,
        *,
        is_armnt_thumb: bool = False,
        is_macho_arm32_a32: bool = False,
        is_elf_arm32_a32: bool = False,
    ) -> str | None:
        if arch not in {"x86", "x86_64", "arm64", "arm32_thumb", "arm32_a32"}:
            return "unsupported architecture"
        normalized_format = binary_format.upper()
        if arch == "arm64" and normalized_format not in {"ELF", "ELF64", "MACH064", "MACHO64", "PE32+"}:
            return "unsupported format"
        if arch == "arm32_thumb" and (normalized_format != "PE32" or not is_armnt_thumb):
            return "unsupported format"
        if arch == "arm32_a32" and not (
            (normalized_format in {"MACH0", "MACH0-32"} and is_macho_arm32_a32)
            or (normalized_format == "ELF32" and is_elf_arm32_a32)
        ):
            return "unsupported format"
        return None

    @staticmethod
    def _has_unsupported_arm32_a32_instruction(instruction: dict[str, Any]) -> bool:
        """Permit only flag-neutral register MOVs and the modeled A32 return."""
        disasm = str(instruction.get("disasm", "")).lower().strip()
        if instruction.get("size") != _ARM32_A32_INSTRUCTION_SIZE:
            return True
        if disasm == "bx lr":
            return False
        return re.fullmatch(r"mov r(?:[0-9]|1[0-2]), r(?:[0-9]|1[0-2])", disasm) is None

    @staticmethod
    def _has_unsupported_arm32_thumb_instruction(instruction: dict[str, Any]) -> bool:
        """Permit only flag-neutral low-register MOV and the Thumb return."""
        disasm = str(instruction.get("disasm", "")).lower().strip()
        if instruction.get("size") != _ARM32_THUMB_INSTRUCTION_SIZE:
            return True
        if disasm == "bx lr":
            return False
        return re.fullmatch(r"mov r[0-7], r[0-7]", disasm) is None

    @staticmethod
    def _has_unsupported_arm64_instruction(instruction: dict[str, Any]) -> bool:
        """Keep the ARM64 proof model to linear, register-only leaf code."""
        disasm = str(instruction.get("disasm", "")).lower()
        mnemonic = disasm.split(maxsplit=1)[0] if disasm else ""
        if "[" in disasm or "]" in disasm:
            return True
        return mnemonic not in {"mov", "add", "sub", "and", "orr", "eor", "nop", "ret"}

    def _apply_substitution(  # noqa: PLR0911, PLR0912, PLR0915
        self,
        binary: Any,
        function: dict[str, Any],
        instruction: dict[str, Any],
        original_register: str,
        substitute_register: str,
    ) -> bool:
        address = instruction.get("addr", 0)
        size = instruction.get("size", 0)
        disasm = instruction.get("disasm", "")
        checkpoint = self._create_mutation_checkpoint("df")
        baseline = {}
        if self._validation_manager is not None:
            baseline = self._validation_manager.capture_structural_baseline(binary, function["addr"])
        original_bytes = binary.read_bytes(address, size)
        if not original_bytes or len(original_bytes) != size:
            return False
        replacement = substitute_destination_register(disasm, original_register, substitute_register)
        if replacement is None:
            return False
        new_bytes = binary.assemble(replacement, function["addr"])
        if (
            function.get("bits", 0) == ARCH_BITS_64
            and not original_register.startswith(("x", "w"))
            and new_bytes
            and len(new_bytes) == size + 1
            and new_bytes[:1] == b"\x40"
        ):
            new_bytes = new_bytes[1:]
        if not new_bytes or len(new_bytes) > size:
            return False
        try:
            write_succeeded = binary.write_bytes(address, new_bytes)
            written_bytes = binary.read_bytes(address, len(new_bytes)) if write_succeeded else b""
        except Exception:
            self._restore_substitution(binary, address, original_bytes, checkpoint)
            raise
        if not write_succeeded or written_bytes != new_bytes:
            self._restore_substitution(binary, address, original_bytes, checkpoint)
            return False
        try:
            fill_succeeded = len(new_bytes) == size or binary.nop_fill(address + len(new_bytes), size - len(new_bytes))
        except Exception:
            self._restore_substitution(binary, address, original_bytes, checkpoint)
            raise
        if not fill_succeeded:
            logger.warning(
                "NOP fill failed at 0x%x after data-flow substitution; rolling back", address + len(new_bytes)
            )
            self._restore_substitution(binary, address, original_bytes, checkpoint)
            return False
        try:
            expected_bytes = new_bytes + b"\x90" * (size - len(new_bytes))
            mutated_bytes = binary.read_bytes(address, size)
        except Exception:
            self._restore_substitution(binary, address, original_bytes, checkpoint)
            raise
        if mutated_bytes != expected_bytes:
            logger.warning("Data-flow substitution readback mismatch at 0x%x; rolling back", address)
            self._restore_substitution(binary, address, original_bytes, checkpoint)
            return False
        record = self._record_mutation(
            function_address=function["addr"],
            start_address=address,
            end_address=address + size - 1,
            original_bytes=original_bytes,
            mutated_bytes=mutated_bytes,
            original_disasm=disasm,
            mutated_disasm=replacement,
            mutation_kind="data_flow_substitution",
            metadata={
                "original_register": original_register,
                "substitute_register": substitute_register,
                "liveness_guided": self.use_liveness,
                "structural_baseline": baseline,
            },
        )
        if self._validation_manager is not None:
            try:
                outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
            except Exception as error:
                if self._records and self._records[-1] is record:
                    self._records.pop()
                self._restore_substitution(binary, address, original_bytes, checkpoint)
                raise _DataFlowValidationError("data-flow mutation validation failed") from error
            if not outcome.passed:
                if self._records and self._records[-1] is record:
                    self._records.pop()
                self._restore_substitution(binary, address, original_bytes, checkpoint)
                if self._rollback_policy == "fail-fast":
                    raise RuntimeError("Mutation-level validation failed")
                return False
        logger.info(f"Data flow: substituted {original_register} -> {substitute_register} at 0x{address:x}")
        return True

    def _restore_substitution(self, binary: Any, address: int, original_bytes: bytes, checkpoint: Any) -> None:
        """Restore and verify a single substitution, with or without a session checkpoint."""
        restored = False
        if checkpoint is not None and self._session is not None:
            try:
                self._session.rollback_to(checkpoint)
                binary.reload()
                restored = binary.read_bytes(address, len(original_bytes)) == original_bytes
            except Exception as error:
                logger.warning("Session rollback failed for data-flow mutation at 0x%x: %s", address, error)

        if not restored:
            try:
                binary.write_bytes(address, original_bytes)
                restored = binary.read_bytes(address, len(original_bytes)) == original_bytes
            except Exception as error:
                logger.warning("Byte restoration failed for data-flow mutation at 0x%x: %s", address, error)

        if not restored:
            raise MutationRollbackError(f"Failed to restore data-flow mutation bytes at 0x{address:x}")

    def apply(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0912, PLR0915
        """
        Apply data flow-aware mutations to the binary.

        Args:
            binary: Any instance to mutate

        Returns:
            Dictionary with mutation statistics
        """
        self._reset_random()

        self._ensure_analyzed(binary)

        arch_info = binary.get_arch_info()
        raw_arch = arch_info.get("arch", "unknown")
        bits = arch_info.get("bits", 64)
        arch = self._normalize_architecture(raw_arch, bits)

        binary_format = str(arch_info.get("format", ""))
        is_armnt_thumb = _is_pe_armnt_thumb_target(binary, arch, binary_format)
        is_macho_arm32_a32 = _is_macho_arm32_a32_target(binary, arch, binary_format)
        is_elf_arm32_a32 = _is_elf_arm32_a32_target(binary, arch, binary_format)
        arch = "arm32_a32" if is_macho_arm32_a32 or is_elf_arm32_a32 else arch
        unsupported_reason = self._unsupported_target_reason(
            arch,
            binary_format,
            is_armnt_thumb=is_armnt_thumb,
            is_macho_arm32_a32=is_macho_arm32_a32,
            is_elf_arm32_a32=is_elf_arm32_a32,
        )
        if unsupported_reason:
            logger.warning("Data flow mutation skipped: %s (%s)", unsupported_reason, arch)
            return {"mutations_applied": 0, "skipped": True, "reason": unsupported_reason}

        functions = binary.get_functions()
        mutations_applied = 0
        functions_mutated = 0
        liveness_used = 0

        logger.info(f"Data flow mutation: processing {len(functions)} functions")

        for func in functions:
            if func.get("size", 0) < MINIMUM_FUNCTION_SIZE:
                continue

            candidates = self._analyze_candidates(binary, func, arch)
            if candidates is None:
                continue
            liveness_used += int(self.use_liveness)
            if not candidates:
                continue

            func_mutations = 0
            selected = random.sample(candidates, min(self.max_mutations, len(candidates)))

            for insn, orig_reg, subst_reg in selected:
                if not random.chance(self.probability):
                    continue

                if func_mutations >= self.max_mutations:
                    break

                address = insn.get("addr", 0)
                if address == 0 or insn.get("size", 0) == 0:
                    continue
                try:
                    if not self._apply_substitution(binary, func, insn, orig_reg, subst_reg):
                        continue
                    func_mutations += 1
                    mutations_applied += 1
                except _DataFlowValidationError:
                    raise
                except MutationRollbackError:
                    raise
                except (ValueError, OSError, BrokenPipeError, RuntimeError) as error:
                    logger.debug(f"Failed data flow mutation at 0x{address:x}: {error}")

            if func_mutations > 0:
                functions_mutated += 1

        logger.info(
            f"Data flow mutation complete: {mutations_applied} mutations in "
            f"{functions_mutated} functions (liveness: {liveness_used})"
        )

        return {
            "mutations_applied": mutations_applied,
            "functions_mutated": functions_mutated,
            "total_functions": len(functions),
            "liveness_analysis_used": liveness_used,
            "dead_registers_found": mutations_applied,
            "use_liveness": self.use_liveness,
            "use_reaching_defs": self.use_reaching_defs,
        }
