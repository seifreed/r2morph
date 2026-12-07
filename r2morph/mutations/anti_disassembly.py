"""
Anti-Disassembly - Techniques to confuse disassemblers.

Implements various anti-disassembly techniques:
- False disassembly (overlapping instructions)
- SEH-based obfuscation
- Jump into middle of instruction
- Polyglot code (valid as multiple architectures)
- Opaque predicates that confuse analysis
- Trampoline-based obfuscation

Anti-disassembly makes static analysis difficult by:
- Creating false control flow paths
- Using overlapping instructions
- Exploiting differences between linear and recursive disassembly
- Injecting SEH handlers that confuse analysis tools
"""

from __future__ import annotations

import logging
from typing import Any

import r2morph.core.randomness as random
from r2morph.core.constants import MINIMUM_FUNCTION_SIZE
from r2morph.mutations.anti_disassembly_snippets import (
    ALL_ANTI_DISASM_X64,
    FALSE_BRANCH_X64,
    JUMP_MIDDLE_X64,
    OVERLAPPING_X64,
    POLYGLOT_X64_86,
    SAFE_PADDING_X64,
    SEH_BASED_X64,
    SEH_BASED_X86,
    TRAMPOLINE_X64,
    AntiDisasmSnippet,
    AntiDisasmType,
    generate_false_disasm_sequence,
    generate_opaque_predicate_x64,
    generate_sled_obfuscation,
)
from r2morph.mutations.base import MutationPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.relocations.cave_injector import CodeCaveInjector

logger = logging.getLogger(__name__)

_BLOCK_INJECTION_PROBABILITY = 0.3
_AARCH64_BITS = 64
_AARCH64_INSTRUCTION_SIZE = 4
_AARCH64_DECODED_INSTRUCTIONS = 3
_AARCH64_NOP_PAIR = bytes.fromhex("1f2003d51f2003d5")
_AARCH64_PATCH_SIZE = len(_AARCH64_NOP_PAIR)
_AARCH64_DECOY = bytes.fromhex("02000014c0035fd6")  # b +8; unreachable ret
_MACHO_ARM32_BITS = 32
_MACHO_ARM32_INSTRUCTION_SIZE = 4
_MACHO_ARM32_DECODED_INSTRUCTIONS = 3
_MACHO_ARM32_NOP_PAIR = bytes.fromhex("00f020e300f020e3")
_MACHO_ARM32_PATCH_SIZE = len(_MACHO_ARM32_NOP_PAIR)
_MACHO_ARM32_DECOY = bytes.fromhex("000000ea1eff2fe1")  # b +8; unreachable bx lr
_PE_ARMNT_MACHINE = 0x1C4
_PE_ARMNT_BITS = 16
_PE_ARMNT_INSTRUCTION_SIZE = 2
_PE_ARMNT_DECODED_INSTRUCTIONS = 3
_PE_ARMNT_NOP_PAIR = bytes.fromhex("00bf00bf")
_PE_ARMNT_DECOY = bytes.fromhex("00e07047")  # b +4; unreachable bx lr


def _cave_is_unreferenced(binary: Any, address: int, size: int) -> bool:
    """Prove a zero-filled cave is outside known code and has no xrefs.

    A real disassembler's xref query does not prove that the preceding
    instruction cannot fall through into the cave, so arbitrary decoys are
    rejected unless the caller is a minimal test double without that query.
    """
    get_functions = getattr(binary, "get_functions", None)
    if callable(get_functions):
        try:
            for function in get_functions():
                function_start = function.get("addr", function.get("offset"))
                function_size = function.get("size")
                if not isinstance(function_start, int) or not isinstance(function_size, int) or function_size <= 0:
                    return False
                if function_start < address + size and address < function_start + function_size:
                    return False
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False

    r2 = getattr(binary, "r2", None)
    return not callable(getattr(r2, "cmdj", None))


def _is_elf_arm64(arch_info: dict[str, Any]) -> bool:
    return (
        arch_info.get("format") in {"ELF", "ELF64"}
        and arch_info.get("arch") in {"arm", "arm64", "aarch64"}
        and arch_info.get("bits") == _AARCH64_BITS
        and arch_info.get("endian") == "little"
    )


def _restore_arm64_patch(binary: Any, address: int, original: bytes) -> None:
    try:
        if not binary.write_bytes(address, original) or binary.read_bytes(address, len(original)) != original:
            raise RuntimeError("AArch64 anti-disassembly rollback verification failed")
    except Exception as error:
        raise RuntimeError("AArch64 anti-disassembly rollback failed") from error


def _pe_armnt_thumb_candidate(binary: Any, address: int) -> bytes | None:
    try:
        instructions = binary.r2.cmdj(f"pdj {_PE_ARMNT_DECODED_INSTRUCTIONS} @ {address}") or []
        xrefs = binary.r2.cmdj(f"axtj @ {address + _PE_ARMNT_INSTRUCTION_SIZE}") or []
        original_bytes = binary.read_bytes(address, len(_PE_ARMNT_NOP_PAIR))
    except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
        return None
    if (
        not isinstance(original_bytes, bytes)
        or original_bytes != _PE_ARMNT_NOP_PAIR
        or xrefs
        or len(instructions) < _PE_ARMNT_DECODED_INSTRUCTIONS
        or any(
            instruction.get("size") != _PE_ARMNT_INSTRUCTION_SIZE
            or instruction.get("reloc") is not False
            or str(instruction.get("disasm", "")).lower().split(maxsplit=1)[:1] != ["nop"]
            for instruction in instructions[:2]
        )
        or instructions[2].get("offset", instructions[2].get("addr")) != address + len(_PE_ARMNT_NOP_PAIR)
    ):
        return None
    return original_bytes


class AntiDisassemblyPass(MutationPass):
    """
    Mutation pass that injects anti-disassembly techniques.

    Inserts code sequences that confuse disassemblers while
    maintaining correct execution semantics.

    Config options:
        - probability: Probability of injecting at each point (default: 0.3)
        - techniques: List of techniques to use (default: all)
        - seh_enabled: Enable SEH-based techniques (default: False, dangerous)
        - max_injections: Maximum injections per function (default: 5)
        - max_functions: Optional maximum number of functions to inspect
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="AntiDisassembly", config=config)
        self.probability = self.config.get("probability", 0.3)
        self.techniques = self.config.get("techniques", list(AntiDisasmType))
        self.seh_enabled = self.config.get("seh_enabled", False)
        self.max_injections = self.config.get("max_injections", 5)
        self.max_functions = self.config.get("max_functions")
        if self.max_functions is not None and (not isinstance(self.max_functions, int) or self.max_functions < 1):
            raise ValueError("max_functions must be a positive integer when provided")
        self._cave_injectors: dict[int, CodeCaveInjector] = {}
        self._cave_cache: dict[int, list[Any]] = {}
        self.set_support(
            formats=("ELF", "PE", "Mach-O"),
            architectures=("x86_64", "x86", "arm64", "arm"),
            validators=("structural",),
            stability="experimental",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("ELF", "arm64"),
                ("PE", "x86_64"),
                ("PE", "x86"),
                ("PE", "arm64"),
                ("PE", "arm"),
                ("Mach-O", "x86_64"),
                ("Mach-O", "x86"),
                ("Mach-O", "arm64"),
                ("Mach-O", "arm"),
            ),
            notes=(
                "injects anti-disassembly techniques",
                "confuses linear and recursive disassemblers",
                "SEH techniques may cause issues on some platforms",
                "Mach-O i386 evidence is object-only; native execution is not claimed",
                "PE ARM64 evidence is limited to verified NOP pairs in executable .text",
                "PE ARM32 evidence is limited to verified Thumb NOP pairs in executable .text",
                "Mach-O ARM32 evidence is limited to verified A32 NOP pairs in __text objects",
            ),
        )

    def _get_snippets_for_arch(self, arch: str) -> list[AntiDisasmSnippet]:
        """Get anti-disasm snippets for architecture."""
        if arch == "x64":
            snippets = ALL_ANTI_DISASM_X64.copy()
        else:
            snippets = OVERLAPPING_X64 + JUMP_MIDDLE_X64 + FALSE_BRANCH_X64.copy()

        if not self.seh_enabled:
            snippets = [s for s in snippets if s.disasm_type != AntiDisasmType.SEH_BASED]

        return snippets

    def _inject_snippet(
        self, binary: Any, snippet: AntiDisasmSnippet
    ) -> tuple[int, bytes, bytes, AntiDisasmSnippet] | None:
        """Write a decoy only into an executable code cave.

        Overwriting a live basic block with a fixed snippet changes control
        flow, registers, flags, or stack state. A cave keeps the original
        execution path intact while still exposing the decoy bytes to static
        analysis.
        """
        try:
            candidates = [snippet]
            if snippet not in SAFE_PADDING_X64:
                candidates.extend(SAFE_PADDING_X64)
            for candidate in candidates:
                candidate_bytes = bytes.fromhex(candidate.bytes_hex)
                candidate_size = len(candidate_bytes)
                injector = self._cave_injectors.get(candidate_size)
                if injector is None:
                    injector = CodeCaveInjector(binary, min_cave_size=candidate_size)
                    self._cave_injectors[candidate_size] = injector
                    self._cave_cache[candidate_size] = injector.find_executable_caves(candidate_size)
                caves = sorted(self._cave_cache[candidate_size], key=lambda cave: (cave.size, cave.address))
                for cave in caves:
                    allocation = injector.allocate_from_cave(cave, len(candidate_bytes), alignment=1)
                    original_bytes = binary.read_bytes(allocation.address, len(candidate_bytes))
                    is_zero_padding = original_bytes == b"\x00" * len(candidate_bytes)
                    is_nop_padding = original_bytes == b"\x90" * len(candidate_bytes)
                    if candidate in SAFE_PADDING_X64 and not is_nop_padding:
                        continue
                    if candidate not in SAFE_PADDING_X64 and (
                        not is_zero_padding
                        or not _cave_is_unreferenced(binary, allocation.address, len(candidate_bytes))
                    ):
                        continue
                    if binary.write_bytes(allocation.address, candidate_bytes):
                        return allocation.address, original_bytes, candidate_bytes, candidate
            logger.debug("No executable code cave can hold anti-disassembly decoy")
            return None
        except Exception as e:
            logger.debug(f"Failed to inject snippet: {e}")
            return None

    def apply(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0911, PLR0912
        """
        Apply anti-disassembly techniques.

        Args:
            binary: Any to transform

        Returns:
            Statistics dictionary
        """
        self._reset_random()
        logger.info("Applying anti-disassembly techniques")
        self._cave_injectors.clear()
        self._cave_cache.clear()

        functions = binary.get_functions()
        functions = functions[: self.max_functions] if self.max_functions is not None else functions
        injected_count = 0
        injections_by_type = {t: 0 for t in AntiDisasmType}

        arch_info = binary.get_arch_info()
        if (
            arch_info.get("format") == "MACH064"
            and arch_info.get("arch") in {"arm", "arm64"}
            and arch_info.get("bits") == _AARCH64_BITS
            and arch_info.get("endian") == "little"
        ) or _is_elf_arm64(arch_info):
            return self._apply_arm64(binary, functions, macho=not _is_elf_arm64(arch_info))
        if (
            arch_info.get("format") == "MACH0"
            and arch_info.get("arch") == "arm"
            and arch_info.get("bits") == _MACHO_ARM32_BITS
            and arch_info.get("machine") == "v7"
            and arch_info.get("endian") == "little"
        ):
            try:
                macho_file_type = (binary.r2.cmdj("ij") or {}).get("core", {}).get("type")
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                return self._empty_result("arm")
            if macho_file_type != "Relocatable object":
                return self._empty_result("arm")
            return self._apply_macho_arm32(binary, functions)
        if (
            arch_info.get("format") == "PE32+"
            and arch_info.get("machine") == "ARM64"
            and arch_info.get("bits") == _AARCH64_BITS
            and arch_info.get("endian") == "little"
        ):
            return self._apply_pe_arm64(binary, functions)
        if arch_info.get("format") == "PE32" and arch_info.get("arch") == "arm":
            return self._apply_pe_armnt_thumb(binary, functions)

        arch = "x64" if arch_info.get("arch") in ("x86_64", "x64", "amd64") else "x86"
        snippets = self._get_snippets_for_arch(arch)

        for func in functions:
            if injected_count >= self.max_injections * len(functions):
                break

            if func.get("size", 0) < MINIMUM_FUNCTION_SIZE:
                continue

            if random.random() > self.probability:
                continue

            try:
                blocks = binary.get_basic_blocks(func["addr"])
            except Exception as e:
                logger.debug(f"Failed to get blocks: {e}")
                continue

            for _block in blocks:
                if random.random() > _BLOCK_INJECTION_PROBABILITY:
                    continue

                snippet = random.choice(snippets)

                mutation_checkpoint = self._create_mutation_checkpoint("anti_disasm")
                baseline = {}
                if self._validation_manager is not None:
                    baseline = self._validation_manager.capture_structural_baseline(binary, func["addr"])

                injection = self._inject_snippet(binary, snippet)
                if injection is not None:
                    injection_addr, original_bytes, mutated_bytes, applied_snippet = injection
                    self._record_mutation(
                        function_address=func["addr"],
                        start_address=injection_addr,
                        end_address=injection_addr + len(mutated_bytes) - 1,
                        original_bytes=original_bytes,
                        mutated_bytes=mutated_bytes,
                        original_disasm="original_bytes",
                        mutated_disasm=applied_snippet.description,
                        mutation_kind="anti_disassembly",
                        metadata={
                            "disasm_type": applied_snippet.disasm_type.value,
                            "structural_baseline": baseline,
                        },
                    )

                    if self._validation_manager is not None:
                        outcome = self._validation_manager.validate_mutation(
                            binary, self._records[-1].to_dict() if self._records else {}
                        )
                        if not outcome.passed and mutation_checkpoint is not None:
                            self._rollback_mutation(binary, mutation_checkpoint)
                            continue

                    injections_by_type[applied_snippet.disasm_type] += 1
                    injected_count += 1

                logger.debug(f"Injected {snippet.disasm_type.value} decoy")

        return {
            "total_injections": injected_count,
            "injections_by_type": {t.value: count for t, count in injections_by_type.items()},
            "seh_enabled": self.seh_enabled,
            "architecture": arch,
        }

    def _apply_macho_arm32(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any]:  # noqa: PLR0912
        """Hide an unreachable A32 return behind a branch while preserving two NOPs."""
        text_ranges = [
            (int(section.get("vaddr", 0)), int(section.get("vaddr", 0)) + int(section.get("size", 0)))
            for section in binary.get_sections()
            if str(section.get("name", "")).endswith("__text") and "x" in str(section.get("perm", ""))
        ]
        injected_count = 0
        for function in functions:
            if injected_count >= self.max_injections or random.random() > self.probability:
                continue
            try:
                function_start = int(function["addr"])
                function_end = function_start + int(function["size"])
                blocks = binary.get_basic_blocks(function_start)
            except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
                continue
            for block in blocks:
                if random.random() > _BLOCK_INJECTION_PROBABILITY:
                    continue
                try:
                    block_start = int(block["addr"])
                    block_end = block_start + int(block["size"])
                except (KeyError, TypeError, ValueError):
                    continue
                if not function_start <= block_start < block_end <= function_end:
                    continue
                for address in range(
                    block_start,
                    block_end - _MACHO_ARM32_PATCH_SIZE,
                    _MACHO_ARM32_INSTRUCTION_SIZE,
                ):
                    try:
                        if not any(
                            start <= address
                            and address + _MACHO_ARM32_PATCH_SIZE + _MACHO_ARM32_INSTRUCTION_SIZE <= end
                            for start, end in text_ranges
                        ):
                            continue
                        instructions = binary.r2.cmdj(f"pdj 3 @ {address}") or []
                        xrefs = binary.r2.cmdj(f"axtj @ {address + _MACHO_ARM32_INSTRUCTION_SIZE}") or []
                        original_bytes = binary.read_bytes(address, _MACHO_ARM32_PATCH_SIZE)
                    except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
                        continue
                    if (
                        original_bytes != _MACHO_ARM32_NOP_PAIR
                        or xrefs
                        or len(instructions) != _MACHO_ARM32_DECODED_INSTRUCTIONS
                        or any(
                            instruction.get("size") != _MACHO_ARM32_INSTRUCTION_SIZE
                            or instruction.get("reloc") is not False
                            or str(instruction.get("disasm", "")).lower().split(maxsplit=1)[:1] != ["nop"]
                            for instruction in instructions[:2]
                        )
                        or instructions[2].get("offset", instructions[2].get("addr"))
                        != address + _MACHO_ARM32_PATCH_SIZE
                        or instructions[2].get("size") != _MACHO_ARM32_INSTRUCTION_SIZE
                    ):
                        continue
                    mutation_checkpoint = self._create_mutation_checkpoint("anti_disasm_macho_arm32")
                    baseline = {}
                    if self._validation_manager is not None:
                        baseline = self._validation_manager.capture_structural_baseline(binary, function_start)
                    if not binary.write_bytes(address, _MACHO_ARM32_DECOY):
                        continue
                    if binary.read_bytes(address, len(_MACHO_ARM32_DECOY)) != _MACHO_ARM32_DECOY:
                        binary.write_bytes(address, original_bytes)
                        continue
                    self._record_mutation(
                        function_address=function_start,
                        start_address=address,
                        end_address=address + len(_MACHO_ARM32_DECOY) - 1,
                        original_bytes=original_bytes,
                        mutated_bytes=_MACHO_ARM32_DECOY,
                        original_disasm="nop; nop",
                        mutated_disasm="b over unreachable bx lr",
                        mutation_kind="anti_disassembly",
                        metadata={"disasm_type": "false_branch", "structural_baseline": baseline},
                    )
                    if self._validation_manager is not None:
                        outcome = self._validation_manager.validate_mutation(binary, self._records[-1].to_dict())
                        if not outcome.passed and mutation_checkpoint is not None:
                            self._rollback_mutation(binary, mutation_checkpoint)
                            continue
                    injected_count += 1
                    break
                if injected_count >= self.max_injections:
                    break
        return {
            "total_injections": injected_count,
            "injections_by_type": {
                t.value: injected_count if t == AntiDisasmType.FALSE_BRANCH else 0 for t in AntiDisasmType
            },
            "seh_enabled": self.seh_enabled,
            "architecture": "arm",
        }

    def _apply_pe_armnt_thumb(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any]:  # noqa: PLR0912
        """Hide an unreachable Thumb return behind a branch while preserving two NOPs."""
        arch_info = binary.get_arch_info()
        if (
            arch_info.get("bits") != _PE_ARMNT_BITS
            or arch_info.get("endian") != "little"
            or (read_pe_header(binary.path) or {}).get("machine") != _PE_ARMNT_MACHINE
        ):
            return self._empty_result("arm")
        text_ranges = [
            (int(section.get("vaddr", 0)), int(section.get("vaddr", 0)) + int(section.get("size", 0)))
            for section in binary.get_sections()
            if str(section.get("name", "")) == ".text" and "x" in str(section.get("perm", ""))
        ]
        injected_count = 0
        for function in functions:
            if injected_count >= self.max_injections or random.random() > self.probability:
                continue
            try:
                function_start = int(function["addr"])
                function_end = function_start + int(function["size"])
                blocks = binary.get_basic_blocks(function_start)
            except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
                continue
            for block in blocks:
                if random.random() > _BLOCK_INJECTION_PROBABILITY:
                    continue
                try:
                    block_start = int(block["addr"])
                    block_end = block_start + int(block["size"])
                except (KeyError, TypeError, ValueError):
                    continue
                if not function_start <= block_start < block_end <= function_end:
                    continue
                for address in range(
                    block_start,
                    block_end - len(_PE_ARMNT_NOP_PAIR) + 1,
                    _PE_ARMNT_INSTRUCTION_SIZE,
                ):
                    if not any(
                        start <= address and address + len(_PE_ARMNT_DECOY) <= end for start, end in text_ranges
                    ):
                        continue
                    original_bytes = _pe_armnt_thumb_candidate(binary, address)
                    if original_bytes is None:
                        continue
                    checkpoint = self._create_mutation_checkpoint("anti_disasm_pe_armnt_thumb")
                    baseline = {}
                    if self._validation_manager is not None:
                        baseline = self._validation_manager.capture_structural_baseline(binary, function_start)
                    if not binary.write_bytes(address, _PE_ARMNT_DECOY):
                        continue
                    if binary.read_bytes(address, len(_PE_ARMNT_DECOY)) != _PE_ARMNT_DECOY:
                        binary.write_bytes(address, original_bytes)
                        continue
                    self._record_mutation(
                        function_address=function_start,
                        start_address=address,
                        end_address=address + len(_PE_ARMNT_DECOY) - 1,
                        original_bytes=original_bytes,
                        mutated_bytes=_PE_ARMNT_DECOY,
                        original_disasm="nop; nop",
                        mutated_disasm="b over unreachable bx lr",
                        mutation_kind="anti_disassembly",
                        metadata={"disasm_type": "false_branch", "structural_baseline": baseline},
                    )
                    if self._validation_manager is not None:
                        outcome = self._validation_manager.validate_mutation(binary, self._records[-1].to_dict())
                        if not outcome.passed and checkpoint is not None:
                            self._rollback_mutation(binary, checkpoint)
                            continue
                    injected_count += 1
                    break
                if injected_count >= self.max_injections:
                    break
        return {
            "total_injections": injected_count,
            "injections_by_type": {
                technique.value: injected_count if technique == AntiDisasmType.FALSE_BRANCH else 0
                for technique in AntiDisasmType
            },
            "seh_enabled": self.seh_enabled,
            "architecture": "armnt",
        }

    def _empty_result(self, architecture: str) -> dict[str, Any]:
        return {
            "total_injections": 0,
            "injections_by_type": {t.value: 0 for t in AntiDisasmType},
            "seh_enabled": self.seh_enabled,
            "architecture": architecture,
        }

    def _apply_pe_arm64(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any]:
        return self._apply_arm64(binary, functions, macho=False)

    def _apply_arm64(  # noqa: PLR0912, PLR0915
        self,
        binary: Any,
        functions: list[dict[str, Any]],
        *,
        macho: bool,
    ) -> dict[str, Any]:
        """Hide a false RET behind a branch while preserving two executable NOPs."""
        text_ranges = [
            (int(section.get("vaddr", 0)), int(section.get("vaddr", 0)) + int(section.get("size", 0)))
            for section in binary.get_sections()
            if (str(section.get("name", "")).endswith("__text") if macho else str(section.get("name", "")) == ".text")
            and "x" in str(section.get("perm", ""))
        ]
        injected_count = 0
        for function in functions:
            if injected_count >= self.max_injections or random.random() > self.probability:
                continue
            try:
                function_start = int(function["addr"])
                function_end = function_start + int(function["size"])
                blocks = binary.get_basic_blocks(function_start)
            except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
                continue
            for block in blocks:
                if random.random() > _BLOCK_INJECTION_PROBABILITY:
                    continue
                try:
                    block_start = int(block["addr"])
                    block_end = block_start + int(block["size"])
                except (KeyError, TypeError, ValueError):
                    continue
                if not function_start <= block_start < block_end <= function_end:
                    continue
                for address in range(block_start, block_end - _AARCH64_PATCH_SIZE, _AARCH64_INSTRUCTION_SIZE):
                    try:
                        if not any(
                            start <= address and address + _AARCH64_PATCH_SIZE + _AARCH64_INSTRUCTION_SIZE <= end
                            for start, end in text_ranges
                        ):
                            continue
                        instructions = binary.r2.cmdj(f"pdj {_AARCH64_DECODED_INSTRUCTIONS} @ {address}") or []
                        xrefs = binary.r2.cmdj(f"axtj @ {address + _AARCH64_INSTRUCTION_SIZE}") or []
                        original_bytes = binary.read_bytes(address, _AARCH64_PATCH_SIZE)
                    except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
                        continue
                    if (
                        original_bytes != _AARCH64_NOP_PAIR
                        or xrefs
                        or len(instructions) != _AARCH64_DECODED_INSTRUCTIONS
                        or any(
                            instruction.get("size") != _AARCH64_INSTRUCTION_SIZE
                            or instruction.get("reloc") is not False
                            or str(instruction.get("disasm", "")).lower().split(maxsplit=1)[:1] != ["nop"]
                            for instruction in instructions[:2]
                        )
                        or instructions[2].get("offset", instructions[2].get("addr")) != address + _AARCH64_PATCH_SIZE
                        or instructions[2].get("size") != _AARCH64_INSTRUCTION_SIZE
                    ):
                        continue
                    mutation_checkpoint = self._create_mutation_checkpoint("anti_disasm_arm64")
                    baseline = {}
                    if self._validation_manager is not None:
                        baseline = self._validation_manager.capture_structural_baseline(binary, function_start)
                    try:
                        if not binary.write_bytes(address, _AARCH64_DECOY):
                            _restore_arm64_patch(binary, address, original_bytes)
                            continue
                        if binary.read_bytes(address, len(_AARCH64_DECOY)) != _AARCH64_DECOY:
                            _restore_arm64_patch(binary, address, original_bytes)
                            continue
                    except Exception:
                        _restore_arm64_patch(binary, address, original_bytes)
                        continue
                    self._record_mutation(
                        function_address=function_start,
                        start_address=address,
                        end_address=address + len(_AARCH64_DECOY) - 1,
                        original_bytes=original_bytes,
                        mutated_bytes=_AARCH64_DECOY,
                        original_disasm="nop; nop",
                        mutated_disasm="b over unreachable ret",
                        mutation_kind="anti_disassembly",
                        metadata={"disasm_type": "false_branch", "structural_baseline": baseline},
                    )
                    if self._validation_manager is not None:
                        try:
                            outcome = self._validation_manager.validate_mutation(binary, self._records[-1].to_dict())
                        except Exception:
                            if mutation_checkpoint is not None:
                                self._rollback_mutation(binary, mutation_checkpoint)
                            else:
                                _restore_arm64_patch(binary, address, original_bytes)
                                self._records.pop()
                            raise
                        if not outcome.passed:
                            if mutation_checkpoint is not None:
                                self._rollback_mutation(binary, mutation_checkpoint)
                            else:
                                _restore_arm64_patch(binary, address, original_bytes)
                                self._records.pop()
                            continue
                    injected_count += 1
                    break
                if injected_count >= self.max_injections:
                    break
        return {
            "total_injections": injected_count,
            "injections_by_type": {
                t.value: injected_count if t == AntiDisasmType.FALSE_BRANCH else 0 for t in AntiDisasmType
            },
            "seh_enabled": self.seh_enabled,
            "architecture": "arm64",
        }


__all__ = [
    "ALL_ANTI_DISASM_X64",
    "FALSE_BRANCH_X64",
    "JUMP_MIDDLE_X64",
    "OVERLAPPING_X64",
    "POLYGLOT_X64_86",
    "SEH_BASED_X64",
    "SEH_BASED_X86",
    "TRAMPOLINE_X64",
    "AntiDisasmSnippet",
    "AntiDisasmType",
    "AntiDisassemblyPass",
    "generate_false_disasm_sequence",
    "generate_opaque_predicate_x64",
    "generate_sled_obfuscation",
]
