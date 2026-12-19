"""Leaf helpers for register substitution analysis."""

from __future__ import annotations

import logging
import re
from contextlib import suppress
from typing import Any

import r2morph.core.randomness as random
from r2morph.core.constants import ARCH_BITS_32, ARCH_BITS_64, MINIMUM_FUNCTION_SIZE
from r2morph.mutations.data_flow_mutation_helpers import analyze_function_liveness

logger = logging.getLogger(__name__)

_MIN_INSTRUCTION_PART_COUNT = 2
_READ_FIRST_OPERAND_MNEMONICS = frozenset(
    {
        "adc",
        "add",
        "and",
        "bt",
        "btc",
        "btr",
        "bts",
        "cmpxchg",
        "dec",
        "inc",
        "div",
        "idiv",
        "mul",
        "neg",
        "not",
        "or",
        "rcl",
        "rcr",
        "rol",
        "ror",
        "sal",
        "sar",
        "sbb",
        "shl",
        "shld",
        "shr",
        "shrd",
        "sub",
        "xadd",
        "xchg",
        "xor",
    }
)

REGISTER_CLASSES: dict[str, dict[str, list[str]]] = {
    "x86": {
        "gp32": ["eax", "ebx", "ecx", "edx", "esi", "edi"],
        "caller_saved": ["eax", "ecx", "edx"],
        "callee_saved": ["ebx", "esi", "edi"],
    },
    "x64": {
        "gp64": [
            "rax",
            "rbx",
            "rcx",
            "rdx",
            "rsi",
            "rdi",
            "r8",
            "r9",
            "r10",
            "r11",
            "r12",
            "r13",
            "r14",
            "r15",
        ],
        "caller_saved": ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"],
        "callee_saved": ["rbx", "r12", "r13", "r14", "r15"],
    },
    "arm": {
        "gp": ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11"],
        "caller_saved": ["r0", "r1", "r2", "r3"],
        "callee_saved": ["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11"],
    },
    "arm64": {
        "gp64": [
            "x0",
            "x1",
            "x2",
            "x3",
            "x4",
            "x5",
            "x6",
            "x7",
            "x8",
            "x9",
            "x10",
            "x11",
            "x12",
            "x13",
            "x14",
            "x15",
            "x16",
            "x17",
            "x18",
            "x19",
            "x20",
            "x21",
            "x22",
            "x23",
            "x24",
            "x25",
            "x26",
            "x27",
            "x28",
        ],
        "gp32": [
            "w0",
            "w1",
            "w2",
            "w3",
            "w4",
            "w5",
            "w6",
            "w7",
            "w8",
            "w9",
            "w10",
            "w11",
            "w12",
            "w13",
            "w14",
            "w15",
            "w16",
            "w17",
            "w18",
            "w19",
            "w20",
            "w21",
            "w22",
            "w23",
            "w24",
            "w25",
            "w26",
            "w27",
            "w28",
        ],
        "caller_saved": [
            "x0",
            "x1",
            "x2",
            "x3",
            "x4",
            "x5",
            "x6",
            "x7",
            "x8",
            "x9",
            "x10",
            "x11",
            "x12",
            "x13",
            "x14",
            "x15",
            "x16",
            "x17",
            "x30",
        ],
        "callee_saved": ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28"],
    },
}

REGISTER_SIZES: dict[str, int] = {
    "al": 8,
    "bl": 8,
    "cl": 8,
    "dl": 8,
    "ah": 8,
    "bh": 8,
    "ch": 8,
    "dh": 8,
    "spl": 8,
    "bpl": 8,
    "sil": 8,
    "dil": 8,
    "r8b": 8,
    "r9b": 8,
    "r10b": 8,
    "r11b": 8,
    "r12b": 8,
    "r13b": 8,
    "r14b": 8,
    "r15b": 8,
    "ax": 16,
    "bx": 16,
    "cx": 16,
    "dx": 16,
    "sp": 16,
    "bp": 16,
    "si": 16,
    "di": 16,
    "r8w": 16,
    "r9w": 16,
    "r10w": 16,
    "r11w": 16,
    "r12w": 16,
    "r13w": 16,
    "r14w": 16,
    "r15w": 16,
    "eax": 32,
    "ebx": 32,
    "ecx": 32,
    "edx": 32,
    "esp": 32,
    "ebp": 32,
    "esi": 32,
    "edi": 32,
    "r8d": 32,
    "r9d": 32,
    "r10d": 32,
    "r11d": 32,
    "r12d": 32,
    "r13d": 32,
    "r14d": 32,
    "r15d": 32,
    "rax": 64,
    "rbx": 64,
    "rcx": 64,
    "rdx": 64,
    "rsp": 64,
    "rbp": 64,
    "rsi": 64,
    "rdi": 64,
    "r8": 64,
    "r9": 64,
    "r10": 64,
    "r11": 64,
    "r12": 64,
    "r13": 64,
    "r14": 64,
    "r15": 64,
}

_X86_REGISTER_FAMILIES: dict[str, list[str]] = {
    "a": ["al", "ah", "ax", "eax", "rax"],
    "b": ["bl", "bh", "bx", "ebx", "rbx"],
    "c": ["cl", "ch", "cx", "ecx", "rcx"],
    "d": ["dl", "dh", "dx", "edx", "rdx"],
    "si": ["sil", "si", "esi", "rsi"],
    "di": ["dil", "di", "edi", "rdi"],
    "sp": ["spl", "sp", "esp", "rsp"],
    "bp": ["bpl", "bp", "ebp", "rbp"],
}


def get_register_class(arch: str, binary_format: str | None = None) -> dict[str, list[str]]:
    """Get register classes for architecture."""
    if arch in ["x86", "x64"]:
        arch_family = arch
    elif arch == "arm64":
        arch_family = "arm64"
    elif arch == "arm":
        arch_family = "arm"
    else:
        return {}
    register_classes = REGISTER_CLASSES.get(arch_family, {})
    if arch_family == "x64" and (binary_format or "").strip().casefold() in {"pe", "pe32", "pe32+"}:
        return {
            **register_classes,
            "caller_saved": [
                register for register in register_classes["caller_saved"] if register not in {"rsi", "rdi"}
            ],
            "callee_saved": [*register_classes["callee_saved"], "rsi", "rdi"],
        }
    return register_classes


# Calls and system calls pass arguments / leave return values in registers by ABI,
# with no textual operand at the transfer. Renaming the exact register a transfer
# reads (argument) or whose value is read afterwards (return) silently corrupts it.
# The sets below are the canonical 64-bit registers each transfer reads (inputs) and
# leaves (outputs). `syscall` uses the x86-64 ABI; `sysenter` and `int 0x80`
# use the 32-bit register convention. ARM SVC register banks depend on ELF class.
_SYSCALL_X64_INPUT_REGISTERS = frozenset({"rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"})
_SYSCALL_X86_INPUT_REGISTERS = frozenset({"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp"})
_SYSCALL_OUTPUT_REGISTERS = frozenset({"rax"})
_SVC_INPUT_REGISTERS = frozenset({f"x{n}" for n in range(9)})
_SVC_OUTPUT_REGISTERS = frozenset({"x0"})
_SVC_ARM32_INPUT_REGISTERS = frozenset(f"r{n}" for n in range(8))
_SVC_ARM32_OUTPUT_REGISTERS = frozenset({"r0"})
_CALL_INPUT_REGISTERS_X86 = frozenset({"rdi", "rsi", "rdx", "rcx", "r8", "r9"})
_CALL_INPUT_REGISTERS_ARM = frozenset({f"x{n}" for n in range(8)})
# Multi-register return values use RDX:RAX, X1:X0, or R1:R0 depending on ABI.
_CALL_OUTPUT_REGISTERS = frozenset({"rax", "rdx", "x0", "x1", "r0", "r1"})
_RETURN_REGISTERS = frozenset({"rax", "x0", "r0"})
_SECONDARY_RETURN_REGISTERS = frozenset({"rdx", "x1", "r1"})

_SYSCALL_INT_VECTORS = frozenset({"0x80", "80h", "0x2e", "2eh"})
_DIRECT_TAIL_TARGET_PREFIXES = ("sym.", "fcn.", "imp.")
_PURE_WRITE_MNEMONICS = frozenset(
    {"mov", "movabs", "movzx", "movsx", "movq", "movd", "lea", "movz", "movk", "movn", "adr", "adrp", "ldr", "ldp"}
)
# Mnemonics that do not write a general-purpose register destination (compares,
# branches, stores, pushes). `pop` is excluded on purpose: it writes its operand.
_NO_DESTINATION_MNEMONICS = frozenset(
    {
        "cmp",
        "test",
        "push",
        "jmp",
        "je",
        "jne",
        "jz",
        "jnz",
        "jg",
        "jge",
        "jl",
        "jle",
        "ja",
        "jae",
        "jb",
        "jbe",
        "jo",
        "jno",
        "js",
        "jns",
        "jc",
        "jnc",
        "jp",
        "jnp",
        "call",
        "ret",
        "retn",
        "nop",
        "syscall",
        "sysenter",
        "int",
        "leave",
        "hlt",
        "cmn",
        "tst",
        "b",
        "bl",
        "blr",
        "br",
        "blx",
        "svc",
        "cbz",
        "cbnz",
        "tbz",
        "tbnz",
        "str",
        "stp",
        "stur",
        "strb",
        "strh",
        "sturb",
        "sturh",
    }
)


def _build_canonical_registers() -> dict[str, str]:
    """Map every register spelling to its canonical 64-bit identity."""
    family_base = {"a": "rax", "b": "rbx", "c": "rcx", "d": "rdx", "si": "rsi", "di": "rdi", "sp": "rsp", "bp": "rbp"}
    mapping: dict[str, str] = {}
    for key, members in _X86_REGISTER_FAMILIES.items():
        for member in members:
            mapping[member] = family_base[key]
    for num in range(8, 16):
        for suffix in ("", "d", "w", "b"):
            mapping[f"r{num}{suffix}"] = f"r{num}"
    for num in range(31):
        mapping[f"x{num}"] = f"x{num}"
        mapping[f"w{num}"] = f"x{num}"
    for num in range(16):
        mapping[f"r{num}"] = f"r{num}"
    return mapping


_CANONICAL_REGISTER = _build_canonical_registers()
_REGISTER_TOKEN_RE = re.compile(r"\b(" + "|".join(sorted(_CANONICAL_REGISTER, key=len, reverse=True)) + r")\b")
_SYMBOLIC_STACK_OPERAND_RE = re.compile(r"\[(?:var_(?:bp_)?|arg_)[0-9a-f]+h(?:_\d+)?\]", re.IGNORECASE)


def _build_register_families() -> dict[str, set[str]]:
    """Group every register spelling by its canonical 64-bit identity."""
    families: dict[str, set[str]] = {}
    for spelling, base in _CANONICAL_REGISTER.items():
        families.setdefault(base, set()).add(spelling)
    return families


_REGISTER_FAMILY = _build_register_families()


def _register_tokens(text: str) -> list[str]:
    """Register spellings appearing in an operand string, in order."""
    return list(_REGISTER_TOKEN_RE.findall(text))


def _register_spellings(instructions: list[dict[str, Any]]) -> set[str]:
    """Return register spellings used by the instruction window."""
    spellings: set[str] = set()
    for insn in instructions:
        spellings.update(_register_tokens(insn.get("disasm", "").lower()))
    return spellings


def _register_bases(instructions: list[dict[str, Any]]) -> set[str]:
    """Return physical register identities used by the instruction window."""
    bases: set[str] = set()
    for token in _register_spellings(instructions):
        canonical = _CANONICAL_REGISTER.get(token)
        if canonical is not None:
            bases.add(canonical)
    return bases


def _has_unbased_memory_operand(disasm: str) -> bool:
    """Reject memory operands whose effective address cannot be reassembled safely."""
    operands = re.findall(r"\[([^]]*)\]", disasm)
    return any(
        re.search(r"\brip\b", operand)
        or (not _register_tokens(operand) and not _SYMBOLIC_STACK_OPERAND_RE.fullmatch(f"[{operand}]"))
        for operand in operands
    )


def _register_size(register: str) -> int:
    if register.startswith("w") and register[1:].isdigit():
        return ARCH_BITS_32
    if register.startswith("x") and register[1:].isdigit():
        return ARCH_BITS_64
    return REGISTER_SIZES.get(register, 0)


def _transfer_abi(disasm: str, binary_format: str | None = None) -> tuple[frozenset[str], frozenset[str]] | None:
    """(inputs, outputs) canonical register sets for a call/syscall, else None."""
    tokens = disasm.split()
    transfer = None
    if tokens:
        mnemonic = tokens[0]
        if mnemonic == "syscall":
            transfer = (_SYSCALL_X64_INPUT_REGISTERS, _SYSCALL_OUTPUT_REGISTERS)
        elif mnemonic in ("sysenter", "int") and (
            mnemonic == "sysenter" or (len(tokens) > 1 and tokens[1].rstrip(",") in _SYSCALL_INT_VECTORS)
        ):
            transfer = (_SYSCALL_X86_INPUT_REGISTERS, _SYSCALL_OUTPUT_REGISTERS)
        elif mnemonic == "svc":
            transfer = (
                (_SVC_ARM32_INPUT_REGISTERS, _SVC_ARM32_OUTPUT_REGISTERS)
                if (binary_format or "").casefold().endswith("32")
                else (_SVC_INPUT_REGISTERS, _SVC_OUTPUT_REGISTERS)
            )
        elif mnemonic == "call":
            transfer = (_CALL_INPUT_REGISTERS_X86, _CALL_OUTPUT_REGISTERS)
        elif mnemonic in ("bl", "blr", "blx"):
            transfer = (_CALL_INPUT_REGISTERS_ARM, _CALL_OUTPUT_REGISTERS)
    return transfer


def _tail_transfer_abi(disasm: str) -> tuple[frozenset[str], frozenset[str]] | None:
    """Return the ABI boundary for a direct interprocedural tail transfer."""
    tokens = disasm.split(None, 1)
    if len(tokens) != _MIN_INSTRUCTION_PART_COUNT:
        return None
    mnemonic, target = tokens[0], tokens[1].strip()
    if mnemonic == "jmp" and target.startswith(_DIRECT_TAIL_TARGET_PREFIXES):
        return _CALL_INPUT_REGISTERS_X86, frozenset()
    if mnemonic == "b" and target.startswith(_DIRECT_TAIL_TARGET_PREFIXES):
        return _CALL_INPUT_REGISTERS_ARM, frozenset()
    return None


def _abi_transfer(disasm: str, binary_format: str | None = None) -> tuple[frozenset[str], frozenset[str]] | None:
    return _transfer_abi(disasm, binary_format) or _tail_transfer_abi(disasm)


def _linux_exit_syscall_inputs(
    instructions: list[dict[str, Any]], index: int, binary_format: str | None
) -> frozenset[str] | None:
    """Return input registers for a statically identified Linux exit syscall."""
    if not (binary_format or "").casefold().startswith("elf"):
        return None
    disasm = str(instructions[index].get("disasm", "")).lower()
    parts = disasm.split()
    mnemonic = parts[0] if parts else ""
    if mnemonic == "syscall":
        exit_numbers, number_register, argument = {60, 231}, "rax", "rdi"
    elif mnemonic == "int" and len(parts) > 1 and parts[1].rstrip(",") in {"0x80", "80h"}:
        exit_numbers, number_register, argument = {1, 252}, "rax", "rbx"
    elif mnemonic == "svc" and (binary_format or "").casefold().endswith("64"):
        exit_numbers, number_register, argument = {93, 94}, "x8", "x0"
    elif mnemonic == "svc" and (binary_format or "").casefold().endswith("32"):
        exit_numbers, number_register, argument = {1, 248}, "r7", "r0"
    else:
        return None

    number = None
    for instruction in reversed(instructions[:index]):
        previous = str(instruction.get("disasm", "")).lower()
        destination = _destination_register(previous)
        if destination is not None and _CANONICAL_REGISTER.get(destination) == number_register:
            previous_parts = previous.split(None, 1)
            operands = previous_parts[1].split(",", 1) if len(previous_parts) == _MIN_INSTRUCTION_PART_COUNT else []
            if previous_parts[0] in {"mov", "movabs"} and len(operands) == _MIN_INSTRUCTION_PART_COUNT:
                with suppress(ValueError):
                    number = int(operands[1].strip().lstrip("$#"), 0)
            break
        transfer = _abi_transfer(previous, binary_format)
        if transfer is not None:
            break
    return frozenset({number_register, argument}) if number in exit_numbers else None


def _caller_transfer_inputs(
    instructions: list[dict[str, Any]], index: int, binary_format: str | None
) -> frozenset[str]:
    disasm = str(instructions[index].get("disasm", "")).lower()
    transfer = _abi_transfer(disasm, binary_format)
    if transfer is None:
        return frozenset()
    return _linux_exit_syscall_inputs(instructions, index, binary_format) or transfer[0]


def _binary_format(binary: Any) -> str | None:
    get_arch_info = getattr(binary, "get_arch_info", None)
    if not callable(get_arch_info):
        return None
    try:
        info = get_arch_info()
    except (ValueError, OSError, BrokenPipeError, RuntimeError):
        return None
    return info.get("format") if isinstance(info, dict) and isinstance(info.get("format"), str) else None


def _destination_register(disasm: str) -> str | None:
    """The register written by an instruction (first operand), or None."""
    parts = disasm.split(None, 1)
    if not parts:
        return None
    mnemonic = parts[0]
    if mnemonic in _NO_DESTINATION_MNEMONICS or mnemonic.startswith("b."):
        return None
    if len(parts) < _MIN_INSTRUCTION_PART_COUNT:
        return None
    first_operand = parts[1].split(",", 1)[0].strip()
    if "[" in first_operand:  # memory destination writes memory, not a register
        return None
    tokens = _register_tokens(first_operand)
    return tokens[0] if tokens else None


def _source_registers(disasm: str) -> set[str]:
    """Registers read by an instruction (every operand register that is not a
    write-only destination)."""
    parts = disasm.lower().split()
    while parts and parts[0] in _LOCK_PREFIXES:
        parts = parts[1:]
    if len(parts) < _MIN_INSTRUCTION_PART_COUNT:
        return set()
    mnemonic = parts[0]
    operand_text = " ".join(parts[1:])
    operands = operand_text.split(",")
    tokens = set(_register_tokens(operand_text))
    destination = _destination_register(" ".join(parts))
    reads_first_operand = (
        mnemonic in _READ_FIRST_OPERAND_MNEMONICS
        or mnemonic.startswith("cmov")
        or (mnemonic == "imul" and len(operands) <= _MIN_INSTRUCTION_PART_COUNT)
    )
    if (
        destination is not None
        and destination not in _register_tokens(",".join(operands[1:]))
        and not reads_first_operand
    ):
        tokens.discard(destination)
    return tokens


def _instruction_address(instruction: dict[str, Any]) -> int | None:
    for field in ("addr", "offset"):
        value = instruction.get(field)
        if isinstance(value, int):
            return value
    return None


def _caller_live_registers(
    instructions: list[dict[str, Any]], call_address: int, binary_format: str | None
) -> set[str]:
    """Return register families read after a call before a local redefinition.

    Optimizing compilers may keep a value in a caller-saved register across a
    direct call when the callee is known not to clobber it. A callee mutation
    must therefore account for the caller's live state, not just its own body.
    """
    call_index = next(
        (index for index, instruction in enumerate(instructions) if _instruction_address(instruction) == call_address),
        None,
    )
    if call_index is None:
        return set()

    suffix = instructions[call_index + 1 :]
    tracked = _register_bases(suffix)
    for index in range(len(suffix)):
        tracked |= {
            canonical
            for register in _caller_transfer_inputs(suffix, index, binary_format)
            if (canonical := _CANONICAL_REGISTER.get(register)) is not None
        }

    live: set[str] = set()
    for index, instruction in enumerate(suffix):
        disasm = str(instruction.get("disasm", "")).lower()
        source_registers = _source_registers(disasm)
        source_registers |= set(_caller_transfer_inputs(suffix, index, binary_format))
        source_registers |= set(_implicit_register_bases(disasm))
        live.update(
            canonical
            for register in source_registers
            if (canonical := _CANONICAL_REGISTER.get(register)) is not None and canonical in tracked
        )

        destination = _destination_register(disasm)
        if destination is not None:
            tracked.discard(_CANONICAL_REGISTER.get(destination, destination))
    return live


def _arm64_registers_live_across_calls(instructions: list[dict[str, Any]]) -> set[str]:
    caller_saved = {_CANONICAL_REGISTER[register] for register in get_register_class("arm64")["caller_saved"]}
    live: set[str] = set()
    for index, instruction in enumerate(instructions):
        mnemonic = str(instruction.get("disasm", "")).lower().split()[:1]
        if mnemonic not in (["bl"], ["blr"], ["blx"]):
            continue

        not_redefined = set(caller_saved)
        for following in instructions[index + 1 :]:
            disasm = str(following.get("disasm", "")).lower()
            sources = _source_registers(disasm)
            transfer = _abi_transfer(disasm)
            if transfer is not None and disasm.split(None, 1)[0] in {"bl", "blr", "blx"}:
                sources |= set(transfer[0])
            live.update(
                canonical for register in sources if (canonical := _CANONICAL_REGISTER.get(register)) in not_redefined
            )

            destination = _destination_register(disasm)
            if destination is not None:
                not_redefined.discard(_CANONICAL_REGISTER.get(destination, destination))
    return live


def caller_live_registers(binary: Any, function_address: int) -> set[str]:
    """Return register families live in callers across calls to a function."""
    get_xrefs_to = getattr(binary, "get_xrefs_to", None)
    get_function_disasm = getattr(binary, "get_function_disasm", None)
    if not callable(get_xrefs_to) or not callable(get_function_disasm):
        return set()

    binary_format = _binary_format(binary)

    live: set[str] = set()
    try:
        xrefs = get_xrefs_to(function_address)
    except (ValueError, OSError, BrokenPipeError, RuntimeError):
        return live
    if not isinstance(xrefs, list):
        return live

    for xref in xrefs:
        if not isinstance(xref, dict):
            continue
        if xref.get("type") not in {"CALL", "CODE"}:
            continue
        caller_address = xref.get("fcn_addr")
        call_address = xref.get("from")
        if not isinstance(caller_address, int) or not isinstance(call_address, int):
            continue
        try:
            caller_instructions = get_function_disasm(caller_address)
        except (ValueError, OSError, BrokenPipeError, RuntimeError):
            continue
        if isinstance(caller_instructions, list):
            call_instruction = next(
                (
                    instruction
                    for instruction in caller_instructions
                    if _instruction_address(instruction) == call_address
                ),
                None,
            )
            mnemonic = str(call_instruction.get("disasm", "")).lower().split(None, 1)[0] if call_instruction else ""
            if mnemonic in {"call", "bl", "blr", "blx"}:
                live |= _caller_live_registers(caller_instructions, call_address, binary_format)
    return live


def _function_live_in_registers(instructions: list[dict[str, Any]]) -> set[str]:
    """Registers live at function entry, including uses reached through branches."""
    addressed = [instruction.get("addr") for instruction in instructions]
    if instructions and all(isinstance(address, int) for address in addressed):
        live_in_by_address = analyze_function_liveness(instructions, "x86_64")
        entry_address = addressed[0]
        if isinstance(entry_address, int):
            entry_live = live_in_by_address.get(entry_address)
            if entry_live is not None:
                return {
                    canonical for register in entry_live if (canonical := _CANONICAL_REGISTER.get(register)) is not None
                }

    # Synthetic instruction lists without addresses cannot describe branch flow.
    defined: set[str] = set()
    linear_live_in: set[str] = set()
    for instruction in instructions:
        disasm = instruction.get("disasm", "").lower()
        for register in _source_registers(disasm):
            canonical = _CANONICAL_REGISTER.get(register)
            if canonical is not None and canonical not in defined:
                linear_live_in.add(register)
        destination = _destination_register(disasm)
        canonical_destination = _CANONICAL_REGISTER.get(destination) if destination is not None else None
        if canonical_destination is not None:
            defined.add(canonical_destination)
    return linear_live_in


def abi_live_registers(instructions: list[dict[str, Any]], binary_format: str | None = None) -> set[str]:
    """Register tokens whose value a call/syscall consumes (argument, by the last
    write that reaches the transfer) or produces and is then read (return value).
    Renaming these would corrupt the transfer; everything else stays substitutable.
    A register written and overwritten before the transfer is dead and stays free
    (e.g. an early ``eax`` computation before ``mov rax, <nr>; syscall``)."""
    disasms = [insn.get("disasm", "").lower() for insn in instructions]
    unsafe: set[str] = set()
    total = len(disasms)
    for index, disasm in enumerate(disasms):
        transfer = _abi_transfer(disasm, binary_format)
        if transfer is None:
            continue
        inputs, outputs = transfer
        inputs = _linux_exit_syscall_inputs(instructions, index, binary_format) or inputs

        # Inputs: the token that last writes each argument register, scanning back to
        # the previous transfer (which clobbers caller-saved registers).
        pending_inputs = set(inputs)
        for prior in range(index - 1, -1, -1):
            if _abi_transfer(disasms[prior], binary_format) is not None:
                break
            destination = _destination_register(disasms[prior])
            if destination is None:
                continue
            canonical = _CANONICAL_REGISTER.get(destination)
            if canonical in pending_inputs:
                unsafe.add(destination)
                pending_inputs.discard(canonical)
                if not pending_inputs:
                    break

        # Outputs: tokens that read the return register before it is redefined.
        pending_outputs = set(outputs)
        for later in range(index + 1, total):
            if not pending_outputs or _abi_transfer(disasms[later], binary_format) is not None:
                break
            for token in _source_registers(disasms[later]):
                if _CANONICAL_REGISTER.get(token) in pending_outputs:
                    unsafe.add(token)
            destination = _destination_register(disasms[later])
            redefined = _CANONICAL_REGISTER.get(destination) if destination is not None else None
            if redefined is not None and disasms[later].split(None, 1)[0] in _PURE_WRITE_MNEMONICS:
                pending_outputs.discard(redefined)
    return unsafe


def return_value_pins(instructions: list[dict[str, Any]]) -> set[str]:
    """Pin ABI result registers for returns and terminal tail exits."""
    disasms = [str(insn.get("disasm", "")).lower().strip() for insn in instructions]
    has_return = any(disasm.split()[:1] in (["ret"], ["retn"]) for disasm in disasms)
    last_mnemonic = disasms[-1].split(None, 1)[0] if disasms and disasms[-1] else ""
    has_tail_exit = last_mnemonic in {"jmp", "b", "br", "bx"}
    has_arm32_return = any(
        disasm.startswith(("bx lr", "mov pc, lr")) or (disasm.startswith("pop ") and " pc" in disasm)
        for disasm in disasms
    )
    if not has_return and not has_arm32_return and not has_tail_exit:
        return set()
    pinned: set[str] = set()
    used_bases = _register_bases(instructions)
    for base in _RETURN_REGISTERS | (_SECONDARY_RETURN_REGISTERS & used_bases):
        pinned |= _REGISTER_FAMILY.get(base, {base})
    if has_arm32_return or has_tail_exit:
        pinned.add("r0")
    return pinned


def _abi_return_targets(result_registers: set[str], arch: str) -> frozenset[str]:
    if not result_registers:
        return frozenset()
    primary = {"x64": "rax", "x86": "rax", "arm64": "x0", "arm": "r0"}.get(arch)
    secondary = {"x64": "rdx", "x86": "rdx", "arm64": "x1", "arm": "r1"}.get(arch)
    if primary is None or secondary is None:
        return frozenset()
    if arch in {"x64", "arm64"}:
        return frozenset({primary, secondary})
    # The small x86 and A32 caller-saved banks need the secondary target only
    # when the disassembly shows a pair return.
    observed = {_CANONICAL_REGISTER.get(register, register) for register in result_registers}
    return frozenset({primary} | ({secondary} & observed))


# Instructions whose register operands are implicit (not written in the disassembly),
# so a whole-token rename cannot follow them. Renaming any spelling of these fixed
# registers corrupts the instruction. These mnemonics are uncommon, so the whole
# register family is pinned on presence (sound, with negligible loss of opportunity)
# rather than tracked with the per-transfer liveness used for ubiquitous calls.
_IMPLICIT_RDX_RAX_MNEMONICS = frozenset({"mul", "div", "idiv"})
_IMPLICIT_FIXED_REGISTERS = {
    "cdq": ("rax", "rdx"),
    "cqo": ("rax", "rdx"),
    "cwd": ("rax", "rdx"),
    "cdqe": ("rax",),
    "cbw": ("rax",),
    "rdtsc": ("rax", "rdx"),
    "rdtscp": ("rax", "rdx", "rcx"),
    "cpuid": ("rax", "rbx", "rcx", "rdx"),
    "loop": ("rcx",),
    "loope": ("rcx",),
    "loopne": ("rcx",),
    "loopnz": ("rcx",),
    "loopz": ("rcx",),
    "jcxz": ("rcx",),
    "jecxz": ("rcx",),
    "jrcxz": ("rcx",),
    "xlat": ("rax", "rbx"),
    "xlatb": ("rax", "rbx"),
    "cmpxchg": ("rax",),
    "cmpxchg8b": ("rax", "rbx", "rcx", "rdx"),
    "cmpxchg16b": ("rax", "rbx", "rcx", "rdx"),
    "ret": ("x30",),
}
_REGISTER_CONTROL_TRANSFER_MNEMONICS = frozenset({"br", "blr", "blx", "jmp", "call"})
_STRING_OP_FRAGMENTS = ("movs", "stos", "scas", "cmps", "lods")
_STRING_OP_REGISTERS = frozenset({"rsi", "rdi", "rcx", "rax"})
_REP_PREFIXES = frozenset({"rep", "repe", "repz", "repne", "repnz"})
_LOCK_PREFIXES = frozenset({"lock", "xacquire", "xrelease"})


def _implicit_register_bases(disasm: str) -> frozenset[str]:
    """Canonical registers an instruction reads/writes implicitly (no operand)."""
    tokens = disasm.split()
    while tokens and tokens[0] in _LOCK_PREFIXES:
        tokens = tokens[1:]
    if not tokens:
        return frozenset()
    mnemonic = tokens[0]
    registers: frozenset[str] = frozenset()
    if mnemonic in _REP_PREFIXES:
        following = tokens[1] if len(tokens) > 1 else ""
        registers = _STRING_OP_REGISTERS if any(f in following for f in _STRING_OP_FRAGMENTS) else frozenset()
    elif mnemonic in _IMPLICIT_RDX_RAX_MNEMONICS:
        registers = frozenset({"rax", "rdx"})
    elif mnemonic == "imul":  # implicit rdx:rax only in the single-operand form
        operands = disasm[len(mnemonic) :].strip()
        registers = frozenset({"rax", "rdx"}) if operands and "," not in operands else frozenset()
    elif mnemonic in _IMPLICIT_FIXED_REGISTERS:
        registers = frozenset(_IMPLICIT_FIXED_REGISTERS[mnemonic])
    elif mnemonic in _REGISTER_CONTROL_TRANSFER_MNEMONICS:
        registers = frozenset(
            _CANONICAL_REGISTER[token]
            for token in _register_tokens(disasm[len(mnemonic) :].lower())
            if token in _CANONICAL_REGISTER
        )
    elif any(mnemonic.startswith(f) for f in _STRING_OP_FRAGMENTS):
        registers = _STRING_OP_REGISTERS
    return registers


def implicit_operand_pins(instructions: list[dict[str, Any]]) -> set[str]:
    """Register spellings pinned by any implicit-operand instruction in the window."""
    bases: set[str] = set()
    for insn in instructions:
        bases |= _implicit_register_bases(insn.get("disasm", "").lower())
    pinned: set[str] = set()
    for base in bases:
        pinned |= _REGISTER_FAMILY.get(base, {base})
    return pinned


def memory_operand_pins(instructions: list[dict[str, Any]]) -> set[str]:
    """Register spellings used as memory address components."""
    bases: set[str] = set()
    for insn in instructions:
        disasm = insn.get("disasm", "").lower()
        for match in re.finditer(r"\[([^]]*)\]", disasm):
            for token in _register_tokens(match.group(1)):
                canonical = _CANONICAL_REGISTER.get(token)
                if canonical is not None:
                    bases.add(canonical)

    pinned: set[str] = set()
    for base in bases:
        pinned |= _REGISTER_FAMILY.get(base, {base})
    return pinned


def find_substitution_candidates(
    instructions: list[dict[str, Any]],
    arch: str,
    extra_pinned_registers: set[str] | None = None,
    binary_format: str | None = None,
) -> list[tuple[str, str]]:
    """Find valid register substitution opportunities."""
    register_classes = get_register_class(arch, binary_format)
    if not register_classes:
        return []

    used_spellings = _register_spellings(instructions)
    used_bases = _register_bases(instructions)

    # Tokens whose value a call/syscall consumes or produces, plus registers used
    # implicitly by operandless instructions (mul/div/cpuid/rep ...), are live with
    # no renameable operand; never rename them and never overwrite them.
    result_registers = return_value_pins(instructions)
    abi_regs = (
        abi_live_registers(instructions, binary_format)
        | result_registers
        | implicit_operand_pins(instructions)
        | memory_operand_pins(instructions)
    )
    if extra_pinned_registers:
        abi_regs |= extra_pinned_registers
    if arch == "arm64" and any(_abi_transfer(insn.get("disasm", "").lower()) is not None for insn in instructions):
        # Keep the complete AAPCS argument bank stable around calls. Static
        # disassembly cannot prove that a caller-saved argument is dead across
        # every indirect or compiler-generated transfer.
        abi_regs |= _CALL_INPUT_REGISTERS_ARM
        abi_regs |= _arm64_registers_live_across_calls(instructions)
    if arch == "x64":
        abi_regs |= _function_live_in_registers(instructions)
    abi_bases = {_CANONICAL_REGISTER.get(register, register) for register in abi_regs}
    target_bases = abi_bases | _abi_return_targets(result_registers, arch)
    caller_saved = set(register_classes.get("caller_saved", []))
    if arch == "x64":
        unused_bases = sorted(register for register in caller_saved if register not in used_bases | target_bases)
        random.shuffle(unused_bases)
        x64_used_registers = sorted(
            register
            for register in used_spellings
            if REGISTER_SIZES.get(register) in {ARCH_BITS_32, ARCH_BITS_64}
            and _CANONICAL_REGISTER.get(register) in caller_saved
            and _CANONICAL_REGISTER.get(register) not in abi_bases
            and not any(
                spelling in used_spellings
                for spelling in _REGISTER_FAMILY.get(_CANONICAL_REGISTER.get(register, register), set())
                if spelling != register
            )
        )
        candidates = []
        for used_register in x64_used_registers:
            register_size = REGISTER_SIZES[used_register]
            eligible_bases = [
                base
                for base in unused_bases
                if any(REGISTER_SIZES.get(spelling) == register_size for spelling in _REGISTER_FAMILY[base])
            ]
            if not eligible_bases:
                continue
            unused_base = eligible_bases[0]
            unused_bases.remove(unused_base)
            substitute = next(
                spelling for spelling in _REGISTER_FAMILY[unused_base] if REGISTER_SIZES.get(spelling) == register_size
            )
            candidates.append((used_register, substitute))
        return candidates

    if arch == "arm64":
        caller_saved_bases = {_CANONICAL_REGISTER[register] for register in caller_saved}
        unused_bases = sorted(base for base in caller_saved_bases if base not in used_bases | target_bases)
        used_registers = sorted(
            register
            for register in used_spellings
            if _CANONICAL_REGISTER.get(register) in caller_saved_bases
            and _CANONICAL_REGISTER.get(register) not in abi_bases
            and _register_size(register) in (ARCH_BITS_32, ARCH_BITS_64)
            and not any(
                spelling in used_spellings
                for spelling in _REGISTER_FAMILY.get(_CANONICAL_REGISTER[register], set())
                if spelling != register
            )
        )
        candidates = []
        for used_register in used_registers:
            register_size = _register_size(used_register)
            eligible_bases = [
                base
                for base in unused_bases
                if any(_register_size(spelling) == register_size for spelling in _REGISTER_FAMILY[base])
            ]
            if not eligible_bases:
                continue
            unused_base = eligible_bases[0]
            unused_bases.remove(unused_base)
            substitute = next(
                spelling
                for spelling in sorted(_REGISTER_FAMILY[unused_base])
                if _register_size(spelling) == register_size
            )
            candidates.append((used_register, substitute))
        return candidates

    unused = sorted(
        register
        for register in caller_saved
        if _CANONICAL_REGISTER.get(register) not in used_bases and _CANONICAL_REGISTER.get(register) not in target_bases
    )
    random.shuffle(unused)

    candidates = []
    used_registers = sorted(
        {
            register
            for register in caller_saved
            if register in used_spellings
            and not any(
                spelling in used_spellings
                for spelling in _REGISTER_FAMILY.get(_CANONICAL_REGISTER.get(register, register), set())
                if spelling != register
            )
            and _CANONICAL_REGISTER.get(register) not in abi_bases
        }
    )
    for i, used_reg in enumerate(used_registers):
        if i < len(unused):
            candidates.append((used_reg, unused[i]))
    return candidates


def count_register_uses(instructions: list[dict[str, Any]], register: str) -> int:
    """Count how many times a register is used."""
    count = 0
    for insn in instructions:
        disasm = insn.get("disasm", "").lower()
        if register in disasm:
            count += 1
    return count


def is_safe_size_extension_substitution(disasm: str, orig_reg: str, subst_reg: str) -> bool:
    """Check if register substitution is safe for movzx/movsx instructions."""
    parts = disasm.split(",")
    if len(parts) < _MIN_INSTRUCTION_PART_COUNT:
        return False

    dest = parts[0].split()[-1].strip()
    source = parts[1].strip()

    orig_size = REGISTER_SIZES.get(orig_reg, 0)
    subst_size = REGISTER_SIZES.get(subst_reg, 0)
    if orig_size == 0 or subst_size == 0:
        return False
    if orig_size != subst_size:
        logger.debug(
            f"Skipping {disasm}: {orig_reg}({orig_size}b) -> {subst_reg}({subst_size}b) size mismatch for movzx/movsx"
        )
        return False

    source_family = _CANONICAL_REGISTER.get(source)
    orig_family = _CANONICAL_REGISTER.get(orig_reg)
    subst_family = _CANONICAL_REGISTER.get(subst_reg)
    same_family_conflict = subst_family is not None and (
        (orig_reg == dest and subst_family == orig_family) or (orig_reg == source and subst_family == source_family)
    )
    if same_family_conflict:
        logger.debug(f"Skipping substitution {disasm}: {subst_reg} conflicts with the operand register family")
        return False

    dest_mem_size = REGISTER_SIZES.get(dest, 0)
    source_mem_size = REGISTER_SIZES.get(source, 0)
    if dest_mem_size > 0 and source_mem_size > 0 and dest_mem_size <= source_mem_size:
        logger.debug(
            f"Skipping size extension: dest size ({dest_mem_size}) must exceed source size ({source_mem_size})"
        )
        return False

    return True


def is_safe_lea_substitution(disasm: str, orig_reg: str, subst_reg: str) -> bool:
    """Check if register substitution is safe for LEA."""
    parts = disasm.split(",", 1)
    if len(parts) < _MIN_INSTRUCTION_PART_COUNT:
        return False

    dest = parts[0].split()[-1].strip()
    calculation_part = parts[1].strip()

    if orig_reg == dest:
        return True

    if "[" in calculation_part and "]" in calculation_part:
        calc_inner = calculation_part.split("[")[1].split("]")[0]
        if re.search(r"\b" + re.escape(orig_reg) + r"\b", calc_inner):
            logger.debug(f"Skipping LEA substitution: {orig_reg} in address calculation of '{disasm}'")
            return False

    return True


def select_candidates(
    binary: Any,
    functions: list[dict[str, Any]],
    arch: str,
    probability: float,
    max_substitutions: int,
) -> list[tuple[dict[str, Any], list[dict[str, Any]], list[tuple[str, str]]]]:
    """Select functions with substitution candidates."""
    result = []
    get_arch_info = getattr(binary, "get_arch_info", None)
    binary_format = get_arch_info().get("format") if callable(get_arch_info) else None
    for func in functions:
        if func.get("size", 0) < MINIMUM_FUNCTION_SIZE:
            continue
        func_addr = func.get("offset", func.get("addr", 0))
        try:
            instructions = binary.get_function_disasm(func_addr)
        except (ValueError, OSError, BrokenPipeError, RuntimeError) as e:
            logger.debug(f"Failed to get disasm for {func.get('name')}: {e}")
            continue
        candidates = find_substitution_candidates(
            instructions,
            arch,
            caller_live_registers(binary, func_addr),
            binary_format,
        )
        if not candidates:
            logger.debug(
                "No safe register substitutions for %s (%d instructions)",
                func.get("name"),
                len(instructions),
            )
            continue
        if not random.chance(probability):
            continue
        num_substitutions = min(max_substitutions, len(candidates))
        selected = random.sample(candidates, num_substitutions)
        result.append((func, instructions, selected))
    return result


__all__ = [
    "REGISTER_CLASSES",
    "REGISTER_SIZES",
    "abi_live_registers",
    "caller_live_registers",
    "count_register_uses",
    "find_substitution_candidates",
    "get_register_class",
    "implicit_operand_pins",
    "is_safe_lea_substitution",
    "is_safe_size_extension_substitution",
    "return_value_pins",
    "select_candidates",
]
