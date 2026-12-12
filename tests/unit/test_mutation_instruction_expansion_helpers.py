from unicorn import UC_ARCH_X86, UC_MODE_32, UC_PROT_ALL, Uc, x86_const

from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.mutations.instruction_expansion_helpers import match_expansion_pattern
from tests.utils.assertions import expect


def test_instruction_expansion_helpers():
    pass_obj = InstructionExpansionPass()

    # inc/dec rules were removed (flag-unsafe: inc preserves CF, add modifies it)
    expansions = pass_obj._match_expansion_pattern({"disasm": "inc eax"}, "x86")
    expect(isinstance(expansions, list))
    expect(not (expansions))

    # IMUL sets CF/OF from signed overflow, unlike SHL or ADD.
    expansions = pass_obj._match_expansion_pattern({"disasm": "imul eax, 2"}, "x86")
    expect(isinstance(expansions, list))
    expect(not expansions)

    # Build instruction from pattern with a valid register
    pattern = ("shl", "reg", "1")
    built = pass_obj._build_instruction_from_pattern(pattern, ["shl", "eax", "1"])
    expect(built == "shl eax, 1")

    # Reject size specifier as register target
    invalid = pass_obj._build_instruction_from_pattern(("inc", "reg"), ["mov", "dword", "[rsp]", ",", "eax"])
    expect(not (invalid is not None))

    size_increase = pass_obj._get_expansion_size_increase([("mov", "reg", "reg"), ("xor", "reg", "reg")])
    expect(not (size_increase < 0))

    expect(not (pass_obj._is_safe_to_expand({"type": "jmp"}, 100) is not False))
    expect(not (pass_obj._is_safe_to_expand({"type": "ret"}, 100) is not False))
    expect(not (pass_obj._is_safe_to_expand({"type": "mov"}, 2000) is not False))
    expect(not (pass_obj._is_safe_to_expand({"type": "mov"}, 100) is not True))


def test_x86_shift_by_one_rewrite_fits_short_instruction_and_preserves_defined_flags() -> None:
    expect(match_expansion_pattern({"disasm": "shl ecx, 1"}, "x86") == [[("add", "reg", "reg")]])
    flag_mask = (1 << 0) | (1 << 2) | (1 << 6) | (1 << 7) | (1 << 11)
    for value in (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
        states = []
        for code in (bytes.fromhex("d1e0"), bytes.fromhex("01c0")):
            emulator = Uc(UC_ARCH_X86, UC_MODE_32)
            emulator.mem_map(0x100000, 0x1000, UC_PROT_ALL)
            emulator.mem_write(0x100000, code)
            emulator.reg_write(x86_const.UC_X86_REG_EAX, value)
            emulator.emu_start(0x100000, 0x100000 + len(code), count=1)
            states.append(
                (
                    emulator.reg_read(x86_const.UC_X86_REG_EAX),
                    emulator.reg_read(x86_const.UC_X86_REG_EFLAGS) & flag_mask,
                )
            )
        expect(states[0] == states[1], f"SHL and ADD observables diverged for eax=0x{value:08x}: {states!r}")
