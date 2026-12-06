"""Exact A32 and Mach-O gates for the ARM32 pattern-substitution preview."""

from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from tests.utils.assertions import expect


def test_a32_zero_move_recognizer_rejects_conditional_flag_writing_and_non_gprs() -> None:
    recognize = PatternSubstitutionPass._a32_zero_move_replacement

    expect(recognize({"disasm": "mov r4, 0", "size": 4}) == "r4")
    expect(recognize({"disasm": "mov r12, #0x0", "size": 4}) == "r12")
    expect(recognize({"disasm": "movs r4, 0", "size": 4}) is None)
    expect(recognize({"disasm": "moveq r4, 0", "size": 4}) is None)
    expect(recognize({"disasm": "mov r13, 0", "size": 4}) is None)
    expect(recognize({"disasm": "mov r4, 1", "size": 4}) is None)
    expect(recognize({"disasm": "mov r4, 0", "size": 2}) is None)


def test_a32_preview_is_limited_to_little_endian_32_bit_mach_o() -> None:
    supports_format = PatternSubstitutionPass._supports_macho_arm32_a32

    expect(supports_format("MACH0", 32, "little"))
    expect(not supports_format("MACH0", 16, "little"))
    expect(not supports_format("MACH0", 64, "little"))
    expect(not supports_format("MACH0", 32, "big"))
    expect(not supports_format("PE32", 32, "little"))
