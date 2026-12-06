"""Exact support and recognition gates for the PE ARMNT Thumb preview."""

from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from tests.utils.assertions import expect


def test_thumb_zero_move_recognizer_accepts_only_fixed_width_flag_neutral_forms() -> None:
    recognize = PatternSubstitutionPass._thumb2_zero_move_replacement

    expect(recognize({"disasm": "mov.w r4, 0", "size": 4}) == "r4")
    expect(recognize({"disasm": "mov.w r12, #0", "size": 4}) == "r12")
    expect(recognize({"disasm": "movs r4, 0", "size": 2}) is None)
    expect(recognize({"disasm": "mov r4, 0", "size": 2}) is None)
    expect(recognize({"disasm": "mov.w sp, 0", "size": 4}) is None)
    expect(recognize({"disasm": "mov.w lr, 0", "size": 4}) is None)
    expect(recognize({"disasm": "mov.w r4, 1", "size": 4}) is None)
    expect(recognize({"disasm": "moveq.w r4, 0", "size": 4}) is None)
    expect(recognize({"disasm": "mov.w r4, 0", "size": 2}) is None)


def test_thumb_preview_is_gated_to_pe32_armnt_thumb_and_declared_support() -> None:
    supports_format = PatternSubstitutionPass._supports_armnt_thumb_format
    expect(supports_format("PE32", 16, 0x1C4))
    expect(not supports_format("PE32", 32, 0x1C4))
    expect(not supports_format("PE32", 16, 0x1C0))
    expect(not supports_format("ELF", 16, 0x1C4))
    expect(not supports_format("MACH0", 16, 0x1C4))
    expect(PatternSubstitutionPass().get_support().supports("PE", "arm"))
