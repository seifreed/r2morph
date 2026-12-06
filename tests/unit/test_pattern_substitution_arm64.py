from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from tests.utils.assertions import expect


def test_arm64_zero_move_recognizer_requires_matching_zero_register_width() -> None:
    recognize = PatternSubstitutionPass._arm64_zero_move_replacement

    expect(recognize({"disasm": "mov x8, xzr", "size": 4}) == "x8")
    expect(recognize({"disasm": "mov w9, wzr", "size": 4}) == "w9")
    expect(recognize({"disasm": "mov x8, wzr", "size": 4}) is None)
    expect(recognize({"disasm": "mov xzr, xzr", "size": 4}) is None)
    expect(recognize({"disasm": "mov x31, xzr", "size": 4}) is None)
    expect(recognize({"disasm": "mov x8, xzr", "size": 8}) is None)
