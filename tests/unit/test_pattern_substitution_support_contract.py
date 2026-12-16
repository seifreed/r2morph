"""Exact format/architecture support contract for pattern substitution."""

from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from tests.utils.assertions import expect


def test_pattern_substitution_support_matches_evidenced_cells() -> None:
    support = PatternSubstitutionPass().get_support()

    expect(support.supports("ELF", "x86_64"))
    expect(support.supports("ELF", "x86"))
    expect(support.supports("PE", "x86_64"))
    expect(support.supports("PE", "x86"))
    expect(support.supports("Mach-O", "x86_64"))
    expect(support.supports("Mach-O", "x86"))
    expect(support.supports("ELF", "arm64"))
    expect(support.supports("PE", "arm64"))
    expect(support.supports("Mach-O", "arm64"))
    expect(not support.supports("PE", "AArch64"))
    expect(
        any("ADD RCX, 3 to LEA RCX, [RCX + 3] only when flags are dead" in note for note in support.notes),
        f"missing bounded ELF x86-64 ADD-to-LEA support note: {support.notes!r}",
    )


def test_shl_to_imul_profile_is_limited_to_size_preserving_immediates_and_rejects_live_flags() -> None:
    original = {"disasm": "shl rax, 2", "size": 4}
    replacement = PatternSubstitutionPass._shl_imul_replacement(original)

    expect(replacement is not None and replacement[0].opcode == "imul rax, rax, 4")
    expect(not PatternSubstitutionPass._preserves_flags(original, replacement or []))
    expect(PatternSubstitutionPass._shl_imul_replacement({"disasm": "shl eax, 1", "size": 2}) is None)
    expect(PatternSubstitutionPass._shl_imul_replacement({"disasm": "shl rax, 8", "size": 4}) is None)
    expect(PatternSubstitutionPass._shl_imul_replacement({"disasm": "shl [rax], 2", "size": 4}) is None)
