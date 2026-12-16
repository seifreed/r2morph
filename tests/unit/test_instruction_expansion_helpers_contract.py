from r2morph.mutations.instruction_expansion import InstructionExpansionPass, _get_architecture_family
from r2morph.mutations.instruction_expansion_helpers import (
    arm_flags_live_after,
    build_instruction_from_pattern,
    get_expansion_size_increase,
    is_safe_to_expand,
    match_expansion_pattern,
)
from tests.utils.assertions import expect


def test_instruction_expansion_helpers_cover_core_paths() -> None:
    expansions = match_expansion_pattern({"disasm": "imul eax, 2"}, "x86")
    expect(not expansions)

    built = build_instruction_from_pattern(("shl", "reg", "1"), ["shl", "eax", "1"])
    expect(built == "shl eax, 1")

    invalid = build_instruction_from_pattern(("inc", "reg"), ["mov", "dword", "[rsp]", ",", "eax"])
    expect(not (invalid is not None))
    expect(build_instruction_from_pattern(("inc", "reg"), ["inc", ""]) is None)

    size_increase = get_expansion_size_increase([("mov", "reg", "reg"), ("xor", "reg", "reg")])
    expect(not (size_increase < 0))

    expect(not (is_safe_to_expand({"type": "jmp"}, 100) is not False))
    expect(not (is_safe_to_expand({"type": "mov"}, 2000) is not False))
    expect(not (is_safe_to_expand({"type": "mov"}, 100) is not True))


def test_arm_zero_expansion_does_not_match_nonzero_immediate() -> None:
    expect(not match_expansion_pattern({"disasm": "mov r2, 0x14"}, "arm"))


def test_arm_zero_expansion_matches_zero_immediate() -> None:
    expect(match_expansion_pattern({"disasm": "mov r2, 0"}, "arm"))


def test_arm_register_move_expansion_uses_only_distinct_low_gprs() -> None:
    expect(match_expansion_pattern({"disasm": "mov r2, r3"}, "arm") == [[("orr", "reg", "source", "source")]])
    for disasm in ("mov r2, r2", "mov sp, r2", "mov r2, sp", "mov lr, r3", "mov r3, pc"):
        expect(not match_expansion_pattern({"disasm": disasm}, "arm"), f"unsafe A32 move matched: {disasm}")
    expect(build_instruction_from_pattern(("orr", "reg", "source", "source"), ["mov", "r2,", "r3"]) == "orr r2, r3, r3")


def test_arm64_three_operand_expansion_rejects_different_immediate() -> None:
    expect(not match_expansion_pattern({"disasm": "sub sp, sp, 0x20"}, "arm64"))


def test_arm64_three_operand_expansion_matches_shift_by_one() -> None:
    expect(match_expansion_pattern({"disasm": "lsl w1, w1, 1"}, "arm64"))


def test_arm64_add_sub_one_negative_immediate_aliases_are_not_expanded() -> None:
    for disasm in ("add x2, x2, 1", "sub x2, x2, 1"):
        expect(not match_expansion_pattern({"disasm": disasm}, "arm64"), f"unsafe AArch64 alias matched: {disasm}")


def test_instruction_expansion_normalizes_radare2_aarch64_arch_info() -> None:
    expect(_get_architecture_family({"arch": "arm", "bits": 64, "format": "ELF64"}) == "arm64")
    expect(_get_architecture_family({"arch": "aarch64", "bits": 64}) == "arm64")
    expect(_get_architecture_family({"arch": "arm", "bits": 32}) == "arm")
    expect(_get_architecture_family({"arch": "arm", "bits": 16, "format": "PE32"}) == "arm_thumb")


def test_three_operand_expansions_reject_distinct_source_registers() -> None:
    cases = (
        ("arm", "lsl r1, r2, #1"),
        ("arm", "add r1, r2, #1"),
        ("arm", "sub r1, r2, #1"),
        ("arm_thumb", "lsl.w r1, r2, #1"),
        ("arm64", "lsl w1, w2, #1"),
        ("arm64", "add w1, w2, #1"),
        ("arm64", "sub w1, w2, #1"),
    )
    for arch, disasm in cases:
        expect(not match_expansion_pattern({"disasm": disasm}, arch), f"unsafe expansion matched {arch} {disasm}")


def test_arm_add_sub_expansion_requires_dead_nzcv_flags() -> None:
    expect(not arm_flags_live_after([{"disasm": "add r4, r4, #1"}, {"disasm": "bx lr", "type": "ret"}], 0))
    expect(arm_flags_live_after([{"disasm": "add r4, r4, #1"}, {"disasm": "beq 0x1000", "type": "cjmp"}], 0))
    expect(not arm_flags_live_after([{"disasm": "add r4, r4, #1"}, {"disasm": "cmp r0, #0"}, {"disasm": "bx lr"}], 0))
    expect(arm_flags_live_after([{"disasm": "add r4, r4, #1"}], 0))


def test_arm_add_sub_expansion_is_skipped_when_nzcv_is_live() -> None:
    mutation_pass = InstructionExpansionPass({"probability": 1.0, "seed": 7})
    instruction = {"disasm": "add r4, r4, #1", "size": 4, "type": "add"}
    expect(mutation_pass._choose_expansion(instruction, "arm", 32, flags_live_after=True) is None)
    expect(
        mutation_pass._choose_expansion(instruction, "arm", 32, flags_live_after=False)
        == [("adds", "reg", "reg", "#1")]
    )


def test_x86_three_operand_imul_is_excluded_for_flag_safety() -> None:
    expect(not match_expansion_pattern({"disasm": "imul eax, eax, 2"}, "x86"))


def test_x86_three_operand_imul_does_not_expand_different_source_register() -> None:
    expect(not match_expansion_pattern({"disasm": "imul eax, ebx, 2"}, "x86"))


def test_x86_add_self_to_shift_requires_dead_flags() -> None:
    instruction = {"disasm": "add eax, eax", "size": 2, "type": "add"}
    expect(match_expansion_pattern(instruction, "x86") == [[("shl", "reg", "1")]])
    mutation_pass = InstructionExpansionPass({"probability": 1.0, "seed": 7})
    expect(mutation_pass._choose_expansion(instruction, "x86", 32, flags_live_after=True) is None)
    expect(mutation_pass._choose_expansion(instruction, "x86", 32, flags_live_after=False) == [("shl", "reg", "1")])


def test_x86_mov_zero_to_xor_requires_dead_flags() -> None:
    instruction = {"disasm": "mov eax, 0", "size": 5, "type": "mov"}
    expect(match_expansion_pattern(instruction, "x86") == [[("xor", "reg", "reg")]])
    mutation_pass = InstructionExpansionPass({"probability": 1.0, "seed": 7})
    expect(mutation_pass._choose_expansion(instruction, "x86", 32, flags_live_after=True) is None)
    expect(mutation_pass._choose_expansion(instruction, "x86", 32, flags_live_after=False) == [("xor", "reg", "reg")])
