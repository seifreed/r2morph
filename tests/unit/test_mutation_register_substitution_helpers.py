from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.mutations.register_substitution_helpers import implicit_operand_pins
from tests.utils.assertions import expect

_SUBSTITUTE_REGISTER_NUMBER = 10
_REGISTER_NUMBER_MASK = 0x1F


def test_register_substitution_helpers():
    pass_obj = RegisterSubstitutionPass()

    expect(pass_obj._get_register_class("x86"))
    expect(pass_obj._get_register_class("arm"))
    expect(pass_obj._get_register_class("mips") == {})

    instructions = [
        {"disasm": "mov eax, ebx"},
        {"disasm": "add ecx, 1"},
        {"disasm": "xor edx, edx"},
    ]
    candidates = pass_obj._find_substitution_candidates(instructions, "x86")
    expect(isinstance(candidates, list))

    uses = pass_obj._count_register_uses(instructions, "eax")
    expect(uses == 1)

    # movzx safety: substituting source reg into same family as dest is unsafe
    # (e.g. movzx eax, al -> movzx eax, cl: cl in "c" family, but the
    #  original source "al" shares family "a" with dest "eax")
    # Replacing dest with a same-family register is the actual unsafe case
    expect(not (pass_obj._is_safe_size_extension_substitution("movzx ebx, bl", "ebx", "ebx") is not False))

    # dest in different family from source is safe
    expect(not (pass_obj._is_safe_size_extension_substitution("movzx eax, al", "eax", "edx") is not True))

    # dest family differs from source family and sizes are compatible
    expect(not (pass_obj._is_safe_size_extension_substitution("movzx edx, al", "edx", "ecx") is not True))

    # Characterize the family/size contract guarded by _X86_REGISTER_FAMILIES
    # (actual behavior, captured against the implementation):
    # substituting the destination with a same-family register is unsafe.
    expect(not (pass_obj._is_safe_size_extension_substitution("movzx eax, al", "eax", "rax") is not False))
    # a size mismatch between original and substitute is unsafe.
    expect(not (pass_obj._is_safe_size_extension_substitution("movzx eax, al", "eax", "bx") is not False))
    # when destination size is not greater than source size, unsafe.
    expect(not (pass_obj._is_safe_size_extension_substitution("mov eax, ebx", "eax", "ecx") is not False))
    # cross-family substitutions of compatible sizes are safe.
    expect(not (pass_obj._is_safe_size_extension_substitution("movzx eax, bl", "bl", "cl") is not True))

    # LEA substitution safety
    expect(not (pass_obj._is_safe_lea_substitution("lea rax, [rbx + rcx*4]", "rax", "r10") is not True))
    expect(not (pass_obj._is_safe_lea_substitution("lea rax, [rbx + rcx*4]", "rbx", "r10") is not False))
    # Absolute-looking memory operands may be RIP-relative in x86-64 encoding.
    expect(pass_obj._substituted_disasm({"disasm": "mov rax, qword [0x402010]"}, "rax", "r10") is None)
    expect(pass_obj._substituted_disasm({"disasm": "str w8, [var_8h]"}, "w8", "w1") == "str w1, [var_8h]")
    # A global rename must not change both a memory address and its data operand.
    for disasm in ("mov rax, qword [rax + 8]", "add qword [rax], rax"):
        expect(pass_obj._substituted_disasm({"disasm": disasm}, "rax", "r10") is None)


def test_register_substitution_pins_read_modify_write_live_in():
    pass_obj = RegisterSubstitutionPass()
    read_first_operand = (
        ("shl rdx, 2", "rdx"),
        ("add rdx, 1", "rdx"),
        ("lock add rdx, 1", "rdx"),
        ("cmovne rdx, rsi", "rdx"),
        ("imul rdx, rsi", "rdx"),
        ("bt rdx, 0", "rdx"),
        ("mul rsi", "rsi"),
        ("div rsi", "rsi"),
        ("idiv rsi", "rsi"),
        ("imul rsi", "rsi"),
    )
    for read_write, original_register in read_first_operand:
        instructions = [
            {"disasm": "endbr64"},
            {"disasm": read_write},
            {"disasm": f"cmp {original_register}, 0x10"},
            {"disasm": "ret"},
        ]
        candidates = pass_obj._find_substitution_candidates(instructions, "x64")

        expect(all(original != original_register for original, _ in candidates))


def test_register_substitution_pins_implicit_loop_counter():
    pass_obj = RegisterSubstitutionPass()
    for mnemonic in ("loop", "loope", "loopne", "loopnz", "loopz", "jcxz", "jecxz", "jrcxz"):
        instructions = [
            {"disasm": "endbr64"},
            {"disasm": "mov rcx, rdi"},
            {"disasm": f"{mnemonic} 0x10"},
            {"disasm": "ret"},
        ]
        expect("rcx" in implicit_operand_pins(instructions))
        candidates = pass_obj._find_substitution_candidates(instructions, "x64")
        expect(all(original != "rcx" for original, _ in candidates))


def test_aarch64_conditional_select_rewrite_preserves_condition_and_other_fields():
    original = bytes.fromhex("2020801a")  # csel w0, w1, w0, hs
    rewritten = RegisterSubstitutionPass._rewrite_aarch64_conditional_select(
        "csel w0, w1, w0, hs", "w1", "w10", original
    )

    expect(rewritten == bytes.fromhex("4021801a"))
    rewritten_word = int.from_bytes(rewritten, "little")
    original_word = int.from_bytes(original, "little")
    expect((rewritten_word & ~(0x1F << 5)) == (original_word & ~(0x1F << 5)))


def test_aarch64_conditional_select_rewrite_updates_repeated_register_operands():
    original = bytes.fromhex("2110811a")  # csel w1, w1, w1, ne
    rewritten = RegisterSubstitutionPass._rewrite_aarch64_conditional_select(
        "csel w1, w1, w1, ne", "w1", "w10", original
    )

    expect(rewritten is not None)
    word = int.from_bytes(rewritten, "little")
    expect(
        (word & _REGISTER_NUMBER_MASK) == _SUBSTITUTE_REGISTER_NUMBER
        and ((word >> 5) & _REGISTER_NUMBER_MASK) == _SUBSTITUTE_REGISTER_NUMBER
        and ((word >> 16) & _REGISTER_NUMBER_MASK) == _SUBSTITUTE_REGISTER_NUMBER
    )
    register_fields = _REGISTER_NUMBER_MASK | (_REGISTER_NUMBER_MASK << 5) | (_REGISTER_NUMBER_MASK << 16)
    original_word = int.from_bytes(original, "little")
    expect((word & ~register_fields) == (original_word & ~register_fields))
