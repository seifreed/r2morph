from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.mutations.register_substitution_helpers import (
    _abi_return_targets,
    _linux_exit_syscall_inputs,
    abi_live_registers,
    caller_live_registers,
    find_substitution_candidates,
    get_register_class,
    implicit_operand_pins,
    is_safe_lea_substitution,
    is_safe_size_extension_substitution,
    return_value_pins,
    select_candidates,
)
from tests.utils.assertions import expect

_EXPECTED_ADDR_4096 = 0x1000
_EXPECTED_ADDR_8192 = 0x2000
_CALLER_ADDRESS = 0x2000
_CALLER_CALL_SITE = 0x2000
_CALLEE_ADDRESS = 0x3000


class _Binary:
    def get_function_disasm(self, addr: int):
        if addr == _EXPECTED_ADDR_4096:
            return [
                {"disasm": "mov eax, ebx"},
                {"disasm": "mov ecx, eax"},
            ]
        if addr == _EXPECTED_ADDR_8192:
            return [{"disasm": "mov rax, rbx"}]
        raise ValueError(addr)


class _WindowsPEBinary:
    def get_arch_info(self):
        return {"format": "PE"}

    def get_sections(self):
        return [{"name": ".text", "vaddr": 0x1000, "size": 64, "perm": "-r-x"}]

    def get_function_disasm(self, addr: int):
        expect(addr == _EXPECTED_ADDR_4096)
        return [
            {"disasm": "mov r10, 7"},
            {"disasm": "add r10, 2"},
            {"disasm": "ret"},
        ]


class _Arm64CallBinary:
    def __init__(self, instructions: list[dict[str, object]]) -> None:
        self.instructions = instructions

    def get_arch_info(self):
        return {"format": "ELF"}

    def get_function_disasm(self, addr: int):
        expect(addr == _EXPECTED_ADDR_4096)
        return self.instructions


class _CallerLivenessBinary:
    def get_arch_info(self):
        return {"format": "ELF"}

    def get_xrefs_to(self, address: int):
        expect(address == _CALLEE_ADDRESS)
        return [{"from": _CALLER_CALL_SITE, "fcn_addr": _CALLER_ADDRESS, "type": "CALL"}]

    def get_function_disasm(self, address: int):
        expect(address == _CALLER_ADDRESS)
        return [
            {"addr": _CALLER_CALL_SITE, "disasm": "call 0x3000"},
            {"addr": _CALLER_CALL_SITE + 5, "disasm": "add rax, r10"},
            {"addr": 0x2008, "disasm": "ret"},
        ]


def test_register_substitution_helpers_cover_the_core_paths() -> None:
    binary = _Binary()
    functions = [
        {"name": "main", "offset": 0x1000, "size": 64},
        {"name": "tiny", "offset": 0x2000, "size": 4},
    ]

    expect(get_register_class("x64")["caller_saved"])
    expect(not (is_safe_size_extension_substitution("movzx eax, bl", "bl", "cl") is not True))
    expect(not (is_safe_lea_substitution("lea rax, [rbx + rcx*4]", "rax", "r8") is not True))
    expect(select_candidates(binary, functions, "x86", 1.0, 2)[0][0]["name"] == "main")


def test_get_register_class_for_pe_x64_uses_windows_abi() -> None:
    register_classes = get_register_class("x64", "PE")

    expect(
        register_classes["caller_saved"] == ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"]
        and {"rsi", "rdi"}.issubset(register_classes["callee_saved"])
    )


def test_register_substitution_selector_forwards_pe_x64_abi() -> None:
    pass_obj = RegisterSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 100})
    functions = [{"name": "pe_x64", "addr": _EXPECTED_ADDR_4096, "size": 64}]

    selected = pass_obj._select_candidates(_WindowsPEBinary(), functions, "x64")
    targets = {target for _, _, substitutions in selected for _, target in substitutions}

    expect(not targets.intersection({"rsi", "rdi"}))


def test_find_substitution_candidates_with_syscall_excludes_abi_number_register() -> None:
    """A register holding the syscall number is live into the operandless `syscall`
    instruction; renaming it (eax->edx) breaks the call. It must not be a candidate."""
    with_syscall = [
        {"disasm": "xor ecx, ecx"},
        {"disasm": "mov eax, 0x3c"},
        {"disasm": "syscall"},
    ]
    sources = {orig for orig, _ in find_substitution_candidates(with_syscall, "x86")}
    expect("eax" not in sources)


def test_x64_syscall_does_not_pin_registers_used_only_by_int_80_abi() -> None:
    x64_syscall = [{"disasm": "mov ecx, 7"}, {"disasm": "syscall"}]
    int_80 = [{"disasm": "mov ecx, 7"}, {"disasm": "int 0x80"}]

    x64_sources = {original for original, _ in find_substitution_candidates(x64_syscall, "x64")}
    int_80_sources = {original for original, _ in find_substitution_candidates(int_80, "x64")}

    expect("ecx" in x64_sources)
    expect("ecx" not in int_80_sources)


def test_find_substitution_candidates_without_syscall_still_renames_eax() -> None:
    """The syscall guard must be targeted: with no system call, eax is a normal
    caller-saved register and stays substitutable."""
    no_syscall = [{"disasm": "mov eax, 0x3c"}, {"disasm": "add ecx, eax"}]
    sources = {orig for orig, _ in find_substitution_candidates(no_syscall, "x86")}
    expect(not ("eax" not in sources))


def test_find_substitution_candidates_with_return_pins_abi_result_register() -> None:
    instructions = [{"disasm": "mov eax, 42"}, {"disasm": "ret"}]
    sources = {orig for orig, _ in find_substitution_candidates(instructions, "x86")}
    expect("eax" not in sources)
    expect(return_value_pins(instructions) >= {"eax", "rax"})


def test_register_substitution_preserves_secondary_return_registers() -> None:
    x64_return = [{"disasm": "mov edx, 0x20d"}, {"disasm": "ret"}]
    x64_call_result = [
        {"disasm": "call sym.return_str"},
        {"disasm": "test edx, edx"},
        {"disasm": "ret"},
    ]
    arm64_return = [{"disasm": "mov x1, x0"}, {"disasm": "ret"}]
    arm64_temporary = [
        {"disasm": "adds w8, w0, 2"},
        {"disasm": "csel w0, w8, w0, cs"},
        {"disasm": "ret"},
    ]
    arm32_return = [{"disasm": "mov r1, 0x20d"}, {"disasm": "bx lr"}]

    expect("edx" not in {original for original, _ in find_substitution_candidates(x64_return, "x64")})
    expect("edx" not in {substitute for _, substitute in find_substitution_candidates(x64_return, "x64")})
    expect("edx" in abi_live_registers(x64_call_result))
    expect("x1" not in {original for original, _ in find_substitution_candidates(arm64_return, "arm64")})
    expect("x1" not in {substitute for _, substitute in find_substitution_candidates(arm64_return, "arm64")})
    expect("x1" not in return_value_pins(arm64_temporary))
    arm64_candidates = find_substitution_candidates(arm64_temporary, "arm64")
    expect("w8" in {original for original, _ in arm64_candidates})
    expect("r1" not in {original for original, _ in find_substitution_candidates(arm32_return, "arm")})
    expect("r1" not in {substitute for _, substitute in find_substitution_candidates(arm32_return, "arm")})


def test_find_substitution_candidates_never_targets_abi_return_registers() -> None:
    arm64_return = [
        {"disasm": "mov w9, 42"},
        {"disasm": "mov w0, w9"},
        {"disasm": "ret"},
    ]
    x64_return = [
        {"disasm": "mov r9d, 42"},
        {"disasm": "mov eax, r9d"},
        {"disasm": "ret"},
    ]

    arm64_targets = {substitute for _, substitute in find_substitution_candidates(arm64_return, "arm64")}
    x64_targets = {substitute for _, substitute in find_substitution_candidates(x64_return, "x64")}

    expect(arm64_targets and not arm64_targets.intersection({"w0", "w1"}))
    expect(x64_targets and not x64_targets.intersection({"eax", "edx", "rax", "rdx"}))


def test_find_substitution_candidates_with_tail_exit_pins_abi_result_register() -> None:
    instructions = [
        {"addr": 0x1000, "disasm": "mov rax, rdi"},
        {"addr": 0x1003, "disasm": "jmp 0x2000"},
    ]
    sources = {orig for orig, _ in find_substitution_candidates(instructions, "x64")}

    expect("rax" not in sources)
    expect("rax" in return_value_pins(instructions))


def test_find_substitution_candidates_with_arm32_return_pins_r0() -> None:
    instructions = [{"disasm": "mov r2, 42"}, {"disasm": "mov r0, r2"}, {"disasm": "bx lr"}]
    candidates = find_substitution_candidates(instructions, "arm")
    pair_return = return_value_pins([{"disasm": "mov r1, 42"}, {"disasm": "bx lr"}])

    expect("r0" not in {original for original, _ in candidates})
    expect("r2" in {original for original, _ in candidates})
    expect("r0" in return_value_pins(instructions))
    expect("r1" not in _abi_return_targets(return_value_pins(instructions), "arm"))
    expect("r1" in _abi_return_targets(pair_return, "arm"))


def test_abi_return_targets_are_scoped_to_the_active_architecture() -> None:
    expect(_abi_return_targets({"rax", "x0", "r0"}, "x64") == {"rax", "rdx"})
    expect(_abi_return_targets({"rax", "x0", "r0"}, "x86") == {"rax"})
    expect(_abi_return_targets({"rax", "x0", "r0"}, "arm64") == {"x0", "x1"})
    expect(_abi_return_targets({"rax", "x0", "r0"}, "arm") == {"r0"})
    expect(_abi_return_targets({"eax", "edx"}, "x86") == {"rax", "rdx"})


def test_x86_register_substitution_keeps_edx_available_for_single_return() -> None:
    instructions = [{"disasm": "mov ecx, ecx"}, {"disasm": "ret"}]

    expect(find_substitution_candidates(instructions, "x86") == [("ecx", "edx")])


def test_arm32_single_register_return_leaves_r1_available_as_a_substitute() -> None:
    instructions = [
        {"disasm": "mov r2, 40"},
        {"disasm": "mov r3, r2"},
        {"disasm": "mov r4, r4"},
        {"disasm": "mov r0, r2"},
        {"disasm": "bx lr"},
    ]
    candidates = find_substitution_candidates(instructions, "arm")

    expect(candidates and any(substitute == "r1" for _, substitute in candidates))


def test_abi_live_registers_empty_when_no_transfer_present() -> None:
    expect(abi_live_registers([{"disasm": "mov eax, ebx"}, {"disasm": "int3"}]) == set())


def test_abi_live_registers_narrows_known_linux_exit_syscall_inputs() -> None:
    instructions = [
        {"disasm": "mov ecx, 20"},
        {"disasm": "add ecx, 22"},
        {"disasm": "mov ebx, ecx"},
        {"disasm": "mov eax, 1"},
        {"disasm": "int 0x80"},
    ]

    expect(abi_live_registers(instructions, "ELF32") == {"eax", "ebx"})


def test_abi_live_registers_narrows_linux_arm64_exit_svc_inputs() -> None:
    instructions = [
        {"disasm": "mov x0, 42"},
        {"disasm": "mov x8, 93"},
        {"disasm": "svc #0"},
    ]

    expect(abi_live_registers(instructions, "ELF64") == {"x8", "x0"})


def test_abi_live_registers_narrows_linux_arm32_exit_svc_inputs() -> None:
    instructions = [
        {"disasm": "mov r0, 42"},
        {"disasm": "mov r7, 1"},
        {"disasm": "svc #0"},
    ]

    expect(abi_live_registers(instructions, "ELF32") == {"r7", "r0"})


def test_abi_live_registers_keeps_conservative_arm32_svc_inputs_for_unknown_syscalls() -> None:
    instructions = [
        {"disasm": "mov r3, 42"},
        {"disasm": "svc #0"},
    ]

    expect(abi_live_registers(instructions, "ELF32") == {"r3"})


def test_linux_exit_syscall_inputs_does_not_apply_arm64_svc_rules_to_elf32() -> None:
    instructions = [
        {"disasm": "mov x8, 93"},
        {"disasm": "svc #0"},
    ]

    expect(_linux_exit_syscall_inputs(instructions, 1, "ELF32") is None)


def test_find_substitution_candidates_with_arm64_call_excludes_argument_register() -> None:
    """x0 holds the first argument read implicitly by `bl`; renaming it (x0->x4)
    corrupts the call. It must not be a candidate when a call is present."""
    with_call = [
        {"disasm": "add x0, x0, str.hello"},
        {"disasm": "bl sym.imp.puts"},
        {"disasm": "mov w0, 0"},
        {"disasm": "ret"},
    ]
    sources = {orig for orig, _ in find_substitution_candidates(with_call, "arm64")}
    expect("x0" not in sources)


def test_find_substitution_candidates_pins_arm64_register_live_across_call() -> None:
    instructions = [
        {"disasm": "add w8, w0, 2"},
        {"disasm": "bl sym.transform"},
        {"disasm": "mov w0, w8"},
        {"disasm": "ret"},
    ]

    candidates = find_substitution_candidates(instructions, "arm64")

    expect("w8" not in {original for original, _ in candidates})


def test_arm64_register_substitution_allows_temporaries_dead_at_calls() -> None:
    binary = _Arm64CallBinary(
        [
            {"disasm": "mov x9, x0"},
            {"disasm": "bl sym.transform"},
            {"disasm": "mov x9, x1"},
            {"disasm": "mov x0, x9"},
            {"disasm": "ret"},
        ]
    )
    functions = [{"name": "call_sequence", "offset": _EXPECTED_ADDR_4096, "size": 64}]

    selected = select_candidates(binary, functions, "arm64", 1.0, 1)

    expect(len(selected) == 1 and selected[0][2][0][0] == "x9")


def test_arm64_register_substitution_skips_values_live_across_calls() -> None:
    binary = _Arm64CallBinary(
        [
            {"disasm": "mov x9, x0"},
            {"disasm": "bl sym.transform"},
            {"disasm": "mov x0, x9"},
            {"disasm": "ret"},
        ]
    )
    functions = [{"name": "call_sequence", "offset": _EXPECTED_ADDR_4096, "size": 64}]

    selected = select_candidates(binary, functions, "arm64", 1.0, 1)

    expect(not selected)


def test_find_substitution_candidates_with_x64_call_excludes_argument_register() -> None:
    """rdi carries the first integer argument into a `call`; it must not be renamed."""
    with_call = [
        {"disasm": "mov rdi, rbx"},
        {"disasm": "call sym.imp.puts"},
        {"disasm": "ret"},
    ]
    sources = {orig for orig, _ in find_substitution_candidates(with_call, "x64")}
    expect("rdi" not in sources)


def test_find_substitution_candidates_with_x64_tail_call_excludes_argument_register() -> None:
    """A direct tail jump still consumes the x86-64 argument registers."""
    with_tail_call = [
        {"disasm": "lea rdi, [rip + str.stack_string_native]"},
        {"disasm": "jmp sym.consume_stack_string"},
    ]
    sources = {orig for orig, _ in find_substitution_candidates(with_tail_call, "x64")}
    expect("rdi" not in sources)


def test_caller_live_registers_pins_value_used_after_callee_call() -> None:
    live = caller_live_registers(_CallerLivenessBinary(), _CALLEE_ADDRESS)

    expect("r10" in live)


def test_caller_live_registers_ignores_non_call_xrefs() -> None:
    class Binary:
        def get_xrefs_to(self, address: int):
            expect(address == _CALLEE_ADDRESS)
            return [
                {"from": _CALLER_CALL_SITE, "fcn_addr": _CALLER_ADDRESS, "type": "NULL"},
                {"from": _CALLER_CALL_SITE + 5, "fcn_addr": _CALLER_ADDRESS, "type": "CALL"},
            ]

        def get_function_disasm(self, address: int):
            expect(address == _CALLER_ADDRESS)
            return [
                {"addr": _CALLER_CALL_SITE, "disasm": "call another_function"},
                {"addr": _CALLER_CALL_SITE + 5, "disasm": "call target"},
                {"addr": _CALLER_CALL_SITE + 10, "disasm": "syscall"},
            ]

    expect("rcx" not in caller_live_registers(Binary(), _CALLEE_ADDRESS))


def test_caller_live_registers_drops_register_redefined_before_syscall() -> None:
    class Binary:
        def get_xrefs_to(self, address: int):
            expect(address == _CALLEE_ADDRESS)
            return [{"from": _CALLER_CALL_SITE, "fcn_addr": _CALLER_ADDRESS, "type": "CALL"}]

        def get_function_disasm(self, address: int):
            expect(address == _CALLER_ADDRESS)
            return [
                {"addr": _CALLER_CALL_SITE, "disasm": "call 0x3000"},
                {"addr": _CALLER_CALL_SITE + 5, "disasm": "mov edx, 60"},
                {"addr": _CALLER_CALL_SITE + 10, "disasm": "syscall"},
            ]

    expect("rdx" not in caller_live_registers(Binary(), _CALLEE_ADDRESS))


def test_caller_live_registers_pins_syscall_arguments_after_callee_call() -> None:
    class Binary:
        def get_xrefs_to(self, address: int):
            expect(address == _CALLEE_ADDRESS)
            return [{"from": _CALLER_CALL_SITE, "fcn_addr": _CALLER_ADDRESS, "type": "CALL"}]

        def get_function_disasm(self, address: int):
            expect(address == _CALLER_ADDRESS)
            return [
                {"addr": _CALLER_CALL_SITE, "disasm": "call 0x3000"},
                {"addr": _CALLER_CALL_SITE + 5, "disasm": "syscall"},
            ]

    live = caller_live_registers(Binary(), _CALLEE_ADDRESS)

    expect({"rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"}.issubset(live))


def test_caller_live_registers_uses_only_exit_syscall_argument() -> None:
    class Binary:
        def __init__(self, transfer: str, number: str) -> None:
            self.binary_format = "ELF64" if transfer == "syscall" else "ELF32"
            self.instructions = [
                {"addr": _CALLER_CALL_SITE, "disasm": "call 0x3000"},
                {"addr": _CALLER_CALL_SITE + 5, "disasm": f"mov eax, {number}"},
                {"addr": _CALLER_CALL_SITE + 10, "disasm": transfer},
            ]

        def get_arch_info(self):
            return {"format": self.binary_format}

        def get_xrefs_to(self, address: int):
            expect(address == _CALLEE_ADDRESS)
            return [{"from": _CALLER_CALL_SITE, "fcn_addr": _CALLER_ADDRESS, "type": "CALL"}]

        def get_function_disasm(self, address: int):
            expect(address == _CALLER_ADDRESS)
            return self.instructions

    x64_exit = caller_live_registers(Binary("syscall", "60"), _CALLEE_ADDRESS)
    x86_exit = caller_live_registers(Binary("int 0x80", "1"), _CALLEE_ADDRESS)

    expect(x64_exit == {"rdi"})
    expect(x86_exit == {"rbx"})


def test_caller_live_registers_uses_only_linux_arm64_exit_status() -> None:
    class Binary:
        def get_arch_info(self):
            return {"format": "ELF64"}

        def get_xrefs_to(self, address: int):
            expect(address == _CALLEE_ADDRESS)
            return [{"from": _CALLER_CALL_SITE, "fcn_addr": _CALLER_ADDRESS, "type": "CALL"}]

        def get_function_disasm(self, address: int):
            expect(address == _CALLER_ADDRESS)
            return [
                {"addr": _CALLER_CALL_SITE, "disasm": "bl 0x3000"},
                {"addr": _CALLER_CALL_SITE + 4, "disasm": "mov x8, 93"},
                {"addr": _CALLER_CALL_SITE + 8, "disasm": "svc #0"},
            ]

    expect(caller_live_registers(Binary(), _CALLEE_ADDRESS) == {"x0"})


def test_caller_live_registers_uses_only_linux_arm32_exit_status() -> None:
    class Binary:
        def get_arch_info(self):
            return {"format": "ELF32"}

        def get_xrefs_to(self, address: int):
            expect(address == _CALLEE_ADDRESS)
            return [{"from": _CALLER_CALL_SITE, "fcn_addr": _CALLER_ADDRESS, "type": "CALL"}]

        def get_function_disasm(self, address: int):
            expect(address == _CALLER_ADDRESS)
            return [
                {"addr": _CALLER_CALL_SITE, "disasm": "bl 0x3000"},
                {"addr": _CALLER_CALL_SITE + 4, "disasm": "mov r7, 1"},
                {"addr": _CALLER_CALL_SITE + 8, "disasm": "svc #0"},
            ]

    expect(caller_live_registers(Binary(), _CALLEE_ADDRESS) == {"r0"})


def test_caller_live_registers_drops_arm64_register_redefined_after_call() -> None:
    class Binary:
        def get_xrefs_to(self, address: int):
            expect(address == _CALLEE_ADDRESS)
            return [{"from": _CALLER_CALL_SITE, "fcn_addr": _CALLER_ADDRESS, "type": "CALL"}]

        def get_function_disasm(self, address: int):
            expect(address == _CALLER_ADDRESS)
            return [
                {"addr": _CALLER_CALL_SITE, "disasm": "bl 0x3000"},
                {"addr": _CALLER_CALL_SITE + 4, "disasm": "subs w8, w0, 0x2a"},
                {"addr": _CALLER_CALL_SITE + 8, "disasm": "cset w0, ne"},
            ]

    expect("x8" not in caller_live_registers(Binary(), _CALLEE_ADDRESS))


def test_find_substitution_candidates_accepts_caller_live_register_pins() -> None:
    instructions = [{"disasm": "mov rdi, 7"}, {"disasm": "add rdi, 2"}, {"disasm": "ret"}]
    candidates = find_substitution_candidates(instructions, "x64", {"r10"})

    expect("r10" not in {substitute for _, substitute in candidates})


def test_find_substitution_candidates_without_call_still_renames_arg_register() -> None:
    """The call guard must be targeted: with no call, x0 is a normal register."""
    no_call = [
        {"disasm": "mov x0, 1"},
        {"disasm": "add x0, x0, x1"},
        {"disasm": "mov x2, x0"},
    ]
    sources = {orig for orig, _ in find_substitution_candidates(no_call, "arm64")}
    expect(not ("x0" not in sources))


def test_find_substitution_candidates_arm64_preserves_register_width() -> None:
    instructions = [
        {"disasm": "add w8, w0, 2"},
        {"disasm": "mov w0, w8"},
        {"disasm": "ret"},
    ]

    candidates = find_substitution_candidates(instructions, "arm64")

    expect(len(candidates) == 1 and candidates[0][0] == "w8" and candidates[0][1] != "w0")


def test_find_substitution_candidates_with_arm64_return_excludes_link_register() -> None:
    instructions = [
        {"disasm": "stp x29, x30, [sp, -0x10]!"},
        {"disasm": "ldp x29, x30, [sp], 0x10"},
        {"disasm": "ret"},
    ]
    sources = {original for original, _ in find_substitution_candidates(instructions, "arm64")}

    expect("x30" not in sources)


def test_find_substitution_candidates_excludes_register_mixed_with_memory_use() -> None:
    """A direct producer and indirect consumer must not be substituted partially."""
    instructions = [
        {"disasm": "mov rax, rdi"},
        {"disasm": "add rax, 8"},
        {"disasm": "mov rcx, qword [rax]"},
        {"disasm": "ret"},
    ]
    sources = {orig for orig, _ in find_substitution_candidates(instructions, "x64")}
    expect("rax" not in sources)


def test_find_substitution_candidates_excludes_register_alias_family() -> None:
    """A register used at two widths must not be renamed at only one width."""
    instructions = [
        {"disasm": "mov eax, 7"},
        {"disasm": "add rax, rbx"},
        {"disasm": "ret"},
    ]
    candidates = find_substitution_candidates(instructions, "x64")
    expect("rax" not in {original for original, _ in candidates})


def test_find_substitution_candidates_excludes_alias_used_by_substitute() -> None:
    """A target register is unavailable when another width already uses it."""
    instructions = [
        {"disasm": "mov rax, rbx"},
        {"disasm": "mov r10d, 7"},
        {"disasm": "ret"},
    ]
    candidates = find_substitution_candidates(instructions, "x64")
    expect("r10" not in {substitute for _, substitute in candidates})


def test_find_substitution_candidates_x64_preserves_32_bit_width() -> None:
    instructions = [{"disasm": "mov ecx, 5"}, {"disasm": "add ecx, 2"}, {"disasm": "ret"}]
    candidates = find_substitution_candidates(instructions, "x64")
    expect(
        len(candidates) == 1
        and candidates[0][0] == "ecx"
        and candidates[0][1] not in {"eax", "ecx", "edx"}
        and candidates[0][1] in {"esi", "edi", "r8d", "r9d", "r10d", "r11d"}
    )


def test_find_substitution_candidates_excludes_function_live_in_arguments() -> None:
    instructions = [
        {"disasm": "mov rax, rdi"},
        {"disasm": "add rax, rsi"},
        {"disasm": "sub rax, rdx"},
        {"disasm": "ret"},
    ]
    sources = {original for original, _ in find_substitution_candidates(instructions, "x64")}

    expect(not sources.intersection({"rdi", "rsi", "rdx"}))


def test_find_substitution_candidates_detects_live_in_on_branch_target() -> None:
    instructions = [
        {"addr": 0x1000, "type": "cjmp", "disasm": "je 0x1005", "jump": 0x1005, "fail": 0x1002},
        {"addr": 0x1002, "disasm": "mov rdi, 0", "next_addr": 0x1005},
        {"addr": 0x1005, "disasm": "add rax, rdi", "next_addr": 0x1008},
        {"addr": 0x1008, "type": "ret", "disasm": "ret"},
    ]

    sources = {original for original, _ in find_substitution_candidates(instructions, "x64")}

    expect("rdi" not in sources)


def test_find_substitution_candidates_excludes_live_in_indirect_call_target() -> None:
    instructions = [{"disasm": "call r11"}, {"disasm": "ret"}]
    sources = {original for original, _ in find_substitution_candidates(instructions, "x64")}

    expect("r11" not in sources)


def test_find_substitution_candidates_excludes_arm64_indirect_branch_target() -> None:
    instructions = [{"disasm": "ldr x0, [x16, 0xfb0]"}, {"disasm": "br x16"}, {"disasm": "ret"}]
    sources = {original for original, _ in find_substitution_candidates(instructions, "arm64")}

    expect("x16" not in sources)


def test_register_substitution_replaces_whole_tokens_without_touching_numbered_aliases() -> None:
    pass_obj = RegisterSubstitutionPass()
    replacement = pass_obj._substituted_disasm(
        {"disasm": "add x1, x10, x1"},
        "x1",
        "x2",
    )

    expect(replacement == "add x2, x10, x2")


def test_register_substitution_skips_rip_relative_memory_operands() -> None:
    pass_obj = RegisterSubstitutionPass()

    expect(pass_obj._substituted_disasm({"disasm": "lea rax, [rip + 0x100]"}, "rax", "r11") is None)
    expect(pass_obj._substituted_disasm({"disasm": "mov rax, qword [rip + 0x100]"}, "rax", "r11") is None)
    expect(
        pass_obj._substituted_disasm({"disasm": "mov rax, qword [rbx + 0x100]"}, "rax", "r11")
        == "mov r11, qword [rbx + 0x100]"
    )


def test_register_substitution_skips_all_conditional_moves() -> None:
    pass_obj = RegisterSubstitutionPass()

    for mnemonic in ("cmovae", "cmovg", "cmovz"):
        expect(pass_obj._substituted_disasm({"disasm": f"{mnemonic} rdi, rcx"}, "rdi", "r10") is None)


def test_call_live_registers_empty_when_no_call_present() -> None:
    expect(abi_live_registers([{"disasm": "mov x0, x1"}, {"disasm": "ret"}]) == set())


def test_abi_live_registers_allows_dead_register_before_syscall() -> None:
    """The dataflow analysis must free a register whose value is overwritten before
    the syscall: here the early `eax` computation is dead once `rax` is loaded with
    the syscall number, so only `rax` (not `eax`) is unsafe."""
    window = [
        {"disasm": "mov eax, 5"},
        {"disasm": "add eax, 2"},
        {"disasm": "mov rax, 0x3c"},
        {"disasm": "xor edi, edi"},
        {"disasm": "syscall"},
    ]
    unsafe = abi_live_registers(window)
    expect(not ("rax" not in unsafe))
    expect("eax" not in unsafe)


def test_abi_live_registers_excludes_token_reading_call_return() -> None:
    """A token that reads a call's return value (rax) before redefining it is unsafe;
    renaming it would read a different physical register than the call wrote."""
    window = [
        {"disasm": "call sym.imp.rand"},
        {"disasm": "mov rbx, rax"},
        {"disasm": "ret"},
    ]
    expect(not ("rax" not in abi_live_registers(window)))


def test_find_substitution_candidates_excludes_mul_implicit_registers() -> None:
    """`mul` reads rax and writes rdx:rax implicitly; renaming either corrupts it."""
    window = [
        {"disasm": "mov rax, 5"},
        {"disasm": "mul rbx"},
        {"disasm": "mov rcx, rax"},
        {"disasm": "ret"},
    ]
    sources = {orig for orig, _ in find_substitution_candidates(window, "x64")}
    expect("rax" not in sources)
    expect("rdx" not in sources)


def test_find_substitution_candidates_excludes_rep_string_registers() -> None:
    """`rep movsb` uses rsi/rdi/rcx implicitly as pointers and counter."""
    window = [{"disasm": "mov rcx, 16"}, {"disasm": "rep movsb"}, {"disasm": "ret"}]
    sources = {orig for orig, _ in find_substitution_candidates(window, "x64")}
    expect("rcx" not in sources)


def test_implicit_operand_pins_skips_two_operand_imul() -> None:
    """Two-operand `imul rax, rbx` is explicit, so it pins nothing (rax stays free)."""
    expect(implicit_operand_pins([{"disasm": "imul rax, rbx"}]) == set())
    expect(not ("rax" not in implicit_operand_pins([{"disasm": "imul rbx"}])))


def test_implicit_operand_pins_empty_without_implicit_instructions() -> None:
    expect(implicit_operand_pins([{"disasm": "mov rax, rbx"}, {"disasm": "add rcx, 1"}]) == set())


def test_implicit_operand_pins_xlat_and_cmpxchg_register_families() -> None:
    expect({"rax", "rbx"}.issubset(implicit_operand_pins([{"disasm": "xlatb"}])))
    for instruction in ("cmpxchg16b [rsi]", "lock cmpxchg16b [rsi]", "xacquire lock cmpxchg16b [rsi]"):
        expect({"rax", "rbx", "rcx", "rdx"}.issubset(implicit_operand_pins([{"disasm": instruction}])))


def test_find_substitution_candidates_pins_xlat_and_cmpxchg_accumulators() -> None:
    for instruction, pinned in (
        ("xlatb", {"rax", "rbx"}),
        ("cmpxchg [rsi], rcx", {"rax"}),
        ("lock cmpxchg [rsi], rcx", {"rax"}),
    ):
        window = [{"disasm": "mov rax, rbx"}, {"disasm": instruction}]
        sources = {original for original, _ in find_substitution_candidates(window, "x64")}
        expect(not sources.intersection(pinned))
