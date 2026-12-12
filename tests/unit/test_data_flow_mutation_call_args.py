"""Regression test: SysV AMD64 ``call`` reads arg regs (rdi/rsi/rdx/rcx/r8/r9).

``DataFlowMutationPass._analyze_function_liveness`` previously hardcoded the
call's ``used`` set as ``["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"]`` -- the
caller-saved set, NOT the SysV argument set. ``rdi`` and ``rsi`` (the most
common argument registers) were missing from ``used`` and the
caller-saved kill set on ``defined`` only contained ``rax``.

Effect: a register loaded for a call argument was treated as dead at the
instruction immediately preceding the call. The substitute search in
``_find_safe_substitution_candidates`` then picked it as a ``dead_reg``
target and rewrote a neighbouring instruction to write into it, clobbering
the argument value before the call read it.

No-mocks regression (CLAUDE.md sec.4): real ``DataFlowMutationPass``, real
helper methods, hand-built instruction stream that mirrors what the caller
gets from radare2's ``pdj``.
"""

from __future__ import annotations

from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from tests.utils.assertions import expect


def _arg_load_call_stream() -> list[dict[str, object]]:
    """Three instructions: load rdi (the SysV first arg), do scratch work in
    rcx, then call. The ``next_addr`` linkage is required so the simplified
    backward liveness propagates from the call back over the body."""
    return [
        {"addr": 0x1000, "next_addr": 0x1007, "disasm": "mov rdi, 5"},
        {"addr": 0x1007, "next_addr": 0x100A, "disasm": "xor rcx, rcx"},
        {"addr": 0x100A, "next_addr": 0, "disasm": "call func"},
    ]


def test_call_marks_sysv_argument_registers_as_used() -> None:
    """At the call site, rdi/rsi/rdx/rcx/r8/r9 must be in live_in -- they are
    the SysV AMD64 integer-argument registers the callee will read."""
    pass_obj = DataFlowMutationPass()

    live_in = pass_obj._analyze_function_liveness(_arg_load_call_stream())

    call_live = live_in[0x100A]
    for arg_reg in ("rdi", "rsi", "rdx", "rcx", "r8", "r9"):
        expect(
            not (arg_reg not in call_live),
            f"SysV arg register {arg_reg!r} must be live at the call site; " f"got {sorted(call_live)!r}",
        )


def test_loaded_argument_register_stays_live_until_call() -> None:
    """``mov rdi, 5; xor rcx, rcx; call func`` -- rdi must be in live_in at
    the xor (the instruction between the arg-load and the call), otherwise
    the candidate search treats rdi as a dead substitute target."""
    pass_obj = DataFlowMutationPass()

    live_in = pass_obj._analyze_function_liveness(_arg_load_call_stream())

    xor_live = live_in[0x1007]
    expect(
        not ("rdi" not in xor_live),
        "rdi was loaded for the upcoming call argument and must remain live " f"at 0x1007; got {sorted(xor_live)!r}",
    )


def test_call_argument_register_never_used_as_substitute_target() -> None:
    """End-to-end: the candidate list emitted by ``_find_safe_substitution_candidates``
    must not propose substituting any operand with rdi at a point where rdi
    holds an upcoming-call argument. Pre-fix it produced (xor-insn, rcx, rdi)
    because rdi was wrongly considered dead between the load and the call."""
    pass_obj = DataFlowMutationPass()
    instructions = _arg_load_call_stream()

    live_in = pass_obj._analyze_function_liveness(instructions)
    candidates = pass_obj._find_safe_substitution_candidates(instructions, live_in, "x86_64")

    rdi_targets = [(orig, subst) for _insn, orig, subst in candidates if subst == "rdi"]
    expect(
        not (rdi_targets),
        "rdi holds the upcoming call argument; the candidate search must not "
        f"propose it as a substitute: {rdi_targets!r}",
    )


def test_call_instruction_is_external_abi_boundary() -> None:
    """A function with an external ABI boundary stays untouched by this pass."""
    pass_obj = DataFlowMutationPass()
    call_instruction = {"addr": 0x2004, "next_addr": 0, "disasm": "call external"}

    expect(pass_obj._has_external_abi_boundary(call_instruction))


def test_software_interrupt_is_external_abi_boundary() -> None:
    pass_obj = DataFlowMutationPass()
    interrupt = {"addr": 0x1005, "next_addr": 0x1007, "disasm": "int 0x80"}

    expect(pass_obj._has_external_abi_boundary(interrupt, {"addr": 0x1000, "size": 7}))


def test_function_with_software_interrupt_has_no_substitution_candidates() -> None:
    class _InterruptBinary:
        def get_function_disasm(self, _address: int) -> list[dict[str, object]]:
            return [
                {"offset": 0x1000, "size": 5, "disasm": "mov rax, 1"},
                {"offset": 0x1005, "size": 2, "disasm": "int 0x80"},
            ]

    candidates = DataFlowMutationPass()._analyze_candidates(_InterruptBinary(), {"addr": 0x1000}, "x86_64")

    expect(candidates == [])


def test_external_tail_jump_is_external_abi_boundary() -> None:
    pass_obj = DataFlowMutationPass()
    tail_jump = {
        "addr": 0x1000,
        "type": "jmp",
        "jump": 0x2000,
        "disasm": "jmp sym.external",
    }

    expect(pass_obj._has_external_abi_boundary(tail_jump, {"addr": 0x1000, "size": 5}))


def test_implicit_memory_instruction_is_rejected_until_operands_are_modeled() -> None:
    pass_obj = DataFlowMutationPass()
    string_instruction = {"addr": 0x2004, "next_addr": 0, "type": "string", "disasm": "rep movsb"}

    expect(pass_obj._has_implicit_memory_boundary(string_instruction))


def test_function_with_implicit_memory_instruction_has_no_substitution_candidates() -> None:
    class _ImplicitMemoryBinary:
        def get_function_disasm(self, _address: int) -> list[dict[str, object]]:
            return [
                {"offset": 0x1000, "size": 3, "disasm": "mov rsi, rdi"},
                {"offset": 0x1003, "size": 2, "type": "string", "disasm": "rep movsb"},
            ]

    candidates = DataFlowMutationPass()._analyze_candidates(_ImplicitMemoryBinary(), {"addr": 0x1000}, "x86_64")

    expect(candidates == [])


def test_syscall_number_register_stays_live_until_syscall() -> None:
    """The Linux x86-64 syscall ABI consumes eax/rax at the syscall site."""
    pass_obj = DataFlowMutationPass()
    instructions = [
        {"addr": 0x1000, "next_addr": 0x1005, "disasm": "mov eax, 60"},
        {"addr": 0x1005, "next_addr": 0, "disasm": "syscall"},
    ]

    live_in = pass_obj._analyze_function_liveness(instructions)
    candidates = pass_obj._find_safe_substitution_candidates(instructions, live_in, "x86_64")

    expect(
        not candidates,
        f"syscall number must not be rewritten before syscall: {candidates!r}",
    )


def test_partial_register_use_keeps_parent_destination_live() -> None:
    """A full-register write cannot be replaced while a byte alias is read next."""
    pass_obj = DataFlowMutationPass()
    instructions = [
        {"addr": 0x1000, "next_addr": 0x1005, "disasm": "mov edx, 0xff"},
        {"addr": 0x1005, "next_addr": 0x1007, "disasm": "inc dl"},
        {"addr": 0x1007, "next_addr": 0, "disasm": "ret"},
    ]

    live_in = pass_obj._analyze_function_liveness(instructions)
    candidates = pass_obj._find_safe_substitution_candidates(instructions, live_in, "x86_64")

    expect(not candidates, f"partial-register use must block substitution: {candidates!r}")


def test_return_register_stays_live_until_ret() -> None:
    """The ABI return register is observable even without an internal use."""
    pass_obj = DataFlowMutationPass()
    instructions = [
        {"addr": 0x1000, "next_addr": 0x1005, "disasm": "mov eax, 42"},
        {"addr": 0x1005, "next_addr": 0, "disasm": "ret"},
    ]

    live_in = pass_obj._analyze_function_liveness(instructions)
    candidates = pass_obj._find_safe_substitution_candidates(instructions, live_in, "x86_64")

    expect(not candidates, f"return value must not be rewritten before ret: {candidates!r}")


def test_atomic_memory_and_accumulator_registers_stay_live() -> None:
    """Implicit cmpxchg and scaled memory operands are part of the data flow."""
    pass_obj = DataFlowMutationPass()
    instructions = [
        {"addr": 0x1000, "next_addr": 0x1007, "disasm": "mov rax, 7"},
        {"addr": 0x1007, "next_addr": 0x100E, "disasm": "mov rdx, 1"},
        {"addr": 0x100E, "next_addr": 0, "disasm": "cmpxchg qword [rbx + rdx*8], rcx"},
    ]

    live_in = pass_obj._analyze_function_liveness(instructions)

    candidates = pass_obj._find_safe_substitution_candidates(instructions, live_in, "x86_64")

    expect(not candidates)


def test_implicit_multiply_accumulator_stays_live() -> None:
    pass_obj = DataFlowMutationPass()
    instructions = [
        {"addr": 0x1000, "next_addr": 0x1007, "disasm": "mov rax, rdi"},
        {"addr": 0x1007, "next_addr": 0x100A, "disasm": "mul r9"},
        {"addr": 0x100A, "next_addr": 0, "disasm": "ret"},
    ]

    live_in = pass_obj._analyze_function_liveness(instructions)
    candidates = pass_obj._find_safe_substitution_candidates(instructions, live_in, "x86_64")

    expect(not candidates)


def test_branch_targets_keep_register_live_across_cfg_join() -> None:
    """A value used by either branch must not be treated as a dead destination."""
    pass_obj = DataFlowMutationPass()
    instructions = [
        {"addr": 0x1000, "next_addr": 0x1007, "disasm": "mov rdi, 1"},
        {"addr": 0x1007, "next_addr": 0x1009, "disasm": "test eax, eax"},
        {"addr": 0x1009, "type": "cjmp", "jump": 0x1010, "fail": 0x100B, "disasm": "jne 0x1010"},
        {"addr": 0x100B, "type": "jmp", "jump": 0x1010, "disasm": "jmp 0x1010"},
        {"addr": 0x1010, "next_addr": 0, "disasm": "syscall"},
    ]

    live_in = pass_obj._analyze_function_liveness(instructions)
    candidates = pass_obj._find_safe_substitution_candidates(instructions, live_in, "x86_64")

    expect(not any(original == "rdi" for _insn, original, _replacement in candidates))
