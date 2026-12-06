from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.mutations.data_flow_mutation_helpers import (
    _CALLER_SAVED_REGISTERS,
    _REGISTER_WIDTHS,
    analyze_function_liveness,
    find_safe_substitution_candidates,
)
from tests.utils.assertions import expect

_ARM32_REGISTER_WIDTH = 32


def test_arm32_thumb_liveness_uses_aapcs_return_and_dead_volatile_registers() -> None:
    instructions = [
        {"addr": 0x1000, "disasm": "mov r0, r1", "next_addr": 0x1002},
        {"addr": 0x1002, "disasm": "mov r0, r4", "next_addr": 0x1004},
        {"addr": 0x1004, "disasm": "bx lr", "next_addr": 0},
    ]
    live_in = analyze_function_liveness(instructions, "arm32_thumb")

    expect(_CALLER_SAVED_REGISTERS["arm32_thumb"] == frozenset({"r0", "r1", "r2", "r3", "r12"}))
    expect(
        all(
            _REGISTER_WIDTHS[register] == _ARM32_REGISTER_WIDTH
            for register in (*_CALLER_SAVED_REGISTERS["arm32_thumb"], "r4")
        )
    )
    expect(live_in[0x1004] == {"r0", "lr"})
    expect(live_in[0x1000] == {"r1", "r4", "lr"})
    expect(find_safe_substitution_candidates(instructions, live_in, "arm32_thumb") == [(instructions[0], "r0", "r12")])


def test_pe_armnt_thumb_gate_rejects_unmodeled_operations_and_formats() -> None:
    allowed = DataFlowMutationPass._has_unsupported_arm32_thumb_instruction
    expect(not allowed({"disasm": "mov r0, r1", "size": 2}))
    expect(not allowed({"disasm": "bx lr", "size": 2}))
    expect(allowed({"disasm": "movs r0, #0", "size": 2}))
    expect(allowed({"disasm": "mov r8, r1", "size": 2}))
    expect(allowed({"disasm": "ldr r0, [r1]", "size": 2}))
    expect(allowed({"disasm": "b 0x1008", "size": 2}))
    expect(allowed({"disasm": "mov r0, r1", "size": 4}))
    expect(DataFlowMutationPass._unsupported_target_reason("arm32_thumb", "PE32", is_armnt_thumb=True) is None)
    expect(DataFlowMutationPass._unsupported_target_reason("arm32_thumb", "PE32") == "unsupported format")
    expect(DataFlowMutationPass._unsupported_target_reason("arm32_thumb", "ELF32", is_armnt_thumb=True))


def test_arm64_gate_and_x86_normalization_remain_unchanged() -> None:
    expect(DataFlowMutationPass._normalize_architecture("arm", 64) == "arm64")
    expect(DataFlowMutationPass._normalize_architecture("x86", 64) == "x86_64")
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "PE32+") is None)
    expect(DataFlowMutationPass._unsupported_target_reason("x86_64", "PE32+") is None)
