from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.mutations.data_flow_mutation_helpers import analyze_function_liveness, find_safe_substitution_candidates
from tests.utils.assertions import expect


def test_arm64_liveness_selects_only_dead_volatile_destination_registers() -> None:
    instructions = [
        {"addr": 0x1000, "disasm": "mov x9, x0", "next_addr": 0x1004},
        {"addr": 0x1004, "disasm": "add x0, x0, 7", "next_addr": 0x1008},
        {"addr": 0x1008, "disasm": "ret", "next_addr": 0},
    ]
    live_in = analyze_function_liveness(instructions, "arm64")
    candidates = find_safe_substitution_candidates(instructions, live_in, "arm64")

    expect(candidates == [(instructions[0], "x9", "x1")])


def test_arm64_authenticated_return_keeps_return_value_live() -> None:
    instructions = [{"addr": 0x2000, "disasm": "retab", "next_addr": 0}]
    expect("x0" in analyze_function_liveness(instructions, "arm64")[0x2000])


def test_arm64_architecture_and_branch_boundaries_are_conservative() -> None:
    expect(DataFlowMutationPass._normalize_architecture("arm", 64) == "arm64")
    expect(DataFlowMutationPass._normalize_architecture("arm", 32) == "arm")
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "MACH064") is None)
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "ELF64") is None)
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "PE32+") is None)
    expect(DataFlowMutationPass().get_support().supports("PE", "arm64"))
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "PE64") == "unsupported format")
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "PE32") == "unsupported format")
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "RAW") == "unsupported format")
    expect(DataFlowMutationPass._unsupported_target_reason("arm", "ELF") == "unsupported architecture")
    expect(DataFlowMutationPass._has_external_abi_boundary({"disasm": "bl 0x2000"}, {"addr": 0x1000, "size": 8}))
    expect(
        DataFlowMutationPass._has_external_abi_boundary(
            {"disasm": "b.eq 0x1008", "jump": 0x1008}, {"addr": 0x1000, "size": 16}
        )
    )
