from __future__ import annotations

from r2morph.mutations.cff_opaque_predicates import OpaquePredicateGenerator
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from tests.utils.assertions import expect


def test_control_flow_flattening_conditional_jump_detection() -> None:
    pass_obj = ControlFlowFlatteningPass()

    expect(not (pass_obj._is_conditional_jump("je", "x86") is not True))
    expect(not (pass_obj._is_conditional_jump("beq", "arm") is not True))
    expect(not (pass_obj._is_conditional_jump("jz", "mips") is not True))
    expect(not (pass_obj._is_conditional_jump("jmp", "mips") is not False))


def test_control_flow_flattening_nop_sequence_detection() -> None:
    pass_obj = ControlFlowFlatteningPass()

    instructions = [
        {"offset": 0x1000, "size": 1, "opcode": "nop"},
        {"offset": 0x1001, "size": 2, "opcode": "nop"},
        {"offset": 0x1003, "size": 1, "opcode": "nop"},
        {"offset": 0x1004, "size": 1, "opcode": "mov"},
    ]
    expect(pass_obj._find_nop_sequences(instructions) == [(4096, 4)])

    short_sequence = [
        {"offset": 0x2000, "size": 1, "opcode": "nop"},
        {"offset": 0x2001, "size": 1, "opcode": "nop"},
        {"offset": 0x2002, "size": 1, "opcode": "mov"},
    ]
    expect(pass_obj._find_nop_sequences(short_sequence) == [])


def test_control_flow_flattening_opaque_predicate_lists() -> None:
    x86_preds = OpaquePredicateGenerator().get_x86(64)
    expect(x86_preds == [])

    arm_preds = OpaquePredicateGenerator().get_arm(64)
    expect(arm_preds == [])


def test_elf_x86_64_flattening_continues_after_ineligible_candidates(monkeypatch) -> None:
    class _Binary:
        def is_analyzed(self) -> bool:
            return True

        def get_arch_info(self) -> dict[str, object]:
            return {"format": "ELF64", "arch": "x86_64", "bits": 64}

        def get_arch_family(self) -> tuple[str, int]:
            return "x86", 64

        def get_functions(self) -> list[dict[str, object]]:
            return [
                {"offset": 0x1000 + index * 0x100, "name": f"function_{index}", "size": 64} for index in range(1024)
            ]

        def get_basic_blocks(self, _address: int) -> list[dict[str, int]]:
            return [{"addr": 0x1000}, {"addr": 0x1010}, {"addr": 0x1020}]

    target_address = 0x1000 + 513 * 0x100
    attempted: list[int] = []
    mutation_pass = ControlFlowFlatteningPass(
        {"probability": 1.0, "max_functions_to_flatten": 1, "min_blocks_required": 3}
    )

    def flatten(_binary, function, **_kwargs):
        address = function["offset"]
        attempted.append(address)
        return {"opaque_predicates": 0, "jump_obfuscations": 1, "total": 1} if address == target_address else None

    monkeypatch.setattr(mutation_pass, "_flatten_function", flatten)

    result = mutation_pass.apply(_Binary())

    expect(result["functions_mutated"] == 1)
    expect(result["functions_processed"] > 1)
    expect(target_address in attempted)
