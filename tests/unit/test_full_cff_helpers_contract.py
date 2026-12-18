"""Contract tests for full CFF leaf helpers."""

from __future__ import annotations

from r2morph.core.constants import MAX_FUNCTION_ANALYSIS_COUNT
from r2morph.mutations.full_cff import DispatcherBlock
from r2morph.mutations.full_cff_helpers import (
    assemble_dispatcher,
    generate_arm_dispatcher,
    generate_dispatcher_code,
    generate_state_table,
    generate_x86_dispatcher,
    sample_candidates,
    select_candidates,
)
from tests.utils.assertions import expect

_EXPECTED_CANDIDATES_0_BLOCK_COUNT_3 = 3
_CFF_SAMPLE_BUDGET = 32


class _Binary:
    def __init__(self) -> None:
        self._blocks = {
            0x1000: [object(), object(), object()],
            0x2000: [object()],
        }
        self.assembled: list[str] = []

    def get_basic_blocks(self, addr: int):
        return self._blocks[addr]

    def assemble(self, insn: str):
        table = {"mov rax, 0": b"\x48\xc7\xc0\x00\x00\x00\x00", "ret": b"\xc3", "nop": b"\x90"}
        self.assembled.append(insn)
        return table.get(insn)


def test_full_cff_helpers_cover_selection_and_generation() -> None:
    binary = _Binary()
    functions = [
        {"name": "main", "offset": 0x1000, "size": 64},
        {"name": "sym.imp.memcpy", "offset": 0x2000, "size": 64},
    ]

    candidates = select_candidates(binary, functions, min_blocks=2)
    expect(candidates[0]["_block_count"] == _EXPECTED_CANDIDATES_0_BLOCK_COUNT_3)

    dispatcher_blocks = [
        DispatcherBlock(state_value=0, block_address=0x1000, block_size=32, successor_states=[1, 2]),
        DispatcherBlock(state_value=1, block_address=0x1020, block_size=32, successor_states=[3]),
        DispatcherBlock(state_value=2, block_address=0x1040, block_size=32, successor_states=[3]),
        DispatcherBlock(state_value=3, block_address=0x1060, block_size=32, is_exit=True),
    ]

    state_table = generate_state_table(dispatcher_blocks)
    expect(state_table[0] == (1, 2))
    expect(state_table[3] == (-1, None))

    expect(not (generate_dispatcher_code(state_table, "mips", 64) is not None))
    expect(generate_x86_dispatcher(state_table, 64)[0] == "mov rax, 0")
    expect(generate_arm_dispatcher(state_table, 64)[0] == "mov x0, #0")
    expect(assemble_dispatcher(binary, ["mov rax, 0", "ret"]) is not None)
    expect(assemble_dispatcher(binary, ["nop"]) is not None)


def test_full_cff_candidate_sample_respects_attempt_budget_and_spans_population() -> None:
    candidates = [{"offset": address} for address in range(1024)]

    sampled = sample_candidates(candidates, _CFF_SAMPLE_BUDGET)

    expect(len(sampled) == _CFF_SAMPLE_BUDGET)
    expect(sampled[0] == candidates[0])
    expect(sampled[-1] == candidates[-1])
    expect(len(sample_candidates(candidates, MAX_FUNCTION_ANALYSIS_COUNT * 2)) == MAX_FUNCTION_ANALYSIS_COUNT)
    expect(sample_candidates(candidates, 1) == candidates[:1])
    expect(sample_candidates(candidates, 0) == [])
