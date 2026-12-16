from __future__ import annotations

import pytest

from r2morph.mutations.pattern_generators import generator_add_inc_chain, generator_dec_chain
from tests.utils.assertions import expect


@pytest.mark.parametrize(
    ("generator", "immediate", "mnemonic"),
    [
        (generator_add_inc_chain, "3", "inc"),
        (generator_add_inc_chain, "-3", "dec"),
        (generator_dec_chain, "3", "dec"),
        (generator_dec_chain, "-3", "inc"),
    ],
)
def test_small_arithmetic_chains_follow_the_immediate_sign(generator, immediate: str, mnemonic: str) -> None:
    instructions = generator(["rcx", immediate], "linux")

    expect([instruction.mnemonic for instruction in instructions] == [mnemonic] * 3, instructions)
    expect(all(instruction.operand_1 == "rcx" for instruction in instructions), instructions)
