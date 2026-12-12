"""Configuration and address-safety contracts for DeadCodeInjection."""

from __future__ import annotations

import pytest

from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from tests.utils.assertions import expect


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ({"max_injections_per_function": -1}, "max_injections_per_function"),
        ({"max_injections_per_function": True}, "max_injections_per_function"),
        ({"probability": -0.01}, "probability"),
        ({"probability": 1.01}, "probability"),
        ({"probability": float("nan")}, "probability"),
        ({"min_padding_size": 0}, "min_padding_size"),
        ({"code_complexity": "unknown"}, "code_complexity"),
    ],
)
def test_invalid_config_is_rejected(config: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        DeadCodeInjectionPass(config)


def test_nop_padding_run_requires_byte_contiguous_instructions() -> None:
    mutation_pass = DeadCodeInjectionPass({"min_padding_size": 2})

    points = mutation_pass._find_injection_points(
        [
            {"addr": 0x1000, "size": 1, "opcode": "nop"},
            {"addr": 0x2000, "size": 1, "opcode": "nop"},
        ]
    )

    expect(points == [])


def test_nop_padding_run_combines_contiguous_instructions_only() -> None:
    mutation_pass = DeadCodeInjectionPass({"min_padding_size": 2})

    points = mutation_pass._find_injection_points(
        [
            {"addr": 0x1000, "size": 1, "opcode": "nop"},
            {"addr": 0x1001, "size": 2, "opcode": "nop"},
        ]
    )

    expect(points == [{"addr": 0x1000, "size": 3, "type": "padding"}])
