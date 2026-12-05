"""Tests for the engine VM's shared virtual-stack handlers."""

from r2morph.mutations.code_virtualization_engine_codegen import _handler_body_variant
from r2morph.mutations.code_virtualization_engine_microops import (
    MicroopHandlerConfig,
    microop_handler_body,
)
from tests.utils.assertions import expect


def test_vstack_pointer_personality_changes_push_and_pop_dataflow() -> None:
    canonical = MicroopHandlerConfig("byte ptr [rsp + 0x20]", "0", "0", 0x40, 0x48)
    alternate = MicroopHandlerConfig("byte ptr [rsp + 0x20]", "0", "0", 0x40, 0x48, stack_variant=1)

    push = microop_handler_body("vpush", 64, canonical)
    alternate_push = microop_handler_body("vpush", 64, alternate)
    pop = microop_handler_body("vpop", 64, canonical)
    alternate_pop = microop_handler_body("vpop", 64, alternate)

    expect("  add r9, 8\n" in push and "  lea r9, [r9 + 8]\n" in alternate_push)
    expect("  sub r9, 8\n" in pop and "  lea r9, [r9 - 8]\n" in alternate_pop)
    expect("jmp vm_dispatch" in push and "jmp vm_dispatch" in alternate_push)
    expect("jmp vm_dispatch" in pop and "jmp vm_dispatch" in alternate_pop)


def test_handler_seed_selects_both_vstack_pointer_personalities() -> None:
    variants = {_handler_body_variant(seed, 3, None) & 8 for seed in range(32)}

    expect(variants == {0, 8})
