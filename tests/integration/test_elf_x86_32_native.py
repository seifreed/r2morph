"""Native differential coverage for the ELF x86 32-bit target."""

from __future__ import annotations

import os
import platform
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
import unicorn
from unicorn import x86_const

from r2morph.core.binary import Binary
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.mutations.block_reordering import BlockReorderingPass
from r2morph.mutations.code_mobility import CodeMobilityPass
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.mutations.function_outlining import FunctionOutliningPass
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.mutations.nop_insertion import NopInsertionPass
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from r2morph.mutations.polymorphic_engine import PolymorphicEnginePass
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from r2morph.mutations.stack_strings import StackStringsPass
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.polymorphic_engine_profiles import (
    assert_disabled_profile_is_full_file_noop,
    assert_partial_write_restores_full_file,
    assert_validation_rejection_restores_full_file,
)
from tests.utils.process import run_command

_ELF_PT_LOAD = 1
_ELF_PAGE_SIZE = 0x1000
_ELF32_ENTRY_OFFSET = 0x18
_ELF32_PROGRAM_HEADER_OFFSET_OFFSET = 0x1C
_ELF32_PROGRAM_HEADER_SIZE_OFFSET = 0x2A
_ELF32_PROGRAM_HEADER_COUNT_OFFSET = 0x2C
_ELF32_STACK_BASE = 0x70000000
_ELF32_STACK_SIZE = 0x10000
_ELF32_SYSCALL_INTERRUPT = 0x80
_ELF32_EXIT_SYSCALL = 1
_ELF32_INSTRUCTION_LIMIT = 10_000
_ELF32_EXPECTED_SUCCESS_EXIT = 42
_REQUIRE_NATIVE_X86_32_ENV = "R2MORPH_REQUIRE_NATIVE_ELF_X86_32"
_SELF_MODIFYING_FAILED_WRITE_CALL = 2
_SELF_MODIFYING_MIN_ROLLBACK_WRITE_CALLS = 4
_MOV_ONE_REGISTERS = ("eax", "ebx", "ecx", "edx", "esi", "edi")
_X86_32_GPRS = ("eax", "ebx", "ecx", "edx", "esi", "edi")
_REGISTER_SUBSTITUTION_SOURCE = (
    ".text\n"
    ".globl _start\n"
    ".type _start,@function\n"
    "_start:\n"
    "    movl $20, %ecx\n"
    "    addl $22, %ecx\n"
    "    movl %ecx, %ebx\n"
    "    nop\n"
    "    nop\n"
    "    nop\n"
    "    movl $1, %eax\n"
    "    int $0x80\n"
    ".size _start, .-_start\n"
)


@pytest.fixture(autouse=True)
def _require_native_x86_32_runtime_when_requested() -> None:
    if os.environ.get(_REQUIRE_NATIVE_X86_32_ENV) != "1":
        return
    native_compat_host = platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}
    if not native_compat_host:
        pytest.fail("the ELF x86-32 evidence job requires native Linux x86-64 compatibility execution")


def _build_x86_32_elf(
    tmp_path: Path,
    complex_fixture: bool = False,
    fixture: str | None = None,
    registers: dict[str, str] | None = None,
) -> Path:
    xor_sub_zero_register, mov_one_register, add_inc_register, sub_dec_register = (
        (registers or {}).get("xor_sub_zero", "ebx"),
        (registers or {}).get("mov_one", "eax"),
        (registers or {}).get("add_inc", "eax"),
        (registers or {}).get("sub_dec", "eax"),
    )
    compiler = shutil.which("clang") or shutil.which("gcc")
    if compiler is None:
        raise RuntimeError("clang or gcc is required for the ELF x86 32-bit differential fixture")
    target_flags = ["-target", "i386-linux-gnu"] if Path(compiler).name == "clang" else ["-m32"]
    basic_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $0, %ecx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $40, %ecx\n"
        "    movl %ecx, %ecx\n"
        "    addl $2, %ecx\n"
        "    movl %ecx, %eax\n"
        "    ret\n"
        ".size _start, .-_start\n"
    )
    nop_observables_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    movl $0x12345678, %esi\n"
        "    movl $0x23456789, %edi\n"
        "    movl $0x3456789a, %ebp\n"
        "    movl $-2, %ecx\n"
        "    call compute\n"
        "    jnz fail\n"
        "    jnc fail\n"
        "    cmpl $0, %eax\n"
        "    jne fail\n"
        "    movl $0x7ffffffe, %ecx\n"
        "    call compute\n"
        "    jz fail\n"
        "    jc fail\n"
        "    jno fail\n"
        "    cmpl $0x80000000, %eax\n"
        "    jne fail\n"
        "    movl $-1, %ecx\n"
        "    call compute\n"
        "    jz fail\n"
        "    jnc fail\n"
        "    cmpl $1, %eax\n"
        "    jne fail\n"
        "    cmpl $0x12345678, %esi\n"
        "    jne fail\n"
        "    cmpl $0x23456789, %edi\n"
        "    jne fail\n"
        "    cmpl $0x3456789a, %ebp\n"
        "    jne fail\n"
        "    movl $42, %ebx\n"
        "    jmp exit\n"
        "fail:\n"
        "    movl $99, %ebx\n"
        "exit:\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        "    addl $2, %ecx\n"
        "    movl %ecx, %eax\n"
        "    movl %eax, %eax\n"
        "    movl %eax, %eax\n"
        "    movl %eax, %eax\n"
        "    movl %eax, %eax\n"
        "    movl %eax, %eax\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    nop_no_candidate_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    movl $42, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
    )
    nop_variant_prefix = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $41, %eax\n"
        "    addl $1, %eax\n"
    )
    nop_candidate_sources = {
        "nop_mov_eax": nop_variant_prefix + "    movl %eax, %eax\n    ret\n.size compute, .-compute\n",
        "nop_lea_eax": nop_variant_prefix + "    leal 0(%eax), %eax\n    ret\n.size compute, .-compute\n",
        "nop_xchg_ecx": nop_variant_prefix + "    xchgl %ecx, %ecx\n    ret\n.size compute, .-compute\n",
        "nop_unsafe_subregister": nop_variant_prefix + "    movb %al, %al\n    ret\n.size compute, .-compute\n",
    }
    self_modifying_code_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $40, %eax\n"  # Five-byte entry patch ends on an instruction boundary.
        "    addl $2, %eax\n"
        "    movl %eax, %ecx\n"
        "    addl $0, %ecx\n"
        "    movl %ecx, %eax\n"
        "    ret\n"
        ".size compute, .-compute\n"
        '.section .cave,"ax",@progbits\n'
        "    .space 512, 0x90\n"
    )
    complex_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $0, %ecx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $40, %ecx\n"
        "    movl %ecx, %ecx\n"
        "    movl $2, %esi\n"
        "    cmpl $0, %ecx\n"
        "    je zero\n"
        "    addl %esi, %ecx\n"
        "    jmp done\n"
        "zero:\n"
        "    addl %esi, %ecx\n"
        "done:\n"
        "    cmpl $42, %ecx\n"
        "    je validated\n"
        "    jmp finish\n"
        "validated:\n"
        "    addl $0, %ecx\n"
        "finish:\n"
        "    movl %ecx, %eax\n"
        "    ret\n"
        ".size _start, .-_start\n"
    )
    preview_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $0, %edx\n"
        "    movl $40, %ecx\n"
        "    movl %ecx, %ecx\n"
        "    addl $2, %ecx\n"
        "    movl %ecx, %eax\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    pattern_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $40, %eax\n"
        "    andl $0, %eax\n"
        "    addl $42, %eax\n"
        "    nop\n"
        "    nop\n"
        "    nop\n"
        "    nop\n"
        "    ret\n"
        ".size _start, .-_start\n"
    )
    data_flow_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $40, %ecx\n"
        "    movl %ecx, %edx\n"
        "    addl $2, %ecx\n"
        "    movl %ecx, %eax\n"
        "    ret\n"
        ".size _start, .-_start\n"
    )
    anti_disassembly_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    .rept 32\n"
        "    nop\n"
        "    .endr\n"
        "    movl $42, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".globl _decoy_cave\n"
        ".type _decoy_cave,@function\n"
        "_decoy_cave:\n"
        "    .rept 512\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size _decoy_cave, .-_decoy_cave\n"
    )
    opaque_predicates_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $42, %eax\n"
        "    .rept 4\n"
        "    nop\n"
        "    .endr\n"
        "    testl %eax, %eax\n"
        "    jz 1f\n"
        "    ret\n"
        "1:\n"
        "    movl $1, %eax\n"
        "    ret\n"
        ".size compute, .-compute\n"
        '.section .cave,"ax",@progbits\n'
        "    .space 512, 0x90\n"
    )
    control_flow_flattening_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $42, %eax\n"
        "    cmpl $42, %eax\n"
        "    .rept 8\n"
        "    nop\n"
        "    .endr\n"
        "    jne 1f\n"
        "    ret\n"
        "1:\n"
        "    movl $1, %eax\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    short_jump_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    xorl %ecx, %ecx\n"
        "    movl $0, %eax\n"
        "    cmpl $1, %eax\n"
        "    jecxz 1f\n"
        "    .rept 8\n"
        "    nop\n"
        "    .endr\n"
        "1:\n"
        "    setnz %al\n"
        "    movzbl %al, %eax\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
    )
    stack_strings_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    pushl $message\n"
        "    call _check_message\n"
        "    addl $4, %esp\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type _check_message,@function\n"
        "_check_message:\n"
        "    movl 4(%esp), %esi\n"
        "    cmpl $0x63617473, (%esi)\n"
        "    jne 1f\n"
        "    cmpl $0x74692d6b, 4(%esi)\n"
        "    jne 1f\n"
        "    movl $42, %eax\n"
        "    ret\n"
        "1:\n"
        "    movl $1, %eax\n"
        "    ret\n"
        ".size _check_message, .-_check_message\n"
        ".globl _stack_string_cave\n"
        ".type _stack_string_cave,@function\n"
        "_stack_string_cave:\n"
        "    .rept 512\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size _stack_string_cave, .-_stack_string_cave\n"
        ".section .rodata\n"
        "message:\n"
        '    .asciz "stack-it"\n'
    )
    stack_strings_duplicate_reference_source = stack_strings_source.replace(
        ".section .rodata\n",
        ".type _second_stack_string_reference,@function\n"
        "_second_stack_string_reference:\n"
        "    pushl $message\n"
        "    call _check_message\n"
        "    addl $4, %esp\n"
        "    ret\n"
        ".size _second_stack_string_reference, .-_second_stack_string_reference\n"
        ".section .rodata\n",
    )
    api_hashing_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call api_write\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".globl api_write\n"
        ".type api_write,@function\n"
        "api_write:\n"
        "    movl $42, %eax\n"
        "    ret\n"
        ".size api_write, .-api_write\n"
        ".globl _api_hash_cave\n"
        ".type _api_hash_cave,@function\n"
        "_api_hash_cave:\n"
        "    .rept 64\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size _api_hash_cave, .-_api_hash_cave\n"
    )
    code_mobility_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $40, %ecx\n"
        "    addl $2, %ecx\n"
        "    movl %ecx, %eax\n"
        "    ret\n"
        ".size compute, .-compute\n"
        ".type _code_mobility_cave,@function\n"
        "_code_mobility_cave:\n"
        "    .rept 128\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size _code_mobility_cave, .-_code_mobility_cave\n"
    )
    function_outlining_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $40, %ecx\n"
        "    cmpl $0, %ecx\n"
        "    je 1f\n"
        "    addl $2, %ecx\n"
        "    movl %ecx, %eax\n"
        "    ret\n"
        "1:\n"
        "    addl $2, %ecx\n"
        "    movl %ecx, %eax\n"
        "    ret\n"
        ".size compute, .-compute\n"
        ".type _function_outlining_cave,@function\n"
        "_function_outlining_cave:\n"
        "    .rept 128\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size _function_outlining_cave, .-_function_outlining_cave\n"
    )
    test_or_observables_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    movl $.Ltest_inputs, %esi\n"
        "    movl (%esi), %ecx\n"
        "    call compute\n"
        "    cmpl $0x44, %edx\n"
        "    jne fail\n"
        "    cmpl $0, %eax\n"
        "    jne fail\n"
        "    movl 4(%esi), %ecx\n"
        "    call compute\n"
        "    cmpl $0, %edx\n"
        "    jne fail\n"
        "    cmpl $1, %eax\n"
        "    jne fail\n"
        "    movl 8(%esi), %ecx\n"
        "    call compute\n"
        "    cmpl $0x84, %edx\n"
        "    jne fail\n"
        "    cmpl $0x80000000, %eax\n"
        "    jne fail\n"
        "    movl 12(%esi), %ecx\n"
        "    call compute\n"
        "    cmpl $0x84, %edx\n"
        "    jne fail\n"
        "    cmpl $-1, %eax\n"
        "    jne fail\n"
        "    movl $42, %ebx\n"
        "    jmp exit\n"
        "fail:\n"
        "    movl $99, %ebx\n"
        "exit:\n"
        "    pushl $1\n"
        "    popl %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        "    testl %ecx, %ecx\n"
        "    pushfl\n"
        "    popl %edx\n"
        "    andl $0x8c5, %edx\n"
        "    movl %ecx, %eax\n"
        "    ret\n"
        ".size compute, .-compute\n"
        ".section .rodata\n"
        ".Ltest_inputs:\n"
        "    .long 0, 1, 0x80000000, 0xffffffff\n"
    )
    test_and_observables_source = test_or_observables_source.replace("testl %ecx, %ecx", "andl %ecx, %ecx")
    or_test_observables_source = test_or_observables_source.replace("testl %ecx, %ecx", "orl %ecx, %ecx")
    mov_zero_observables_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    movl $.Ltest_inputs, %esi\n"
        "    movl (%esi), %ecx\n"
        "    call compute\n"
        "    cmpl %ecx, %eax\n"
        "    jne fail\n"
        "    movl 4(%esi), %ecx\n"
        "    call compute\n"
        "    cmpl %ecx, %eax\n"
        "    jne fail\n"
        "    movl 8(%esi), %ecx\n"
        "    call compute\n"
        "    cmpl %ecx, %eax\n"
        "    jne fail\n"
        "    movl 12(%esi), %ecx\n"
        "    call compute\n"
        "    cmpl %ecx, %eax\n"
        "    jne fail\n"
        "    movl $42, %ebx\n"
        "    jmp exit\n"
        "fail:\n"
        "    movl $99, %ebx\n"
        "exit:\n"
        "    pushl $1\n"
        "    popl %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $0, %eax\n"
        "    addl %ecx, %eax\n"
        "    .rept 8\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size compute, .-compute\n"
        ".section .rodata\n"
        ".Ltest_inputs:\n"
        "    .long 0, 1, 0x80000000, 0xffffffff\n"
    )
    instruction_substitution_add_inc_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        f"    movl $0, %{add_inc_register}\n"
        "    call compute\n"
        f"    cmpl $1, %{add_inc_register}\n"
        "    jne fail\n"
        f"    movl $0x7fffffff, %{add_inc_register}\n"
        "    call compute\n"
        f"    cmpl $0x80000000, %{add_inc_register}\n"
        "    jne fail\n"
        f"    movl $0xffffffff, %{add_inc_register}\n"
        "    call compute\n"
        f"    testl %{add_inc_register}, %{add_inc_register}\n"
        "    jne fail\n"
        "    movl $42, %ebx\n"
        "    jmp exit\n"
        "fail:\n"
        "    movl $99, %ebx\n"
        "exit:\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        f"    addl $1, %{add_inc_register}\n"
        "    .rept 8\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    instruction_substitution_add_inc_live_cf_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        f"    movl $0x7fffffff, %{add_inc_register}\n"
        "    call compute\n"
        f"    movl %{add_inc_register}, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        f"    addl $1, %{add_inc_register}\n"
        "    setc %dl\n"
        "    movzbl %dl, %eax\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    instruction_substitution_sub_dec_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        f"    movl $0, %{sub_dec_register}\n"
        "    call compute\n"
        f"    cmpl $0xffffffff, %{sub_dec_register}\n"
        "    jne fail\n"
        f"    movl $0x80000000, %{sub_dec_register}\n"
        "    call compute\n"
        f"    cmpl $0x7fffffff, %{sub_dec_register}\n"
        "    jne fail\n"
        f"    movl $1, %{sub_dec_register}\n"
        "    call compute\n"
        f"    testl %{sub_dec_register}, %{sub_dec_register}\n"
        "    jne fail\n"
        "    movl $42, %ebx\n"
        "    jmp exit\n"
        "fail:\n"
        "    movl $99, %ebx\n"
        "exit:\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        f"    subl $1, %{sub_dec_register}\n"
        "    .rept 8\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    instruction_substitution_sub_dec_live_cf_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        f"    xorl %{sub_dec_register}, %{sub_dec_register}\n"
        "    call compute\n"
        f"    movl %{sub_dec_register}, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        f"    subl $1, %{sub_dec_register}\n"
        "    setc %dl\n"
        "    movzbl %dl, %eax\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    instruction_substitution_mov_one_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        f"    movl %{mov_one_register}, %eax\n"
        "    cmpl $1, %eax\n"
        "    jne fail\n"
        "    movl $42, %ebx\n"
        "    jmp exit\n"
        "fail:\n"
        "    movl $99, %ebx\n"
        "exit:\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        f"    movl $1, %{mov_one_register}\n"
        "    .rept 8\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    instruction_substitution_mov_one_live_cf_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    stc\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        f"    movl $1, %{mov_one_register}\n"
        "    setc %dl\n"
        "    movzbl %dl, %eax\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    instruction_substitution_self_move_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    movl $0, %ebx\n"
        "    stc\n"
        "    call compute\n"
        "    setc %dl\n"
        "    movzbl %dl, %edx\n"
        "    cmpl $1, %edx\n"
        "    jne fail\n"
        "    cmpl $0, %ebx\n"
        "    jne fail\n"
        "    movl $1, %ebx\n"
        "    stc\n"
        "    call compute\n"
        "    setc %dl\n"
        "    movzbl %dl, %edx\n"
        "    cmpl $1, %edx\n"
        "    jne fail\n"
        "    cmpl $1, %ebx\n"
        "    jne fail\n"
        "    movl $0x80000000, %ebx\n"
        "    stc\n"
        "    call compute\n"
        "    setc %dl\n"
        "    movzbl %dl, %edx\n"
        "    cmpl $1, %edx\n"
        "    jne fail\n"
        "    cmpl $0x80000000, %ebx\n"
        "    jne fail\n"
        "    movl $-1, %ebx\n"
        "    stc\n"
        "    call compute\n"
        "    setc %dl\n"
        "    movzbl %dl, %edx\n"
        "    cmpl $1, %edx\n"
        "    jne fail\n"
        "    cmpl $-1, %ebx\n"
        "    jne fail\n"
        "    movl $42, %ebx\n"
        "    jmp exit\n"
        "fail:\n"
        "    movl $99, %ebx\n"
        "exit:\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl %ebx, %ebx\n"
        "    .rept 8\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    instruction_substitution_xor_sub_zero_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    movl $0, %ebx\n"
        "    call compute\n"
        "    cmpl $0, %ebx\n"
        "    jne fail\n"
        "    movl $1, %ebx\n"
        "    call compute\n"
        "    cmpl $0, %ebx\n"
        "    jne fail\n"
        "    movl $0x80000000, %ebx\n"
        "    call compute\n"
        "    cmpl $0, %ebx\n"
        "    jne fail\n"
        "    movl $-1, %ebx\n"
        "    call compute\n"
        "    cmpl $0, %ebx\n"
        "    jne fail\n"
        "    movl $42, %ebx\n"
        "    jmp exit\n"
        "fail:\n"
        "    movl $99, %ebx\n"
        "exit:\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        "    xorl %ebx, %ebx\n"
        "    .rept 8\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    fixture_source = {
        "register_substitution": _REGISTER_SUBSTITUTION_SOURCE,
        "api_hashing": api_hashing_source,
        "anti_disassembly": anti_disassembly_source,
        "code_mobility": code_mobility_source,
        "control_flow_flattening": control_flow_flattening_source,
        "function_outlining": function_outlining_source,
        "instruction_substitution_test_or": test_or_observables_source,
        "instruction_substitution_test_and": test_and_observables_source,
        "instruction_substitution_or_test": or_test_observables_source,
        "instruction_substitution_mov_zero": mov_zero_observables_source,
        "instruction_substitution_add_inc": instruction_substitution_add_inc_source,
        "instruction_substitution_add_inc_live_cf": instruction_substitution_add_inc_live_cf_source,
        "instruction_substitution_sub_dec": instruction_substitution_sub_dec_source,
        "instruction_substitution_sub_dec_live_cf": instruction_substitution_sub_dec_live_cf_source,
        "instruction_substitution_mov_one": instruction_substitution_mov_one_source,
        "instruction_substitution_mov_one_live_cf": instruction_substitution_mov_one_live_cf_source,
        "instruction_substitution_self_move": instruction_substitution_self_move_source,
        "instruction_substitution_xor_sub_zero": instruction_substitution_xor_sub_zero_source,
        "data_flow": data_flow_source,
        "opaque_predicates": opaque_predicates_source,
        "pattern": pattern_source,
        "short_jump": short_jump_source,
        "stack_strings": stack_strings_source,
        "stack_strings_duplicate_reference": stack_strings_duplicate_reference_source,
        "self_modifying_code": self_modifying_code_source,
        "nop_observables": nop_observables_source,
        "nop_no_candidate": nop_no_candidate_source,
        "preview_mutation": preview_source,
        **nop_candidate_sources,
    }.get(fixture, complex_source if complex_fixture else basic_source)
    if fixture == "instruction_substitution_xor_sub_zero":
        if xor_sub_zero_register not in {"eax", "ebx", "ecx", "edx", "esi", "edi"}:
            raise ValueError(f"unsupported XOR/SUB zero fixture register: {xor_sub_zero_register}")
        fixture_source = fixture_source.replace("movl $0, %ebx", f"movl $0, %{xor_sub_zero_register}")
        fixture_source = fixture_source.replace("cmpl $0, %ebx", f"cmpl $0, %{xor_sub_zero_register}")
        fixture_source = fixture_source.replace("movl $1, %ebx", f"movl $1, %{xor_sub_zero_register}")
        fixture_source = fixture_source.replace("movl $0x80000000, %ebx", f"movl $0x80000000, %{xor_sub_zero_register}")
        fixture_source = fixture_source.replace("movl $-1, %ebx", f"movl $-1, %{xor_sub_zero_register}")
        fixture_source = fixture_source.replace(
            "xorl %ebx, %ebx", f"xorl %{xor_sub_zero_register}, %{xor_sub_zero_register}"
        )
    (tmp_path / "x86_32_exit.S").write_text(fixture_source, encoding="ascii")
    binary_path = tmp_path / "x86_32_exit"
    linker_flags = ["-fuse-ld=lld"] if platform.system() == "Darwin" else []
    run_command(
        [
            compiler,
            *target_flags,
            *linker_flags,
            "-nostdlib",
            "-static",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            binary_path,
            tmp_path / "x86_32_exit.S",
        ],
        check=True,
        text=True,
    )
    return binary_path


def _build_x86_32_compiler_elf(tmp_path: Path) -> Path:
    compiler = shutil.which("clang") or shutil.which("gcc")
    if compiler is None:
        raise RuntimeError("clang or gcc is required for the compiler-generated ELF x86 32-bit fixture")
    target_flags = ["-target", "i386-linux-gnu"] if Path(compiler).name == "clang" else ["-m32"]
    source = tmp_path / "x86_32_compiler_generated.c"
    source.write_text(
        "typedef unsigned int u32;\n"
        "__attribute__((noinline, used)) static u32 compute(u32 value) {\n"
        "    volatile u32 result = value;\n"
        '    __asm__ volatile ("movl %0, %0" : "+a"(value));\n'
        "    if (result < 40) result += 5;\n"
        "    if (result > 100) result -= 7;\n"
        "    return result + (value - value);\n"
        "}\n"
        "__attribute__((noreturn, used)) void _start(void) {\n"
        "    u32 status = compute(42);\n"
        '    __asm__ volatile ("int $0x80" : : "a"(1), "b"(status) : "memory");\n'
        "    __builtin_unreachable();\n"
        "}\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "x86_32_compiler_generated"
    linker_flags = ["-fuse-ld=lld"] if platform.system() == "Darwin" else []
    run_command(
        [
            compiler,
            *target_flags,
            "-O2",
            "-fno-pie",
            "-fno-stack-protector",
            "-nostdlib",
            "-static",
            *linker_flags,
            "-Wl,-e,_start",
            "-Wl,--build-id=none",
            "-o",
            binary_path,
            source,
        ],
        check=True,
        text=True,
    )
    return binary_path


def _elf32_file_offset(path: Path, address: int, size: int) -> int:
    raw = path.read_bytes()
    program_header_offset = struct.unpack_from("<I", raw, _ELF32_PROGRAM_HEADER_OFFSET_OFFSET)[0]
    program_header_size = struct.unpack_from("<H", raw, _ELF32_PROGRAM_HEADER_SIZE_OFFSET)[0]
    program_header_count = struct.unpack_from("<H", raw, _ELF32_PROGRAM_HEADER_COUNT_OFFSET)[0]
    load_segments = [
        struct.unpack_from("<IIIIIIII", raw, program_header_offset + index * program_header_size)
        for index in range(program_header_count)
    ]
    load_base = min(header[2] for header in load_segments if header[0] == _ELF_PT_LOAD)
    for segment_type, file_offset, virtual_address, _, file_size, _, _, _ in load_segments:
        if segment_type != _ELF_PT_LOAD:
            continue
        if virtual_address <= address and address + size <= virtual_address + file_size:
            return file_offset + address - virtual_address
        rebased_address = virtual_address - load_base
        if rebased_address <= address and address + size <= rebased_address + file_size:
            return file_offset + address - rebased_address
    raise ValueError(f"ELF32 address 0x{address:x} with size {size} is not file-backed")


def test_elf_x86_32_api_hashing_trampoline_preserves_native_exit_code(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="api_hashing")

    def execute() -> tuple[int, str, str]:
        if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
            result = run_command([binary_path], text=True, timeout=30)
            return result.returncode, result.stdout, result.stderr
        return _emulate_elf32_exit_code(binary_path), "", ""

    original = execute()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        functions = binary.r2.cmdj("aflj") or []
        api_write = next((row for row in functions if "api_write" in row.get("name", "")), None)
        if api_write is None:
            raise AssertionError(f"ELF x86-32 fixture did not expose api_write: {functions!r}")
        api_hashing = APIHashingPass(config={"seed": 20261203})
        with patch.object(
            api_hashing,
            "_find_imports",
            return_value=[{"name": "write", "address": api_write["addr"]}],
        ):
            result = api_hashing.apply(binary)

    mutated = execute()
    expect(result["imports_hashed"] == 1, f"ELF x86-32 API hashing did not patch a call: {result!r}")
    expect(
        original == mutated == (42, "", ""),
        f"ELF x86-32 API hashing changed native execution: {original=}, {mutated=}, {result=}",
    )


def test_elf_x86_32_import_obfuscation_preserves_native_exit_code(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="api_hashing")

    def execute() -> tuple[int, str, str]:
        if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
            result = run_command([binary_path], text=True, timeout=30)
            return result.returncode, result.stdout, result.stderr
        return _emulate_elf32_exit_code(binary_path), "", ""

    original = execute()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        functions = binary.r2.cmdj("aflj") or []
        api_write = next((row for row in functions if "api_write" in row.get("name", "")), None)
        if api_write is None:
            raise AssertionError(f"ELF x86-32 fixture did not expose api_write: {functions!r}")
        import_obfuscation = ImportTableObfuscationPass(config={"probability": 1.0, "max_imports": 1})
        with patch.object(
            import_obfuscation,
            "_get_imports",
            return_value=[{"name": "api_write", "address": api_write["addr"]}],
        ):
            result = import_obfuscation.apply(binary)

    mutated = execute()
    expect(result["imports_obfuscated"] == 1, f"ELF x86-32 import obfuscation did not add a stub: {result!r}")
    expect(result["call_sites_patched"] == 1, f"ELF x86-32 import call was not redirected: {result!r}")
    expect(
        original == mutated == (42, "", ""),
        f"ELF x86-32 import obfuscation changed native execution: {original=}, {mutated=}, {result=}",
    )


def test_elf_x86_32_code_mobility_preserves_execution(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="code_mobility")

    def execute() -> tuple[int, str, str]:
        if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
            result = run_command([binary_path], text=True, timeout=30)
            return result.returncode, result.stdout, result.stderr
        return _emulate_elf32_exit_code(binary_path), "", ""

    original = execute()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = CodeMobilityPass(config={"probability": 1.0, "seed": 20261203}).apply(binary)

    mutated = execute()
    expect(result["blocks_moved"] > 0, f"ELF x86-32 code mobility moved no blocks: {result!r}")
    expect(
        original == mutated == (42, "", ""),
        f"ELF x86-32 code mobility changed execution: {original=}, {mutated=}, {result=}",
    )


def test_elf_x86_32_code_mobility_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="code_mobility")
    original_image = binary_path.read_bytes()
    original_exit_code = _execute_elf_x86_32_exit_code(binary_path)
    mutation_pass = CodeMobilityPass({"probability": 0.0, "seed": 20261203})

    with (
        patch("r2morph.mutations.code_mobility.random.random", return_value=0.0),
        Binary(binary_path, writable=True) as binary,
    ):
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["blocks_moved"] == 0, f"probability-zero ELF x86-32 code mobility moved blocks: {result!r}")
    expect(not mutation_pass.get_records(), "probability-zero ELF x86-32 code mobility retained mutation records")
    expect(binary_path.read_bytes() == original_image, "probability-zero ELF x86-32 code mobility changed the image")
    expect(
        _execute_elf_x86_32_exit_code(binary_path) == original_exit_code,
        "probability-zero ELF x86-32 code mobility changed execution",
    )


def test_elf_x86_32_code_mobility_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="code_mobility")
    original_image = binary_path.read_bytes()
    original_exit_code = _execute_elf_x86_32_exit_code(binary_path)
    partial_write_injected = False

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_injected
            previous = binary.read_bytes(address, len(data))
            if not partial_write_injected and data != previous:
                partial_write_injected = True
                expect(len(data) > 1, f"ELF x86-32 code mobility write is too short to split: {data!r}")
                expect(write_bytes(address, data[:1]), "could not inject partial ELF x86-32 code mobility write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = CodeMobilityPass({"probability": 1.0, "seed": 20261203})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_write_injected, "ELF x86-32 code mobility did not attempt a changed write")
    expect(result["blocks_moved"] == 0, f"partial ELF x86-32 code mobility write was accepted: {result!r}")
    expect(not mutation_pass.get_records(), "failed ELF x86-32 code mobility retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial ELF x86-32 code mobility write changed full image")
    expect(
        _execute_elf_x86_32_exit_code(binary_path) == original_exit_code,
        "ELF x86-32 code mobility rollback changed execution",
    )


def test_elf_x86_32_function_outlining_preserves_execution(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="function_outlining")

    def execute() -> tuple[int, str, str]:
        if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
            result = run_command([binary_path], text=True, timeout=30)
            return result.returncode, result.stdout, result.stderr
        return _emulate_elf32_exit_code(binary_path), "", ""

    original = execute()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = FunctionOutliningPass(config={"probability": 1.0, "seed": 20261203}).apply(binary)

    mutated = execute()
    expect(result["chunks_relocated"] > 0, f"ELF x86-32 function outlining relocated no chunks: {result!r}")
    expect(
        original == mutated == (42, "", ""),
        f"ELF x86-32 function outlining changed execution: {original=}, {mutated=}, {result=}",
    )


def test_elf_x86_32_function_outlining_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="function_outlining")
    original_image = binary_path.read_bytes()
    original_exit_code = _execute_elf_x86_32_exit_code(binary_path)
    mutation_pass = FunctionOutliningPass(config={"probability": 0.0, "seed": 20261203})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["chunks_relocated"] == 0, f"probability-zero ELF x86-32 outlining relocated chunks: {result!r}")
    expect(not mutation_pass.get_records(), "probability-zero ELF x86-32 outlining retained mutation records")
    expect(binary_path.read_bytes() == original_image, "probability-zero ELF x86-32 outlining changed the image")
    expect(
        _execute_elf_x86_32_exit_code(binary_path) == original_exit_code,
        "probability-zero ELF x86-32 outlining changed execution",
    )


def test_elf_x86_32_function_outlining_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="function_outlining")
    original_image = binary_path.read_bytes()
    original_exit_code = _execute_elf_x86_32_exit_code(binary_path)
    partial_write_attempted = False

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_attempted
            previous = binary.read_bytes(address, len(data))
            if not partial_write_attempted and data != previous:
                partial_write_attempted = True
                expect(len(data) > 1, f"ELF x86-32 outlining write is too short to split: {data!r}")
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = FunctionOutliningPass(config={"probability": 1.0, "seed": 20261203})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_write_attempted, "ELF x86-32 outlining did not attempt a changed write")
    expect(result["chunks_relocated"] == 0, f"partial ELF x86-32 outlining write was accepted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained ELF x86-32 outlining records")
    expect(binary_path.read_bytes() == original_image, "partial ELF x86-32 outlining write changed full image")
    expect(
        _execute_elf_x86_32_exit_code(binary_path) == original_exit_code,
        "ELF x86-32 outlining rollback changed execution",
    )


def test_elf_x86_32_function_outlining_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="function_outlining")
    original_image = binary_path.read_bytes()
    original_exit_code = _execute_elf_x86_32_exit_code(binary_path)
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = FunctionOutliningPass(config={"probability": 1.0, "max_functions": 1, "seed": 20261203})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "ELF x86-32 outlining did not reach validator rejection")
    expect(result["functions_outlined"] == 0 and result["chunks_relocated"] == 0, result)
    expect(not mutation_pass.get_records(), "validation rejection retained ELF x86-32 outlining records")
    expect(binary_path.read_bytes() == original_image, "validation rejection changed the full ELF x86-32 image")
    expect(
        _execute_elf_x86_32_exit_code(binary_path) == original_exit_code,
        "validation rejection changed ELF x86-32 execution",
    )


def test_elf_x86_32_function_outlining_validation_exception_restores_full_image(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="function_outlining")
    original_image = binary_path.read_bytes()
    original_exit_code = _execute_elf_x86_32_exit_code(binary_path)
    validation_calls: list[dict[str, object]] = []

    def raise_validation(_binary: Binary, record: dict[str, object]) -> SimpleNamespace:
        validation_calls.append(record)
        raise RuntimeError("forced ELF x86-32 FunctionOutlining validation failure")

    mutation_pass = FunctionOutliningPass(config={"probability": 1.0, "max_functions": 1, "seed": 20261203})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=raise_validation,
        ),
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        with pytest.raises(RuntimeError, match="forced ELF x86-32 FunctionOutlining validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "ELF x86-32 outlining did not reach validation exception")
    expect(not mutation_pass.get_records(), "validation exception retained ELF x86-32 outlining records")
    expect(binary_path.read_bytes() == original_image, "validation exception changed the full ELF x86-32 image")
    expect(
        _execute_elf_x86_32_exit_code(binary_path) == original_exit_code,
        "validation exception changed ELF x86-32 execution",
    )


def test_elf_x86_32_polymorphic_engine_preserves_execution(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, complex_fixture=True)

    def execute() -> tuple[int, str, str]:
        if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
            result = run_command([binary_path], text=True, timeout=30)
            return result.returncode, result.stdout, result.stderr
        return _emulate_elf32_exit_code(binary_path), "", ""

    original = execute()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        polymorphic = PolymorphicEnginePass(
            config={
                # This seed selects the first engine stage and a legal
                # instruction substitution within that stage.
                "seed": 4,
                "force_different": True,
                "max_iterations": 10,
                "enable_pattern_substitution": False,
                "enable_dead_code": False,
                "enable_reordering": False,
                "enable_flattening": False,
                "enable_virtualization": False,
                "enable_string_obfuscation": False,
            }
        )
        polymorphic.engine.mutations["InstructionSubstitution"].probability = 1.0
        result = polymorphic.apply(binary)

    mutated = execute()
    expect(result["mutations_applied"] > 0, f"ELF x86-32 polymorphic engine made no change: {result!r}")
    expect(
        original == mutated == (42, "", ""),
        f"ELF x86-32 polymorphic engine changed execution: {original=}, {mutated=}, {result=}",
    )


@pytest.mark.integration
def test_elf_x86_32_polymorphic_engine_disabled_stages_are_full_file_noop(tmp_path: Path) -> None:
    fixture = _build_x86_32_elf(tmp_path, complex_fixture=True)
    assert_disabled_profile_is_full_file_noop(fixture, tmp_path)


@pytest.mark.integration
def test_elf_x86_32_polymorphic_engine_partial_write_restores_full_file(tmp_path: Path) -> None:
    fixture = _build_x86_32_elf(tmp_path, complex_fixture=True)
    config = {
        "seed": 4,
        "force_different": True,
        "max_iterations": 10,
        "enable_substitution": True,
        "enable_pattern_substitution": False,
        "enable_dead_code": False,
        "enable_reordering": False,
        "enable_flattening": False,
        "enable_virtualization": False,
        "enable_string_obfuscation": False,
        "enable_mobility": False,
        "enable_outlining": False,
    }
    assert_partial_write_restores_full_file(fixture, tmp_path, config, "InstructionSubstitution")


@pytest.mark.integration
def test_elf_x86_32_polymorphic_engine_validation_rejection_restores_full_file(tmp_path: Path) -> None:
    fixture = _build_x86_32_elf(tmp_path, complex_fixture=True)
    config = {
        "seed": 4,
        "force_different": True,
        "max_iterations": 10,
        "enable_substitution": True,
        "enable_pattern_substitution": False,
        "enable_dead_code": False,
        "enable_reordering": False,
        "enable_flattening": False,
        "enable_virtualization": False,
        "enable_string_obfuscation": False,
        "enable_mobility": False,
        "enable_outlining": False,
    }
    assert_validation_rejection_restores_full_file(fixture, tmp_path, config, "InstructionSubstitution")


def test_elf_x86_32_pattern_substitution_preserves_execution(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="pattern")

    def execute() -> tuple[int, bytes, bytes]:
        if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
            result = run_command([binary_path], timeout=30)
            return result.returncode, result.stdout, result.stderr
        return _emulate_elf32_exit_code(binary_path), b"", b""

    original = execute()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = PatternSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 20, "seed": 0}).apply(
            binary
        )

    mutated = execute()
    expect(
        result["mutations_applied"] > 0 and original == mutated == (42, b"", b""),
        f"ELF x86-32 pattern substitution changed execution: {result=}, {original=}, {mutated=}",
    )


def test_elf_x86_32_pattern_substitution_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="pattern")
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        mutation_pass = PatternSubstitutionPass({"probability": 0.0, "max_substitutions_per_function": 1, "seed": 0})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 changed ELF x86-32 patterns: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF x86-32 pattern records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF x86-32 image")


def test_elf_x86_32_pattern_substitution_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="pattern")
    original_image = binary_path.read_bytes()
    attempted_writes: set[tuple[int, int]] = set()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            key = (address, len(data))
            if key not in attempted_writes:
                attempted_writes.add(key)
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            return bool(write_bytes(address, data))

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 1, "seed": 0})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(attempted_writes, "ELF x86-32 PatternSubstitution did not exercise a partial write")
    expect(result["mutations_applied"] == 0, f"partial ELF x86-32 pattern write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial ELF x86-32 pattern write retained records")
    expect(binary_path.read_bytes() == original_image, "partial ELF x86-32 pattern write changed the full image")


def test_elf_x86_32_pattern_substitution_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    original_path = _build_x86_32_elf(tmp_path, fixture="pattern")
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "elf-x86-32-pattern-substitution-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = PatternSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 1, "seed": 0})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"rejected ELF x86-32 pattern mutation was counted: {result!r}")
    expect(validation_calls, "ELF x86-32 PatternSubstitution did not reach mutation validation")
    expect(not mutation_pass.get_records(), "validation rejection retained ELF x86-32 pattern records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full ELF x86-32 image")


def test_elf_x86_32_data_flow_mutation_preserves_execution(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="data_flow")

    def execute() -> int:
        if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
            return run_command([binary_path], timeout=30).returncode
        return _emulate_elf32_exit_code(binary_path)

    original_exit_code = execute()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261203}).apply(
            binary
        )

    mutated_exit_code = execute()
    expect(result["mutations_applied"] > 0, f"ELF x86-32 data-flow mutation made no change: {result!r}")
    expect(result["liveness_analysis_used"] > 0 and result["use_liveness"] is True)
    expect(
        (original_exit_code, mutated_exit_code) == (42, 42),
        f"ELF x86-32 data-flow mutation changed emulated execution: {original_exit_code} -> {mutated_exit_code}",
    )


def test_elf_x86_32_data_flow_mutation_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="data_flow")
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        mutation_pass = DataFlowMutationPass({"probability": 0.0, "max_mutations_per_function": 1, "seed": 20261203})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 changed ELF x86-32 data flow: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF x86-32 data-flow records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF x86-32 image")


def test_elf_x86_32_data_flow_mutation_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="data_flow")
    original_image = binary_path.read_bytes()
    attempted_writes: set[tuple[int, int]] = set()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            key = (address, len(data))
            if key not in attempted_writes:
                attempted_writes.add(key)
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            return bool(write_bytes(address, data))

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 1, "seed": 20261203})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(attempted_writes, "ELF x86-32 DataFlowMutation did not exercise a partial write")
    expect(result["mutations_applied"] == 0, f"partial ELF x86-32 data-flow write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial ELF x86-32 data-flow write retained records")
    expect(binary_path.read_bytes() == original_image, "partial ELF x86-32 data-flow write changed the full image")


def test_elf_x86_32_data_flow_mutation_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    original_path = _build_x86_32_elf(tmp_path, fixture="data_flow")
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "elf-x86-32-data-flow-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 1, "seed": 20261203})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"rejected ELF x86-32 data-flow mutation was counted: {result!r}")
    expect(validation_calls, "ELF x86-32 DataFlowMutation did not reach mutation validation")
    expect(not mutation_pass.get_records(), "validation rejection retained ELF x86-32 data-flow records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full ELF x86-32 image")


def test_elf_x86_32_anti_disassembly_preserves_exit_code(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="anti_disassembly")

    def execute() -> int:
        if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
            return run_command([binary_path], timeout=30).returncode
        return _emulate_elf32_exit_code(binary_path)

    original_exit_code = execute()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4}).apply(binary)

    mutated_exit_code = execute()
    expect(result["total_injections"] > 0, f"ELF x86-32 anti-disassembly made no change: {result!r}")
    expect(
        (original_exit_code, mutated_exit_code) == (42, 42),
        f"ELF x86-32 anti-disassembly changed execution: {original_exit_code} -> {mutated_exit_code}",
    )


def test_elf_x86_32_anti_disassembly_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="anti_disassembly")
    original_image = binary_path.read_bytes()
    mutation_pass = AntiDisassemblyPass({"probability": 0.0, "max_injections": 1, "seed": 4})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["total_injections"] == 0, f"probability=0 injected an ELF x86-32 decoy: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF x86-32 anti-disassembly records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF x86-32 image")


def test_elf_x86_32_anti_disassembly_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="anti_disassembly")
    original_image = binary_path.read_bytes()
    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
    attempted_writes: set[tuple[int, int]] = set()
    original_ranges: dict[tuple[int, int], bytes] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            key = (address, len(data))
            if key not in attempted_writes:
                original_ranges[key] = binary.read_bytes(address, len(data))
                attempted_writes.add(key)
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            if data == original_ranges.get(key):
                return write_bytes(address, data)
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(attempted_writes, "ELF x86-32 anti-disassembly did not exercise a partial write")
    expect(result["total_injections"] == 0, f"partial ELF x86-32 decoy was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained ELF x86-32 records")
    expect(binary_path.read_bytes() == original_image, "partial write changed the full ELF x86-32 image")
    expect(
        _execute_elf_x86_32_exit_code(binary_path) == _ELF32_EXPECTED_SUCCESS_EXIT,
        "partial-write rollback changed ELF x86-32 execution",
    )


def test_elf_x86_32_anti_disassembly_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="anti_disassembly")
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, object]] = []
    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "ELF x86-32 anti-disassembly did not reach validator rejection")
    expect(result["total_injections"] == 0, f"rejected ELF x86-32 decoy was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained ELF x86-32 records")
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the full ELF x86-32 image")
    expect(
        _execute_elf_x86_32_exit_code(binary_path) == _ELF32_EXPECTED_SUCCESS_EXIT,
        "validator rollback changed ELF x86-32 execution",
    )


def _execute_elf_x86_32_exit_code(binary_path: Path) -> int:
    if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
        return run_command([binary_path], timeout=30).returncode
    return _emulate_elf32_exit_code(binary_path)


def test_elf_x86_32_short_jump_patching_preserves_flags_and_exit_code(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="short_jump")

    original_exit_code = _execute_elf_x86_32_exit_code(binary_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = ShortJumpPatchingPass({"probability": 1.0, "seed": 4}).apply(binary)

    mutated_exit_code = _execute_elf_x86_32_exit_code(binary_path)
    expect(result["total_patched"] == 1, f"ELF x86-32 short jump was not patched: {result!r}")
    expect(
        (original_exit_code, mutated_exit_code) == (1, 1),
        f"ELF x86-32 short-jump patch changed flags or execution: {original_exit_code} -> {mutated_exit_code}",
    )


def test_elf_x86_32_short_jump_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="short_jump")
    original_image = binary_path.read_bytes()
    original_exit_code = _execute_elf_x86_32_exit_code(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        mutation_pass = ShortJumpPatchingPass({"probability": 0.0, "seed": 4})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["total_patched"] == 0, f"zero-probability short jump mutated the ELF: {result!r}")
    expect(not mutation_pass.get_records(), "zero-probability short jump created mutation records")
    expect(binary_path.read_bytes() == original_image, "zero-probability short jump changed the full ELF image")
    expect(_execute_elf_x86_32_exit_code(binary_path) == original_exit_code, "no-op changed ELF x86-32 execution")


def test_elf_x86_32_short_jump_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="short_jump")
    original_image = binary_path.read_bytes()
    original_exit_code = _execute_elf_x86_32_exit_code(binary_path)
    injected = False

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal injected
            if not injected:
                injected = True
                expect(write_bytes(address, data[:1]), "could not inject partial ELF x86-32 write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 4})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(injected, "ELF x86-32 short-jump fixture did not attempt a patch write")
    expect(result["total_patched"] == 0, f"partial ELF x86-32 patch was accepted: {result!r}")
    expect(not mutation_pass.get_records(), "failed ELF x86-32 patch created mutation records")
    expect(binary_path.read_bytes() == original_image, "partial ELF x86-32 patch changed full image bytes")
    expect(_execute_elf_x86_32_exit_code(binary_path) == original_exit_code, "rollback changed ELF x86-32 execution")


def test_elf_x86_32_stack_strings_preserves_exit_code(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="stack_strings")

    def execute() -> int:
        if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
            return run_command([binary_path], timeout=30).returncode
        return _emulate_elf32_exit_code(binary_path)

    original_exit_code = execute()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = StackStringsPass({"probability": 1.0, "seed": 4, "interleave_junk": False}).apply(binary)

    mutated_exit_code = execute()
    expect(result["strings_transformed"] == 1, f"ELF x86-32 stack string was not rewritten: {result!r}")
    expect(
        (original_exit_code, mutated_exit_code) == (42, 42),
        f"ELF x86-32 stack-string rewrite changed execution: {original_exit_code} -> {mutated_exit_code}",
    )


def test_elf_x86_32_stack_strings_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="stack_strings")
    original_image = binary_path.read_bytes()
    original_exit_code = _emulate_elf32_exit_code(binary_path)
    mutation_pass = StackStringsPass({"probability": 0.0, "seed": 4, "interleave_junk": False})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["strings_transformed"] == 0, f"probability-zero ELF x86-32 stack strings transformed: {result!r}")
    expect(not mutation_pass.get_records(), "probability-zero ELF x86-32 stack strings retained mutation records")
    expect(binary_path.read_bytes() == original_image, "probability-zero ELF x86-32 stack strings changed full image")
    expect(
        _emulate_elf32_exit_code(binary_path) == original_exit_code,
        "probability-zero ELF x86-32 stack strings changed execution",
    )


def test_elf_x86_32_stack_strings_rejects_multiple_references_without_writes(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="stack_strings_duplicate_reference")
    original_image = binary_path.read_bytes()
    original_exit_code = _emulate_elf32_exit_code(binary_path)
    mutation_pass = StackStringsPass({"probability": 1.0, "seed": 4, "interleave_junk": False})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["strings_transformed"] == 0, f"multiply referenced ELF x86-32 string was rewritten: {result!r}")
    expect(result["strings_skipped"] == 1, f"multiply referenced ELF x86-32 string was not skipped: {result!r}")
    expect(not mutation_pass.get_records(), "rejected ELF x86-32 stack string created mutation records")
    expect(binary_path.read_bytes() == original_image, "rejected multiply referenced string changed full image")
    expect(
        _emulate_elf32_exit_code(binary_path) == original_exit_code,
        "rejected multiply referenced string changed execution",
    )


def test_elf_x86_32_stack_strings_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="stack_strings")
    original_image = binary_path.read_bytes()
    original_exit_code = _emulate_elf32_exit_code(binary_path)
    partial_write_attempted = False

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_attempted
            previous = binary.read_bytes(address, len(data))
            if not partial_write_attempted and data != previous:
                partial_write_attempted = True
                expect(len(data) > 1, f"ELF x86-32 stack-string write is too short to split: {data!r}")
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = StackStringsPass({"probability": 1.0, "seed": 4, "interleave_junk": False})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_write_attempted, "ELF x86-32 stack strings did not attempt a changed write")
    expect(result["strings_transformed"] == 0, f"partial ELF x86-32 stack-string write was accepted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained ELF x86-32 stack-string records")
    expect(binary_path.read_bytes() == original_image, "partial ELF x86-32 stack-string write changed full image")
    expect(
        _emulate_elf32_exit_code(binary_path) == original_exit_code,
        "ELF x86-32 stack-string rollback changed execution",
    )


def test_elf_x86_32_stack_strings_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="stack_strings")
    original_image = binary_path.read_bytes()
    original_exit_code = _emulate_elf32_exit_code(binary_path)
    validations: list[dict[str, object]] = []
    mutation_pass = StackStringsPass({"probability": 1.0, "seed": 4, "interleave_junk": False})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        )
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "ELF x86-32 stack strings bypassed its configured validator")
    expect(result["strings_transformed"] == 0, f"ELF x86-32 stack string survived validation rejection: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained ELF x86-32 stack-string records")
    expect(binary_path.read_bytes() == original_image, "validation rejection changed the full ELF x86-32 image")
    expect(
        _emulate_elf32_exit_code(binary_path) == original_exit_code,
        "validation rejection changed ELF x86-32 stack-string execution",
    )


def test_elf_x86_32_stack_strings_validator_exception_restores_full_image(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="stack_strings")
    original_image = binary_path.read_bytes()
    original_exit_code = _emulate_elf32_exit_code(binary_path)
    validations: list[dict[str, object]] = []

    def fail_validation(_binary: Binary, record: dict[str, object]) -> SimpleNamespace:
        validations.append(record)
        raise RuntimeError("injected ELF x86-32 StackStrings validation failure")

    mutation_pass = StackStringsPass({"probability": 1.0, "seed": 4, "interleave_junk": False})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=fail_validation,
        )
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations and result["strings_transformed"] == 0, {"validations": validations, "result": result})
    expect(not mutation_pass.get_records(), "validator exception retained ELF x86-32 stack-string records")
    expect(binary_path.read_bytes() == original_image, "validator exception changed the full ELF x86-32 image")
    expect(
        _emulate_elf32_exit_code(binary_path) == original_exit_code,
        "validator exception changed ELF x86-32 stack-string execution",
    )


def test_elf_x86_32_opaque_predicates_preserve_exit_code(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="opaque_predicates")

    def execute() -> int:
        if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
            return run_command([binary_path], timeout=30).returncode
        return _emulate_elf32_exit_code(binary_path)

    original_exit_code = execute()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = OpaquePredicatePass({"max_predicates_per_function": 1, "probability": 1.0, "seed": 4}).apply(binary)

    mutated_exit_code = execute()
    expect(result["mutations_applied"] > 0, f"ELF x86-32 opaque predicate was not inserted: {result!r}")
    expect(
        (original_exit_code, mutated_exit_code) == (42, 42),
        f"ELF x86-32 opaque predicate changed execution: {original_exit_code} -> {mutated_exit_code}",
    )


def test_elf_x86_32_opaque_predicates_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="opaque_predicates")
    original_image = binary_path.read_bytes()
    mutation_pass = OpaquePredicatePass({"max_predicates_per_function": 1, "probability": 0.0, "seed": 4})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 added an ELF x86-32 predicate: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF x86-32 opaque-predicate records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF x86-32 image")


def test_elf_x86_32_opaque_predicates_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="opaque_predicates")
    original_image = binary_path.read_bytes()
    mutation_pass = OpaquePredicatePass({"max_predicates_per_function": 1, "probability": 1.0, "seed": 4})
    partial_write_attempted = False
    original_ranges: dict[tuple[int, int], bytes] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_attempted
            key = (address, len(data))
            if not partial_write_attempted:
                original_ranges[key] = binary.read_bytes(address, len(data))
                partial_write_attempted = True
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            if data == original_ranges.get(key):
                return write_bytes(address, data)
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_write_attempted, "ELF x86-32 opaque predicates did not exercise a partial write")
    expect(result["mutations_applied"] == 0, f"partial ELF x86-32 predicate was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained ELF x86-32 predicate records")
    expect(binary_path.read_bytes() == original_image, "partial write changed the full ELF x86-32 image")
    expect(
        _execute_elf_x86_32_exit_code(binary_path) == _ELF32_EXPECTED_SUCCESS_EXIT,
        "partial-write rollback changed ELF x86-32 execution",
    )


def test_elf_x86_32_opaque_predicates_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="opaque_predicates")
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, object]] = []
    mutation_pass = OpaquePredicatePass({"max_predicates_per_function": 1, "probability": 1.0, "seed": 4})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "ELF x86-32 opaque predicates did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"rejected ELF x86-32 predicate was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained ELF x86-32 predicate records")
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the full ELF x86-32 image")
    expect(
        _execute_elf_x86_32_exit_code(binary_path) == _ELF32_EXPECTED_SUCCESS_EXIT,
        "validator rollback changed ELF x86-32 execution",
    )


def test_elf_x86_32_control_flow_flattening_preserves_exit_code(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="control_flow_flattening")

    def execute() -> int:
        if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
            return run_command([binary_path], timeout=30).returncode
        return _emulate_elf32_exit_code(binary_path)

    original_exit_code = execute()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = ControlFlowFlatteningPass(
            {
                "max_functions_to_flatten": 1,
                "min_blocks_required": 3,
                "opaque_predicate_density": 4,
                "probability": 1.0,
                "seed": 7,
            }
        ).apply(binary)

    mutated_exit_code = execute()
    expect(result["mutations_applied"] > 0, f"ELF x86-32 CFF made no transformation: {result!r}")
    expect(
        (original_exit_code, mutated_exit_code) == (42, 42),
        f"ELF x86-32 CFF changed execution: {original_exit_code} -> {mutated_exit_code}",
    )


def _elf_x86_32_cff_pass(probability: float = 1.0) -> ControlFlowFlatteningPass:
    return ControlFlowFlatteningPass(
        {
            "max_functions_to_flatten": 1,
            "min_blocks_required": 3,
            "opaque_predicate_density": 1,
            "probability": probability,
            "seed": 7,
        }
    )


def test_elf_x86_32_control_flow_flattening_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="control_flow_flattening")
    original_image = binary_path.read_bytes()
    mutation_pass = _elf_x86_32_cff_pass(probability=0.0)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 flattened ELF x86-32 code: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF x86-32 CFF records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF x86-32 image")


def test_elf_x86_32_control_flow_flattening_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="control_flow_flattening")
    original_image = binary_path.read_bytes()
    attempted_writes: set[tuple[int, int]] = set()
    original_ranges: dict[tuple[int, int], bytes] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            key = (address, len(data))
            if key not in attempted_writes:
                original_ranges[key] = binary.read_bytes(address, len(data))
                attempted_writes.add(key)
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            if data == original_ranges.get(key):
                return bool(write_bytes(address, data))
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _elf_x86_32_cff_pass()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(attempted_writes, "ELF x86-32 CFF did not exercise a partial write")
    expect(result["mutations_applied"] == 0, f"partial ELF x86-32 CFF write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial ELF x86-32 CFF write retained records")
    expect(binary_path.read_bytes() == original_image, "partial ELF x86-32 CFF write changed the full image")


def test_elf_x86_32_control_flow_flattening_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    original_path = _build_x86_32_elf(tmp_path, fixture="control_flow_flattening")
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "elf-x86-32-cff-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = _elf_x86_32_cff_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"rejected ELF x86-32 CFF was counted: {result!r}")
    expect(validation_calls, "ELF x86-32 CFF did not reach mutation validation")
    expect(not mutation_pass.get_records(), "validation rejection retained ELF x86-32 CFF records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full ELF x86-32 image")


def _emulate_elf32_exit_code(binary_path: Path) -> int:
    raw = binary_path.read_bytes()
    entry = struct.unpack_from("<I", raw, _ELF32_ENTRY_OFFSET)[0]
    program_header_offset = struct.unpack_from("<I", raw, _ELF32_PROGRAM_HEADER_OFFSET_OFFSET)[0]
    program_header_size = struct.unpack_from("<H", raw, _ELF32_PROGRAM_HEADER_SIZE_OFFSET)[0]
    program_header_count = struct.unpack_from("<H", raw, _ELF32_PROGRAM_HEADER_COUNT_OFFSET)[0]
    machine = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
    mapped_pages: set[int] = set()

    for index in range(program_header_count):
        offset = program_header_offset + index * program_header_size
        header = struct.unpack_from("<IIIIIIII", raw, offset)
        segment_type, file_offset, address, _, file_size, memory_size, _, _ = header
        if segment_type != _ELF_PT_LOAD:
            continue
        start = address & ~(_ELF_PAGE_SIZE - 1)
        end = (address + max(file_size, memory_size) + _ELF_PAGE_SIZE - 1) & ~(_ELF_PAGE_SIZE - 1)
        for page in range(start, end, _ELF_PAGE_SIZE):
            if page not in mapped_pages:
                machine.mem_map(page, _ELF_PAGE_SIZE)
                mapped_pages.add(page)
        machine.mem_write(address, raw[file_offset : file_offset + file_size])

    machine.mem_map(_ELF32_STACK_BASE, _ELF32_STACK_SIZE)
    machine.reg_write(x86_const.UC_X86_REG_ESP, _ELF32_STACK_BASE + _ELF32_STACK_SIZE // 2)
    exit_codes: list[int] = []

    def capture_exit(emulator: unicorn.Uc, interrupt: int, _user_data: object) -> None:
        if interrupt != _ELF32_SYSCALL_INTERRUPT or emulator.reg_read(x86_const.UC_X86_REG_EAX) != _ELF32_EXIT_SYSCALL:
            raise RuntimeError(f"unexpected ELF32 interrupt {interrupt}")
        exit_codes.append(emulator.reg_read(x86_const.UC_X86_REG_EBX) & 0xFF)
        emulator.emu_stop()

    machine.hook_add(unicorn.UC_HOOK_INTR, capture_exit)
    machine.emu_start(entry, 0, count=_ELF32_INSTRUCTION_LIMIT)
    if not exit_codes:
        raise RuntimeError("ELF32 execution did not reach sys_exit")
    return exit_codes[0]


def _build_test_or_substitution_fixture(tmp_path: Path) -> Path:
    return _build_x86_32_elf(tmp_path, fixture="instruction_substitution_test_or")


def _build_test_and_substitution_fixture(tmp_path: Path) -> Path:
    return _build_x86_32_elf(tmp_path, fixture="instruction_substitution_test_and")


def _build_or_test_substitution_fixture(tmp_path: Path) -> Path:
    return _build_x86_32_elf(tmp_path, fixture="instruction_substitution_or_test")


def _build_mov_zero_substitution_fixture(tmp_path: Path) -> Path:
    return _build_x86_32_elf(tmp_path, fixture="instruction_substitution_mov_zero")


def _build_add_inc_substitution_fixture(tmp_path: Path, register: str = "eax", *, live_cf: bool = False) -> Path:
    fixture = "instruction_substitution_add_inc_live_cf" if live_cf else "instruction_substitution_add_inc"
    return _build_x86_32_elf(tmp_path, fixture=fixture, registers={"add_inc": register})


def _build_sub_dec_substitution_fixture(tmp_path: Path, register: str = "eax", *, live_cf: bool = False) -> Path:
    fixture = "instruction_substitution_sub_dec_live_cf" if live_cf else "instruction_substitution_sub_dec"
    return _build_x86_32_elf(tmp_path, fixture=fixture, registers={"sub_dec": register})


def _build_mov_one_substitution_fixture(tmp_path: Path, register: str = "eax", *, live_cf: bool = False) -> Path:
    fixture = "instruction_substitution_mov_one_live_cf" if live_cf else "instruction_substitution_mov_one"
    return _build_x86_32_elf(tmp_path, fixture=fixture, registers={"mov_one": register})


def _build_self_move_substitution_fixture(tmp_path: Path) -> Path:
    return _build_x86_32_elf(tmp_path, fixture="instruction_substitution_self_move")


def _build_xor_sub_zero_substitution_fixture(tmp_path: Path, register: str = "ebx") -> Path:
    return _build_x86_32_elf(
        tmp_path,
        fixture="instruction_substitution_xor_sub_zero",
        registers={"xor_sub_zero": register},
    )


def _restrict_to_mov_zero_compute(binary: Binary, monkeypatch: pytest.MonkeyPatch) -> None:
    function = next(
        function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
    )
    function_address = int(function.get("offset", function.get("addr", 0)))
    instructions = binary.get_function_disasm(function_address)
    candidate = next(
        instruction
        for instruction in instructions
        if " ".join(str(instruction.get("disasm", "")).lower().replace("movl", "mov").split())
        in {"mov eax, 0", "mov eax, 0x0"}
    )
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    monkeypatch.setattr(
        binary,
        "get_function_disasm",
        lambda address: [candidate] if address == function_address else [],
    )


def _restrict_to_add_one_compute(
    binary: Binary, monkeypatch: pytest.MonkeyPatch, register: str = "eax", *, live_cf: bool = False
) -> None:
    function = next(
        function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
    )
    function_address = int(function.get("offset", function.get("addr", 0)))
    instructions = binary.get_function_disasm(function_address)
    candidate_index = next(
        index
        for index, instruction in enumerate(instructions)
        if " ".join(str(instruction.get("disasm", "")).lower().replace("addl", "add").split()) == f"add {register}, 1"
    )
    selected_instructions = instructions[candidate_index : candidate_index + (2 if live_cf else 1)]
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    monkeypatch.setattr(
        binary,
        "get_function_disasm",
        lambda address: selected_instructions if address == function_address else [],
    )


def _restrict_to_sub_one_compute(
    binary: Binary, monkeypatch: pytest.MonkeyPatch, register: str = "eax", *, live_cf: bool = False
) -> None:
    function = next(
        function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
    )
    function_address = int(function.get("offset", function.get("addr", 0)))
    instructions = binary.get_function_disasm(function_address)
    candidate_index = next(
        index
        for index, instruction in enumerate(instructions)
        if " ".join(str(instruction.get("disasm", "")).lower().replace("subl", "sub").split()) == f"sub {register}, 1"
    )
    selected_instructions = instructions[candidate_index : candidate_index + (2 if live_cf else 1)]
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    monkeypatch.setattr(
        binary,
        "get_function_disasm",
        lambda address: selected_instructions if address == function_address else [],
    )


def _restrict_to_mov_one_compute(
    binary: Binary, monkeypatch: pytest.MonkeyPatch, register: str = "eax", *, live_cf: bool = False
) -> None:
    function = next(
        function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
    )
    function_address = int(function.get("offset", function.get("addr", 0)))
    instructions = binary.get_function_disasm(function_address)
    candidate_index = next(
        index
        for index, instruction in enumerate(instructions)
        if " ".join(str(instruction.get("disasm", "")).lower().replace("movl", "mov").split()) == f"mov {register}, 1"
    )
    selected_instructions = instructions[candidate_index : candidate_index + (2 if live_cf else 1)]
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    monkeypatch.setattr(
        binary,
        "get_function_disasm",
        lambda address: selected_instructions if address == function_address else [],
    )


def _restrict_to_self_move_compute(binary: Binary, monkeypatch: pytest.MonkeyPatch) -> None:
    function = next(
        function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
    )
    function_address = int(function.get("offset", function.get("addr", 0)))
    instructions = binary.get_function_disasm(function_address)
    candidate = next(
        instruction
        for instruction in instructions
        if " ".join(str(instruction.get("disasm", "")).lower().replace("movl", "mov").split()) == "mov ebx, ebx"
    )
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    monkeypatch.setattr(
        binary,
        "get_function_disasm",
        lambda address: [candidate] if address == function_address else [],
    )


def _restrict_to_xor_sub_zero_compute(binary: Binary, monkeypatch: pytest.MonkeyPatch, register: str = "ebx") -> None:
    function = next(
        function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
    )
    function_address = int(function.get("offset", function.get("addr", 0)))
    instructions = binary.get_function_disasm(function_address)
    candidate = next(
        instruction
        for instruction in instructions
        if " ".join(str(instruction.get("disasm", "")).lower().replace("xorl", "xor").split())
        == f"xor {register}, {register}"
    )
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    monkeypatch.setattr(
        binary,
        "get_function_disasm",
        lambda address: [candidate] if address == function_address else [],
    )


def _new_test_or_substitution_pass(probability: float = 1.0) -> InstructionSubstitutionPass:
    return InstructionSubstitutionPass(
        {
            "max_substitutions_per_function": 1,
            "probability": probability,
            "force_different": True,
            "strict_size": True,
            "seed": 20261215,
        }
    )


def _new_mov_zero_substitution_pass(probability: float = 1.0) -> InstructionSubstitutionPass:
    return InstructionSubstitutionPass(
        {
            "max_substitutions_per_function": 1,
            "probability": probability,
            "force_different": True,
            "seed": 20261216,
        }
    )


def _new_add_inc_substitution_pass(probability: float = 1.0) -> InstructionSubstitutionPass:
    return InstructionSubstitutionPass(
        {
            "max_substitutions_per_function": 1,
            "probability": probability,
            "force_different": True,
            "seed": 20261216,
        }
    )


def _new_sub_dec_substitution_pass(probability: float = 1.0) -> InstructionSubstitutionPass:
    return InstructionSubstitutionPass(
        {
            "max_substitutions_per_function": 1,
            "probability": probability,
            "force_different": True,
            "seed": 20261217,
        }
    )


def _new_mov_one_substitution_pass(probability: float = 1.0) -> InstructionSubstitutionPass:
    return InstructionSubstitutionPass(
        {
            "max_substitutions_per_function": 1,
            "probability": probability,
            "force_different": True,
            "seed": 20261218,
        }
    )


def _new_self_move_substitution_pass(probability: float = 1.0) -> InstructionSubstitutionPass:
    return InstructionSubstitutionPass(
        {
            "max_substitutions_per_function": 1,
            "probability": probability,
            "force_different": True,
            "seed": 20261219,
        }
    )


def _new_xor_sub_zero_substitution_pass(probability: float = 1.0) -> InstructionSubstitutionPass:
    return InstructionSubstitutionPass(
        {
            "max_substitutions_per_function": 1,
            "probability": probability,
            "force_different": True,
            "seed": 20261220,
        }
    )


def _force_add_one_to_inc(monkeypatch: pytest.MonkeyPatch, register: str = "eax") -> None:
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: f"inc {register}" if f"inc {register}" in equivalents else equivalents[0],
    )


def _force_sub_one_to_dec(monkeypatch: pytest.MonkeyPatch, register: str = "eax") -> None:
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: f"dec {register}" if f"dec {register}" in equivalents else equivalents[0],
    )


def _force_mov_one_to_xor_inc(monkeypatch: pytest.MonkeyPatch, register: str = "eax") -> None:
    replacement = f"xor {register}, {register}; inc {register}"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


def _force_self_move_to_xchg(monkeypatch: pytest.MonkeyPatch) -> None:
    replacement = "xchg ebx, ebx"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


def _force_xor_zero_to_sub(monkeypatch: pytest.MonkeyPatch, register: str = "ebx") -> None:
    replacement = f"sub {register}, {register}"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


def _expect_mov_zero_substitution_record(mutation_pass: InstructionSubstitutionPass) -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one exact MOV-zero substitution, got {records!r}")
    record = records[0]
    original = " ".join(record.original_disasm.lower().replace("movl", "mov").split())
    replacement = " ".join(record.metadata["equivalence_replacement_pattern"].lower().split())
    expect(
        original in {"mov eax, 0", "mov eax, 0x0"} and replacement in {"xor eax, eax", "sub eax, eax"},
        f"substitution escaped the bounded MOV-zero rule: {record.to_dict()!r}",
    )


def _expect_add_inc_substitution_record(mutation_pass: InstructionSubstitutionPass, register: str = "eax") -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one exact ADD/INC substitution, got {records!r}")
    record = records[0]
    original = " ".join(record.original_disasm.lower().replace("addl", "add").split())
    expect(
        original == f"add {register}, 1" and record.metadata["equivalence_replacement_pattern"] == f"inc {register}",
        f"substitution escaped the bounded ADD/INC rule: {record.to_dict()!r}",
    )


def _expect_sub_dec_substitution_record(mutation_pass: InstructionSubstitutionPass, register: str = "eax") -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one exact SUB/DEC substitution, got {records!r}")
    record = records[0]
    original = " ".join(record.original_disasm.lower().replace("subl", "sub").split())
    expect(
        original == f"sub {register}, 1" and record.metadata["equivalence_replacement_pattern"] == f"dec {register}",
        f"substitution escaped the bounded SUB/DEC rule: {record.to_dict()!r}",
    )


def _expect_mov_one_substitution_record(mutation_pass: InstructionSubstitutionPass, register: str = "eax") -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one exact MOV-one substitution, got {records!r}")
    record = records[0]
    original = " ".join(record.original_disasm.lower().replace("movl", "mov").split())
    expect(
        original == f"mov {register}, 1"
        and record.metadata["equivalence_replacement_pattern"] == f"xor {register}, {register}; inc {register}",
        f"substitution escaped the bounded MOV-one rule: {record.to_dict()!r}",
    )


def _expect_self_move_substitution_record(mutation_pass: InstructionSubstitutionPass) -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one exact self-move substitution, got {records!r}")
    record = records[0]
    original = " ".join(record.original_disasm.lower().replace("movl", "mov").split())
    expect(
        original == "mov ebx, ebx" and record.metadata["equivalence_replacement_pattern"] == "xchg ebx, ebx",
        f"substitution escaped the bounded self-move rule: {record.to_dict()!r}",
    )


def _expect_xor_sub_zero_substitution_record(mutation_pass: InstructionSubstitutionPass, register: str = "ebx") -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one exact XOR/SUB zero substitution, got {records!r}")
    record = records[0]
    original = " ".join(record.original_disasm.lower().replace("xorl", "xor").split())
    expect(
        original == f"xor {register}, {register}"
        and record.metadata["equivalence_replacement_pattern"] == f"sub {register}, {register}",
        f"substitution escaped the bounded XOR/SUB zero rule: {record.to_dict()!r}",
    )


def _find_test_or_candidate(binary: Binary) -> tuple[int, bytes]:
    function = next(
        function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
    )
    for instruction in binary.get_function_disasm(int(function["addr"])):
        tokens = str(instruction.get("disasm", "")).lower().split()
        operands = [operand.strip(",") for operand in tokens[1:]]
        if tokens and tokens[0].removesuffix("l") == "test" and operands == ["ecx", "ecx"]:
            address, size = int(instruction["addr"]), int(instruction["size"])
            return address, binary.read_bytes(address, size)
    raise AssertionError("fixed ELF32 fixture did not expose its test ecx, ecx rule")


def _expect_test_or_substitution_record(mutation_pass: InstructionSubstitutionPass) -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one exact test/or substitution, got {records!r}")
    record = records[0]
    expect(
        " ".join(record.original_disasm.lower().replace("testl", "test").split()) == "test ecx, ecx"
        and record.metadata["equivalence_replacement_pattern"] == "or ecx, ecx"
        and len(bytes.fromhex(record.original_bytes)) == len(bytes.fromhex(record.mutated_bytes)),
        f"substitution escaped the bounded TEST/OR rule or changed its width: {record.to_dict()!r}",
    )


def _find_test_and_candidate(binary: Binary) -> tuple[int, bytes]:
    function = next(
        function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
    )
    for instruction in binary.get_function_disasm(int(function["addr"])):
        tokens = str(instruction.get("disasm", "")).lower().split()
        if tokens and tokens[0].removesuffix("l") == "and" and " ".join(tokens[1:]) == "ecx, ecx":
            address, size = int(instruction["addr"]), int(instruction["size"])
            return address, binary.read_bytes(address, size)
    raise AssertionError("fixed ELF32 fixture did not expose its AND ecx, ecx rule")


def _find_or_candidate(binary: Binary) -> tuple[int, bytes]:
    function = next(
        function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
    )
    for instruction in binary.get_function_disasm(int(function["addr"])):
        tokens = str(instruction.get("disasm", "")).lower().split()
        if tokens and tokens[0].removesuffix("l") == "or" and " ".join(tokens[1:]) == "ecx, ecx":
            address, size = int(instruction["addr"]), int(instruction["size"])
            return address, binary.read_bytes(address, size)
    raise AssertionError("fixed ELF32 fixture did not expose its OR ecx, ecx rule")


def _force_test_and_to_test(monkeypatch: pytest.MonkeyPatch) -> None:
    replacement = "test ecx, ecx"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


def _force_or_to_test(monkeypatch: pytest.MonkeyPatch) -> None:
    replacement = "test ecx, ecx"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


def _force_test_or_to_or(monkeypatch: pytest.MonkeyPatch) -> None:
    replacement = "or ecx, ecx"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


def _expect_or_test_substitution_record(mutation_pass: InstructionSubstitutionPass) -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one exact OR/TEST substitution, got {records!r}")
    record = records[0]
    expect(
        " ".join(record.original_disasm.lower().replace("orl", "or").split()) == "or ecx, ecx"
        and record.metadata["equivalence_replacement_pattern"] == "test ecx, ecx"
        and len(bytes.fromhex(record.original_bytes)) == len(bytes.fromhex(record.mutated_bytes)),
        f"substitution escaped the bounded OR/TEST rule or changed its width: {record.to_dict()!r}",
    )


def _expect_test_and_substitution_record(mutation_pass: InstructionSubstitutionPass) -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one exact AND/TEST substitution, got {records!r}")
    record = records[0]
    expect(
        " ".join(record.original_disasm.lower().replace("andl", "and").split()) == "and ecx, ecx"
        and record.metadata["equivalence_replacement_pattern"] == "test ecx, ecx"
        and len(bytes.fromhex(record.original_bytes)) == len(bytes.fromhex(record.mutated_bytes)),
        f"substitution escaped the bounded AND/TEST rule or changed its width: {record.to_dict()!r}",
    )


def test_elf_x86_32_instruction_substitution_test_or_preserves_native_flags_and_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_test_or_substitution_fixture(tmp_path)
    _force_test_or_to_or(monkeypatch)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_test_or_substitution_pass()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 1, f"fixed TEST/OR rule was not applied: {result!r}")
    _expect_test_or_substitution_record(mutation_pass)
    expect(original_image != binary_path.read_bytes(), "fixed TEST/OR substitution did not alter the ELF32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "TEST/OR substitution changed result or CF/PF/ZF/SF/OF for boundary inputs 0, 1, INT_MIN, and -1",
    )


def test_elf_x86_32_instruction_substitution_test_or_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_test_or_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_test_or_substitution_pass(probability=0.0)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    unchanged = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), f"probability=0 mutated: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the fixed ELF32 fixture")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (unchanged.returncode, unchanged.stdout, unchanged.stderr)
        == (42, "", ""),
        "probability=0 changed fixed TEST/OR fixture execution",
    )


def test_elf_x86_32_instruction_substitution_test_or_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_test_or_substitution_fixture(tmp_path)
    _force_test_or_to_or(monkeypatch)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_test_or_substitution_pass()
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        target_address, target_bytes = _find_test_or_candidate(binary)
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if address == target_address and data != target_bytes and not partial_write_seen:
                partial_write_seen = True
                expect(len(data) > 1, "fixed TEST/OR candidate is too short for partial-write injection")
                expect(data == bytes.fromhex("09c9"), f"partial write was not the exact OR replacement: {data.hex()}")
                expect(real_write(address, data[:1]), "could not inject partial TEST/OR write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(partial_write_seen, "fixed TEST/OR rule did not reach partial-write injection")
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"partial write was retained: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the fixed ELF32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (42, "", ""),
        "partial-write rollback changed fixed TEST/OR fixture execution",
    )


def test_elf_x86_32_instruction_substitution_test_or_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_test_or_substitution_fixture(tmp_path)
    _force_test_or_to_or(monkeypatch)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = _new_test_or_substitution_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    rejected = run_command([binary_path], text=True, timeout=30)
    expect(bool(validation_calls), "fixed TEST/OR substitution did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == "or ecx, ecx",
        f"validation reached an unrelated substitution rule: {validation_calls[0]!r}",
    )
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"rejected edit was retained: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the fixed ELF32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (rejected.returncode, rejected.stdout, rejected.stderr)
        == (42, "", ""),
        "validator rollback changed fixed TEST/OR fixture execution",
    )


def test_elf_x86_32_instruction_substitution_or_test_preserves_native_flags_and_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_or_test_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_test_or_substitution_pass()
    _force_or_to_test(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 1, f"fixed OR/TEST rule was not applied: {result!r}")
    _expect_or_test_substitution_record(mutation_pass)
    expect(original_image != binary_path.read_bytes(), "fixed OR/TEST substitution did not alter the ELF32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "OR/TEST substitution changed value or CF/PF/ZF/SF/OF for boundary inputs 0, 1, INT_MIN, and -1",
    )


def test_elf_x86_32_instruction_substitution_or_test_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_or_test_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_test_or_substitution_pass(probability=0.0)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    unchanged = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the fixed ELF32 OR/TEST image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (unchanged.returncode, unchanged.stdout, unchanged.stderr)
        == (42, "", ""),
        "probability=0 changed fixed OR/TEST fixture execution",
    )


def test_elf_x86_32_instruction_substitution_or_test_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_or_test_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_test_or_substitution_pass()
    _force_or_to_test(monkeypatch)
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        target_address, target_bytes = _find_or_candidate(binary)
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if address == target_address and data != target_bytes and not partial_write_seen:
                partial_write_seen = True
                expect(data == bytes.fromhex("85c9"), f"partial write was not the exact TEST replacement: {data.hex()}")
                expect(real_write(address, data[:1]), "could not inject partial OR/TEST write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(partial_write_seen, "fixed OR/TEST rule did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the fixed ELF32 OR/TEST image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (42, "", ""),
        "partial-write rollback changed fixed OR/TEST fixture execution",
    )


def test_elf_x86_32_instruction_substitution_or_test_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_or_test_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = _new_test_or_substitution_pass()
    _force_or_to_test(monkeypatch)
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    rejected = run_command([binary_path], text=True, timeout=30)
    expect(bool(validation_calls), "fixed OR/TEST substitution did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == "test ecx, ecx",
        f"validation reached an unrelated substitution rule: {validation_calls[0]!r}",
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the fixed ELF32 OR/TEST image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (rejected.returncode, rejected.stdout, rejected.stderr)
        == (42, "", ""),
        "validator rollback changed fixed OR/TEST fixture execution",
    )


def test_elf_x86_32_instruction_substitution_and_test_preserves_native_flags_and_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_test_and_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_test_or_substitution_pass()
    _force_test_and_to_test(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 1, f"fixed AND/TEST rule was not applied: {result!r}")
    _expect_test_and_substitution_record(mutation_pass)
    expect(original_image != binary_path.read_bytes(), "fixed AND/TEST substitution did not alter the ELF32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "AND/TEST substitution changed result or CF/PF/ZF/SF/OF for boundary inputs 0, 1, INT_MIN, and -1",
    )


def test_elf_x86_32_instruction_substitution_and_test_probability_zero_is_full_image_noop(
    tmp_path: Path,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_test_and_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_test_or_substitution_pass(probability=0.0)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    unchanged = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), f"probability=0 mutated: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the fixed ELF32 AND/TEST fixture")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (unchanged.returncode, unchanged.stdout, unchanged.stderr)
        == (42, "", ""),
        "probability=0 changed fixed AND/TEST fixture execution",
    )


def test_elf_x86_32_instruction_substitution_and_test_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_test_and_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_test_or_substitution_pass()
    _force_test_and_to_test(monkeypatch)
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        target_address, target_bytes = _find_test_and_candidate(binary)
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if address == target_address and data != target_bytes and not partial_write_seen:
                partial_write_seen = True
                expect(len(data) > 1, "fixed AND/TEST candidate is too short for partial-write injection")
                expect(data == bytes.fromhex("85c9"), f"partial write was not the exact TEST replacement: {data.hex()}")
                expect(real_write(address, data[:1]), "could not inject partial AND/TEST write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(partial_write_seen, "fixed AND/TEST rule did not reach partial-write injection")
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(), f"partial write was retained: {result!r}"
    )
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the fixed ELF32 AND/TEST image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (42, "", ""),
        "partial-write rollback changed fixed AND/TEST fixture execution",
    )


def test_elf_x86_32_instruction_substitution_and_test_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_test_and_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = _new_test_or_substitution_pass()
    _force_test_and_to_test(monkeypatch)
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    rejected = run_command([binary_path], text=True, timeout=30)
    expect(bool(validation_calls), "fixed AND/TEST substitution did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == "test ecx, ecx",
        f"validation reached an unrelated substitution rule: {validation_calls[0]!r}",
    )
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(), f"rejected edit was retained: {result!r}"
    )
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the fixed ELF32 AND/TEST image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (rejected.returncode, rejected.stdout, rejected.stderr)
        == (42, "", ""),
        "validator rollback changed fixed AND/TEST fixture execution",
    )


def test_elf_x86_32_instruction_substitution_mov_zero_preserves_native_results(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_mov_zero_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_mov_zero_substitution_pass()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_mov_zero_compute(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 1, f"bounded MOV-zero rule was not applied: {result!r}")
    _expect_mov_zero_substitution_record(mutation_pass)
    expect(original_image != binary_path.read_bytes(), "MOV-zero substitution did not alter the ELF32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "MOV-zero substitution changed results for 0, 1, INT_MIN, or -1",
    )


def test_elf_x86_32_instruction_substitution_mov_zero_probability_zero_is_full_image_noop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_mov_zero_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_mov_zero_substitution_pass(probability=0.0)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_mov_zero_compute(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()

    unchanged = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), f"probability=0 mutated: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the fixed MOV-zero fixture")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (unchanged.returncode, unchanged.stdout, unchanged.stderr)
        == (42, "", ""),
        "probability=0 changed fixed MOV-zero fixture execution",
    )


def test_elf_x86_32_instruction_substitution_mov_zero_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_mov_zero_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_mov_zero_substitution_pass()
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_mov_zero_compute(binary, monkeypatch)
        real_write = binary.write_bytes

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if not partial_write_seen and data != binary.read_bytes(address, len(data)):
                partial_write_seen = True
                expect(len(data) > 1, "MOV-zero rewrite was too short for partial-write injection")
                expect(real_write(address, data[:1]), "could not inject partial MOV-zero write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(partial_write_seen, "MOV-zero rule did not reach partial-write injection")
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"partial MOV-zero write was retained: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "partial MOV-zero rollback changed the full ELF32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (42, "", ""),
        "partial MOV-zero rollback changed fixture execution",
    )


def test_elf_x86_32_instruction_substitution_mov_zero_validation_rejection_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_mov_zero_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_mov_zero_substitution_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_mov_zero_compute(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()

    rejected = run_command([binary_path], text=True, timeout=30)
    expect(bool(validation_calls), "MOV-zero substitution did not reach validation")
    replacement = validation_calls[0]["metadata"]["equivalence_replacement_pattern"]
    expect(replacement in {"xor eax, eax", "sub eax, eax"}, f"validation reached an unrelated rule: {replacement!r}")
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"rejected MOV-zero edit was retained: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the MOV-zero ELF32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (rejected.returncode, rejected.stdout, rejected.stderr)
        == (42, "", ""),
        "validator rollback changed fixed MOV-zero fixture execution",
    )


@pytest.mark.parametrize("register", _X86_32_GPRS)
def test_elf_x86_32_instruction_substitution_add_one_inc_preserves_native_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_add_inc_substitution_fixture(tmp_path, register)
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_add_inc_substitution_pass()
    _force_add_one_to_inc(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_add_one_compute(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 1, f"bounded ADD/INC rule was not applied: {result!r}")
    _expect_add_inc_substitution_record(mutation_pass, register)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        f"ADD {register},1 → INC {register} changed results for 0, INT_MAX, or UINT_MAX with flags dead",
    )


@pytest.mark.parametrize("register", _X86_32_GPRS)
def test_elf_x86_32_instruction_substitution_add_inc_with_live_cf_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_add_inc_substitution_fixture(tmp_path, register, live_cf=True)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_add_inc_substitution_pass()
    _force_add_one_to_inc(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_add_one_compute(binary, monkeypatch, register, live_cf=True)
        result = mutation_pass.apply(binary)
        binary.save()

    unchanged = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "live-CF ADD/INC rejection changed the full ELF image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (unchanged.returncode, unchanged.stdout, unchanged.stderr),
        "live-CF ADD/INC rejection changed native execution",
    )


@pytest.mark.parametrize("register", _X86_32_GPRS)
def test_elf_x86_32_instruction_substitution_add_inc_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_add_inc_substitution_fixture(tmp_path, register)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_add_inc_substitution_pass(probability=0.0)
    _force_add_one_to_inc(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_add_one_compute(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero ADD/INC changed the full ELF image")


@pytest.mark.parametrize("register", _X86_32_GPRS)
def test_elf_x86_32_instruction_substitution_add_inc_write_failure_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_add_inc_substitution_fixture(tmp_path, register)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_add_inc_substitution_pass()
    _force_add_one_to_inc(monkeypatch, register)
    failed_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_add_one_compute(binary, monkeypatch, register)
        real_write = binary.write_bytes

        def fail_write_once(address: int, data: bytes) -> bool:
            nonlocal failed_write_seen
            if not failed_write_seen and data != binary.read_bytes(address, len(data)):
                failed_write_seen = True
                # INC r32 encodes to one byte, so fail after that byte has landed.
                expect(real_write(address, data), "could not inject failed ADD/INC write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(failed_write_seen, "ADD/INC rule did not reach write-failure injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "failed ADD/INC write changed the full ELF image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr),
        "failed ADD/INC write changed native execution",
    )


@pytest.mark.parametrize("register", _X86_32_GPRS)
def test_elf_x86_32_instruction_substitution_add_inc_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_add_inc_substitution_fixture(tmp_path, register)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_add_inc_substitution_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_add_one_to_inc(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_add_one_compute(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(bool(validation_calls), "ADD/INC substitution did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == f"inc {register}",
        f"validation reached an unrelated equivalence: {validation_calls!r}",
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the ADD/INC ELF32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr),
        "validator rollback changed ADD/INC fixture execution",
    )


@pytest.mark.parametrize("register", _X86_32_GPRS)
def test_elf_x86_32_instruction_substitution_sub_one_dec_preserves_native_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_sub_dec_substitution_fixture(tmp_path, register)
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_sub_dec_substitution_pass()
    _force_sub_one_to_dec(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_sub_one_compute(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 1, f"bounded SUB/DEC rule was not applied: {result!r}")
    _expect_sub_dec_substitution_record(mutation_pass, register)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        f"SUB {register},1 → DEC {register} changed results for 0, INT_MIN, or 1 with flags dead",
    )


@pytest.mark.parametrize("register", _X86_32_GPRS)
def test_elf_x86_32_instruction_substitution_sub_dec_with_live_cf_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_sub_dec_substitution_fixture(tmp_path, register, live_cf=True)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_sub_dec_substitution_pass()
    _force_sub_one_to_dec(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_sub_one_compute(binary, monkeypatch, register, live_cf=True)
        result = mutation_pass.apply(binary)
        binary.save()

    unchanged = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "live-CF SUB/DEC rejection changed the full ELF image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (unchanged.returncode, unchanged.stdout, unchanged.stderr),
        "live-CF SUB/DEC rejection changed native execution",
    )


@pytest.mark.parametrize("register", _X86_32_GPRS)
def test_elf_x86_32_instruction_substitution_sub_dec_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_sub_dec_substitution_fixture(tmp_path, register)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_sub_dec_substitution_pass(probability=0.0)
    _force_sub_one_to_dec(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_sub_one_compute(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero SUB/DEC changed the full ELF image")


@pytest.mark.parametrize("register", _X86_32_GPRS)
def test_elf_x86_32_instruction_substitution_sub_dec_write_failure_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_sub_dec_substitution_fixture(tmp_path, register)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_sub_dec_substitution_pass()
    _force_sub_one_to_dec(monkeypatch, register)
    failed_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_sub_one_compute(binary, monkeypatch, register)
        real_write = binary.write_bytes

        def fail_write_once(address: int, data: bytes) -> bool:
            nonlocal failed_write_seen
            if not failed_write_seen and data != binary.read_bytes(address, len(data)):
                failed_write_seen = True
                # DEC r32 encodes to one byte, so fail after that byte has landed.
                expect(real_write(address, data), "could not inject failed SUB/DEC write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(failed_write_seen, "SUB/DEC rule did not reach write-failure injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "failed SUB/DEC write changed the full ELF image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr),
        "failed SUB/DEC write changed native execution",
    )


@pytest.mark.parametrize("register", _X86_32_GPRS)
def test_elf_x86_32_instruction_substitution_sub_dec_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_sub_dec_substitution_fixture(tmp_path, register)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_sub_dec_substitution_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_sub_one_to_dec(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_sub_one_compute(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(bool(validation_calls), "SUB/DEC substitution did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == f"dec {register}",
        f"validation reached an unrelated equivalence: {validation_calls!r}",
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the SUB/DEC ELF32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr),
        "validator rollback changed SUB/DEC fixture execution",
    )


@pytest.mark.parametrize("register", _MOV_ONE_REGISTERS)
def test_elf_x86_32_instruction_substitution_mov_one_xor_inc_preserves_native_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_mov_one_substitution_fixture(tmp_path, register)
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_mov_one_substitution_pass()
    _force_mov_one_to_xor_inc(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_mov_one_compute(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 1, f"bounded MOV-one rule was not applied: {result!r}")
    _expect_mov_one_substitution_record(mutation_pass, register)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        f"MOV {register},1 → XOR+INC changed native result with flags dead",
    )


@pytest.mark.parametrize("register", _MOV_ONE_REGISTERS)
def test_elf_x86_32_instruction_substitution_mov_one_with_live_cf_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_mov_one_substitution_fixture(tmp_path, register, live_cf=True)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_mov_one_substitution_pass()
    _force_mov_one_to_xor_inc(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_mov_one_compute(binary, monkeypatch, register, live_cf=True)
        result = mutation_pass.apply(binary)
        binary.save()

    unchanged = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "live-CF MOV/XOR+INC rejection changed the full ELF image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (unchanged.returncode, unchanged.stdout, unchanged.stderr),
        "live-CF MOV/XOR+INC rejection changed native execution",
    )


@pytest.mark.parametrize("register", _MOV_ONE_REGISTERS)
def test_elf_x86_32_instruction_substitution_mov_one_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_mov_one_substitution_fixture(tmp_path, register)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_mov_one_substitution_pass(probability=0.0)
    _force_mov_one_to_xor_inc(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_mov_one_compute(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero MOV/XOR+INC changed the full ELF image")


@pytest.mark.parametrize("register", _MOV_ONE_REGISTERS)
def test_elf_x86_32_instruction_substitution_mov_one_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_mov_one_substitution_fixture(tmp_path, register)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_mov_one_substitution_pass()
    _force_mov_one_to_xor_inc(monkeypatch, register)
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_mov_one_compute(binary, monkeypatch, register)
        real_write = binary.write_bytes

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if not partial_write_seen and data != binary.read_bytes(address, len(data)):
                partial_write_seen = True
                expect(len(data) > 1, "MOV/XOR+INC rewrite was too short for partial-write injection")
                expect(real_write(address, data[:1]), "could not inject partial MOV/XOR+INC write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(partial_write_seen, "MOV/XOR+INC rule did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial MOV/XOR+INC rollback changed the full ELF image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr),
        "partial MOV/XOR+INC rollback changed native execution",
    )


@pytest.mark.parametrize("register", _MOV_ONE_REGISTERS)
def test_elf_x86_32_instruction_substitution_mov_one_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_mov_one_substitution_fixture(tmp_path, register)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_mov_one_substitution_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_mov_one_to_xor_inc(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_mov_one_compute(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(bool(validation_calls), "MOV/XOR+INC substitution did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"]
        == f"xor {register}, {register}; inc {register}",
        f"validation reached an unrelated equivalence: {validation_calls!r}",
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the MOV/XOR+INC ELF32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr),
        "validator rollback changed MOV/XOR+INC fixture execution",
    )


def test_elf_x86_32_instruction_substitution_self_move_xchg_preserves_native_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_self_move_substitution_fixture(tmp_path)
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_self_move_substitution_pass()
    _force_self_move_to_xchg(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_self_move_compute(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 1, f"bounded self-move rule was not applied: {result!r}")
    _expect_self_move_substitution_record(mutation_pass)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "MOV eax,eax → XCHG eax,eax changed values or live CF",
    )


def test_elf_x86_32_instruction_substitution_self_move_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_self_move_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_self_move_substitution_pass(probability=0.0)
    _force_self_move_to_xchg(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_self_move_compute(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero self-move changed the full ELF image")


def test_elf_x86_32_instruction_substitution_self_move_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_self_move_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_self_move_substitution_pass()
    _force_self_move_to_xchg(monkeypatch)
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_self_move_compute(binary, monkeypatch)
        real_write = binary.write_bytes

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if not partial_write_seen and data != binary.read_bytes(address, len(data)):
                partial_write_seen = True
                expect(len(data) > 1, "self-move rewrite was too short for partial-write injection")
                expect(real_write(address, data[:1]), "could not inject partial self-move write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_write_seen, "self-move rule did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial self-move rollback changed the full ELF image")


def test_elf_x86_32_instruction_substitution_self_move_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_self_move_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_self_move_substitution_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_self_move_to_xchg(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_self_move_compute(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(bool(validation_calls), "self-move substitution did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == "xchg ebx, ebx",
        f"validation reached an unrelated equivalence: {validation_calls!r}",
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the self-move ELF32 image")


def test_elf_x86_32_instruction_substitution_xor_sub_zero_preserves_native_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_xor_sub_zero_substitution_fixture(tmp_path)
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = _new_xor_sub_zero_substitution_pass()
    _force_xor_zero_to_sub(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_xor_sub_zero_compute(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 1, f"bounded XOR/SUB zero rule was not applied: {result!r}")
    _expect_xor_sub_zero_substitution_record(mutation_pass)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "XOR ebx,ebx → SUB ebx,ebx changed zero results with flags dead",
    )


def test_elf_x86_32_instruction_substitution_xor_sub_zero_covers_all_gprs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    for register in ("eax", "ebx", "ecx", "edx", "esi", "edi"):
        fixture_dir = tmp_path / register
        fixture_dir.mkdir()
        binary_path = _build_xor_sub_zero_substitution_fixture(fixture_dir, register)
        original = run_command([binary_path], text=True, timeout=30)
        mutation_pass = _new_xor_sub_zero_substitution_pass()
        _force_xor_zero_to_sub(monkeypatch, register)
        with Binary(binary_path, writable=True) as binary:
            binary.analyze("aaa")
            _restrict_to_xor_sub_zero_compute(binary, monkeypatch, register)
            result = mutation_pass.apply(binary)
            binary.save()

        mutated = run_command([binary_path], text=True, timeout=30)
        expect(result["mutations_applied"] == 1, f"XOR/SUB zero rule did not apply to {register}: {result!r}")
        _expect_xor_sub_zero_substitution_record(mutation_pass, register)
        expect(
            (original.returncode, original.stdout, original.stderr)
            == (mutated.returncode, mutated.stdout, mutated.stderr)
            == (42, "", ""),
            f"XOR {register},{register} → SUB changed native behavior",
        )


def test_elf_x86_32_instruction_substitution_xor_sub_zero_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_xor_sub_zero_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_xor_sub_zero_substitution_pass(probability=0.0)
    _force_xor_zero_to_sub(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_xor_sub_zero_compute(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero XOR/SUB zero changed the full ELF image")


def test_elf_x86_32_instruction_substitution_xor_sub_zero_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_xor_sub_zero_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_xor_sub_zero_substitution_pass()
    _force_xor_zero_to_sub(monkeypatch)
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_xor_sub_zero_compute(binary, monkeypatch)
        real_write = binary.write_bytes

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if not partial_write_seen and data != binary.read_bytes(address, len(data)):
                partial_write_seen = True
                expect(len(data) > 1, "XOR/SUB zero rewrite was too short for partial-write injection")
                expect(real_write(address, data[:1]), "could not inject partial XOR/SUB zero write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_write_seen, "XOR/SUB zero rule did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial XOR/SUB zero rollback changed the full ELF image")


def test_elf_x86_32_instruction_substitution_xor_sub_zero_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_xor_sub_zero_substitution_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_xor_sub_zero_substitution_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_xor_zero_to_sub(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_xor_sub_zero_compute(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(bool(validation_calls), "XOR/SUB zero substitution did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == "sub ebx, ebx",
        f"validation reached an unrelated equivalence: {validation_calls!r}",
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator rejection changed XOR/SUB zero ELF32 image")


def test_elf_x86_32_block_reordering_preserves_execution(tmp_path: Path) -> None:
    if platform.system() == "Darwin" and shutil.which("ld.lld") is None:
        pytest.skip("ld.lld is required to link an ELF32 fixture on macOS")

    binary_path = _build_x86_32_elf(tmp_path, complex_fixture=True)

    def execute() -> int:
        if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
            return run_command([binary_path], timeout=30).returncode
        return _emulate_elf32_exit_code(binary_path)

    original_exit_code = execute()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = BlockReorderingPass({"probability": 1.0, "seed": 1, "max_functions": 10}).apply(binary)

    mutated_exit_code = execute()
    expect(result["mutations_applied"] > 0, f"ELF x86-32 block reordering made no change: {result!r}")
    expect(
        (original_exit_code, mutated_exit_code) == (42, 42),
        f"ELF x86-32 block reordering changed emulated execution: {original_exit_code} -> {mutated_exit_code}",
    )


def test_elf_x86_32_block_reordering_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_x86_32_elf(tmp_path, complex_fixture=True)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = BlockReorderingPass({"probability": 0.0, "seed": 1, "max_functions": 10}).apply(binary)

    expect(result["mutations_applied"] == 0, f"probability=0 reordered ELF x86-32 blocks: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the ELF x86-32 image")


def test_elf_x86_32_block_reordering_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_x86_32_elf(tmp_path, complex_fixture=True)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes
        failed_once = False

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal failed_once
            if not failed_once:
                failed_once = True
                return bool(write_bytes(address, data[: max(1, len(data) // 2)])) and False
            return bool(write_bytes(address, data))

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = BlockReorderingPass({"probability": 1.0, "seed": 1, "max_functions": 10}).apply(binary)

    expect(failed_once, "ELF x86-32 BlockReordering did not exercise a partial write")
    expect(result["mutations_applied"] == 0, f"partial ELF x86-32 reorder was counted: {result!r}")
    expect(binary_path.read_bytes() == original_image, "partial ELF x86-32 reorder changed the full image")


def test_elf_x86_32_block_reordering_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    original_path = _build_x86_32_elf(tmp_path, complex_fixture=True)
    original_image = original_path.read_bytes()

    def execute(path: Path) -> int:
        if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
            return run_command([path], timeout=30).returncode
        return _emulate_elf32_exit_code(path)

    original_exit_code = execute(original_path)
    session = MorphSession(tmp_path / "elf-x86-32-block-reordering-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = BlockReorderingPass({"probability": 1.0, "seed": 1, "max_functions": 10})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    rejected_exit_code = execute(working_path)
    expect(result["mutations_applied"] == 0, f"rejected ELF x86-32 reorder was counted: {result!r}")
    expect(validation_calls, "ELF x86-32 block reordering did not reach mutation validation")
    expect(not mutation_pass.get_records(), "validation rejection retained ELF x86-32 reorder records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full ELF x86-32 image")
    expect(
        (original_exit_code, rejected_exit_code) == (42, 42),
        "validation rejection changed native ELF x86-32 execution",
    )
    expect(session.cleanup(), "ELF x86-32 BlockReordering validation session cleanup failed")


def _build_x86_32_expansion_elf(
    tmp_path: Path,
    complex_fixture: bool = False,
    same_register_add: bool = False,
    same_register_add_live_flags: bool = False,
) -> Path:
    compiler = shutil.which("clang") or shutil.which("gcc")
    if compiler is None:
        raise RuntimeError("clang or gcc is required for the ELF x86 32-bit expansion fixture")
    target_flags = ["-target", "i386-linux-gnu"] if Path(compiler).name == "clang" else ["-m32"]
    source = tmp_path / "x86_32_expansion.S"
    basic_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $20, %ecx\n"
        "    movl %ecx, %edx\n"
        "    movl %ecx, %ecx\n"
        "    xorl %edx, %edx\n"
        "    movl %ecx, %edx\n"
        "    shll $1, %ecx\n"
        "    addl $2, %ecx\n"
        "    movl %ecx, %eax\n"
        "    nop\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    complex_source = (
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $20, %ecx\n"
        "    movl %ecx, %edx\n"
        "    movl %ecx, %ecx\n"
        "    cmpl $0, %ecx\n"
        "    je zero\n"
        "    shll $1, %ecx\n"
        "    jmp done\n"
        "zero:\n"
        "    shll $1, %ecx\n"
        "done:\n"
        "    addl $2, %ecx\n"
        "    movl %ecx, %eax\n"
        "    nop\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    selected_source = complex_source if complex_fixture else basic_source
    if same_register_add_live_flags:
        selected_source = (
            ".text\n"
            ".globl _start\n"
            ".type _start,@function\n"
            "_start:\n"
            "    call compute\n"
            "    movl %eax, %ebx\n"
            "    movl $1, %eax\n"
            "    int $0x80\n"
            ".type compute,@function\n"
            "compute:\n"
            "    movl $0x40000000, %ecx\n"
            "    addl %ecx, %ecx\n"
            "    pushfl\n"
            "    popl %edx\n"
            "    andl $0x8c5, %edx\n"
            "    cmpl $0x884, %edx\n"
            "    jne fail\n"
            "    movl $42, %eax\n"
            "    ret\n"
            "fail:\n"
            "    movl $99, %eax\n"
            "    ret\n"
            ".size compute, .-compute\n"
        )
    elif same_register_add:
        selected_source = (
            ".text\n"
            ".globl _start\n"
            ".type _start,@function\n"
            "_start:\n"
            "    call compute\n"
            "    movl %eax, %ebx\n"
            "    movl $1, %eax\n"
            "    int $0x80\n"
            ".type compute,@function\n"
            "compute:\n"
            "    movl $0x40000000, %ecx\n"
            "    addl %ecx, %ecx\n"
            "    .rept 8\n"
            "    nop\n"
            "    .endr\n"
            "    movl $42, %eax\n"
            "    ret\n"
            ".size compute, .-compute\n"
        )
    source.write_text(selected_source, encoding="ascii")
    binary_path = tmp_path / "x86_32_expansion"
    run_command(
        [
            compiler,
            *target_flags,
            "-nostdlib",
            "-static",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            binary_path,
            source,
        ],
        check=True,
        text=True,
    )
    return binary_path


def test_elf_x86_32_instruction_substitution_preserves_native_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_elf(tmp_path)
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        mutation_pass = InstructionSubstitutionPass(
            config={"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
        )
        result = mutation_pass.apply(binary)

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] > 0)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF x86 32-bit instruction substitution changed native execution",
    )


def test_elf_x86_32_instruction_substitution_probability_zero_is_full_image_noop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    monkeypatch.setattr("r2morph.mutations.instruction_substitution.random.random", lambda: 0.0)
    binary_path = _build_x86_32_elf(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = InstructionSubstitutionPass(
        config={"max_substitutions_per_function": 1, "probability": 0.0, "seed": 1337}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    unchanged = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 0, f"probability=0 changed ELF x86-32 instruction substitution: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF x86-32 substitution records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF x86-32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (unchanged.returncode, unchanged.stdout, unchanged.stderr)
        == (42, "", ""),
        "probability=0 changed ELF x86-32 instruction-substitution execution",
    )


def test_elf_x86_32_instruction_substitution_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_elf(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = InstructionSubstitutionPass(
        config={"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        real_write = binary.write_bytes
        partial_failure = False

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal partial_failure
            if not partial_failure:
                partial_failure = True
                expect(real_write(address, data[:1]), "failed to simulate a partial ELF x86-32 substitution write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(partial_failure, "ELF x86-32 instruction substitution did not exercise partial-write handling")
    expect(result["mutations_applied"] == 0, f"partial ELF x86-32 substitution was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial ELF x86-32 substitution retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial ELF x86-32 substitution changed the full image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (42, "", ""),
        "partial ELF x86-32 instruction substitution changed native execution",
    )


def test_elf_x86_32_nop_insertion_preserves_native_exit_code(tmp_path: Path) -> None:
    native_compat_host = platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}

    def execute(path: Path) -> int:
        if native_compat_host:
            return run_command([path], timeout=30).returncode
        return _emulate_elf32_exit_code(path)

    binary_path = _build_x86_32_elf(tmp_path)
    original_exit_code = execute(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = NopInsertionPass(config={"max_nops_per_function": 2, "probability": 1.0, "seed": 1337}).apply(binary)

    mutated_exit_code = execute(binary_path)
    expect(result["mutations_applied"] > 0)
    expect(
        (original_exit_code, mutated_exit_code) == (_ELF32_EXPECTED_SUCCESS_EXIT, _ELF32_EXPECTED_SUCCESS_EXIT),
        "ELF x86 32-bit NOP insertion changed native execution",
    )

    observable_path = _build_x86_32_elf(tmp_path, fixture="nop_observables")
    observable_original = execute(observable_path)
    original_image = observable_path.read_bytes()
    mutation_pass = NopInsertionPass(config={"max_nops_per_function": 1, "probability": 1.0, "seed": 1337})
    with Binary(observable_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        expect(result["mutations_applied"] == 1, f"expected one bounded NOP rewrite: {result!r}")
        expect(len(records) == 1, f"unexpected NOP mutation records: {records!r}")
        record = records[0]
        expect(record.original_bytes == "89c0", f"expected the documented self-move candidate: {record!r}")
        expect(
            len(record.mutated_bytes) == len(record.original_bytes) and record.mutated_bytes != record.original_bytes,
            f"NOP replacement did not preserve the candidate width: {record!r}",
        )
    observable_mutated = execute(observable_path)
    mutated_image = observable_path.read_bytes()
    changed_start = _elf32_file_offset(observable_path, record.start_address, len(record.original_bytes) // 2)
    changed_offsets = [
        index for index, pair in enumerate(zip(original_image, mutated_image, strict=True)) if pair[0] != pair[1]
    ]
    expect(
        observable_original == observable_mutated == _ELF32_EXPECTED_SUCCESS_EXIT,
        "ELF x86-32 NOP rewrite changed flags, return values, or callee-saved registers across carry/overflow cases: "
        f"{observable_original=}, {observable_mutated=}",
    )
    expect(
        changed_offsets == list(range(changed_start, changed_start + len(record.original_bytes) // 2)),
        "ELF x86-32 NOP rewrite changed bytes outside its recorded instruction: " f"{changed_offsets=}, {record=}",
    )

    no_candidate_path = _build_x86_32_elf(tmp_path, fixture="nop_no_candidate")
    no_candidate_original = no_candidate_path.read_bytes()
    no_candidate_pass = NopInsertionPass(config={"max_nops_per_function": 1, "probability": 1.0, "seed": 1337})
    with Binary(no_candidate_path, writable=True) as binary:
        binary.analyze()
        no_candidate_result = no_candidate_pass.apply(binary)
    expect(
        no_candidate_result["mutations_applied"] == 0 and not no_candidate_pass.get_records(),
        f"NOP insertion reported a mutation when no redundant instruction exists: {no_candidate_result!r}",
    )
    expect(
        no_candidate_path.read_bytes() == no_candidate_original,
        "ELF x86-32 NOP insertion modified the image without an eligible instruction",
    )
    no_candidate_execution = execute(no_candidate_path)
    expect(
        no_candidate_execution == _ELF32_EXPECTED_SUCCESS_EXIT,
        f"ELF x86-32 NOP no-op changed native execution: {no_candidate_execution!r}",
    )


@pytest.mark.parametrize(
    ("fixture", "expected_original"),
    [
        ("nop_mov_eax", "89c0"),
        ("nop_lea_eax", "8d00"),
        ("nop_xchg_ecx", "87c9"),
        ("nop_unsafe_subregister", None),
    ],
)
def test_elf_x86_32_nop_rewrites_supported_forms_and_rejects_subregisters(
    tmp_path: Path, fixture: str, expected_original: str | None
) -> None:
    native_compat_host = platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}

    def execute(path: Path) -> int:
        if native_compat_host:
            return run_command([path], timeout=30).returncode
        return _emulate_elf32_exit_code(path)

    binary_path = _build_x86_32_elf(tmp_path, fixture=fixture)
    before = binary_path.read_bytes()
    original_exit = execute(binary_path)
    mutation_pass = NopInsertionPass(
        config={"max_nops_per_function": 1, "probability": 1.0, "seed": 1337, "use_creative_nops": False}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    after = binary_path.read_bytes()
    mutated_exit = execute(binary_path)
    if expected_original is None:
        expect(result["mutations_applied"] == 0 and not records, f"unsafe subregister was accepted: {result!r}")
        expect(after == before, "rejected x86 subregister self-move changed the ELF image")
        expect(original_exit == mutated_exit == _ELF32_EXPECTED_SUCCESS_EXIT)
        return

    expect(result["mutations_applied"] == 1 and len(records) == 1, f"supported form was not rewritten: {result!r}")
    record = records[0]
    expect(record.original_bytes == expected_original, f"unexpected candidate bytes: {record!r}")
    expect(record.mutated_bytes == "90" * (len(expected_original) // 2), f"rewrite was not exact NOP fill: {record!r}")
    changed_start = _elf32_file_offset(binary_path, record.start_address, len(record.original_bytes) // 2)
    changed_offsets = [index for index, pair in enumerate(zip(before, after, strict=True)) if pair[0] != pair[1]]
    expect(
        changed_offsets == list(range(changed_start, changed_start + len(record.original_bytes) // 2)),
        f"supported-form rewrite changed bytes outside its record: {changed_offsets=}, {record=}",
    )
    expect(
        original_exit == mutated_exit == _ELF32_EXPECTED_SUCCESS_EXIT,
        f"supported-form rewrite changed execution: {original_exit=}, {mutated_exit=}, {record=}",
    )


def test_elf_x86_32_nop_insertion_preserves_optimized_compiler_output(tmp_path: Path) -> None:
    native_compat_host = platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}

    def execute(path: Path) -> int:
        if native_compat_host:
            return run_command([path], timeout=30).returncode
        return _emulate_elf32_exit_code(path)

    binary_path = _build_x86_32_compiler_elf(tmp_path)
    original_image = binary_path.read_bytes()
    original_exit = execute(binary_path)
    mutation_pass = NopInsertionPass(
        config={"max_nops_per_function": 1, "probability": 1.0, "seed": 1337, "use_creative_nops": False}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        functions = binary.get_functions()
        compute = next(function for function in functions if function.get("name", "").endswith("compute"))
        instructions = binary.get_function_disasm(compute["addr"])
        candidates = [instruction for instruction in instructions if instruction.get("disasm") == "mov eax, eax"]
        expect(
            len(candidates) == 1, f"optimized compiler output lost the explicit self-move candidate: {instructions!r}"
        )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    mutated_image = binary_path.read_bytes()
    mutated_exit = execute(binary_path)
    expect(result["mutations_applied"] == 1 and len(records) == 1, f"compiler output was not mutated: {result!r}")
    record = records[0]
    expect(record.start_address == candidates[0]["addr"], f"pass changed an unrelated compiler instruction: {record!r}")
    expect(
        record.original_bytes == candidates[0]["bytes"],
        f"compiler instruction bytes were not recorded exactly: {record!r}",
    )
    expect(record.mutated_bytes == "90" * (len(record.original_bytes) // 2))
    changed_start = _elf32_file_offset(binary_path, record.start_address, len(record.original_bytes) // 2)
    changed_offsets = [
        index for index, pair in enumerate(zip(original_image, mutated_image, strict=True)) if pair[0] != pair[1]
    ]
    expect(
        changed_offsets == list(range(changed_start, changed_start + len(record.original_bytes) // 2)),
        f"compiler-output rewrite changed bytes outside its mutation record: {changed_offsets=}, {record=}",
    )
    expect(
        original_exit == mutated_exit == _ELF32_EXPECTED_SUCCESS_EXIT,
        f"optimized compiler output changed behavior: {original_exit=}, {mutated_exit=}",
    )


def test_elf_x86_32_nop_disassembly_failure_leaves_image_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="nop_mov_eax")
    original_image = binary_path.read_bytes()
    mutation_pass = NopInsertionPass(
        config={"max_nops_per_function": 1, "probability": 1.0, "seed": 1337, "use_creative_nops": False}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        compute = next(function for function in binary.get_functions() if function.get("name", "").endswith("compute"))
        get_function_disasm = binary.get_function_disasm

        def malformed_disassembly(address: int) -> list[dict[str, object]]:
            if address == compute["addr"]:
                raise RuntimeError("simulated truncated disassembly response")
            return get_function_disasm(address)

        monkeypatch.setattr(binary, "get_function_disasm", malformed_disassembly)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"bad disassembly was not rejected: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "disassembly failure changed the complete ELF image")


def test_elf_x86_32_nop_probability_zero_is_a_full_image_noop(tmp_path: Path) -> None:
    native_compat_host = platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}

    def execute(path: Path) -> int:
        if native_compat_host:
            return run_command([path], timeout=30).returncode
        return _emulate_elf32_exit_code(path)

    binary_path = _build_x86_32_elf(tmp_path, fixture="nop_mov_eax")
    original_image = binary_path.read_bytes()
    original_exit = execute(binary_path)
    mutation_pass = NopInsertionPass(
        config={"max_nops_per_function": 1, "probability": 0.0, "seed": 1337, "use_creative_nops": False}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied ELF x86-32 NOPs: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF x86-32 NOP records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF x86-32 image")
    expect(
        execute(binary_path) == original_exit == _ELF32_EXPECTED_SUCCESS_EXIT,
        "probability=0 changed ELF x86-32 execution",
    )


def test_elf_x86_32_nop_partial_write_restores_full_image(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    binary_path = _build_x86_32_elf(tmp_path, fixture="nop_mov_eax")
    original_image = binary_path.read_bytes()
    mutation_pass = NopInsertionPass(
        config={"max_nops_per_function": 1, "probability": 1.0, "seed": 1337, "use_creative_nops": False}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        compute = next(function for function in binary.get_functions() if function.get("name", "").endswith("compute"))
        candidate = next(
            instruction
            for instruction in binary.get_function_disasm(compute["addr"])
            if instruction.get("disasm", "").lower() == "mov eax, eax"
        )
        address = candidate["addr"]
        real_write_bytes = binary.write_bytes
        partial_failure = False

        def partial_write_once(write_address: int, data: bytes) -> bool:
            nonlocal partial_failure
            if write_address == address and not partial_failure:
                partial_failure = True
                expect(real_write_bytes(write_address, data[:1]), "failed to simulate a partial x86 NOP write")
                return False
            return real_write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_failure, "ELF x86-32 NOP candidate did not exercise partial-write handling")
    expect(result["mutations_applied"] == 0, f"partial ELF x86-32 NOP write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial ELF x86-32 NOP write retained a mutation record")
    expect(binary_path.read_bytes() == original_image, "partial ELF x86-32 NOP write changed the full image")


def test_elf_x86_32_nop_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    native_compat_host = platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}

    def execute(path: Path) -> int:
        if native_compat_host:
            return run_command([path], timeout=30).returncode
        return _emulate_elf32_exit_code(path)

    original_path = _build_x86_32_elf(tmp_path, fixture="nop_mov_eax")
    original_image = original_path.read_bytes()
    original_exit = execute(original_path)
    session = MorphSession(tmp_path / "nop-rollback-session")
    working_path = session.start(original_path)
    mutation_pass = NopInsertionPass(
        config={"max_nops_per_function": 1, "probability": 1.0, "seed": 1337, "use_creative_nops": False}
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda *_args: SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    rejected_image = working_path.read_bytes()
    rejected_exit = execute(working_path)
    expect(result["mutations_applied"] == 0, f"rejected NOP mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "rejected NOP mutation retained a record")
    expect(rejected_image == original_image, "validation rejection failed to restore the complete ELF image")
    expect(
        original_exit == rejected_exit == _ELF32_EXPECTED_SUCCESS_EXIT,
        f"rejected NOP mutation changed execution: {original_exit=}, {rejected_exit=}",
    )
    expect(session.cleanup(), "NOP validation-rejection session cleanup failed")


def test_elf_x86_32_register_substitution_preserves_native_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_elf(tmp_path, fixture="register_substitution")
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = RegisterSubstitutionPass(
            config={"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
        ).apply(binary)

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] > 0)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF x86 32-bit register substitution changed native execution",
    )


def test_elf_x86_32_register_substitution_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_elf(tmp_path, fixture="register_substitution")
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = RegisterSubstitutionPass(
        config={"max_substitutions_per_function": 1, "probability": 0.0, "seed": 1337}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 0, f"probability=0 changed ELF x86-32 register substitution: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF x86-32 register-substitution records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF x86-32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "probability=0 changed ELF x86-32 register-substitution execution",
    )


def test_elf_x86_32_register_substitution_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_elf(tmp_path, fixture="register_substitution")
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = RegisterSubstitutionPass(
        config={"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        real_write_bytes = binary.write_bytes
        partial_failure = False

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal partial_failure
            if not partial_failure:
                partial_failure = True
                expect(real_write_bytes(address, data[:1]), "failed to simulate a partial ELF x86-32 register write")
                return False
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(partial_failure, "ELF x86-32 register substitution did not exercise partial-write handling")
    expect(result["mutations_applied"] == 0, f"partial ELF x86-32 register write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial ELF x86-32 register write retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial ELF x86-32 register write changed the full image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (42, "", ""),
        "partial ELF x86-32 register write changed native execution",
    )


def test_elf_x86_32_self_modifying_code_preserves_native_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native Linux x86-64 is required to execute the i386 mprotect syscall stub")

    binary_path = _build_x86_32_elf(tmp_path, fixture="self_modifying_code")
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337}).apply(binary)

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["functions_encrypted"] == 1, f"ELF x86-32 function was not encrypted: {result!r}")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF x86-32 self-modifying-code stub changed native execution",
    )


def test_elf_x86_32_self_modifying_code_probability_zero_is_full_image_noop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native Linux x86-64 is required to exercise the i386 self-modifying-code profile")

    monkeypatch.setattr("r2morph.mutations.self_modifying_code.random.random", lambda: 0.0)
    binary_path = _build_x86_32_elf(tmp_path, fixture="self_modifying_code")
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = SelfModifyingCodePass(config={"max_functions": 1, "probability": 0.0, "seed": 1337}).apply(binary)
        binary.save()

    expect(result["functions_encrypted"] == 0, f"probability-zero run encrypted an ELF x86-32 function: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability-zero ELF x86-32 run changed the full image")


def test_elf_x86_32_self_modifying_code_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native Linux x86-64 is required to exercise the i386 self-modifying-code profile")

    binary_path = _build_x86_32_elf(tmp_path, fixture="self_modifying_code")
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        real_write = binary.write_bytes
        write_count = 0

        def partial_second_write(address: int, data: bytes) -> bool:
            nonlocal write_count
            write_count += 1
            if write_count == _SELF_MODIFYING_FAILED_WRITE_CALL:
                real_write(address, data[: max(1, len(data) // 2)])
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_second_write)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(
        write_count >= _SELF_MODIFYING_MIN_ROLLBACK_WRITE_CALLS,
        f"partial ELF x86-32 self-modifying write did not reach transaction rollback: {write_count}",
    )
    expect(result["functions_encrypted"] == 0, f"failed ELF x86-32 transaction was reported as encrypted: {result!r}")
    expect(not mutation_pass.get_records(), "failed ELF x86-32 transaction produced a mutation record")
    expect(binary_path.read_bytes() == original_image, "failed ELF x86-32 transaction changed the full image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (_ELF32_EXPECTED_SUCCESS_EXIT, "", ""),
        "failed ELF x86-32 transaction changed native execution",
    )


def test_elf_x86_32_complex_pass_sequence_preserves_native_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_elf(tmp_path, complex_fixture=True)
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        results = (
            RegisterSubstitutionPass(
                config={"max_substitutions_per_function": 2, "probability": 1.0, "seed": 20260919}
            ).apply(binary),
            NopInsertionPass(config={"max_nops_per_function": 2, "probability": 1.0, "seed": 20260919}).apply(binary),
            InstructionSubstitutionPass(
                config={"max_substitutions_per_function": 2, "probability": 1.0, "seed": 20260919}
            ).apply(binary),
        )

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(
        all(result["mutations_applied"] > 0 for result in results)
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "complex ELF x86 32-bit mutation sequence changed native execution: "
        f"original={original.returncode, original.stdout, original.stderr!r}; "
        f"mutated={mutated.returncode, mutated.stdout, mutated.stderr!r}; "
        f"results={results!r}",
    )


def test_elf_x86_32_constant_unfolding_zero_preserves_native_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    compiler = shutil.which("clang") or shutil.which("gcc")
    if compiler is None:
        raise RuntimeError("clang or gcc is required for the ELF x86 32-bit differential fixture")
    target_flags = ["-target", "i386-linux-gnu"] if Path(compiler).name == "clang" else ["-m32"]
    source = tmp_path / "x86_32_constant.S"
    binary_path = tmp_path / "x86_32_constant"
    source.write_text(
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $0, %ecx\n"
        "    addl $42, %ecx\n"
        "    movl %ecx, %eax\n"
        "    ret\n"
        ".size _start, .-_start\n",
        encoding="ascii",
    )
    run_command(
        [
            compiler,
            *target_flags,
            "-nostdlib",
            "-static",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            binary_path,
            source,
        ],
        check=True,
        text=True,
    )
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = ConstantUnfoldingPass(config={"probability": 1.0, "seed": 20260919}).apply(binary)

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(
        result["mutations_applied"] > 0
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        f"x86 32-bit constant unfolding changed native execution: {result=}",
    )


def test_elf_x86_32_instruction_expansion_preserves_native_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_expansion_elf(tmp_path)
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = InstructionExpansionPass(
            config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20260923}
        ).apply(binary)

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] > 0)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF x86 32-bit instruction expansion changed native execution",
    )


def test_elf_x86_32_instruction_expansion_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_expansion_elf(tmp_path)
    original_image = binary_path.read_bytes()
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 0.0, "seed": 20260923}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 expanded an ELF x86-32 instruction: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF x86-32 expansion records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF x86-32 image")


def test_elf_x86_32_instruction_expansion_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_expansion_elf(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20260923}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        real_write_bytes = binary.write_bytes
        partial_failure = False

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal partial_failure
            if not partial_failure:
                expect(len(data) > 1, "ELF x86-32 expansion did not issue a multi-byte write")
                partial_failure = True
                expect(real_write_bytes(address, data[:1]), "could not inject a partial ELF x86-32 expansion write")
                return False
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(partial_failure, "ELF x86-32 expansion did not exercise partial-write handling")
    expect(result["mutations_applied"] == 0, f"partial ELF x86-32 expansion was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial ELF x86-32 expansion retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial ELF x86-32 expansion changed the full image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (42, "", ""),
        "partial ELF x86-32 expansion changed native execution",
    )


def test_elf_x86_32_instruction_expansion_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    original_path = _build_x86_32_expansion_elf(tmp_path)
    original_image = original_path.read_bytes()
    original = run_command([original_path], text=True, timeout=30)
    session = MorphSession(tmp_path / "elf-x86-32-expansion-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20260923}
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    rejected = run_command([working_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 0, f"rejected ELF x86-32 expansion was counted: {result!r}")
    expect(validation_calls, "ELF x86-32 expansion did not reach mutation validation")
    expect(not mutation_pass.get_records(), "validation rejection retained ELF x86-32 expansion records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full ELF x86-32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (rejected.returncode, rejected.stdout, rejected.stderr)
        == (42, "", ""),
        "validation rejection changed ELF x86-32 native execution",
    )
    expect(session.cleanup(), "ELF x86-32 expansion validation session cleanup failed")


def test_elf_x86_32_instruction_expansion_add_self_to_shift_when_flags_are_dead(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_expansion_elf(tmp_path, same_register_add=True)
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20261216}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = run_command([binary_path], text=True, timeout=30)
    records = mutation_pass.get_records()
    expect(result["mutations_applied"] == 1 and len(records) == 1, result)
    expect(
        records[0].original_disasm == "add ecx, ecx" and records[0].mutated_disasm == "shl ecx, 1",
        f"unexpected ADD/SHL rewrite: {records[0].to_dict() if records else records!r}",
    )
    expect(
        mutated.returncode == original.returncode == _ELF32_EXPECTED_SUCCESS_EXIT,
        "ADD-to-SHL changed native result",
    )


def test_elf_x86_32_instruction_expansion_add_self_to_shift_with_live_flags_is_full_image_noop(
    tmp_path: Path,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_expansion_elf(tmp_path, same_register_add_live_flags=True)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20261216}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "live-flag ADD/SHL changed the full ELF32 image")
    expect(
        run_command([binary_path], text=True, timeout=30).returncode
        == original.returncode
        == _ELF32_EXPECTED_SUCCESS_EXIT
    )


def test_elf_x86_32_instruction_expansion_add_self_to_shift_probability_zero_is_full_image_noop(
    tmp_path: Path,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_expansion_elf(tmp_path, same_register_add=True)
    original_image = binary_path.read_bytes()
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 0.0, "seed": 20261216}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero ADD/SHL changed the full ELF32 image")
    expect(run_command([binary_path], text=True, timeout=30).returncode == _ELF32_EXPECTED_SUCCESS_EXIT)


def test_elf_x86_32_instruction_expansion_add_self_to_shift_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_expansion_elf(tmp_path, same_register_add=True)
    original_image = binary_path.read_bytes()
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20261216}
    )
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if data != binary.read_bytes(address, len(data)) and not partial_write_seen:
                partial_write_seen = True
                expect(len(data) > 1 and write_bytes(address, data[:1]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_write_seen, "ADD/SHL expansion did not reach the partial-write path")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial ADD/SHL write changed the full ELF32 image")
    expect(run_command([binary_path], text=True, timeout=30).returncode == _ELF32_EXPECTED_SUCCESS_EXIT)


def test_elf_x86_32_instruction_expansion_add_self_to_shift_validation_rejection_rolls_back_full_image(
    tmp_path: Path,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    original_path = _build_x86_32_expansion_elf(tmp_path, same_register_add=True)
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "elf-x86-32-add-shl-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20261216}
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with Binary(working_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(len(validation_calls) == 1, f"ADD/SHL expansion did not reach validation once: {validation_calls!r}")
    expect(working_path.read_bytes() == original_image, "ADD/SHL validator rejection changed the full image")
    expect(run_command([working_path], text=True, timeout=30).returncode == _ELF32_EXPECTED_SUCCESS_EXIT)
    expect(session.cleanup(), "ELF x86-32 ADD/SHL validation session cleanup failed")


def _build_x86_32_string_elf(tmp_path: Path, *, referenced: bool = False) -> Path:
    compiler = shutil.which("clang") or shutil.which("gcc")
    if compiler is None:
        raise RuntimeError("clang or gcc is required for the ELF x86 32-bit differential fixture")
    target_flags = ["-target", "i386-linux-gnu"] if Path(compiler).name == "clang" else ["-m32"]
    source = tmp_path / "x86_32_string.S"
    data_section = (
        ".data\n" ".globl evidence_string_pointer\n" "evidence_string_pointer:\n" "    .long evidence_string\n"
        if referenced
        else ""
    )
    source.write_text(
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    movl $42, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".section .rodata\n"
        ".type evidence_string,@object\n"
        "evidence_string:\n"
        '    .asciz "platform-string-evidence"\n' + data_section,
        encoding="ascii",
    )
    binary_path = tmp_path / "x86_32_string"
    run_command(
        [
            compiler,
            *target_flags,
            "-nostdlib",
            "-static",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            binary_path,
            source,
        ],
        check=True,
        text=True,
    )
    return binary_path


def test_elf_x86_32_string_obfuscation_preserves_native_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_string_elf(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = StringObfuscationPass(
        {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 1, "seed": 1337}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        record = records[0] if records else None
        mutation_size = record.end_address - record.start_address + 1 if record is not None else 0
        mutated_bytes = binary.read_bytes(record.start_address, mutation_size) if record is not None else b""
        binary.save()

    mutated_image = binary_path.read_bytes()
    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 1 and len(records) == 1, result)
    expect(mutation_size > 0 and len(mutated_bytes) == mutation_size, (mutation_size, mutated_bytes))
    offset = _elf32_file_offset(binary_path, record.start_address, mutation_size)
    expected_image = bytearray(original_image)
    expected_image[offset : offset + mutation_size] = mutated_bytes
    expect(
        mutated_image == bytes(expected_image),
        "ELF x86-32 StringObfuscation changed bytes outside its record: "
        f"address=0x{record.start_address:x}, size={mutation_size}, file_offset={offset}",
    )
    expect(b"platform-string-evidence\x00" not in mutated_image)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF x86 32-bit string obfuscation changed native execution",
    )


def test_elf_x86_32_string_obfuscation_probability_zero_is_full_image_noop(
    tmp_path: Path,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")
    binary_path = _build_x86_32_string_elf(tmp_path)
    original_image = binary_path.read_bytes()
    mutation_pass = StringObfuscationPass(
        {"probability": 0.0, "encoding": "xor", "max_strings_per_section": 1, "seed": 1337}
    )

    with (
        patch("r2morph.mutations.string_obfuscation.random.random", return_value=0.0),
        Binary(binary_path, writable=True) as binary,
    ):
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the ELF x86-32 image")


def test_elf_x86_32_string_obfuscation_rejects_referenced_strings_without_writes(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")
    binary_path = _build_x86_32_string_elf(tmp_path, referenced=True)
    original_image = binary_path.read_bytes()
    expect(b"platform-string-evidence\x00" in original_image)
    mutation_pass = StringObfuscationPass(
        {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 1, "seed": 1337}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "a referenced ELF x86-32 string was modified")


def test_elf_x86_32_string_obfuscation_partial_write_restores_full_image(
    tmp_path: Path,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")
    binary_path = _build_x86_32_string_elf(tmp_path)
    original_image = binary_path.read_bytes()
    partial_write_seen = False
    mutation_pass = StringObfuscationPass(
        {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 1, "seed": 1337}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            original = binary.read_bytes(address, len(data))
            if data != original and not partial_write_seen:
                partial_write_seen = True
                expect(write_bytes(address, data[:1]), "could not inject the partial ELF x86-32 string write")
                return False
            return write_bytes(address, data)

        binary.write_bytes = partial_write
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_write_seen, "the ELF x86-32 string fixture did not reach a write")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial write changed the ELF x86-32 image")


def _build_x86_32_dead_code_elf(tmp_path: Path) -> Path:
    compiler = shutil.which("clang") or shutil.which("gcc")
    if compiler is None:
        raise RuntimeError("clang or gcc is required for the ELF x86 32-bit differential fixture")
    target_flags = ["-target", "i386-linux-gnu"] if Path(compiler).name == "clang" else ["-m32"]
    source = tmp_path / "x86_32_dead_code.S"
    binary_path = tmp_path / "x86_32_dead_code"
    source.write_text(
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call compute\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $41, %ecx\n" + "    nop\n" * 20 + "    addl $1, %ecx\n"
        "    movl %ecx, %eax\n"
        "    ret\n"
        ".size _start, .-_start\n",
        encoding="ascii",
    )
    run_command(
        [
            compiler,
            *target_flags,
            "-nostdlib",
            "-static",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            binary_path,
            source,
        ],
        check=True,
        text=True,
    )
    return binary_path


def test_elf_x86_32_dead_code_injection_preserves_native_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_dead_code_elf(tmp_path)
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = DeadCodeInjectionPass(
            {
                "max_injections_per_function": 1,
                "probability": 1.0,
                "min_padding_size": 16,
                "code_complexity": "medium",
                "seed": 1338,
            }
        ).apply(binary)

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(
        result["mutations_applied"] > 0
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        f"ELF x86 32-bit dead-code injection changed execution: {result=}, {original=}, {mutated=}",
    )


def test_elf_x86_32_dead_code_injection_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_dead_code_elf(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = DeadCodeInjectionPass(
        {
            "max_injections_per_function": 1,
            "probability": 0.0,
            "min_padding_size": 16,
            "seed": 1338,
        }
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 0, f"probability=0 changed ELF x86-32 DeadCodeInjection: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF x86-32 DeadCodeInjection records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF x86-32 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "probability=0 changed ELF x86-32 DeadCodeInjection execution",
    )


def test_elf_x86_32_dead_code_injection_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86 32-bit execution requires a Linux x86-64 runner")

    binary_path = _build_x86_32_dead_code_elf(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    mutation_pass = DeadCodeInjectionPass(
        {
            "max_injections_per_function": 1,
            "probability": 1.0,
            "min_padding_size": 16,
            "seed": 1338,
        }
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        compute = next(function for function in binary.get_functions() if function.get("name", "").endswith("compute"))
        candidate = next(
            instruction
            for instruction in binary.get_function_disasm(compute["addr"])
            if instruction.get("disasm", "").lower() == "nop"
        )
        address = candidate["addr"]
        real_write_bytes = binary.write_bytes
        partial_failure = False

        def partial_write_once(write_address: int, data: bytes) -> bool:
            nonlocal partial_failure
            if write_address == address and not partial_failure:
                partial_failure = True
                expect(
                    real_write_bytes(write_address, data[:1]),
                    "failed to simulate a partial ELF x86-32 dead-code write",
                )
                return False
            return real_write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = run_command([binary_path], text=True, timeout=30)
    expect(partial_failure, "ELF x86-32 DeadCodeInjection candidate did not exercise partial-write handling")
    expect(result["mutations_applied"] == 0, f"partial ELF x86-32 dead-code write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial ELF x86-32 dead-code write retained a mutation record")
    expect(binary_path.read_bytes() == original_image, "partial ELF x86-32 dead-code write changed the full image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (42, "", ""),
        "partial ELF x86-32 dead-code write changed native execution",
    )
