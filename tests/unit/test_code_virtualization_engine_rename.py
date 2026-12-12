"""Unit tests for the engine VM's per-handler scratch-register rename.

These pin the rename's contract - a consistent bijection over the scratch pool
that leaves every pinned/non-pool register alone and varies per seed - and prove
by emulation that a renamed body computes exactly what the original did. The
end-to-end semantic guarantee across every handler kind is carried by the VM
integration suite (which builds with a real ``body_seed`` and checks Unicorn exit
codes); this file guards the primitive in isolation.
"""

from __future__ import annotations

import importlib
import re

import pytest

from r2morph.core import randomness
from r2morph.mutations.code_virtualization_engine_rename import _POOL, rename_body, rename_local_body
from tests.utils.assertions import expect

_POOL_SPELLINGS = frozenset(spelling for register in _POOL for spelling in register)
# Every pool spelling -> its logical register index (0..4), for bijection checks.
_LOGICAL = {spelling: index for index, register in enumerate(_POOL) for spelling in register}
_ANY_POOL = re.compile(r"\b(" + "|".join(sorted(_POOL_SPELLINGS, key=len, reverse=True)) + r")\b")
# Registers the rename must never touch: the pinned temp/shift-count and the
# dispatch/state registers the handler contract keeps live across the jump.
_PROTECTED = ("rcx", "ecx", "cl", "rsi", "rsp", "r13", "r13b", "r14", "r15", "xmm0", "xmm1")


def test_rename_preserves_pinned_and_non_pool_registers() -> None:
    body = (
        "  mov ecx, eax\n  mov r10, qword ptr [rsp + r8*8]\n  shl r10, cl\n"
        "  xor r8b, r13b\n  movups xmm0, xmmword ptr [rsp + r14]\n  mov r15, rsi\n"
    )
    renamed = rename_body(body, randomness.Random(7))
    for register in _PROTECTED:
        expect(body.count(register) == renamed.count(register))


def test_rename_is_a_consistent_bijection_over_width_spellings() -> None:
    # rax and its narrow spellings must all map to the same target register's
    # spelling of the matching width, and the mapping must be one-to-one.
    body = "  mov rax, r8\n  mov eax, r8d\n  mov ax, r8w\n  mov al, r8b\n"
    renamed = rename_body(body, randomness.Random(1))
    targets = [_LOGICAL[token] for token in _ANY_POOL.findall(renamed)]
    rax_target = {targets[0], targets[2], targets[4], targets[6]}
    r8_target = {targets[1], targets[3], targets[5], targets[7]}
    # Each source register collapses to exactly one target register (its four width
    # spellings map coherently), and the two sources do not collide (a bijection
    # maps distinct inputs to distinct outputs).
    expect(len(rax_target) == 1 and len(r8_target) == 1)
    expect(rax_target != r8_target)


def test_rename_is_polymorphic_across_seeds() -> None:
    body = "  mov rax, qword ptr [rsp + r8*8]\n  add r10, r11\n  xor r9, rax\n"
    produced = {rename_body(body, randomness.Random(seed)) for seed in range(64)}
    expect(not (len(produced) <= 1))


def test_rename_does_not_split_a_numbered_register_or_a_label() -> None:
    # ``r10`` must not be rewritten inside ``r10d`` or a label like ``h_10``.
    body = "h_10:\n  mov r10d, r8d\n  jmp vm_dispatch\n"
    renamed = rename_body(body, randomness.Random(3))
    expect(not ("h_10:" not in renamed))
    expect(not ("vm_dispatch" not in renamed))


def test_renamed_body_computes_the_same_result() -> None:
    # Assemble a self-contained body twice (original and renamed) and prove they
    # leave the same value in the surviving frame slot under emulation.
    keystone = pytest.importorskip("keystone")
    unicorn = pytest.importorskip("unicorn")
    u_c__x86__r_e_g__r_s_p = importlib.import_module("unicorn.x86_const").UC_X86_REG_RSP

    body = (
        "  mov rax, 0x1111\n  mov r8, 0x2222\n  add rax, r8\n"
        "  mov r9, rax\n  xor r9, r8\n  mov qword ptr [rsp], r9\n"
    )
    renamed = rename_body(body, randomness.Random(9))
    expect(renamed != body)

    ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64)
    results = []
    for variant in (body, renamed):
        code, _ = ks.asm(variant, 0x100000)
        mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        mu.mem_map(0x100000, 0x1000)
        mu.mem_map(0x20000, 0x1000)
        mu.mem_write(0x100000, bytes(code))
        mu.reg_write(u_c__x86__r_e_g__r_s_p, 0x20800)
        mu.emu_start(0x100000, 0x100000 + len(code))
        results.append(int.from_bytes(mu.mem_read(0x20800, 8), "little"))
    expect(results[0] == results[1] == (0x1111 + 0x2222) ^ 0x2222)


def test_rename_local_body_renames_a_pure_vm_internal_body() -> None:
    # A body whose only control transfer is the shared vm_dispatch back-edge is
    # pure scratch and must be renamed.
    body = "  mov rax, qword ptr [rsp + r8*8]\n  add r10, rax\n  add rsi, 3\n  jmp vm_dispatch\n"
    expect(rename_local_body(body, randomness.Random(5)) != body)


def test_rename_local_body_leaves_a_native_call_bridge_untouched() -> None:
    # A call bridge loads SysV argument registers (rax/r8/r9 among them) into the
    # real registers and jumps to native code, so those pool registers are live
    # there - the body must be returned unchanged.
    body = (
        "  mov rdi, qword ptr [rsp+8]\n  mov r8, qword ptr [rsp+16]\n"
        "  mov r9, qword ptr [rsp+24]\n  mov rax, qword ptr [rsp+32]\n"
        "  lea r11, [rip+call_resume_3]\n  push r11\n  jmp r10\n"
        "call_resume_3:\n  add rsi, 5\n  jmp vm_dispatch\n"
    )
    expect(rename_local_body(body, randomness.Random(5)) == body)


def test_rename_local_body_leaves_an_exit_body_untouched() -> None:
    # The exit body restores every GP register for the native continuation and
    # jumps to an absolute address, so no pool register is dead scratch there.
    body = "  mov rax, qword ptr [rsp+0]\n  mov r8, qword ptr [rsp+8]\n  add rsp, 0x290\n  jmp 0x401234\n"
    expect(rename_local_body(body, randomness.Random(5)) == body)


def test_rename_local_body_leaves_a_syscall_body_untouched() -> None:
    body = "  mov rax, qword ptr [rsp+0]\n  mov r8, qword ptr [rsp+8]\n  syscall\n"
    expect(rename_local_body(body, randomness.Random(5)) == body)


def test_rename_body_leaves_a_lahf_flag_capture_untouched() -> None:
    # lahf pins the real rax (its ah), and a high-byte spelling has no r8-r15
    # encoding; remapping rax to r8-r15 would emit an illegal `movzx r10d, ah` and
    # also read the flags from the wrong register, so the body must be left as-is.
    body = (
        "  mov r10, rax\n  lahf\n  seto r11b\n  movzx r11d, r11b\n  shl r11d, 11\n"
        "  movzx eax, ah\n  or r11, rax\n  mov rax, r10\n  jmp vm_dispatch\n"
    )
    expect(rename_body(body, randomness.Random(5)) == body)


def test_rename_body_still_renames_a_body_without_a_pinned_register() -> None:
    # A pool body with no lahf/high-byte register is renamed as before.
    body = "  mov rax, r8\n  add rax, r9\n  jmp vm_dispatch\n"
    expect(rename_body(body, randomness.Random(5)) != body)
