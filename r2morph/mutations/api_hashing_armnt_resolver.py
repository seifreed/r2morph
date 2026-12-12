"""Thumb-2 PE resolver generator for Windows ARMNT imports."""

from __future__ import annotations

import importlib

from r2morph.mutations.api_hashing_hashes import HASH_ALGORITHMS

_SUPPORTED = frozenset(HASH_ALGORITHMS)


def _normalized_module_name(name: str) -> str:
    normalized = name.replace("/", "\\").rsplit("\\", 1)[-1].lower()
    return normalized if "." in normalized else f"{normalized}.dll"


def _hash_body(algorithm: str) -> str:
    """Return one shared ASCII/UTF-16 Thumb-2 loop; r1 is length or -1 for NUL termination."""
    initial = {
        "ror13": "movs r2, #0",
        "ror7": "movs r2, #0",
        "djb2": "ldr r2, =5381",
        "fnv1a": "ldr r2, =0x811c9dc5",
        "crc32": "movs r2, #0\n    mvn r2, r2",
    }[algorithm]
    if algorithm == "ror13":
        update = "ror r2, r2, #13\n    adds r2, r2, r3"
    elif algorithm == "ror7":
        update = "ror r2, r2, #7\n    adds r2, r2, r3"
    elif algorithm == "djb2":
        update = "add r2, r2, r2, lsl #5\n    adds r2, r2, r3"
    elif algorithm == "fnv1a":
        update = "eors r2, r3\n    ldr r12, =0x01000193\n    mul r2, r12"
    elif algorithm == "crc32":
        update = """eors r2, r3
    movs r3, #8
.Lcrc_bit:
    lsrs r2, r2, #1
    bcc .Lcrc_next
    ldr r12, =0xedb88320
    eors r2, r12
.Lcrc_next:
    subs r3, r3, #1
    bne .Lcrc_bit"""
    else:
        raise ValueError(f"unsupported API hash algorithm: {algorithm}")
    normalize = (
        "cmp r3, #0x41\n    blo .Lhash_normalized\n"
        "    cmp r3, #0x5a\n    bhi .Lhash_normalized\n"
        "    adds r3, r3, #0x20\n.Lhash_normalized:\n"
        if algorithm != "djb2"
        else ""
    )
    finish = "mvn r2, r2\n" if algorithm == "crc32" else ""
    return f"""{initial}
.Lhash_loop:
    cmp r1, #0
    beq .Lhash_done
    cmn r1, #1
    beq .Lhash_ascii
    ldrh r3, [r0]
    adds r0, r0, #2
    subs r1, r1, #1
    cmp r3, #0x41
    blo .Lhash_wide_normalized
    cmp r3, #0x5a
    bhi .Lhash_wide_normalized
    adds r3, r3, #0x20
.Lhash_wide_normalized:
    b .Lhash_update
.Lhash_ascii:
    ldrb r3, [r0]
    cmp r3, #0
    beq .Lhash_done
    adds r0, r0, #1
    {normalize}
.Lhash_update:
    {update}
    b .Lhash_loop
.Lhash_done:
    {finish}
    bx lr
"""


def generate_pe_armnt_resolver(
    hash_value: int,
    algorithm: str = "ror13",
    module_name: str = "kernel32.dll",
    fallback_address: int = 0,
    resolver_address: int = 0,
) -> str:
    """Generate a PEB/export resolver with a tail-branch to the original import thunk on failure.

    The implementation is Windows ARMNT Thumb-2: TPIDRURW supplies the TEB,
    whose ProcessEnvironmentBlock pointer and loader list identify the requested
    importing DLL. Forwarders remain the Windows loader's responsibility through
    the verified original import thunk. The fallback is relative to the code
    cave, so it remains valid when Windows rebases the image.
    """
    if algorithm not in _SUPPORTED:
        raise ValueError(f"unsupported API hash algorithm: {algorithm}")
    module_name = _normalized_module_name(module_name)
    api_hash = hash_value & 0xFFFFFFFF
    module_hash = HASH_ALGORITHMS[algorithm](module_name)
    hash_body = _hash_body(algorithm)
    return f"""
api_hash_resolver:
    stmdb sp!, {{r0-r11, lr}}
    sub sp, sp, #12
    movs r0, #0
    str r0, [sp, #0]
    mrc p15, 0, r0, c13, c0, 2
    cmp r0, #0
    beq .Lfallback
    ldr r0, [r0, #0x30]
    cmp r0, #0
    beq .Lfallback
    ldr r0, [r0, #0x0c]
    cmp r0, #0
    beq .Lfallback
    add r4, r0, #0x14
    ldr r5, [r4]
    movs r11, #0
.Lmodule_loop:
    cmp r5, r4
    beq .Lfallback
    adds r11, r11, #1
    cmp r11, #0x100
    bhs .Lfallback
    ldr r0, [r5, #0x28]
    ldrh r1, [r5, #0x24]
    lsrs r1, r1, #1
    bl .Lhash
    ldr r3, =0x{module_hash:08x}
    cmp r2, r3
    bne .Lnext_module
    ldr r6, [r5, #0x10]
    cmp r6, #0
    beq .Lfallback
    ldr r0, [r6, #0x3c]
    adds r0, r0, r6
    ldr r1, [r0, #0x78]
    cmp r1, #0
    beq .Lfallback
    str r1, [sp, #8]
    adds r8, r6, r1
    ldr r9, [r8, #0x18]
    ldr r0, [r8, #0x20]
    adds r10, r6, r0
    ldr r0, [r8, #0x24]
    adds r11, r6, r0
    movs r7, #0
    str r7, [sp, #4]
.Lexport_loop:
    ldr r3, [sp, #4]
    cmp r3, r9
    bhs .Lfallback
    ldr r0, [r10, r3, lsl #2]
    adds r0, r0, r6
    mvn r1, #0
    bl .Lhash
    ldr r3, =0x{api_hash:08x}
    cmp r2, r3
    bne .Lnext_export
    ldr r3, [sp, #4]
    ldrh r0, [r11, r3, lsl #1]
    ldr r1, [r8, #0x14]
    cmp r0, r1
    bhs .Lnext_export
    ldr r1, [r8, #0x1c]
    adds r1, r1, r6
    ldr r10, [r1, r0, lsl #2]
    cmp r10, #0
    beq .Lfallback
    ldr r0, [r6, #0x3c]
    adds r0, r0, r6
    ldr r1, [r0, #0x78]
    ldr r2, [r0, #0x7c]
    ldr r3, [sp, #8]
    adds r2, r2, r3
    cmp r10, r3
    blo .Ldirect_export
    cmp r10, r2
    blo .Lfallback
.Ldirect_export:
    adds r10, r10, r6
    orr r10, r10, #1
    str r10, [sp, #0]
    b .Lresolved
.Lnext_export:
    ldr r3, [sp, #4]
    adds r3, r3, #1
    str r3, [sp, #4]
    b .Lexport_loop
.Lnext_module:
    ldr r5, [r5]
    b .Lmodule_loop
.Lresolved:
    ldr r12, [sp, #0]
    add sp, sp, #12
    ldmia sp!, {{r0-r11, lr}}
    bx r12
.Lfallback:
    ldr r12, =0x{(fallback_address - resolver_address) & 0xFFFFFFFF:08x}
    adr r3, api_hash_resolver
    add r12, r12, r3
    orr r12, r12, #1
    add sp, sp, #12
    ldmia sp!, {{r0-r11, lr}}
    bx r12
.Lhash:
{hash_body}
"""


def assemble_pe_armnt_resolver(
    hash_value: int,
    algorithm: str = "ror13",
    module_name: str = "kernel32.dll",
    fallback_address: int = 0,
    resolver_address: int = 0,
) -> bytes:
    """Assemble the generated resolver as Windows Thumb-2 code using Keystone."""
    try:
        keystone = importlib.import_module("keystone")
    except ImportError as error:  # pragma: no cover - package dependency in supported installs
        raise RuntimeError("ARMNT API hash resolution requires keystone-engine") from error
    source = generate_pe_armnt_resolver(hash_value, algorithm, module_name, fallback_address, resolver_address)
    assembler = keystone.Ks(keystone.KS_ARCH_ARM, keystone.KS_MODE_THUMB | keystone.KS_MODE_LITTLE_ENDIAN)
    try:
        encoding, _ = assembler.asm(source, resolver_address & ~1)
    except keystone.KsError as error:
        raise ValueError(f"could not assemble ARMNT API resolver: {error}") from error
    if encoding is None:
        raise ValueError(f"could not assemble ARMNT API resolver source:\n{source}")
    return bytes(encoding)
