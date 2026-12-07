# Synthetic MH_EXECUTE ARMv7/A32 fixture payload, not a native macOS claim.
# LC_SEGMENT, LC_SYMTAB, LC_DYSYMTAB, the two import stubs, and pointer tables
# are encoded in the companion binary fixture. Its imports are synthetic.
# Unicorn tests provide explicit mprotect and sys_icache_invalidate hooks.
.syntax unified
.arm
.text
.globl _start
_start:
    bl _encrypted_target
    ldr pc, [pc, #-4]
    .word 0x5000

    .org 0x20, 0
.globl _encrypted_target
_encrypted_target:
    mov r0, #42
    add r0, r0, #0
    nop
    bx lr

    .org 0x30, 0
    udf #0

# The __text section is file-backed and zero-filled after the leaf to provide
# an executable cave. Synthetic ARM lazy stubs live outside __text.
