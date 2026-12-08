# Mach-O ARMv7/A32 API hash-dispatch fixture source.
# Assemble with: clang -target armv7-apple-ios7.0 -c this-file -o api_hashing_macho_arm32.o
# The checked MH_EXECUTE is assembled and linked manually because ld64.lld does
# not support armv7 here. Its load commands declare _puts/_write stubs and lazy
# pointers; Unicorn models the already-resolved pointers, not dyld/native use.
.syntax unified
.arm
.text
.globl _entry
_entry:
    push {r4, lr}
    mov r0, #11
    mov r1, #22
    mov r2, #33
    mov r3, #44
    bl _puts
    mov r0, #55
    mov r1, #66
    mov r2, #77
    mov r3, #88
    bl _write
    pop {r4, pc}
    b _cave_end
_cave_start:
    .rept 50
    nop
    .endr
_cave_end:
    bx lr
