# Rebuild with:
# clang -target armv7-apple-ios7.0 -c tests/fixtures/macho_arm32_opaque_predicates.s -o tests/fixtures/macho_arm32_opaque_predicates.o
.syntax unified
.arm
.section __TEXT,__text,regular,pure_instructions
.globl _opaque_a32_fixture
.p2align 2
_opaque_a32_fixture:
    nop
    nop
    nop
    cmp r0, #0
    beq Lzero
    add r0, r0, #1
    bx lr
Lzero:
    mov r0, #0
    bx lr
.p2align 4
Lcode_cave:
    .space 128, 0
