.syntax unified
.arm
.section __TEXT,__text,regular,pure_instructions
.globl _cff_arm32_fixture
.p2align 2
_cff_arm32_fixture:
    cmp r0, #0
    beq .Lzero
    nop
    nop
    nop
    add r0, r0, #3
    b .Ldone
.Lzero:
    sub r0, r0, #3
.Ldone:
    bx lr
