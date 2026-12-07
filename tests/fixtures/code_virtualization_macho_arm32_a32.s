.syntax unified
.arm
.section __TEXT,__text,regular,pure_instructions
.globl _virtualize_constant
.p2align 2
_virtualize_constant:
    mov r0, #42
    bx lr
    .rept 128
    mov r0, r0
    .endr
