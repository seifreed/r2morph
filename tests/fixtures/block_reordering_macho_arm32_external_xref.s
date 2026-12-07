.syntax unified
.arm
.text
.globl _reorder_leaf
.p2align 2
_reorder_leaf:
    cmp r0, #0
    beq Lzero
    cmp r0, #1
    beq Lone
    mov r0, #2
    bx lr
Lzero:
    mov r0, #0
    bx lr
Lone:
    mov r0, #1
    bx lr
Lexternal:
    b Lzero
