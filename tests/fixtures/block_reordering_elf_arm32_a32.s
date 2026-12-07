.syntax unified
.arm
.text
.global reorder_leaf
.type reorder_leaf,%function
.p2align 2
reorder_leaf:
    cmp r0, #0
    beq .Lzero
    cmp r0, #1
    beq .Lone
    mov r0, #2
    bx lr
.Lzero:
    mov r0, #0
    bx lr
.Lone:
    mov r0, #1
    bx lr
.size reorder_leaf, .-reorder_leaf
