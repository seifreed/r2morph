.section .text,"ax",%progbits
.globl reorder_leaf
.type reorder_leaf,%function
.p2align 2
reorder_leaf:
    cmp w0, #0
    b.eq Lzero
    mov w1, #0x11
    b Ljoin
Lzero:
    mov w1, #0x22
    b Ljoin
Ljoin:
    add w0, w0, w1
    ret
.size reorder_leaf, .-reorder_leaf
