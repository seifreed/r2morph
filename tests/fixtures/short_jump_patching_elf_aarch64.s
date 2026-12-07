.section .text,"ax",%progbits
.globl short_jump_leaf
.type short_jump_leaf,%function
.p2align 2
short_jump_leaf:
    cbz x0, .Lzero
    nop
    mov x1, #0x11
    b .Ljoin
.Lzero:
    mov x1, #0x22
.Ljoin:
    add x0, x0, x1
    ret
.size short_jump_leaf, .-short_jump_leaf
