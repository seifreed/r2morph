.section __TEXT,__text,regular,pure_instructions
.globl _reorder_leaf
.p2align 2
_reorder_leaf:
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
.globl _external_reference
.p2align 2
_external_reference:
    b Lzero
    ret
