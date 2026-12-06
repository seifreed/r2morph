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
.globl _relocation_reference
.p2align 2
_relocation_reference:
    adrp x0, _external_symbol@PAGE
    add x0, x0, _external_symbol@PAGEOFF
    ret
