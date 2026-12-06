.section __TEXT,__text,regular,pure_instructions
.globl _main
.p2align 2
_main:
    nop
    cbz w0, Lzero
    add w0, w0, #1
    b Lend
Lzero:
    add w0, w0, #2
Lend:
    ret
.globl _live
.p2align 2
_live:
    nop
    cbz w0, Llivezero
    mov x0, x16
    b Lliveend
Llivezero:
    add x0, x16, #1
Lliveend:
    ret
.p2align 4
Lcode_cave:
    .long 0xffffffff
    .space 256, 0
