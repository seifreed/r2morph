.section __TEXT,__text,regular,pure_instructions
.globl _mobility_aarch64
.p2align 2
_mobility_aarch64:
    add x0, x0, #3
    add x0, x0, #4
    ret
    .space 16, 0
