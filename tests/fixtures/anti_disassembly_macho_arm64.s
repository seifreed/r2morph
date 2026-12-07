.section __TEXT,__text,regular,pure_instructions
.globl _anti_disasm_leaf
.p2align 2
_anti_disasm_leaf:
    add x0, x0, #1
    nop
    nop
    add x0, x0, #2
    ret
