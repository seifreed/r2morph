.section .text,"ax",%progbits
.global anti_disasm_entry
.type anti_disasm_entry,%function
.p2align 2
anti_disasm_entry:
    add x0, x0, #1
    nop
    nop
    add x0, x0, #2
    ret
.size anti_disasm_entry, .-anti_disasm_entry
