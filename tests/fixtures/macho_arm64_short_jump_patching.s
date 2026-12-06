.section __TEXT,__text,regular,pure_instructions
.p2align 2
.globl _entry0
_entry0:
    cbz w0, L_cbz
    nop
    cbnz w1, L_cbnz
    nop
    tbz w2, #0, L_tbz
    nop
    tbnz w3, #1, L_tbnz
    nop
    mov w0, #42
    ret
L_cbz:
    mov w0, #10
    ret
L_cbnz:
    mov w0, #20
    ret
L_tbz:
    mov w0, #30
    ret
L_tbnz:
    mov w0, #40
    ret
.p2align 2
.globl _no_slack
_no_slack:
    cbz w0, L_no_slack
    mov w0, #3
    ret
L_no_slack:
    mov w0, #9
    ret
