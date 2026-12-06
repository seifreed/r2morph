.text
.globl _entry
.p2align 2
_entry:
    mov w5, wzr
    add w0, w0, w5
    add w0, w0, #42
    ret
