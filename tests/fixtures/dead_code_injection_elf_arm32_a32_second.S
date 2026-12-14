.text
.global _start
.type _start,%function
_start:
    bl compute
    mov r7, #1
    svc #0
.size _start, .-_start

.type compute,%function
compute:
    mov r4, #19
    mov r5, #23
    .rept 12
    nop
    .endr
    add r0, r4, r5
    bx lr
.size compute, .-compute
