.text
.syntax unified
.arm
.global _start
.type _start,%function
_start:
    bl compute
    mov r7, #1
    svc #0
.size _start, .-_start

.type compute,%function
compute:
    mov r3, #20
    mov r3, r3
    add r3, r3, #22
    mov r0, r3
    bx lr
.size compute, .-compute
