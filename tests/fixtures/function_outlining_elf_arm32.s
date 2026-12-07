.syntax unified
.arm
.section .text,"ax",%progbits
.global _start
.type _start,%function
_start:
    svc #0
.size _start, .-_start

.p2align 2
.global target
.type target,%function
target:
    add r0, r0, #3
    eor r1, r1, r2
    adds r3, r3, #1
    bx lr
.size target, .-target

.p2align 2
.rept 16
.inst 0
.endr
.section .note.GNU-stack,"",%progbits
