.syntax unified
.arm
.section .text,"ax",%progbits
.global target
.type target,%function
target:
    add r0, r0, #7
    eor r1, r1, r2
    bx lr
.size target, .-target
    .zero 32
