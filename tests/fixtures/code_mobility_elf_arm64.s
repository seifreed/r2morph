.section .text,"ax",%progbits
.global target
.type target,%function
target:
    add x0, x0, #7
    eor x1, x1, x2
    ret
.size target, .-target
    .zero 32
