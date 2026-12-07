.section .text
.globl _start
.globl target
.type _start,@function
.type target,@function
_start:
    call target
    movl %eax, %ebx
    movl $1, %eax
    int $0x80
    .size _start, .-_start
target:
    movl $11, %eax
    movl $42, %eax
    ret
    .size target, .-target
    .rept 128
    nop
    .endr
