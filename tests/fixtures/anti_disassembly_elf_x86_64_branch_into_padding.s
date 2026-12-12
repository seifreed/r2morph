.section .text
.globl _start
.type _start,@function
_start:
    mov $1, %edi
    test %edi, %edi
    jne .Lpadding+2
.Lpadding:
.rept 4
    nop
.endr
    mov $42, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
