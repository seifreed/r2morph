.section .text,"ax",@progbits
.global _start
.type _start,@function
_start:
    call compute
    movl %eax, %edi
    movl $60, %eax
    syscall
.size _start, .-_start

.type compute,@function
compute:
    movl $40, %eax
    addl $2, %eax
    movl %eax, %ecx
    addl $0, %ecx
    movl %ecx, %eax
    ret
.size compute, .-compute

.section .cave,"ax",@progbits
.space 512, 0x90

.section .note.GNU-stack,"",@progbits
