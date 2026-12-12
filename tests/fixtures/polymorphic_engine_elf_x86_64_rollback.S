.section .text,"ax",@progbits
.global _start
.type _start,@function
_start:
    mov $60, %rax
    xor %rdi, %rdi
    syscall
.size _start, .-_start

.section .note.GNU-stack,"",@progbits
