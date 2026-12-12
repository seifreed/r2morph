.text
.globl _start
.type _start,@function
_start:
    mov $42, %edi
    call compute
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start

.type compute,@function
compute:
    cmp $42, %edi
    mov %rdi, %rsi
    sete %al
    movzbl %al, %eax
    ret
.size compute, .-compute
