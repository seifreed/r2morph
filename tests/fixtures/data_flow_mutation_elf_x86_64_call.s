.text
.globl _start
.type _start,@function
_start:
    call compute
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start

.type compute,@function
compute:
    call helper
    mov %rax, %rsi
    ret
.size compute, .-compute

.type helper,@function
helper:
    mov $42, %eax
    ret
.size helper, .-helper
