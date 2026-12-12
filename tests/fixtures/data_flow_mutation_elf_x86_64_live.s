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
    mov $42, %edi
    mov %edi, %eax
    nop
    nop
    ret
.size compute, .-compute
