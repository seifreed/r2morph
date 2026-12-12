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
    mov $40, %eax
    test %eax, %eax
    je .Lzero
    add $2, %eax
    mov %eax, %ecx
    mov %ecx, %eax
    ret
.Lzero:
    add $2, %eax
    mov %eax, %ecx
    mov %ecx, %eax
    ret
.size compute, .-compute

.type function_outlining_cave,@function
function_outlining_cave:
    .space 128, 0x00
    ret
.size function_outlining_cave, .-function_outlining_cave
