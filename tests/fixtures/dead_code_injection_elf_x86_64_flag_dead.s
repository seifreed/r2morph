.section .rodata
.Lmessage:
    .ascii "dci-elf64-ok\n"
.set .Lmessage_len, .-.Lmessage

.section .text
.globl _start
.type _start,@function
_start:
    mov $0, %r8d
.rept 32
    nop
.endr
    mov $1, %eax
    mov $1, %edi
    lea .Lmessage(%rip), %rsi
    mov $.Lmessage_len, %edx
    syscall
    mov $42, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
