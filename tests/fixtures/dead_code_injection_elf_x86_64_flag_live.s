.section .rodata
.Lmessage:
    .ascii "dci-elf64-ok\n"
.set .Lmessage_len, .-.Lmessage

.section .text
.globl _start
.type _start,@function
_start:
    xor %edi, %edi
.rept 32
    nop
.endr
    jne .Lfailure
    mov $1, %eax
    mov $1, %edi
    lea .Lmessage(%rip), %rsi
    mov $.Lmessage_len, %edx
    syscall
    mov $42, %edi
    mov $60, %eax
    syscall
.Lfailure:
    mov $43, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
