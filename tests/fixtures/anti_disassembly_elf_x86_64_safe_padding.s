.section .rodata
.Lmessage:
    .ascii "anti-disassembly-elf64-ok\n"
.section .text
.globl _start
.type _start,@function
_start:
    mov $1, %edi
    lea .Lmessage(%rip), %rsi
    mov $26, %edx
    mov $1, %eax
    syscall
    mov $42, %edi
    mov $60, %eax
    syscall
.size _start, .-_start

/* Executable but unreachable NOP padding used as a safe anti-disassembly cave. */
.rept 4
    nop
.endr
