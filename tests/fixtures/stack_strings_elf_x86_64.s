.section .text,"ax",@progbits
.globl main
.type main,@function
main:
    sub $8, %rsp
    lea stack_string_message(%rip), %rdi
    call puts@PLT
    xor %eax, %eax
    add $8, %rsp
    ret
.size main, .-main

.section .cave,"ax",@progbits
.space 2048, 0x90

.section .rodata,"a",@progbits
stack_string_message:
    .asciz "stack-string-elf-x86-64"
