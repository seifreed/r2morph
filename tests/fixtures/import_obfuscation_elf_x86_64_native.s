.section .rodata
.Lmessage:
    .asciz "import-obfuscation-elf64-ok\n"

.section .text
.globl _start
.type _start,@function
_start:
    xor %ebp, %ebp
    mov $1, %edi
    lea .Lmessage(%rip), %rsi
    mov $28, %edx
    call write@PLT
    mov $42, %edi
    mov $60, %eax
    syscall
.size _start, .-_start

/* Executable but unreachable NOP padding used as the import-stub cave. */
.rept 64
    nop
.endr

.section .note.GNU-stack,"",@progbits
