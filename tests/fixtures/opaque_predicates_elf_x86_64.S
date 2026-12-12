.section .text,"ax",@progbits
.global _start
.type _start,@function
_start:
    xor %rdi, %rdi
    call target
    cmp $-1, %rdi
    jne .Lfailure

    mov $1, %rdi
    call target
    cmp $2, %rdi
    jne .Lfailure

    mov $1, %rax
    mov $1, %rdi
    lea .Lsuccess(%rip), %rsi
    mov $.Lsuccess_end-.Lsuccess, %rdx
    syscall
    xor %rdi, %rdi
    jmp .Lexit

.Lfailure:
    mov $1, %rax
    mov $1, %rdi
    lea .Lfailure_message(%rip), %rsi
    mov $.Lfailure_message_end-.Lfailure_message, %rdx
    syscall
    mov $1, %rdi

.Lexit:
    mov $60, %rax
    syscall
.size _start, .-_start

.global target
.type target,@function
target:
    test %rdi, %rdi
    je .Lzero
    .rept 16
    nop
    .endr
    add $1, %rdi
    ret
.Lzero:
    .rept 16
    nop
    .endr
    sub $1, %rdi
    ret
.size target, .-target

/* Unreachable executable NOPs provide a code cave for the out-of-line predicate. */
.rept 128
    nop
.endr

.section .rodata,"a",@progbits
.Lsuccess:
    .ascii "opaque-predicate-ok\n"
.Lsuccess_end:
.Lfailure_message:
    .ascii "opaque-predicate-failed\n"
.Lfailure_message_end:

.section .note.GNU-stack,"",@progbits
