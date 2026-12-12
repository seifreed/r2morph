#ifdef UNSUPPORTED_ONLY
.text
.globl _start
.type _start,@function
_start:
    xor %eax, %eax
    test %eax, %eax
    jz .Lzero
    .rept 16
    nop
    .endr
    mov $0, %r8d
    jmp .Lafter_zero
.Lzero:
    mov $1, %r8d
.Lafter_zero:
    test %r8d, %r8d
    jnz .Lnonzero
    .rept 16
    nop
    .endr
    mov $1, %edi
    jmp .Lexit
.Lnonzero:
    mov $0, %edi
.Lexit:
    mov $60, %eax
    syscall
.size _start, .-_start
#else
#ifndef BRANCH_INSTRUCTION
#define BRANCH_INSTRUCTION loopne
#endif
.text
.globl _start
.type _start,@function
_start:
    xor %eax, %eax
    cmp $1, %rax
    mov $2, %rcx
    BRANCH_INSTRUCTION .Ltaken
    .rept 16
    nop
    .endr
    mov $0, %r8d
    jmp .Lafter_taken
.Ltaken:
    mov $1, %r8d
.Lafter_taken:
    pushfq
    pop %rax
    mov %rax, result(%rip)
    mov %r8d, result+8(%rip)

    xor %eax, %eax
    cmp $0, %rax
    mov $2, %rcx
    BRANCH_INSTRUCTION .Lnot_taken
    .rept 16
    nop
    .endr
    mov $0, %r8d
    jmp .Lafter_not_taken
.Lnot_taken:
    mov $1, %r8d
.Lafter_not_taken:
    pushfq
    pop %rax
    mov %rax, result+16(%rip)
    mov %r8d, result+24(%rip)

    mov $1, %eax
    mov $1, %edi
    lea result(%rip), %rsi
    mov $32, %edx
    syscall
    mov $60, %eax
    xor %edi, %edi
    syscall
.size _start, .-_start

.section .data
.balign 8
result:
    .quad 0
    .long 0
    .long 0
    .quad 0
    .long 0
    .long 0
#endif
