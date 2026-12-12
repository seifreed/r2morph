.section .text,"ax",@progbits
.global _start
.type _start,@function
_start:
    mov $1, %rdi
    call target
    mov %rax, %rdi
    mov $60, %rax
    syscall
.size _start, .-_start

.global target
.type target,@function
target:
    movq $42, -8(%rsp)
    test %rdi, %rdi
    je .Lzero
    .rept 16
    nop
    .endr
    add $0, %rax
    jmp .Ljoin
.Lzero:
    movq $99, -8(%rsp)
.Ljoin:
    movq -8(%rsp), %rax
    ret
.size target, .-target

.section .note.GNU-stack,"",@progbits
