.section .text
.global _start
.type _start,@function
_start:
    xor %ebp, %ebp
    mov $0, %edi
    call target
    mov %rax, observed(%rip)
    mov $2, %edi
    call target
    mov %rax, observed+8(%rip)
    mov $1, %edi
    call target
    mov %rax, observed+16(%rip)
    mov $1, %eax
    mov $1, %edi
    lea observed(%rip), %rsi
    mov $24, %edx
    syscall
    mov $60, %eax
    mov $1, %edi
    syscall
.size _start, .-_start

.global target
.type target,@function
target:
    cmp $1, %edi
    je .Lequal
    setb %al
    setpo %cl
    movzbl %al, %eax
    movzbl %cl, %ecx
    shl $1, %ecx
    or %ecx, %eax
    ret
.Lequal:
    setne %al
    setpe %cl
    movzbl %al, %eax
    movzbl %cl, %ecx
    shl $1, %ecx
    or %ecx, %eax
    ret
.size target, .-target

.rept 1024
    nop
.endr
.section .data
.balign 8
observed: .quad 0, 0, 0
.section .note.GNU-stack,"",@progbits
