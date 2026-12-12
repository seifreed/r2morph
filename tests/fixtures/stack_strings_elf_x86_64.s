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

.type stack_string_tail_target,@function
stack_string_tail_target:
    # SysV x86-64 functions enter with rsp % 16 == 8. A rewritten tail jump
    # must preserve that contract when it calls the original target.
    cmpb $0x73, (%rdi)
    jne .Lstack_string_tail_bad
    mov %rsp, %rax
    and $15, %eax
    cmp $8, %eax
    setne %al
    movzbl %al, %eax
    ret
.Lstack_string_tail_bad:
    mov $1, %eax
    ret
.size stack_string_tail_target, .-stack_string_tail_target

.section .cave,"ax",@progbits
.space 2048, 0x90

.section .rodata,"a",@progbits
stack_string_message:
    .asciz "stack-string-elf-x86-64"
stack_string_tail_message:
    .asciz "stack-string-elf-x86-64-tail"
