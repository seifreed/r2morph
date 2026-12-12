.intel_syntax noprefix
.global _start
.type _start,@function
.text
_start:
    mov edi, 17
    call add_case
    mov edi, eax
    call sub_case
    cmp eax, 17
    jne .Lfailure

    mov eax, 1
    mov edi, 1
    lea rsi, [rip + .Lsuccess_message]
    mov edx, 27
    syscall
    mov edi, 42
    jmp .Lexit

.Lfailure:
    mov eax, 1
    mov edi, 1
    lea rsi, [rip + .Lfailure_message]
    mov edx, 31
    syscall
    mov edi, 1

.Lexit:
    mov eax, 60
    syscall
.size _start, .-_start

.type add_case,@function
add_case:
    add edi, 200
    nop
    mov eax, edi
    ret
.size add_case, .-add_case

.type sub_case,@function
sub_case:
    sub edi, 200
    nop
    mov eax, edi
    ret
.size sub_case, .-sub_case

.section .rodata
.Lsuccess_message:
    .ascii "constant-unfold-add-sub-ok\n"
.Lsuccess_message_end:
.Lfailure_message:
    .ascii "constant-unfold-add-sub-failed\n"
.Lfailure_message_end:
