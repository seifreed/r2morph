.intel_syntax noprefix
.global _start
.type _start,@function
.text
_start:
    mov edi, 0x7fffffff
    call add_flags_live_case
    test eax, eax
    jne .Lfailure

    mov eax, 1
    mov edi, 1
    lea rsi, [rip + .Lsuccess_message]
    mov edx, 30
    syscall
    mov edi, 42
    jmp .Lexit

.Lfailure:
    mov eax, 1
    mov edi, 1
    lea rsi, [rip + .Lfailure_message]
    mov edx, 34
    syscall
    mov edi, 1

.Lexit:
    mov eax, 60
    syscall
.size _start, .-_start

.type add_flags_live_case,@function
add_flags_live_case:
    add edi, 200
    jo .Loverflow
    mov eax, edi
    ret
.Loverflow:
    xor eax, eax
    ret
.size add_flags_live_case, .-add_flags_live_case

.section .rodata
.Lsuccess_message:
    .ascii "constant-unfold-flags-live-ok\n"
.Lsuccess_message_end:
.Lfailure_message:
    .ascii "constant-unfold-flags-live-failed\n"
.Lfailure_message_end:
