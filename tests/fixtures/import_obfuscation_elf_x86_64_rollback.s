.section .rodata
.Lmessage:
    .asciz "import-obfuscation-rollback"

.section .text
.globl test_entry
.type test_entry,@function
test_entry:
    push %rbx
    lea .Lmessage(%rip), %rdi
    call puts@PLT
    mov $42, %eax
    pop %rbx
    ret
.size test_entry, .-test_entry

/* Executable but unreachable padding used as the import-stub cave. */
.rept 32
    .byte 0
.endr
