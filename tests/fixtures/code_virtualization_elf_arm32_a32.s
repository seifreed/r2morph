.syntax unified
.arch armv7-a
.arm
.section .text,"ax",%progbits
.global _start
.type _start,%function
_start:
    b .
.size _start, .-_start

.p2align 2
.global vm_target
.type vm_target,%function
vm_target:
    mov r0, #42
    bx lr
.size vm_target, .-vm_target

.p2align 2
.rept 24
    mov r0, r0
.endr
.section .note.GNU-stack,"",%progbits
