.syntax unified
.arm
.section .text,"ax"
.global caller
.type caller,%function
caller:
    push {r4, lr}
    ldr r0, .Lmessage_pointer
    bl consume
    pop {r4, pc}
.size caller, .-caller

.global consume
.type consume,%function
consume:
    mov r1, #0
1:
    ldrb r2, [r0, r1]
    cmp r2, #0
    beq 2f
    add r1, r1, #1
    b 1b
2:
    mov r0, r1
    bx lr
.size consume, .-consume

.Lmessage_pointer:
    .word message
.section .cave,"ax"
.word 0xffffffff
.space 2044, 0

.section .rodata,"a"
message:
    .asciz "ARM32 stack string"
