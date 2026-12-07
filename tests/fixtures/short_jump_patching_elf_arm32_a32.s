.syntax unified
.arm
.section .text,"ax",%progbits
.global short_jump_a32_fixture
.type short_jump_a32_fixture,%function
short_jump_a32_fixture:
    beq .Lequal
    nop
    nop
    mov r0, #1
    bx lr
.Lequal:
    mov r0, #2
    bx lr
.size short_jump_a32_fixture, .-short_jump_a32_fixture
.section .note.GNU-stack,"",%progbits
