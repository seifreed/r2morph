.syntax unified
.arm
.text
.globl cff_a32_fixture
.type cff_a32_fixture,%function
cff_a32_fixture:
    cmp r0, #0
    beq 1f
    nop
    nop
    nop
    add r0, r0, #1
    b 2f
1:
    sub r0, r0, #1
2:
    bx lr
.size cff_a32_fixture, .-cff_a32_fixture
