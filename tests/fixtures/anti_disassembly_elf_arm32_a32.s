.syntax unified
.arm
.text
.globl anti_disasm_a32_fixture
.type anti_disasm_a32_fixture,%function
anti_disasm_a32_fixture:
    nop
    nop
    add r0, r0, #3
    bx lr
.size anti_disasm_a32_fixture, .-anti_disasm_a32_fixture
