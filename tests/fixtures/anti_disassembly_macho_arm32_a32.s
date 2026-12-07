# Rebuild with:
# clang -target armv7-apple-ios7.0 -c tests/fixtures/anti_disassembly_macho_arm32_a32.s -o tests/fixtures/anti_disassembly_macho_arm32_a32.o
.syntax unified
.arm
.section __TEXT,__text,regular,pure_instructions
.globl _anti_disasm_a32_fixture
.p2align 2
_anti_disasm_a32_fixture:
    nop
    nop
    add r0, r0, #3
    bx lr
