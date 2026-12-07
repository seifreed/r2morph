// Rebuild with clang -target armv7-apple-ios7.0 -c tests/fixtures/code_mobility_macho_arm32.s -o tests/fixtures/code_mobility_macho_arm32.o
.section __TEXT,__text,regular,pure_instructions
.globl _mobility_arm32
.p2align 2
_mobility_arm32:
    adds r0, r0, #7
    eor r1, r1, r2
    bx lr
    .space 16, 0
