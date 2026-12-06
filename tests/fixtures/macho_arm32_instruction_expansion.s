# Rebuild with clang -target armv7-apple-ios7.0 -c tests/fixtures/macho_arm32_instruction_expansion.s -o tests/fixtures/macho_arm32_instruction_expansion.o
.syntax unified
.arm
.section __TEXT,__text,regular,pure_instructions
.globl _expand_fixture
_expand_fixture:
  mov r0, #42
  mov r1, #1
  lsl r1, r1, #1
  mov r2, #0
  add r0, r0, r2
  mov r3, #0
  add r3, r3, #1
  bx lr
