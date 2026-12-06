# Rebuild with clang -target armv7-apple-ios7.0 -c tests/fixtures/macho_arm32_dead_code_injection.s -o tests/fixtures/macho_arm32_dead_code_injection.o
.syntax unified
.arm
.section __TEXT,__text,regular,pure_instructions
.globl _dci_fixture
_dci_fixture:
  mov r0, #42
  nop
  mov r1, #2
  add r1, r1, #1
  mov r2, #0
  add r0, r0, r2
  bx lr
