# Rebuild with clang -target armv7-apple-ios7.0 -c this-file -o macho_arm32_pattern_substitution.o
.syntax unified
.arm
.section __TEXT,__text,regular,pure_instructions
.globl _pattern_substitution_fixture
_pattern_substitution_fixture:
  mov r4, #0
  mov r0, #42
  add r0, r0, #3
  bx lr
