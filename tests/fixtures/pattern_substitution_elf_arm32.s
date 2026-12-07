.syntax unified
.arm
.text
.globl pattern_substitution_fixture
.type pattern_substitution_fixture,%function
pattern_substitution_fixture:
  mov r4, #0
  mov r0, #42
  add r0, r0, #3
  bx lr
.size pattern_substitution_fixture, .-pattern_substitution_fixture
