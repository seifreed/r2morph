# Clang emits this ARMv7 Mach-O object; the available linker does not link
# ARMv7 executable images. Rebuild with:
# clang -target armv7-apple-ios7.0 -c tests/fixtures/macho_arm32_nop_insertion.s -o /tmp/macho-arm32-nop.o
.syntax unified
.arm
.section __TEXT,__text,regular,pure_instructions
.globl _nop_insertion_fixture
_nop_insertion_fixture:
  mov r3, r3
  mov r2, r2
  bx lr
