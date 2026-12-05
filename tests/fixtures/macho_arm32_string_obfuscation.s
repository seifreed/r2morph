# Clang can emit the armv7 Mach-O object; the available linker no longer links
# armv7 executable images. Rebuild with:
# clang -target armv7-apple-ios7.0 -c tests/fixtures/macho_arm32_string_obfuscation.s -o /tmp/macho-arm32.o
.syntax unified
.arm
.text
.globl _entry
_entry:
  mov r0, #0
  bx lr
.section __DATA,__const
.globl _evidence
_evidence:
  .asciz "macho-arm32-string-evidence"
