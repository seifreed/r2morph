# Rebuild with:
# clang -target armv7-apple-ios6.0 -marm -c this-file -o /tmp/macho-arm32-stack.o
# ld -preload -no_uuid -arch armv7 -platform_version ios 6.0 6.0 -e _start -o output /tmp/macho-arm32-stack.o
.syntax unified
.arm
.section __TEXT,__text,regular,pure_instructions
.p2align 2
.globl _start
_start:
  b _entry
  bx lr
.globl _entry
_entry:
  push {r4, lr}
  ldr r0, Lmessageptr
  bl _checksum
  add r0, r0, #1
  pop {r4, pc}
.globl _checksum
_checksum:
  ldrb r0, [r0]
  bx lr
.align 2
Lmessageptr:
  .long _message
.section __TEXT,__cave,regular,pure_instructions
.p2align 4
.long 0xffffffff
.space 2044, 0
.section __TEXT,__cstring,cstring_literals
_message:
.asciz "stack-string-macho-arm32"
