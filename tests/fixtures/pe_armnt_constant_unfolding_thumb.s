# Rebuild with clang -target armv7-pc-windows-msvc -mthumb, then link with lld-link
# /entry:entry /subsystem:console /nodefaultlib /machine:arm /opt:ref,noicf
# /align:4096 /filealign:512 /base:0x400000 /timestamp:0x1234.
.syntax unified
.thumb
.text
.globl entry
.thumb_func
entry:
  movs r1, #0
  mov r2, r2
  mov r3, r3
  mov r4, r4
  mov r5, r5
  mov r6, r6
  mov r7, r7
  mov r8, r8
  nop
  bx lr
