# Rebuild with clang -target armv7-pc-windows-msvc -mthumb, then link with lld-link
# /entry:entry /subsystem:console /nodefaultlib /machine:arm /opt:ref,noicf
# /align:4096 /filealign:512 /base:0x400000 /timestamp:0x1234.
.syntax unified
.thumb
.text
.globl entry
.thumb_func
entry:
  movs r0, #42
  movs r1, #1
  adds r1, r1, #1
  movs r2, #1
  adds r2, r2, #1
  mov r4, r4
  bx lr
