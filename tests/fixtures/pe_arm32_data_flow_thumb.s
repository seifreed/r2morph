# Rebuild with clang -target armv7-pc-windows-msvc -mthumb, then link with lld-link
# /entry:entry /subsystem:console /nodefaultlib /machine:arm /opt:ref,noicf
# /align:4096 /filealign:512 /base:0x400000 /timestamp:0x1234.
.syntax unified
.thumb
.text
.globl entry
.thumb_func
entry:
  mov r0, r1
  mov r0, r4
  mov r0, r5
  mov r0, r6
  bx lr

.globl branchy
.thumb_func
branchy:
  mov r0, r1
  b 1f
  mov r0, r2
  mov r0, r3
1:
  mov r0, r4
  mov r0, r5
  bx lr

.globl memory
.thumb_func
memory:
  ldr r0, [r1]
  mov r0, r4
  mov r0, r5
  mov r0, r6
  bx lr
