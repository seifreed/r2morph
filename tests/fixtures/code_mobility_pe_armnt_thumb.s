/* Rebuild with clang -target armv7-pc-windows-msvc -mthumb, then lld-link.
 * Link flags: /entry:entry /subsystem:console /nodefaultlib /machine:arm
 * /opt:ref,noicf /align:4096 /filealign:512 /base:0x400000 /timestamp:0x1234.
 */
.syntax unified
.thumb
.text
.globl entry
.thumb_func
entry:
  movs r2, #0
  movs r3, #1
  b terminal
terminal:
  movs r0, #42
  bx lr
.globl auxiliary
.thumb_func
auxiliary:
  movs r1, #7
  bx lr
  .rept 16
  nop
  .endr
