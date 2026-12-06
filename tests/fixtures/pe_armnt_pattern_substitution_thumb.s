.syntax unified
.thumb
.text
.globl entry
.thumb_func
entry:
  movs r0, #42
  mov.w r4, #0
  movs r1, #3
  adds r0, r1
  nop
  nop
  bx lr
