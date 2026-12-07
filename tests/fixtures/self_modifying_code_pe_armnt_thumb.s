.syntax unified
.thumb
.section .text,"xr"
.globl encrypted_target
.def encrypted_target; .scl 2; .type 32; .endef
.thumb_func
encrypted_target:
  push {r4, lr}
  mov r4, r0
  adds r0, #2
  adds r0, r4
  .rept 10
  nop
  .endr
  pop {r4, pc}
.globl main
.def main; .scl 2; .type 32; .endef
.thumb_func
main:
  movs r0, #0
  movs r1, #4
  movs r2, #64
  movs r3, #0
  bl VirtualProtect
  bl encrypted_target
  bx lr
.section .cave,"xr"
.space 512, 0
