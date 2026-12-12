.syntax unified
.thumb
.text
.globl main
.def main; .scl 2; .type 32; .endef
.thumb_func
main:
  bl GetTickCount
  mov r4, r0
  bx lr
.globl api_hashing_cave
.def api_hashing_cave; .scl 2; .type 32; .endef
.thumb_func
api_hashing_cave:
  b api_hashing_cave_end
.rept 256
  nop
.endr
api_hashing_cave_end:
  bx lr
