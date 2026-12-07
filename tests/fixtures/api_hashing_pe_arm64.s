.text
.globl main
.def main; .scl 2; .type 32; .endef
main:
  bl GetTickCount
  ret
.globl api_hashing_cave
.def api_hashing_cave; .scl 2; .type 32; .endef
api_hashing_cave:
  b api_hashing_cave_end
.rept 16
  nop
.endr
api_hashing_cave_end:
  ret
