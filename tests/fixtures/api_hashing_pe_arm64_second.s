# Independent PE32+ ARM64 fixture for API hashing through a second Windows API.
# Rebuild from this directory with:
# clang -target aarch64-pc-windows-msvc -c api_hashing_pe_arm64_second.s -o api_hashing_pe_arm64_second.obj
# llvm-dlltool -m arm64 -d api_hashing_pe_arm64_second.def -l api_hashing_pe_arm64_second.lib
# lld-link /entry:main /subsystem:console /nodefaultlib /machine:arm64 /opt:ref,noicf /align:4096 /filealign:512
# /base:0x140000000 /timestamp:0x5679 /section:.cave,ER /out:api_hashing_pe_arm64_second.exe
# api_hashing_pe_arm64_second.obj api_hashing_pe_arm64_second.lib
.text
.globl main
.def main; .scl 2; .type 32; .endef
main:
  stp x29, x30, [sp, #-16]!
  mov x29, sp
  bl GetTickCount
  ldp x29, x30, [sp], #16
  ret

.globl api_hashing_second_cave
.def api_hashing_second_cave; .scl 2; .type 32; .endef
api_hashing_second_cave:
  b api_hashing_second_cave_end
.rept 24
  nop
.endr
api_hashing_second_cave_end:
  ret
