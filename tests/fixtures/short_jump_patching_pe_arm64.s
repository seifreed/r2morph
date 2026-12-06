# Rebuild with clang -target aarch64-pc-windows-msvc, then link with lld-link
# /entry:entry /subsystem:console /nodefaultlib /machine:arm64 /opt:noicf
# /export:no_slack /align:4096 /filealign:512 /base:0x140000000 /timestamp:0x1234.
.text
.globl entry
entry:
  cbz x0, zero_case
  nop
  cbnz x0, nonzero_case
  nop
  mov x0, #3
  ret
zero_case:
  mov x0, #7
  ret
nonzero_case:
  tbz x0, #3, bit_clear_case
  nop
  tbnz x0, #4, bit_set_case
  nop
  mov x0, #17
  ret
bit_clear_case:
  mov x0, #13
  ret
bit_set_case:
  mov x0, #19
  ret
.globl no_slack
no_slack:
  cbz x0, entry
  mov x1, #5
  ret
