# clang -target armv7-pc-windows-msvc -mthumb -c tests/fixtures/pe_arm32_string_obfuscation.s -o /tmp/pe-arm32.obj
# lld-link /entry:entry /subsystem:console /nodefaultlib /machine:arm /out:/tmp/pe-arm32.exe /opt:ref,noicf /align:4096 /filealign:512 /base:0x400000 /timestamp:0x1234 /tmp/pe-arm32.obj
.syntax unified
.thumb
.text
.globl entry
.thumb_func
entry:
  movs r0, #0
  bx lr
.section .rdata,"dr"
.globl evidence
evidence:
  .asciz "pe-arm32-string-evidence"
