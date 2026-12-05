# clang -target armv7-pc-windows-msvc -mthumb -c tests/fixtures/pe_arm32_nop_insertion.s -o /tmp/pe-arm32-nop.obj
# lld-link /entry:entry /subsystem:console /nodefaultlib /machine:arm /out:/tmp/pe-arm32-nop.exe /opt:ref,noicf /align:4096 /filealign:512 /base:0x400000 /timestamp:0x1234 /tmp/pe-arm32-nop.obj
.syntax unified
.thumb
.text
.globl entry
.thumb_func
entry:
  movs r0, #42
  movs r1, #1
  movs r2, #2
  mov r3, r3
  bx lr
.section .rdata,"dr"
.globl evidence
evidence:
  .asciz "pe-arm32-nop-evidence"
