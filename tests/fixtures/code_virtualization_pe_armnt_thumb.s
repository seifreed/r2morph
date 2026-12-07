/*
 * PE32 ARMNT/Thumb fixture: one MOVS/NOP target followed by executable NOP cave.
 * Build from the repository root with:
 *
 * clang -target armv7-pc-windows-msvc -mthumb -c \
 *   tests/fixtures/code_virtualization_pe_armnt_thumb.s -o /tmp/codevirt-armnt.obj
 * lld-link /entry:entry /subsystem:console /nodefaultlib /machine:arm \
 *   /opt:ref,noicf /align:4096 /filealign:512 /base:0x400000 /timestamp:0x1234 \
 *   /out:tests/fixtures/code_virtualization_pe_armnt_thumb.exe /tmp/codevirt-armnt.obj
 */
.syntax unified
.thumb
.section .text$a,"xr"
.globl entry
.thumb_func
entry:
  movs r0, #42
  nop
  bx lr
.section .text$z,"xr"
.globl vm_cave
.thumb_func
vm_cave:
  .fill 256, 2, 0xbf00
