/*
 * Bounded PE32 ARMNT/Thumb block-reordering fixture.
 * Build from the repository root with:
 *
 * clang -target armv7-pc-windows-msvc -mthumb -c \
 *   tests/fixtures/block_reordering_pe_armnt_thumb.s -o /tmp/block-reordering-pe-armnt-thumb.obj
 * lld-link /entry:entry /subsystem:console /nodefaultlib /machine:arm \
 *   /opt:ref,noicf /align:4096 /filealign:512 /base:0x400000 /timestamp:0x1234 \
 *   /out:tests/fixtures/block_reordering_pe_armnt_thumb.exe \
 *   /tmp/block-reordering-pe-armnt-thumb.obj
 */
.syntax unified
.thumb
.text
.globl entry
.thumb_func
entry:
  cmp r0, #0
  beq choose_two
  b choose_one
choose_one:
  movs r1, #1
  b choose_three
choose_two:
  movs r1, #2
  b choose_four
choose_three:
  movs r1, #3
  b finish
choose_four:
  movs r1, #4
  b finish
finish:
  adds r0, r1
  bx lr
