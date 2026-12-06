/*
 * Bounded PE32 ARMNT/Thumb fixture for OpaquePredicates.
 * Build from the repository root with:
 *
 * clang -target armv7-pc-windows-msvc -mthumb -c \
 *   tests/fixtures/pe_armnt_opaque_predicates_thumb.s -o /tmp/pe-armnt-opaque-thumb.obj
 * lld-link /entry:entry /subsystem:console /nodefaultlib /machine:arm \
 *   /opt:ref,noicf /align:4096 /filealign:512 /base:0x400000 /timestamp:0x1234 \
 *   /out:tests/fixtures/pe_armnt_opaque_predicates_thumb.exe \
 *   /tmp/pe-armnt-opaque-thumb.obj
 *
 * The three NOP halfwords at RVA 0x1012 are the sole supported mutation site.
 */
.syntax unified
.thumb
.text
.globl entry
.thumb_func
entry:
  push {r4, lr}
  cmp r0, #0
  beq zero_case
  mov.w r1, #2
  b predicate
zero_case:
  mov.w r1, #5
  b predicate
predicate:
  nop
  nop
  nop
  add.w r0, r0, r1
  pop {r4, pc}
