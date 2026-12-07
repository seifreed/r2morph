/*
 * Minimal PE32 ARMNT/Thumb fixture for the ShortJumpPatching conditional
 * branch widening preview. Build from the repository root with:
 *
 * clang -target armv7-pc-windows-msvc -mthumb -c \
 *   tests/fixtures/short_jump_patching_pe_armnt_thumb.s -o /tmp/short-jump-pe-armnt-thumb.obj
 * lld-link /entry:entry /subsystem:console /nodefaultlib /machine:arm \
 *   /opt:ref,noicf /align:4096 /filealign:512 /base:0x400000 /timestamp:0x1234 \
 *   /out:tests/fixtures/short_jump_patching_pe_armnt_thumb.exe \
 *   /tmp/short-jump-pe-armnt-thumb.obj
 */
.syntax unified
.thumb
.text
.globl entry
.thumb_func
entry:
  push {r4, lr}
  cmp r0, #0
  beq taken
  nop
  nop
fallthrough:
  movs r1, #1
  b done
taken:
  movs r1, #2
done:
  pop {r4, pc}
