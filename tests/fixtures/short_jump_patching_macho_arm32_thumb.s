/* Minimal Mach-O ARMv7 Thumb fixture for conditional branch widening. */
.syntax unified
.thumb
.section __TEXT,__text,regular,pure_instructions
.globl _entry
.thumb_func _entry
_entry:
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
