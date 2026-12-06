# Rebuild with clang -target armv7-pc-windows-msvc -mthumb -c this-file -o /tmp/pe-armnt-stack-strings.obj
# Then link with lld-link /entry:entry /subsystem:console /nodefaultlib /machine:arm /opt:ref,noicf
# /align:4096 /filealign:512 /base:0x400000 /timestamp:0x1234 /section:.cave,ER
.syntax unified
.thumb
.text
.globl entry
.thumb_func
entry:
  push {r4, lr}
  ldr r0, message_ptr
  bl checksum
  adds r0, #1
  pop {r4, pc}
.thumb_func
checksum:
  ldrb r0, [r0]
  bx lr
.align 2
message_ptr:
  .long message
.section .rdata,"dr"
message:
.asciz "stack-string-pe-thumb"
.section .cave,"xr"
.space 2048, 0
