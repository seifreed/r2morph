# Independent PE32+ ARM64 fixture for bounded StackStrings coverage.
# Build with clang -target aarch64-pc-windows-msvc, then link with lld-link:
# lld-link /entry:entry /subsystem:console /nodefaultlib /machine:arm64
# /opt:ref,noicf /align:4096 /filealign:512 /base:0x140000000
# /timestamp:0x5678 /section:.cave,ER
.text
.globl entry
entry:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    adrp x0, second_message
    add x0, x0, :lo12:second_message
    bl second_checksum
    ldp x29, x30, [sp], #16
    ret

.globl second_checksum
second_checksum:
    mov x9, x0
    mov w0, #0
loop_second:
    ldrb w10, [x9], #1
    cbz w10, done_second
    add w0, w0, w10
    b loop_second
done_second:
    ret

.section .cave,"xr"
.globl second_cave_start
second_cave_start:
.space 1024, 0

.section .rdata,"dr"
second_message:
.asciz "arm64-second-stack-literal"
