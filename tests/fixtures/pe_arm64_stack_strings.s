# Rebuild with clang -target aarch64-pc-windows-msvc, then link with lld-link.
# lld-link /entry:entry /subsystem:console /nodefaultlib /machine:arm64
# /opt:ref,noicf /align:4096 /filealign:512 /base:0x140000000
# /timestamp:0x1234 /section:.cave,ER.
.text
.globl entry
entry:
    stp x29, x30, [sp, #-16]!
    adrp x0, message
    add x0, x0, :lo12:message
    bl checksum
    ldp x29, x30, [sp], #16
    ret
.globl checksum
checksum:
    mov x1, x0
    mov w0, #0
loop:
    ldrb w2, [x1], #1
    cbz w2, done
    add w0, w0, w2
    b loop
done:
    ret
.section .cave,"xr"
.globl cave_start
cave_start:
.space 2048, 0
.section .rdata,"dr"
message:
.asciz "stack-string-pe-arm64"
