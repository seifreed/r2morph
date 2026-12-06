# Rebuild with clang -target aarch64-pc-windows-msvc, then link with lld-link.
# /entry:entry /subsystem:console /nodefaultlib /machine:arm64 /opt:ref,noicf
# /align:4096 /filealign:512 /base:0x140000000 /timestamp:0x1234.
.text
.globl entry
entry:
    nop
    cbz w0, Lzero
    add w0, w0, #1
    b Lend
Lzero:
    add w0, w0, #2
Lend:
    ret

.globl live
live:
    nop
    cbz w0, Llivezero
    mov x0, x16
    b Lliveend
Llivezero:
    add x0, x16, #1
Lliveend:
    ret

.p2align 4
Lcode_cave:
    .long 0xffffffff
    .space 256, 0
