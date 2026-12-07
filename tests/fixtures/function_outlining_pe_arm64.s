# Rebuild with clang -target aarch64-pc-windows-msvc and lld-link.
# lld-link /entry:entry /subsystem:console /nodefaultlib /machine:arm64 /opt:ref,noicf /align:4096 /filealign:512 /base:0x140000000 /timestamp:0x1234
.text
.globl entry
entry:
    b transform

.globl transform
transform:
    mov w8, w0
    add w8, w8, #2
    cmp w0, #10
    b.le Lsmall
    add w0, w0, #2
    ret
Lsmall:
    sub w0, w0, #3
    ret

.p2align 4
Lcode_cave:
    .space 256, 0
