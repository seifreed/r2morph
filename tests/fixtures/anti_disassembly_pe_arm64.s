# Rebuild with clang -target aarch64-pc-windows-msvc and lld-link.
# lld-link /entry:anti_disasm_entry /subsystem:console /nodefaultlib /machine:arm64 /opt:ref,noicf /align:4096 /filealign:512 /base:0x140000000 /timestamp:0x1234
.text
.globl anti_disasm_entry
anti_disasm_entry:
    add x0, x0, #1
    nop
    nop
    add x0, x0, #2
    ret

.p2align 4
    .space 64, 0
