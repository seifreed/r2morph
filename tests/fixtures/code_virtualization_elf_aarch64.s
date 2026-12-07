// Static ELF64 AArch64 leaf and executable NOP cave for public-path tests.
.text
.globl _start
_start:
    b .

.p2align 2
.globl cv_elf_aarch64_leaf
.type cv_elf_aarch64_leaf,%function
cv_elf_aarch64_leaf:
    movz w0, #0x1234
    movk w0, #0x5678, lsl #16
    add w0, w0, #0x20
    sub w0, w0, #3
    ret
.size cv_elf_aarch64_leaf, .-cv_elf_aarch64_leaf

.globl cv_elf_aarch64_fallthrough_canary
cv_elf_aarch64_fallthrough_canary:
    mov x19, #0x7d7d
    .rept 1100
    nop
    .endr

.p2align 2
.globl cv_elf_aarch64_cave
cv_elf_aarch64_cave:
    ret
    .rept 192
    nop
    .endr

.section .note.GNU-stack,"",%progbits
