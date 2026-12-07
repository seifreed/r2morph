// Bounded AArch64 leaf used by the preview VM contract tests.
// It returns (0x5678 << 16 | 0x1234) + 0x20 - 3 in W0.
.text
.globl cv_arm64_leaf
cv_arm64_leaf:
    movz w0, #0x1234
    movk w0, #0x5678, lsl #16
    add  w0, w0, #0x20
    sub  w0, w0, #3
    ret

// The target-specific injectors may use this as a NOP cave only when their
// loader validation and incoming-reference checks prove it is file-backed.
cv_arm64_cave_anchor:
    ret
    .rept 128
    nop
    .endr

.data
.globl cv_arm64_reloc_anchor
cv_arm64_reloc_anchor:
    .quad cv_arm64_leaf
