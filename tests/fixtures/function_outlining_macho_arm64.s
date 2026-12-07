# Rebuild with clang -target arm64-apple-macos11 -c.
.section __TEXT,__text,regular,pure_instructions
.globl _outline_fixture
.p2align 2
_outline_fixture:
    b Lentry
Lentry:
    mov w8, w0
    b Lbody
Lbody:
    add w0, w0, #2
    ret
.p2align 4
Lcave:
    .space 256, 0
