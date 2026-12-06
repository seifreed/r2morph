.section __TEXT,__text,regular,pure_instructions
.p2align 2
.globl _start
_start:
    bl _transform
    ret

.globl _transform
_transform:
    stp x29, x30, [sp, #-16]!
    adr x0, .+2108
    bl _checksum
    ldp x29, x30, [sp], #16
    ret

.globl _checksum
_checksum:
    mov x1, x0
    mov w0, #0
Lloop:
    ldrb w2, [x1], #1
    cbz w2, Ldone
    add w0, w0, w2
    b Lloop
Ldone:
    ret

.section __TEXT,__cave,regular,pure_instructions
.p2align 4
.long 0xD503201F
.space 12, 0xFF
.space 2048, 0

.section __TEXT,__cstring,cstring_literals
_message:
.asciz "stack-string-macho-arm64"
