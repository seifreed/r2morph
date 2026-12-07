.section .text,"ax",%progbits
.global _start
.type _start,%function
_start:
    mov x0, #9
    bl target
    mov x8, #93
    svc #0
.size _start, .-_start

.p2align 2
.global target
.type target,%function
target:
    cmp x0, #10
    b.lt .Lsmall
    add x0, x0, #3
    b .Ldone
.Lsmall:
    add x0, x0, #2
.Ldone:
    ret
.size target, .-target

.p2align 2
.zero 64
.section .note.GNU-stack,"",%progbits
