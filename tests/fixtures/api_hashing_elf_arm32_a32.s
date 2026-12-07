.syntax unified
.arm
.text
.globl _start
.type _start,%function
_start:
    mov r0, #7
    bl puts
    mov r0, #11
    mov r1, #22
    mov r2, #33
    mov r3, #44
    bl write
    mov r7, #1
    mov r0, #42
    svc #0
.size _start, .-_start

.globl _api_hash_cave
.type _api_hash_cave,%function
_api_hash_cave:
    b 1f
    .rept 256
    nop
    .endr
1:
    bx lr
.size _api_hash_cave, .-_api_hash_cave
