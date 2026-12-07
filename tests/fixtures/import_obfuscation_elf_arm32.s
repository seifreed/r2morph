.syntax unified
.arm
.text
.globl _start
.type _start,%function
_start:
    bl imported_target
    mov r0, #0
    mov r7, #1
    svc #0
.size _start, .-_start

.globl imported_target
.type imported_target,%function
imported_target:
    push {lr}
    mov r0, #7
    bl puts
    mov r0, #8
    bl puts
    add r0, r0, #1
    pop {pc}
.size imported_target, .-imported_target

.Limport_obfuscation_cave:
    b .Limport_obfuscation_cave_end
    .rept 64
    .inst 0xe320f000
    .endr
.Limport_obfuscation_cave_end:
    bx lr
