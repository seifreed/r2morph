/* Build with clang --target=armv7-linux-gnueabihf -marm -c this-file,
 * then link with the adjacent linker script using ld.lld -m armelf_linux_eabi.
 */
.syntax unified
.arm
.section .text.entry,"ax",%progbits
.globl _start
.type _start,%function
_start:
    bl smc_target
    mov r7, #1
    svc #0
.size _start, .-_start
.globl smc_write_probe
.type smc_write_probe,%function
smc_write_probe:
    str r1, [r0]
    bx lr
.size smc_write_probe, .-smc_write_probe

.section .text.target,"ax",%progbits
.p2align 12
.globl smc_target
.type smc_target,%function
smc_target:
    mov r0, #42
    mov r1, #1
    mov r2, #2
    mov r3, #3
    bx lr
.size smc_target, .-smc_target

.section .text.cave,"ax",%progbits
.p2align 12
.rept 1024
    .word 0
.endr
