.section .text.start,"ax",%progbits
.globl _start
.type _start,%function
_start:
    bl target
    mov x8, #93
    svc #0
    udf #0
.size _start, .-_start
.section .text.target,"ax",%progbits
.globl target
.type target,%function
target:
    mov w1, #64
    sub w1, w1, #22
    mov w0, w1
    ret
.size target, .-target
.section .text.cave,"ax",%progbits
.p2align 12
.space 2048, 0
.section .text.probe,"ax",%progbits
.p2align 12
.globl smc_write_probe
.type smc_write_probe,%function
smc_write_probe:
    str x1, [x0]
    ret
.size smc_write_probe, .-smc_write_probe
