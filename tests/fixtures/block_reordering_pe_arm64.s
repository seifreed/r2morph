.text
.globl transform
transform:
    cmp w0, #0
    b.eq zero
    add w0, w0, #1
    b done
zero:
    sub w0, w0, #1
    b done
done:
    .rept 8
    nop
    .endr
    ret
.globl mainCRTStartup
mainCRTStartup:
    mov w0, #0
    bl transform
    adds wzr, w0, #1
    b.ne fail
    mov w0, #0
    bl ExitProcess
fail:
    mov w0, #1
    bl ExitProcess
