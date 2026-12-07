.text
.globl entry
.globl target
entry:
    call target
    ret
target:
    movl $11, %eax
    movl $42, %eax
    ret
    .space 128, 0x90
.globl _entry
_entry = entry
