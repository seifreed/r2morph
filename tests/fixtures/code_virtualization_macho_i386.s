.text
.globl _entry
.globl _target
_entry:
    call _target
    ret
_target:
    movl $11, %eax
    movl $42, %eax
    ret
    .space 128, 0x90
