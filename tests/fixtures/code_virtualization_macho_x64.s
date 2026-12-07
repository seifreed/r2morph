# Build with:
# clang -target x86_64-apple-macos10.15 -c tests/fixtures/code_virtualization_macho_x64.s -o /tmp/codevirt_macho_x64.o
# ld64.lld -arch x86_64 -platform_version macos 10.15 10.15 -e _start -no_pie /tmp/codevirt_macho_x64.o -o tests/fixtures/code_virtualization_macho_x64
.section __TEXT,__text,regular,pure_instructions
.globl _start
_start:
    callq _target
    retq
.globl _target
_target:
    movl $40, %eax
    addl $2, %eax
    addl $0, %eax
    addl $0, %eax
    addl $0, %eax
    addl $0, %eax
    retq
    .rept 262144
    nop
    .endr
