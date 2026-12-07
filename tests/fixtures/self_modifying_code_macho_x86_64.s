# Build with:
# clang -target x86_64-apple-macos10.15 -c tests/fixtures/self_modifying_code_macho_x86_64.s -o /tmp/self_modifying_code_macho_x86_64.o
# ld64.lld -arch x86_64 -platform_version macos 10.15 10.15 -e _start -no_pie -undefined dynamic_lookup /tmp/self_modifying_code_macho_x86_64.o -o tests/fixtures/self_modifying_code_macho_x86_64
.text
.globl _start
_start:
    jmp 1f
    callq _mprotect  # unreachable import anchor for the bounded runtime stub
1:
    callq _encrypted_target
    movl %eax, %edi
    movl $0x2000001, %eax
    syscall

.globl _encrypted_target
_encrypted_target:
    movl $42, %eax
    .rept 10
    nop
    .endr
    retq

# A bounded executable cave for the generated decryptor.
    .rept 512
    nop
    .endr
