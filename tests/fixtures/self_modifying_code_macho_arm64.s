# Build with:
# clang -target arm64-apple-macos11 -c tests/fixtures/self_modifying_code_macho_arm64.s -o /tmp/self_modifying_code_macho_arm64.o
# ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -e _start -undefined dynamic_lookup /tmp/self_modifying_code_macho_arm64.o -o tests/fixtures/self_modifying_code_macho_arm64
.text
.globl _start
_start:
    bl _encrypted_target
    mov x19, x0
    mov x0, #0
    mov x1, #0
    mov x2, #0
    bl _mprotect
    mov x0, #0
    mov x1, #0
    bl _sys_icache_invalidate
    mov x0, x19
    ret

.globl _encrypted_target
_encrypted_target:
    mov x0, #42
    add x0, x0, #0
    nop
    ret

.globl _keep_imports
_keep_imports:
    bl _mprotect
    bl _sys_icache_invalidate
    ret

# Unreferenced zero-fill in the file gives the decryptor a __text code cave.
    .space 2048, 0
