# Synthetic bounded Mach-O i386 fixture; not a native/dyld execution claim.
# Based on the checked-in import_obfuscation_macho_i386 image, with load
# commands updated so __stubs -> indirect symbol -> _mprotect is explicit.
# The entry calls a 16-byte leaf that returns 42; the remaining __text bytes
# contain a NOP cave. Tests model the imported cdecl mprotect entry in Unicorn.
# This describes the payload layout only; the LC_SEGMENT, LC_SYMTAB and
# LC_DYSYMTAB metadata is encoded in the companion binary fixture.
.text
.globl _start
_start:
    calll _encrypted_target
    retl

    .org 0x20, 0x90
.globl _encrypted_target
_encrypted_target:
    movl $42, %eax
    .rept 10
    nop
    .endr
    retl

    .org 0x80, 0x90
    .rept 96
    nop
    .endr

# Synthetic Mach-O import stub for _mprotect, at image offset 0x600.
    .org 0x200, 0x90
.globl _mprotect_stub
_mprotect_stub:
    jmpl *0x2000
