# Synthetic Mach-O i386 import fixture. LC_DYSYMTAB metadata is assembled in
# the checked-in executable because the available linker no longer links 32-bit
# Mach-O images. The CALL targets the recognized __stubs entry for puts.
# An unreachable JMP at 0x40b guards the NOP cave at 0x410; its target is the
# RET at 0x430. The test emulator models dyld's lazy-pointer resolution.
.text
.globl _entry
_entry:
    calll _puts
    retl
    .fill 5, 1, 0xcc
    jmpl _cave_end
_cave_start:
    .rept 32
    nop
    .endr
_cave_end:
    retl
    .fill 15, 1, 0xcc
.globl _puts_stub
_puts_stub:
    jmpl *0x2000
