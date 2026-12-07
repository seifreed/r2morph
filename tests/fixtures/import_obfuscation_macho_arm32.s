# Synthetic 32-bit ARMv7/A32 Mach-O executable fixture. Its LC_DYSYMTAB metadata
# declares puts and the A32 stub branches through a lazy pointer. The test uses
# Unicorn to model the already-resolved pointer; this does not exercise dyld or
# native execution. Rebuild the checked binary by adapting the i386 fixture's
# load-command layout and writing these little-endian A32 words at file offsets
# 0x400 and 0x440 (the checked binary is retained because current ld64 lacks
# support for this legacy ARM target).
.arm
.text
.globl _entry
_entry:
    push {lr}
    bl _puts
    pop {pc}
    b _cave_end
_cave_start:
    .rept 2
    nop
    .endr
_cave_end:
    bx lr

# Synthetic __stubs entry: dereference the resolved lazy pointer at 0x2000.
_puts_stub:
    ldr ip, [pc]
    ldr pc, [ip]
    .long 0x2000
