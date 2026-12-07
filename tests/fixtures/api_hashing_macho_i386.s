# Mach-O i386 import fixture code.
# The final MH_EXECUTE container and LC_DYSYMTAB import metadata are synthesized
# in the checked-in binary because current Apple ld rejects 32-bit linking.
# The code section is mapped at 0x1400, its import stub at 0x1440, and the
# lazy pointer at 0x2000. Unicorn resolves that pointer to a local test stub.
.text
.globl _entry
_entry:
    calll _puts
    retl
    .fill 10, 1, 0xcc
.globl _api_hashing_cave
_api_hashing_cave:
    .rept 32
    nop
    .endr
    retl
    .fill 15, 1, 0xcc
.globl _puts_stub
_puts_stub:
    jmpl *0x2000
