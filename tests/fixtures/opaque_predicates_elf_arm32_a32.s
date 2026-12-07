/* Build with clang --target=armv7-linux-gnueabihf -c this-file -o object.o,
 * then link statically with ld.lld -m armelf_linux_eabi --entry=opaque_a32_fixture.
 */
.syntax unified
.arm
.text
.globl opaque_a32_fixture
.type opaque_a32_fixture,%function
opaque_a32_fixture:
    nop
    nop
    nop
    cmp r0, #0
    beq .Lzero
    add r0, r0, #1
    bx lr
.Lzero:
    mov r0, #0
    bx lr
.size opaque_a32_fixture, .-opaque_a32_fixture
