# Clang emits this i386 Mach-O object; the host linker cannot link i386 images.
# Rebuild with:
# clang -target i386-apple-macos10.15 -c tests/fixtures/macho_x86_control_flow_flattening.s -o /tmp/macho-x86-cff.o
.text
.org 0x100, 0x90
.globl _entry
_entry:
  movl $42, %eax
  .rept 8
  nop
  .endr
  testl %eax, %eax
  jz 1f
  retl
1:
  movl $1, %eax
  retl
