# Clang can emit the i386 Mach-O object; the available linker no longer links
# i386 executable images. Rebuild with:
# clang -target i386-apple-macos10.15 -c tests/fixtures/macho_x86_opaque_predicates.s -o /tmp/macho-x86-opaque-predicates.o
.text
.globl _entry
_entry:
  testl %ecx, %ecx
  jz .Lzero
  movl $100, %eax
  addl $7, %eax
  retl
.Lzero:
  movl $200, %eax
  addl $7, %eax
  retl
  .fill 512, 1, 0x90
