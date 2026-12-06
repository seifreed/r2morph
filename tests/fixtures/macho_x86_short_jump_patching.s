# Clang can emit the i386 Mach-O object; the available linker no longer links
# i386 executable images. Rebuild with:
# clang -target i386-apple-macos10.15 -c tests/fixtures/macho_x86_short_jump_patching.s -o /tmp/macho-x86-short-jump-patching.o
.text
.globl _entry
_entry:
  jecxz .Lzero
  .fill 7, 1, 0x90
  movl $1, %eax
  retl
.Lzero:
  movl $0, %eax
  retl
