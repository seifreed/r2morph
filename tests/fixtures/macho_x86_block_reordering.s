# Clang emits this i386 Mach-O object; the host linker cannot link i386 images.
# Rebuild with:
# clang -target i386-apple-macos10.15 -c tests/fixtures/macho_x86_block_reordering.s -o /tmp/macho-x86-block-reordering.o
.text
.org 0x100, 0x90
.globl _entry
_entry:
  movl $30, %edi
  jmp 1f
2:
  subl $20, %edi
  jmp 3f
1:
  subl $10, %edi
  jmp 2b
3:
  movl %edi, %eax
  retl
