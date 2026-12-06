# Clang can emit the i386 Mach-O object; the available linker no longer links
# i386 executable images. Rebuild with:
# clang -target i386-apple-macos10.15 -c tests/fixtures/macho_x86_anti_disassembly.s -o /tmp/macho-x86-anti-disassembly.o
.text
.globl _entry
_entry:
  pushl %ebp
  movl %esp, %ebp
  movl $42, %eax
  popl %ebp
  retl
  .space 64, 144
