# Clang can emit the i386 Mach-O object; the available linker no longer links
# i386 executable images. Rebuild with:
# clang -target i386-apple-macos10.15 -c tests/fixtures/macho_x86_nop_insertion.s -o /tmp/macho-x86-nop.o
.text
.globl _entry
_entry:
  pushl %ebp
  movl %esp, %ebp
  movl %ebp, %esp
  popl %ebp
  movl %ecx, %edx
  movl %eax, %eax
  retl
