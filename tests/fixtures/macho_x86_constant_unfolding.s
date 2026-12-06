# Clang can emit the i386 Mach-O object; the available linker no longer links
# i386 executable images. Rebuild with:
# clang -target i386-apple-macos10.15 -c tests/fixtures/macho_x86_constant_unfolding.s -o /tmp/macho-x86-constant.o
.text
.globl _entry
_entry:
  pushl %ebp
  movl %esp, %ebp
  movl $0, %ecx
  movl $42, %eax
  movl %ebp, %esp
  popl %ebp
  retl
