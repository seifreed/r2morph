# Clang can emit the i386 Mach-O object; the available linker no longer links
# i386 executable images. Rebuild with:
# clang -target i386-apple-macos10.15 -c tests/fixtures/macho_x86_register_substitution.s -o /tmp/macho-x86-register.o
.text
.globl _entry
_entry:
  pushl %ebp
  movl %esp, %ebp
  movl %ecx, %ecx
  movl $42, %eax
  movl %ebp, %esp
  popl %ebp
  retl
