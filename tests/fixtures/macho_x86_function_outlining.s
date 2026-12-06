# Clang emits this i386 Mach-O object; the host linker cannot link i386 images.
# Rebuild with:
# clang -target i386-apple-macos10.15 -c tests/fixtures/macho_x86_function_outlining.s -o /tmp/macho-x86-function-outlining.o
.text
.org 0x100, 0x90
.globl _entry
_entry:
  movl $3, %eax
  jmp 1f
2:
  movl $4, %edi
  addl %edi, %eax
  jmp 3f
1:
  movl $5, %edi
  addl %edi, %eax
  jmp 2b
3:
  retl
.org 0x300, 0x90
