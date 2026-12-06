# Clang can emit the i386 Mach-O object; the available linker no longer links
# i386 executable images. Rebuild with:
# clang -target i386-apple-macos10.15 -c tests/fixtures/macho_x86_instruction_expansion.s -o /tmp/macho-x86-expand.o
.text
.byte 0x90
.globl _entry
_entry:
  shll $1, %eax
  jz Lzero
  movl $1, %ecx
  jmp Ldone
Lzero:
  movl $2, %ecx
Ldone:
  movl %ebx, %ebx
  movl %edx, %edx
  movl %esi, %esi
  movl %edi, %edi
  retl
