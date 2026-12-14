# Rebuild with clang -target x86_64-apple-macos10.15 -c tests/fixtures/macho_x86_64_instruction_expansion.s -o tests/fixtures/macho_x86_64_instruction_expansion.o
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
  retq
