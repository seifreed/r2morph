# Rebuild with clang -target i386-apple-macos10.15 -c tests/fixtures/macho_x86_dead_code_injection.s -o /tmp/macho-x86-dead-code.o
.text
.globl _entry
_entry:
  pushl %ebp
  movl %esp, %ebp
  nop
  nop
  movl $42, %eax
  movl %ebx, %ebx
  movl %esi, %esi
  movl %edi, %edi
  movl %ebp, %esp
  popl %ebp
  retl
