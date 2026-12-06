# Clang emits this i386 Mach-O object; the host linker cannot link i386 images.
# Rebuild with:
# clang -target i386-apple-macos10.15 -c tests/fixtures/macho_x86_code_mobility.s -o /tmp/macho-x86-code-mobility.o
.text
.org 0x100, 0x90
.globl _entry
_entry:
  movl $3, %eax
  movl $4, %edi
  addl %edi, %eax
  retl
.org 0x300, 0x90
.rept 128
  nop
.endr
  retl
