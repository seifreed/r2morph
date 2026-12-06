# Clang can emit the i386 Mach-O object; the available linker no longer links
# i386 executable images. Rebuild with:
# clang -target i386-apple-macos10.15 -c tests/fixtures/macho_x86_data_flow_mutation.s -o /tmp/macho-x86-data-flow-mutation.o
.text
.org 0x100, 0x90
.globl _entry
_entry:
  movl $123, %ecx
  movl $41, %eax
  addl $1, %eax
  retl
