# Clang can emit the i386 Mach-O object; the available linker no longer links
# i386 executable images. Rebuild with:
# clang -target i386-apple-macos10.15 -c tests/fixtures/macho_x86_string_obfuscation.s -o /tmp/macho-x86.o
.text
.globl _entry
_entry:
  xorl %eax, %eax
  retl
.section __DATA,__const
.globl _evidence
_evidence:
  .asciz "macho-x86-string-evidence"
