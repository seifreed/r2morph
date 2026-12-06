.section __TEXT,__text,regular,pure_instructions
.globl _entry
_entry:
  pushl $_message
  calll _sink
  addl $4, %esp
  retl

_sink:
  movl 4(%esp), %edx
  cmpb $115, 0(%edx)
  jne L_invalid
  cmpb $116, 1(%edx)
  jne L_invalid
  cmpb $97, 2(%edx)
  jne L_invalid
  cmpb $99, 3(%edx)
  jne L_invalid
  cmpb $107, 4(%edx)
  jne L_invalid
  cmpb $45, 5(%edx)
  jne L_invalid
  cmpb $105, 6(%edx)
  jne L_invalid
  cmpb $51, 7(%edx)
  jne L_invalid
  cmpb $56, 8(%edx)
  jne L_invalid
  cmpb $54, 9(%edx)
  jne L_invalid
  cmpb $45, 10(%edx)
  jne L_invalid
  cmpb $109, 11(%edx)
  jne L_invalid
  cmpb $97, 12(%edx)
  jne L_invalid
  cmpb $99, 13(%edx)
  jne L_invalid
  cmpb $104, 14(%edx)
  jne L_invalid
  cmpb $111, 15(%edx)
  jne L_invalid
  cmpb $0, 16(%edx)
  jne L_invalid
  movl $1, %eax
  retl
L_invalid:
  xorl %eax, %eax
  retl
  .rept 512
  nop
  .endr
.section __TEXT,__cstring,cstring_literals
_message:
  .asciz "stack-i386-macho"
