.text
.globl entry
entry:
  mov w0, #0
  ret
.section .rdata,"dr"
.globl evidence
 evidence:
  .asciz "pe-arm64-string-evidence"
