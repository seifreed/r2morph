/* Fixed-base PE32+ fixture: one safe straight-line run and a large .text cave. */
.section .text$main,"xr"
.globl main
.def main; .scl 2; .type 32; .endef
main:
  call target
  ret

.section .text$target,"xr"
.globl target
.def target; .scl 2; .type 32; .endef
target:
  mov $40, %eax
  add $2, %eax
  add $0, %eax
  add $0, %eax
  add $0, %eax
  add $0, %eax
  add $0, %eax
  ret

.section .text$vmcave,"xr"
.globl vm_cave
vm_cave:
  .fill 262144, 1, 0x90
