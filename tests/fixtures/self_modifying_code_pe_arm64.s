.text
.globl main
.def main; .scl 2; .type 32; .endef
main:
  ret
.globl smc_target
.def smc_target; .scl 2; .type 32; .endef
smc_target:
  mov x0, x0
  add x0, x0, #5
  eor x1, x1, x2
  add x1, x1, #3
  ret
.globl force_imports
.def force_imports; .scl 2; .type 32; .endef
force_imports:
  bl VirtualProtect
  bl FlushInstructionCache
  ret
.globl smc_cave
smc_cave:
  .space 4096, 0
.data
.globl image_pointer
image_pointer:
  .quad smc_target
