# Rebuild with:
# clang -target armv7-apple-ios7.0 -c tests/fixtures/macho_arm32_data_flow_a32.s -o tests/fixtures/macho_arm32_data_flow_a32.o
.syntax unified
.arm
.section __TEXT,__text,regular,pure_instructions
.globl _df_prefix_leaf
.p2align 2
_df_prefix_leaf:
    mov r0, r0
    bx lr

.globl _df_safe_leaf
.p2align 2
_df_safe_leaf:
    mov r1, r0
    mov r0, r0
    bx lr

.globl _df_branchy_leaf
.p2align 2
_df_branchy_leaf:
    cmp r0, #0
    beq Lbranch_zero
    mov r0, #1
    bx lr
Lbranch_zero:
    mov r0, #0
    bx lr

.globl _df_memory_leaf
.p2align 2
_df_memory_leaf:
    ldr r1, [r0]
    mov r0, r1
    bx lr
