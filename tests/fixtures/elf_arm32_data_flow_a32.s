/* Rebuild with:
 * clang -target armv7-unknown-linux-gnueabihf -nostdlib -fuse-ld=lld \
 *   -Wl,-static -Wl,-e,df_safe_leaf tests/fixtures/elf_arm32_data_flow_a32.s \
 *   -o tests/fixtures/elf_arm32_data_flow_a32
 */
.syntax unified
.arm
.text
.p2align 2
.globl df_safe_leaf
.type df_safe_leaf,%function
df_safe_leaf:
    mov r1, r0
    mov r0, r0
    bx lr
.size df_safe_leaf, .-df_safe_leaf

.p2align 2
.globl df_branch_leaf
.type df_branch_leaf,%function
df_branch_leaf:
    cmp r0, #0
    beq 1f
    mov r0, #1
1:
    bx lr
.size df_branch_leaf, .-df_branch_leaf

.p2align 2
.globl df_memory_leaf
.type df_memory_leaf,%function
df_memory_leaf:
    ldr r1, [r0]
    mov r0, r1
    bx lr
.size df_memory_leaf, .-df_memory_leaf
