#include <stdio.h>

__asm__(
    ".section __TEXT,__text,regular,pure_instructions\n"
    ".globl _import_obfuscation_arm64_cave\n"
    "b 1f\n"
    "_import_obfuscation_arm64_cave:\n"
    ".rept 256\n"
    "nop\n"
    ".endr\n"
    "1:\n"
);

int main(void) {
    puts("macho-import-obfuscation-arm64");
    return 0;
}
