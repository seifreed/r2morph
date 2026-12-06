# Rebuild with clang -target aarch64-pc-windows-msvc, then link with lld-link
# /entry:entry /subsystem:console /nodefaultlib /machine:arm64 /opt:ref,noicf
# /align:4096 /filealign:512 /base:0x140000000 /timestamp:0x1234.
.text
.globl entry
entry:
  mov w0, #42
  mov w3, #1
  lsl w3, w3, #1
  mov w4, w4
  ret
