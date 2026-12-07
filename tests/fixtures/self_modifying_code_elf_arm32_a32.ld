ENTRY(_start)
PHDRS
{
    text PT_LOAD FILEHDR PHDRS FLAGS(5);
}
SECTIONS
{
    . = 0x10000 + SIZEOF_HEADERS;
    .text.entry : { *(.text.entry) } :text
    . = ALIGN(0x1000);
    .text.target : { *(.text.target) } :text
    . = ALIGN(0x1000);
    .text.cave : { *(.text.cave) } :text
    /DISCARD/ : { *(.comment) *(.note*) *(.ARM.attributes) }
}
