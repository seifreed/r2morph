ENTRY(_start)
SECTIONS
{
  . = 0x200000;
  .text.start : { *(.text.start) }
  . = ALIGN(0x1000);
  .text.target : { *(.text.target) }
  . = ALIGN(0x1000);
  .text.cave : { *(.text.cave) }
  . = ALIGN(0x1000);
  .text.probe : { *(.text.probe) }
  /DISCARD/ : { *(.comment) *(.note*) }
}
