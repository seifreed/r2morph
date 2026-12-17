"""
Self-Modifying Code - Runtime code decryption and modification.

Implements techniques for code that modifies itself at runtime:
- Code encryption/decryption at execution time
- Polymorphic decryption stubs
- Self-unpacking code sections
- Dynamic code generation

This is a key technique in metamorphic malware where the code
decrypts itself before execution, making static analysis difficult.

Example transformation:

    Original:
        mov eax, 1
        add eax, 5
        ret

    Encrypted (stored):
        db 0xE8, 0x3D, 0x72, 0x19, 0xA5  ; encrypted bytes
        db 0xC2, 0x8B, 0x44, 0xF1, 0x03

    Runtime:
        call decrypt_stub
        ; decrypted code executes
        mov eax, 1
        add eax, 5
        ret

The decrypt_stub is polymorphic and regenerated each time.
"""

from __future__ import annotations

import logging
import struct
from functools import partial
from itertools import pairwise
from typing import Any

import r2morph.core.randomness as random
from r2morph.core.constants import ARCH_BITS_32, ARCH_BITS_64
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.mutations.self_modifying_code_helpers import (
    DecryptStub,
    EncryptedSection,
    EncryptionScheme,
    add_sub_encrypt,
    calculate_unpacking_offset,
    create_packed_binary,
    generate_polymorphic_stub_x64,
    generate_xor_decrypt_stub_x64,
    generate_xor_decrypt_stub_x86,
    rc4_crypt,
    rc4_init,
    rol_encrypt,
    xor_encrypt,
    xor_rolling_encrypt,
)
from r2morph.platform.pe_handler import PEHandler
from r2morph.relocations.cave_finder import CodeCave
from r2morph.relocations.cave_injector import CodeCaveInjector

logger = logging.getLogger(__name__)

_MIN_ENCRYPTABLE_FUNCTION_SIZE_BYTES = 16
_RELATIVE_JUMP_SIZE_BYTES = 5
_RELATIVE_CONDITIONAL_JUMP_SIZE_BYTES = 6
_SIGNED_32_MIN = -(1 << 31)
_SIGNED_32_MAX = (1 << 31) - 1
_MAX_U32 = (1 << ARCH_BITS_32) - 1
_U32_ADDRESS_LIMIT = 1 << ARCH_BITS_32
_MAX_U64 = (1 << ARCH_BITS_64) - 1
_U64_ADDRESS_LIMIT = 1 << ARCH_BITS_64
_MAX_U8 = (1 << 8) - 1
_MAX_U16 = (1 << 16) - 1
_MAX_THUMB_REGISTER = 12
_THUMB_BITS = 16
_ARM64_BITS = 64
_ARM64_INSTRUCTION_SIZE_BYTES = 4
_ARM64_ENTRY_PATCH_SIZE_BYTES = 4
_ARM64_BRANCH_MIN_BYTES = -(1 << 27)
_ARM64_BRANCH_MAX_BYTES = (1 << 27) - 4
_THUMB_INSTRUCTION_SIZE_BYTES = 2
_WINDOWS_PAGE_SIZE = 0x1000
_MACHO_ARM64_PAGE_SIZE = 0x4000
_THUMB_ENTRY_PATCH_SIZE_BYTES = 4
_MACHO_HEADER_SIZE_BYTES = 32
_MACHO_I386_HEADER_SIZE_BYTES = 28
_MACHO_MH_EXECUTE = 2
_MACHO_MH_PIE = 0x200000
_MACHO_MAX_LOAD_COMMAND_COUNT = 4096
_MACHO_CPU_TYPE_X86_64 = 0x01000007
_MACHO_CPU_TYPE_X86 = 7
_MACHO_CPU_TYPE_ARM64 = 0x0100000C
_MACHO_CPU_TYPE_ARM = 12
_MACHO_LC_SEGMENT = 1
_MACHO_LC_SYMTAB = 2
_MACHO_LC_LOAD_DYLIB = 0xC
_MACHO_LC_DYSYMTAB = 0xB
_MACHO_LC_SEGMENT_64 = 0x19
_MACHO_LOAD_COMMAND_HEADER_SIZE_BYTES = 8
_MACHO_SEGMENT_SIZE_BYTES = 56
_MACHO_SEGMENT_64_SIZE_BYTES = 72
_MACHO_SYMTAB_COMMAND_SIZE_BYTES = 24
_MACHO_DYSYMTAB_COMMAND_SIZE_BYTES = 80
_MACHO_SECTION_SIZE_BYTES = 68
_MACHO_S_SYMBOL_STUBS = 0x8
_MACHO_S_NON_LAZY_SYMBOL_POINTERS = 0x6
_MACHO_S_LAZY_SYMBOL_POINTERS = 0x7
_MACHO_SECTION_TYPE_MASK = 0xFF
_MACHO_INDIRECT_SYMBOL_LOCAL = 0x80000000
_MACHO_INDIRECT_SYMBOL_ABS = 0x40000000
_MACHO_NLIST_64_SIZE_BYTES = 16
_MACHO_NLIST_32_SIZE_BYTES = 12
_MACHO_POINTER_SIZE_BYTES = 8
_MACHO_VM_PROT_READ_EXECUTE = 0x5
_MACHO_VM_PROT_ALL = 0x7
_MACHO_N_STAB = 0xE0
_MACHO_N_TYPE = 0x0E
_MACHO_N_UNDF = 0x0
_MACHO_N_EXT = 0x01
_ARM64_MACHO_STUB_SIZE_BYTES = 12
_ARM64_MACHO_STUB_ADRP_MASK = 0x9F00001F
_ARM64_MACHO_STUB_ADRP_X16 = 0x90000010
_ARM64_MACHO_STUB_LDR_X16_MASK = 0xFFC003FF
_ARM64_MACHO_STUB_LDR_X16 = 0xF9400210
_ARM64_MACHO_STUB_BR_X16 = 0xD61F0200
_MACHO_ARM32_STUB_SIZE_BYTES = 12
_MACHO_ARM32_LDR_IP_PC = 0xE59FC000
_MACHO_ARM32_LDR_PC_IP = 0xE59CF000
_MACHO_ARM32_PAGE_SIZE = 0x1000
_MACHO_ARM_V7_SUBTYPE = 9
_ARM32_INSTRUCTION_SIZE_BYTES = 4
_ARM32_ENTRY_PATCH_SIZE_BYTES = 4
_MACHO_ARM32_DECRYPT_STUB = bytes.fromhex(
    "ff5f2de900c00fe108d04de200c08de588009fe588109fe50720a0e384c0"
    "9fe53cff2fe1000050e31b00001a78309fe578c09fe500c083e5044083e2"
    "70509fe5045045e26c609fe50070d4e5067027e00170c4e4015055e2faff"
    "ff1a3c009fe53c109fe50520a0e338c09fe53cff2fe1000050e30800001a"
    "2c009fe530109fe534c09fe53cff2fe100c09de50cf028e108d08de2ff5f"
    "bde80cf09fe5f000f0e71111111122222222333333334444444455555555"
    "666666667777777788888888"
)
_ARM64_CBZ_W0_MASK = 0x7F00001F
_ARM64_CBZ_W0 = 0x34000000
_XMM_REGISTER_COUNT = 16
_XMM_LOW_REGISTER_COUNT = 8
_XMM_REGISTER_SIZE_BYTES = 16
_XMM_SAVE_SIZE_BYTES = _XMM_REGISTER_COUNT * _XMM_REGISTER_SIZE_BYTES
_THUMB_BRANCH_MIN_BYTES = -0x1000000
_THUMB_BRANCH_MAX_BYTES = 0xFFFFFE
_ARM64_PE_DECRYPT_STUB = bytes.fromhex(
    "ff430cd1e00700a9e20f01a9e41702a9e61f03a9e82704a9ea2f05a9ec3706a9ee3f07a9f04708a9f35309a9f55b0aa9"
    "f7630ba9f96b0ca9fb730da9fd7b0ea9e08707ade28f08ade49709ade69f0aade8a70badeaaf0cadecb70dadeebf0ead"
    "f0c70fadf2cf10adf4d711adf6df12adf8e713adfaef14adfcf715adfeff16ad09423bd5e97b01f909443bd5e98301f9"
    "29443bd5e98701f953fbff10f00a00587402108b95ce7492560b0058e00315aae10316aa020880d2e3e30b91300a0058"
    "7102108b300240f900023fd620090034ebfb42b97f810071600000547f01017181080054c9090018890200b989120091"
    "0a0900584a1100d1160900182b0140396b01164a2b1500384a0500f181ffff54e00315aae1070058e2fb42b9e3f30b91"
    "100700587102108b300240f900023fd60006003400008092e10314aaa2060058500600587102108b300240f900023fd6"
    "00050034feff56adfcf755adfaef54adf8e753adf6df52adf4d751adf2cf50adf0c74fadeebf4eadecb74dadeaaf4cad"
    "e8a74bade69f4aade49749ade28f48ade08747ade98741f929441bd5e98341f909441bd5e97b41f909421bd5fd7b4ea9"
    "fb734da9f96b4ca9f7634ba9f55b4aa9f35349a9f04748a9ee3f47a9ec3746a9ea2f45a9e82744a9e61f43a9e41742a9"
    "e20f41a9e00740a9ff430c9102000014000020d400000014111111111111111122222222222222223333333333333333"
    "44444444444444445555555566666666"
)
_ELF_ARM64_CACHE_SYNC = bytes.fromhex(
    "e00314aa8102168b207b0bd5001000911f0001eba3ffff549f3b03d5e003"
    "14aa8102168b20750bd5001000911f0001eba3ffff549f3b03d5df3f03d5"
    "00008052"
)
_ELF64_HEADER_SIZE_BYTES = 64
_ELF64_PROGRAM_HEADER_SIZE_BYTES = 56
_ELF64_SECTION_HEADER_SIZE_BYTES = 64
_ELF64_ET_EXEC = 2
_ELF64_EM_AARCH64 = 183
_ELF64_PT_LOAD = 1
_ELF64_PT_DYNAMIC = 2
_ELF64_PT_INTERP = 3
_ELF64_PF_X = 1
_ELF64_PF_W = 2
_ELF64_PF_R = 4
_ELF64_SHT_REL = 9
_ELF64_SHT_RELA = 4
_ELF64_ARM64_PAGE_SIZE = 0x1000
_ELF64_MAX_TABLE_ENTRIES = 4096
_ELF32_HEADER_SIZE_BYTES = 52
_ELF32_PROGRAM_HEADER_SIZE_BYTES = 32
_ELF32_SECTION_HEADER_SIZE_BYTES = 40
_ELF32_ET_EXEC = 2
_ELF32_EM_ARM = 40
_ELF32_PT_LOAD = 1
_ELF32_PT_DYNAMIC = 2
_ELF32_PT_INTERP = 3
_ELF32_PF_X = 1
_ELF32_PF_W = 2
_ELF32_PF_R = 4
_ELF32_EF_ARM_EABIMASK = 0xFF000000
_ELF32_EF_ARM_EABI_VER5 = 0x05000000
_ELF32_SHT_REL = 9
_ELF32_SHT_RELA = 4
_ELF32_ARM_PAGE_SIZE = 0x1000
_ELF32_MAX_TABLE_ENTRIES = 4096
_ELF32_ARM_DECRYPT_STUB = bytes.fromhex(
    "ff5f2de900c00fe108d04de200c08de59c009fe59c109fe50320a0e37d70a0e3"
    "000000ef000050e32000001a88309fe590c09fe500c083e5044083e27c509fe5"
    "045045e278609fe50070d4e5067027e00170c4e4015055e2faffff1a50009fe5"
    "50109fe50520a0e37d70a0e3000000ef000050e30d00001a3c009fe53c109fe5"
    "011080e00020a0e3027000e30f7040e3000000ef000050e30400001a00c09de5"
    "0cf028e108d08de2ff5fbde8020000eaf000f0e7111111112222222233333333"
    "444444445555555566666666"
)
_THUMB_ARMNT_DECRYPT_STUB = bytes.fromhex(
    "2de9ff5f84b0eff3008ccdf800c0"
    "40f20000c0f2000040f20001402201ab"
    "40f2000cc0f2000cdcf800c0e047002839d0"
    "40f2000cc0f2000c40f20003acf80030"
    "40f2000cc0f2000c40f20003acf80030"
    "40f20000c0f2000040f20001002203785340037001300139f9d1"
    "40f20000c0f2000040f20001019a02ab"
    "40f2000cc0f2000cdcf800c0e04700280bd0"
    "ddf800c08cf3008804b0bde8ff5f"
    "dff804f000bf0000000000befde7"
)
_THUMB_ARMNT_MOVW_PATCHES = (
    (0x0E, 0),
    (0x12, 0),
    (0x16, 1),
    (0x1E, 12),
    (0x22, 12),
    (0x30, 12),
    (0x34, 12),
    (0x38, 3),
    (0x40, 12),
    (0x44, 12),
    (0x48, 3),
    (0x50, 0),
    (0x54, 0),
    (0x58, 1),
    (0x6A, 0),
    (0x6E, 0),
    (0x72, 1),
    (0x7A, 12),
    (0x7E, 12),
)


class SelfModifyingCodePass(MutationPass):
    """
    Mutation pass that creates self-modifying code.

    Encrypts code sections and generates polymorphic decryption
    stubs that run before the actual code executes.

    Config options:
        - probability: Probability of encrypting each function (default: 0.3)
        - max_functions: Maximum functions to encrypt (default: 10)
        - encryption_scheme: Encryption algorithm to use (default: "xor_key")
        - polymorphic: Generate polymorphic stubs (default: True)
        - key_size: Size of encryption key in bytes (default: 8)
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="SelfModifyingCode", config=config)
        self.probability = self.config.get("probability", 0.3)
        self.max_functions = self.config.get("max_functions", 10)
        # encryption_scheme is documented as a string config option, but
        # the rest of the pass treats it as an EncryptionScheme enum
        # (e.g. .value, == comparisons). Coerce a string to the enum so a
        # JSON/dict config does not raise "'str' object has no attribute
        # 'value'"; fall back to the documented default for anything
        # unrecognised.
        scheme = self.config.get("encryption_scheme", EncryptionScheme.XOR_KEY)
        if not isinstance(scheme, EncryptionScheme):
            try:
                scheme = EncryptionScheme(scheme)
            except ValueError:
                scheme = EncryptionScheme.XOR_KEY
        self.encryption_scheme = scheme
        self.polymorphic = self.config.get("polymorphic", True)
        self.key_size = self.config.get("key_size", 8)
        self.set_support(
            formats=("ELF", "PE", "Mach-O"),
            architectures=("x86_64", "x86", "arm", "arm64"),
            validators=("structural", "runtime"),
            stability="stable",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("ELF", "arm"),
                ("ELF", "arm64"),
                ("PE", "x86"),
                ("PE", "x86_64"),
                ("PE", "arm"),
                ("PE", "arm64"),
                ("Mach-O", "x86_64"),
                ("Mach-O", "x86"),
                ("Mach-O", "arm"),
                ("Mach-O", "arm64"),
            ),
            notes=(
                "encrypts code sections at rest",
                "generates polymorphic decrypt stubs",
                "runtime decryption before execution",
                "PE x86 requires fixed-base non-ASLR PE32, stripped relocations, and imported KERNEL32 VirtualProtect",
                "ELF AArch64 requires a static ET_EXEC image, page-aligned straight-line function, and "
                "file-backed executable text",
                "ELF ARM32/AArch64 require single_threaded_initialization=True and no concurrent execution "
                "from affected pages on the first invocation",
                "ELF ARM32 uses EABI v5 and static little-endian ET_EXEC A32 functions with Linux "
                "mprotect/cacheflush syscalls",
                "PE x86-64 requires fixed-base non-ASLR PE32+, stripped relocations, and imported "
                "KERNEL32 VirtualProtect",
                "Mach-O x86-64 requires a fixed non-PIE 64-bit executable and an imported mprotect stub",
                "Mach-O i386 preview requires a fixed non-PIE executable and a synthetic mprotect import model",
                "Mach-O ARMv7 preview requires a fixed non-PIE executable and synthetic "
                "mprotect/cache-invalidation imports; Unicorn hooks do not prove dyld binding or native execution",
                "Mach-O ARM64 requires file-backed executable text and imported mprotect and "
                "sys_icache_invalidate stubs",
            ),
        )

    def _generate_key(self, size: int | None = None) -> bytes:
        """Generate random encryption key."""
        if size is None:
            size = self.key_size
        return bytes(random.randint(0, 255) for _ in range(size))

    def _encrypt_data(self, data: bytes, key: bytes, scheme: EncryptionScheme) -> bytes:
        """Encrypt data using the specified scheme."""
        if scheme == EncryptionScheme.XOR_KEY:
            return xor_encrypt(data, key)
        elif scheme == EncryptionScheme.XOR_ROLLING:
            result, _ = xor_rolling_encrypt(data, key[0])
            return result
        elif scheme == EncryptionScheme.ADD_SUB:
            return add_sub_encrypt(data, key[0])
        elif scheme == EncryptionScheme.ROL_ROR:
            return rol_encrypt(data, key[0])
        elif scheme == EncryptionScheme.RC4:
            return rc4_crypt(data, key)
        else:
            return xor_encrypt(data, key)

    def _find_encryptable_functions(self, binary: Any) -> list[dict[str, Any]]:
        """Find functions suitable for encryption."""
        if not self._is_position_fixed_image(binary):
            logger.debug("Skipping self-modifying code: image addresses are not position-fixed")
            return []
        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return []
        is_armnt_thumb = (
            arch_info.get("format") == "PE32"
            and arch_info.get("arch") == "arm"
            and arch_info.get("bits") == _THUMB_BITS
        )
        is_pe_arm64 = (
            arch_info.get("format") == "PE32+"
            and arch_info.get("arch") == "arm"
            and arch_info.get("bits") == _ARM64_BITS
        )
        is_macho_arm64 = (
            str(arch_info.get("format", "")).lower().startswith("mach")
            and arch_info.get("arch") == "arm"
            and arch_info.get("bits") == _ARM64_BITS
            and self._macho_arm64_runtime_info(binary) is not None
        )
        macho_arm32_runtime_info = (
            self._macho_arm32_runtime_info(binary)
            if str(arch_info.get("format", "")).lower().startswith("mach")
            and arch_info.get("arch") == "arm"
            and arch_info.get("bits") == ARCH_BITS_32
            else None
        )
        is_macho_arm32 = (
            str(arch_info.get("format", "")).lower().startswith("mach")
            and arch_info.get("arch") == "arm"
            and arch_info.get("bits") == ARCH_BITS_32
            and macho_arm32_runtime_info is not None
            and self._macho_arm32_address_bias(binary, macho_arm32_runtime_info[0]) is not None
        )
        is_elf_arm64 = (
            str(arch_info.get("format", "")).lower().startswith("elf")
            and arch_info.get("bits") == _ARM64_BITS
            and self._elf_arm64_runtime_supported(binary)
        )
        is_elf_arm32 = (
            str(arch_info.get("format", "")).lower().startswith("elf")
            and arch_info.get("bits") == ARCH_BITS_32
            and self._elf_arm32_runtime_supported(binary)
        )
        encryptable = []
        functions = binary.get_functions()

        for func in functions:
            if func.get("size", 0) < _MIN_ENCRYPTABLE_FUNCTION_SIZE_BYTES:
                continue

            flags = func.get("flags", [])
            if "sym.main" in flags or "entry" in str(flags):
                continue
            has_supported_body = (
                self._has_straight_line_thumb_body(binary, func.get("addr", 0), func.get("size", 0))
                if is_armnt_thumb
                else (
                    self._has_straight_line_macho_arm32_body(binary, func.get("addr", 0), func.get("size", 0))
                    if is_macho_arm32
                    else (
                        self._has_straight_line_arm64_body(binary, func.get("addr", 0), func.get("size", 0))
                        if is_pe_arm64 or is_macho_arm64 or is_elf_arm64
                        else (
                            self._has_straight_line_macho_arm32_body(binary, func.get("addr", 0), func.get("size", 0))
                            if is_elf_arm32
                            else self._has_straight_line_body(binary, func.get("addr", 0), func.get("size", 0))
                        )
                    )
                )
            )
            if not has_supported_body:
                logger.debug("Skipping function at 0x%x: unsupported control-flow body", func.get("addr", 0))
                continue

            encryptable.append(func)

        return encryptable

    @staticmethod
    def _has_straight_line_macho_arm32_body(  # noqa: PLR0911
        binary: Any, function_address: int, function_size: int
    ) -> bool:
        """Accept only contiguous A32 register-only leaf functions ending in BX LR."""
        try:
            instructions = binary.get_function_disasm(function_address)
            function_end = function_address + function_size
            for address in range(function_address + _ARM32_ENTRY_PATCH_SIZE_BYTES, function_end, 4):
                xrefs = binary.r2.cmdj(f"axtj @ {address}") or []
                if any(not function_address <= int(xref.get("from", -1)) < function_end for xref in xrefs):
                    return False
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        if not instructions:
            return False
        cursor = function_address
        supported = {"add", "and", "eor", "mov", "movw", "movt", "mvn", "nop", "orr", "sub"}
        for index, instruction in enumerate(instructions):
            address = instruction.get("offset", instruction.get("addr"))
            disassembly = str(instruction.get("disasm", "")).lower().strip()
            mnemonic = disassembly.split(maxsplit=1)[0]
            if address != cursor or instruction.get("size") != _ARM32_INSTRUCTION_SIZE_BYTES:
                return False
            if index == len(instructions) - 1:
                if mnemonic != "bx" or disassembly.split(maxsplit=1)[-1] != "lr":
                    return False
            elif mnemonic not in supported or "pc" in disassembly or "sp" in disassembly:
                return False
            cursor += _ARM32_INSTRUCTION_SIZE_BYTES
        return cursor == function_end

    @classmethod
    def _can_encrypt_macho_arm32_function(cls, binary: Any, function_address: int, function_size: int) -> bool:
        return (
            function_address % _ARM32_INSTRUCTION_SIZE_BYTES == 0
            and _MIN_ENCRYPTABLE_FUNCTION_SIZE_BYTES <= function_size <= _MACHO_ARM32_PAGE_SIZE
            and function_size % _ARM32_INSTRUCTION_SIZE_BYTES == 0
            and (function_address & (_MACHO_ARM32_PAGE_SIZE - 1)) + function_size <= _MACHO_ARM32_PAGE_SIZE
            and cls._macho_arm32_text_range_is_file_backed(binary, function_address, function_size)
            and cls._has_straight_line_macho_arm32_body(binary, function_address, function_size)
        )

    @staticmethod
    def _macho_arm32_text_range_is_file_backed(binary: Any, address: int, size: int) -> bool:
        if size <= 0:
            return False
        try:
            sections = binary.get_sections()
            image_size = binary.path.stat().st_size
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        for section in sections:
            start = section.get("vaddr")
            virtual_size = section.get("vsize")
            file_size = section.get("size")
            file_offset = section.get("paddr")
            if (
                str(section.get("name", "")).endswith(".__TEXT.__text")
                and isinstance(start, int)
                and isinstance(virtual_size, int)
                and isinstance(file_size, int)
                and isinstance(file_offset, int)
                and "x" in str(section.get("perm", "")).lower()
                and 0 <= file_offset <= image_size
                and 0 <= file_size <= image_size - file_offset
                and start <= address
                and address + size <= start + min(virtual_size, file_size)
            ):
                return True
        return False

    @staticmethod
    def _macho_arm32_address_bias(binary: Any, runtime_base: int) -> int | None:
        """Return the bias from radare2's Mach-O text addresses to runtime VAs.

        Depending on radare2's Mach-O mapping, text symbols can be reported as
        file-relative addresses or preferred VAs. Both forms are safe only
        when the section mapping proves which domain is in use.
        """
        try:
            if runtime_base <= 0 or runtime_base > _MAX_U32:
                return None
            sections = binary.get_sections()
            if not isinstance(sections, list):
                return None
            text_sections = [
                section
                for section in sections
                if isinstance(section, dict) and str(section.get("name", "")).endswith(".__TEXT.__text")
            ]
            if len(text_sections) != 1:
                return None
            virtual_address = text_sections[0].get("vaddr")
            file_offset = text_sections[0].get("paddr")
            if not isinstance(virtual_address, int) or not isinstance(file_offset, int):
                return None
            if virtual_address == file_offset:
                address_bias = runtime_base
            elif virtual_address >= file_offset and virtual_address - file_offset == runtime_base:
                address_bias = 0
            else:
                address_bias = None
            return address_bias
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None

    @classmethod
    def _find_macho_arm32_cave(cls, injector: CodeCaveInjector, binary: Any, function_address: int, size: int) -> Any:
        try:
            caves = injector.find_executable_caves(min_size=size)
            xrefs = binary.r2.cmdj("axlj")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if not isinstance(xrefs, list):
            return None
        for cave in sorted(caves, key=lambda item: (abs(item.address - function_address), -item.size)):
            if (
                not str(cave.section).endswith(".__TEXT.__text")
                or cave.size < size
                or cls._encode_arm32_branch(function_address, cave.address) is None
                or not cls._macho_arm32_text_range_is_file_backed(binary, cave.address, size)
            ):
                continue
            unsafe = False
            for ref in xrefs:
                target = ref.get("to", ref.get("addr")) if isinstance(ref, dict) else None
                if not isinstance(target, int) or cave.address <= target < cave.address + size:
                    unsafe = True
                    break
            if unsafe:
                continue
            return injector.allocate_from_cave(cave, size, alignment=_ARM32_INSTRUCTION_SIZE_BYTES)
        return None

    @staticmethod
    def _encode_arm32_branch(source: int, target: int) -> bytes | None:
        displacement = target - (source + 8)
        if source % 4 or target % 4 or displacement % 4 or not -(1 << 25) <= displacement <= (1 << 25) - 4:
            return None
        return struct.pack("<I", 0xEA000000 | ((displacement >> 2) & 0xFFFFFF))

    @staticmethod
    def _install_transactional_writes(
        binary: Any,
        writes: tuple[tuple[int, bytes, bytes, str], ...],
    ) -> bool:
        """Install non-overlapping byte ranges and verify them, restoring on any failure."""
        invalid_write = any(
            not replacement or len(replacement) != len(original) for _, replacement, original, _ in writes
        )
        if not writes or invalid_write:
            return False

        ranges = sorted((address, address + len(original)) for address, _, original, _ in writes)
        if any(start < previous_end for (_, previous_end), (start, _) in pairwise(ranges)):
            return False

        # Compare every snapshot before the first write so stale analysis cannot
        # cause an otherwise avoidable partially installed transformation.
        for address, _, original, _ in writes:
            if binary.read_bytes(address, len(original)) != original:
                return False

        attempted: list[tuple[int, bytes, str]] = []

        def rollback(cause: Exception | None = None) -> None:
            failures: list[Exception] = []
            for address, original, label in reversed(attempted):
                try:
                    result = binary.write_bytes(address, original)
                    restored = result and binary.read_bytes(address, len(original)) == original
                except Exception as error:
                    restored = False
                    failures.append(error)
                if not restored:
                    failures.append(OSError(f"self-modifying-code {label} rollback failed at 0x{address:x}"))
            if failures:
                rollback_failure = MutationRollbackError(
                    "Self-modifying-code rollback could not verify all modified bytes; binary must not be saved"
                )
                raise rollback_failure from (cause or failures[0])

        for address, replacement, original, label in writes:
            attempted.append((address, original, label))
            try:
                written = binary.write_bytes(address, replacement)
                matches = binary.read_bytes(address, len(replacement)) == replacement
            except Exception as cause:
                try:
                    rollback(cause)
                except MutationRollbackError as rollback_error:
                    raise rollback_error from cause
                raise
            if not written or not matches:
                rollback()
                return False
        return True

    @classmethod
    def _rollback_pe_arm64_mutation(
        cls,
        binary: Any,
        function_address: int,
        original_function: bytes,
        cave_address: int,
        original_cave: bytes,
    ) -> None:
        """Restore a validated PE ARM64 mutation and verify both changed ranges."""
        try:
            current_function = binary.read_bytes(function_address, len(original_function))
            current_cave = binary.read_bytes(cave_address, len(original_cave))
        except Exception as error:
            raise MutationRollbackError(
                "Self-modifying-code validation rollback could not read complete PE ARM64 ranges"
            ) from error
        if len(current_function) != len(original_function) or len(current_cave) != len(original_cave):
            raise MutationRollbackError(
                "Self-modifying-code validation rollback could not read complete PE ARM64 ranges"
            )
        writes = (
            (function_address, original_function, current_function, "PE ARM64 function"),
            (cave_address, original_cave, current_cave, "PE ARM64 decryptor cave"),
        )
        if not cls._install_transactional_writes(binary, writes):
            raise MutationRollbackError("Self-modifying-code validation rollback did not restore PE ARM64 bytes")

    @classmethod
    def _rollback_pe_armnt_mutation(
        cls,
        binary: Any,
        function_address: int,
        original_function: bytes,
        cave_address: int,
        original_cave: bytes,
    ) -> None:
        """Restore a rejected PE ARMNT mutation and verify both touched ranges."""
        try:
            current_function = binary.read_bytes(function_address, len(original_function))
            current_cave = binary.read_bytes(cave_address, len(original_cave))
        except Exception as error:
            raise MutationRollbackError(
                "Self-modifying-code validation rollback could not read complete PE ARMNT ranges"
            ) from error
        if (
            len(current_function) != len(original_function)
            or len(current_cave) != len(original_cave)
            or not original_cave
        ):
            raise MutationRollbackError(
                "Self-modifying-code validation rollback could not read complete PE ARMNT ranges"
            )
        writes = (
            (function_address, original_function, current_function, "PE ARMNT function"),
            (cave_address, original_cave, current_cave, "PE ARMNT decryptor cave"),
        )
        if not cls._install_transactional_writes(binary, writes):
            raise MutationRollbackError("Self-modifying-code validation rollback did not restore PE ARMNT bytes")

    @classmethod
    def _rollback_macho_mutation(
        cls,
        binary: Any,
        function_address: int,
        original_function: bytes,
        cave_address: int,
        original_cave: bytes,
    ) -> None:
        """Restore a rejected Mach-O mutation and verify both touched ranges."""
        try:
            current_function = binary.read_bytes(function_address, len(original_function))
            current_cave = binary.read_bytes(cave_address, len(original_cave))
        except Exception as error:
            message = "Self-modifying-code validation rollback could not read Mach-O ranges"
            raise MutationRollbackError(message) from error
        if (
            len(current_function) != len(original_function)
            or len(current_cave) != len(original_cave)
            or not original_cave
        ):
            raise MutationRollbackError("Self-modifying-code validation rollback could not read complete Mach-O ranges")
        writes = (
            (function_address, original_function, current_function, "Mach-O function"),
            (cave_address, original_cave, current_cave, "Mach-O decryptor cave"),
        )
        if not cls._install_transactional_writes(binary, writes):
            raise MutationRollbackError("Self-modifying-code validation rollback did not restore Mach-O bytes")

    @classmethod
    def _build_xor_decrypt_stub_macho_arm32(  # noqa: PLR0913
        cls,
        cave_addr: int,
        func_addr: int,
        func_size: int,
        key_byte: int,
        saved_prologue: bytes,
        *,
        runtime_base: int,
        runtime_address_bias: int,
        mprotect_stub_addr: int,
        icache_stub_addr: int,
    ) -> bytes | None:
        """Build the synthetic-import ARMv7 A32 preview decryptor."""
        if not (
            runtime_base > 0
            and 0 <= func_addr <= _MAX_U32
            and 0 <= cave_addr <= _MAX_U32
            and runtime_address_bias in {0, runtime_base}
            and 0 <= func_addr + runtime_address_bias <= _MAX_U32
            and 0 <= cave_addr + runtime_address_bias <= _MAX_U32
            and runtime_base <= mprotect_stub_addr <= _MAX_U32
            and runtime_base <= icache_stub_addr <= _MAX_U32
            and len(saved_prologue) == _ARM32_ENTRY_PATCH_SIZE_BYTES
            and 0 <= key_byte <= _MAX_U8
            and _MIN_ENCRYPTABLE_FUNCTION_SIZE_BYTES <= func_size <= _MACHO_ARM32_PAGE_SIZE
            and (func_addr & (_MACHO_ARM32_PAGE_SIZE - 1)) + func_size <= _MACHO_ARM32_PAGE_SIZE
        ):
            return None
        runtime_function = func_addr + runtime_address_bias
        stub = bytearray(_MACHO_ARM32_DECRYPT_STUB)
        values = (
            (b"\x11" * 4, struct.pack("<I", runtime_function & ~(_MACHO_ARM32_PAGE_SIZE - 1))),
            (b"\x22" * 4, struct.pack("<I", _MACHO_ARM32_PAGE_SIZE)),
            (b"\x33" * 4, struct.pack("<I", mprotect_stub_addr)),
            (b"\x44" * 4, struct.pack("<I", runtime_function)),
            (b"\x55" * 4, saved_prologue),
            (b"\x66" * 4, struct.pack("<I", func_size)),
            (b"\x77" * 4, struct.pack("<I", key_byte)),
            (b"\x88" * 4, struct.pack("<I", icache_stub_addr)),
        )
        for marker, value in values:
            offset = stub.find(marker)
            if offset < 0 or stub.find(marker, offset + 1) >= 0:
                return None
            stub[offset : offset + len(marker)] = value
        return_branch = cls._encode_arm32_branch(cave_addr + 0x98, func_addr)
        if return_branch is None:
            return None
        # Replace the template's final absolute PC load with a direct branch.
        stub[0x98:0x9C] = return_branch
        return bytes(stub)

    @classmethod
    def _write_transformation_macho_arm32(  # noqa: PLR0913, PLR0917
        cls,
        binary: Any,
        func_addr: int,
        cave_addr: int,
        stub_bytes: bytes,
        encrypted_body: bytes,
        original_function: bytes,
    ) -> bytes | None:
        branch = cls._encode_arm32_branch(func_addr, cave_addr)
        if branch is None:
            return None
        try:
            original_cave = binary.read_bytes(cave_addr, len(stub_bytes))
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if len(original_cave) != len(stub_bytes):
            return None

        if len(original_function) != _ARM32_ENTRY_PATCH_SIZE_BYTES + len(encrypted_body):
            return None
        writes = (
            (cave_addr, stub_bytes, original_cave, "decryptor cave"),
            (
                func_addr + _ARM32_ENTRY_PATCH_SIZE_BYTES,
                encrypted_body,
                original_function[_ARM32_ENTRY_PATCH_SIZE_BYTES:],
                "encrypted body",
            ),
            (func_addr, branch, original_function[:_ARM32_ENTRY_PATCH_SIZE_BYTES], "entry branch"),
        )
        return branch if cls._install_transactional_writes(binary, writes) else None

    @staticmethod
    def _has_straight_line_thumb_body(binary: Any, function_address: int, function_size: int) -> bool:  # noqa: PLR0911
        """Accept only decoded Thumb leaf instructions ending in a return."""
        try:
            instructions = binary.get_function_disasm(function_address)
            function_end = function_address + function_size
            for address in range(function_address + _THUMB_ENTRY_PATCH_SIZE_BYTES, function_end, 2):
                xrefs = binary.r2.cmdj(f"axtj @ {address}") or []
                if any(not function_address <= int(xref.get("from", -1)) < function_end for xref in xrefs):
                    return False
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        if not instructions:
            return False
        cursor = function_address
        supported = {"adds", "eors", "mov", "movs", "nop", "pop", "push", "subs"}
        for index, instruction in enumerate(instructions):
            address = instruction.get("offset", instruction.get("addr"))
            size = instruction.get("size")
            disassembly = str(instruction.get("disasm", "")).lower().strip()
            mnemonic = disassembly.split(maxsplit=1)[0]
            operands = disassembly[len(mnemonic) :].strip()
            if address != cursor or size != _THUMB_INSTRUCTION_SIZE_BYTES or mnemonic not in supported | {"bx"}:
                return False
            if "pc" in operands and not (index == len(instructions) - 1 and mnemonic == "pop"):
                return False
            if mnemonic == "bx":
                if index != len(instructions) - 1 or operands != "lr":
                    return False
            elif mnemonic == "pop" and index == len(instructions) - 1 and "pc" in operands:
                pass
            elif index == len(instructions) - 1:
                return False
            cursor += size
        last_instruction = instructions[-1]
        last_disassembly = str(last_instruction.get("disasm", "")).lower().strip()
        return cursor == function_end and (
            last_disassembly.startswith("bx lr") or (last_disassembly.startswith("pop") and "pc" in last_disassembly)
        )

    @classmethod
    def _can_encrypt_thumb_function(cls, binary: Any, function_address: int, function_size: int) -> bool:
        return (
            function_size >= _MIN_ENCRYPTABLE_FUNCTION_SIZE_BYTES
            and function_size <= _WINDOWS_PAGE_SIZE
            and cls._has_straight_line_thumb_body(binary, function_address, function_size)
        )

    @staticmethod
    def _has_straight_line_arm64_body(binary: Any, function_address: int, function_size: int) -> bool:  # noqa: PLR0911
        """Accept only register-only PE ARM64 instructions ending in RET."""
        try:
            instructions = binary.get_function_disasm(function_address)
            function_end = function_address + function_size
            for address in range(function_address + _ARM64_ENTRY_PATCH_SIZE_BYTES, function_end, 4):
                xrefs = binary.r2.cmdj(f"axtj @ {address}") or []
                if any(not function_address <= int(xref.get("from", -1)) < function_end for xref in xrefs):
                    return False
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        if not instructions:
            return False
        cursor = function_address
        supported = {"add", "and", "eor", "mov", "movk", "movn", "movz", "mvn", "nop", "orr", "sub"}
        for index, instruction in enumerate(instructions):
            address = instruction.get("offset", instruction.get("addr"))
            disassembly = str(instruction.get("disasm", "")).lower().strip()
            mnemonic = disassembly.split(maxsplit=1)[0]
            if address != cursor or instruction.get("size") != _ARM64_INSTRUCTION_SIZE_BYTES:
                return False
            if index == len(instructions) - 1:
                if mnemonic != "ret":
                    return False
            elif mnemonic not in supported or "sp" in disassembly or "pc" in disassembly:
                return False
            cursor += _ARM64_INSTRUCTION_SIZE_BYTES
        return cursor == function_end

    @classmethod
    def _can_encrypt_arm64_function(cls, binary: Any, function_address: int, function_size: int) -> bool:
        if (
            function_address % _ARM64_INSTRUCTION_SIZE_BYTES
            or function_size < _MIN_ENCRYPTABLE_FUNCTION_SIZE_BYTES
            or function_size > _WINDOWS_PAGE_SIZE
            or function_size % _ARM64_INSTRUCTION_SIZE_BYTES
            or (function_address & (_WINDOWS_PAGE_SIZE - 1)) + function_size > _WINDOWS_PAGE_SIZE
            or not cls._has_straight_line_arm64_body(binary, function_address, function_size)
        ):
            return False
        return not cls._pe_arm64_range_has_relocations(binary, function_address, function_size)

    @staticmethod
    def _elf_arm32_runtime_supported(binary: Any) -> bool:  # noqa: PLR0911
        """Accept static, little-endian ELF32 ARM ET_EXEC files with executable entrypoints."""
        try:
            raw = binary.path.read_bytes()
            arch = binary.get_arch_info()
            if (
                arch.get("format") not in {"ELF", "ELF32"}
                or arch.get("bits") != ARCH_BITS_32
                or arch.get("endian") != "little"
                or len(raw) < _ELF32_HEADER_SIZE_BYTES
                or raw[:7] != b"\x7fELF\x01\x01\x01"
                or struct.unpack_from("<H", raw, 40)[0] != _ELF32_HEADER_SIZE_BYTES
                or struct.unpack_from("<HHI", raw, 16) != (_ELF32_ET_EXEC, _ELF32_EM_ARM, 1)
                or struct.unpack_from("<I", raw, 36)[0] & _ELF32_EF_ARM_EABIMASK != _ELF32_EF_ARM_EABI_VER5
            ):
                return False
            phoff, shoff = struct.unpack_from("<II", raw, 28)
            phentsize, phnum = struct.unpack_from("<HH", raw, 42)
            shentsize, shnum = struct.unpack_from("<HH", raw, 46)
            if (
                phentsize != _ELF32_PROGRAM_HEADER_SIZE_BYTES
                or not phnum
                or phnum > _ELF32_MAX_TABLE_ENTRIES
                or phoff + phentsize * phnum > len(raw)
                or shnum > _ELF32_MAX_TABLE_ENTRIES
                or (shnum and (shentsize != _ELF32_SECTION_HEADER_SIZE_BYTES or shoff + shentsize * shnum > len(raw)))
            ):
                return False
            entry_address = struct.unpack_from("<I", raw, 24)[0]
            entry_owners = 0
            executable = False
            for index in range(phnum):
                kind, offset, virtual_address, _physical, file_size, memory_size, flags, alignment = struct.unpack_from(
                    "<IIIIIIII", raw, phoff + index * phentsize
                )
                if kind in {_ELF32_PT_DYNAMIC, _ELF32_PT_INTERP}:
                    return False
                if kind == _ELF32_PT_LOAD and (
                    offset > len(raw)
                    or file_size > len(raw) - offset
                    or file_size > memory_size
                    or (virtual_address - offset) % _ELF32_ARM_PAGE_SIZE
                    or (
                        alignment > 1
                        and (alignment & (alignment - 1) or virtual_address % alignment != offset % alignment)
                    )
                ):
                    return False
                if (
                    kind == _ELF32_PT_LOAD
                    and flags & _ELF32_PF_X
                    and virtual_address <= entry_address < virtual_address + file_size
                ):
                    entry_owners += 1
                executable |= (
                    kind == _ELF32_PT_LOAD
                    and flags & (_ELF32_PF_R | _ELF32_PF_X) == (_ELF32_PF_R | _ELF32_PF_X)
                    and not bool(flags & _ELF32_PF_W)
                )
            if not executable or entry_owners != 1:
                return False
            for index in range(shnum):
                section_type = struct.unpack_from("<I", raw, shoff + index * shentsize + 4)[0]
                if section_type in {_ELF32_SHT_REL, _ELF32_SHT_RELA}:
                    return False
            return True
        except (AttributeError, OSError, RuntimeError, struct.error, TypeError, ValueError):
            return False

    @staticmethod
    def _elf_arm32_runtime_bias(binary: Any, raw: bytes) -> int:
        entry_address: int = struct.unpack_from("<I", raw, 24)[0]
        entries = binary.r2.cmdj("iej")
        if (
            not isinstance(entries, list)
            or len(entries) != 1
            or not isinstance(entries[0], dict)
            or not isinstance(entries[0].get("vaddr"), int)
        ):
            raise ValueError("radare2 did not provide one validated ELF32 entrypoint")
        r2_entry_address: int = entries[0]["vaddr"]
        return entry_address - r2_entry_address

    @staticmethod
    def _elf_arm32_text_range_is_file_backed(binary: Any, address: int, size: int) -> bool:  # noqa: PLR0911
        if size <= 0:
            return False
        try:
            image_size = binary.path.stat().st_size
            raw = binary.path.read_bytes()
            runtime_address = address + SelfModifyingCodePass._elf_arm32_runtime_bias(binary, raw)
            phoff = struct.unpack_from("<I", raw, 28)[0]
            phentsize, phnum = struct.unpack_from("<HH", raw, 42)
            if (
                phentsize != _ELF32_PROGRAM_HEADER_SIZE_BYTES
                or not phnum
                or phnum > _ELF32_MAX_TABLE_ENTRIES
                or phoff + phentsize * phnum > len(raw)
            ):
                return False
            loads = []
            for index in range(phnum):
                kind, offset, virtual_address, _, file_size, memory_size, flags, _ = struct.unpack_from(
                    "<IIIIIIII", raw, phoff + index * phentsize
                )
                if kind != _ELF32_PT_LOAD:
                    continue
                if (
                    offset > image_size
                    or file_size > image_size - offset
                    or file_size > memory_size
                    or virtual_address + file_size > _U32_ADDRESS_LIMIT
                ):
                    return False
                if virtual_address <= runtime_address and runtime_address + size <= virtual_address + file_size:
                    loads.append((offset + runtime_address - virtual_address, flags))
            if (
                len(loads) != 1
                or loads[0][1] & (_ELF32_PF_R | _ELF32_PF_X) != (_ELF32_PF_R | _ELF32_PF_X)
                or loads[0][1] & _ELF32_PF_W
            ):
                return False
            for section in binary.get_sections():
                start, virtual_size = section.get("vaddr"), section.get("vsize")
                file_size, file_offset = section.get("size"), section.get("paddr")
                if (
                    str(section.get("name", "")) in {".text", ".text.cave", ".text.target"}
                    and isinstance(start, int)
                    and isinstance(virtual_size, int)
                    and isinstance(file_size, int)
                    and isinstance(file_offset, int)
                    and "x" in str(section.get("perm", "")).lower()
                    and 0 <= file_offset <= image_size
                    and 0 <= file_size <= image_size - file_offset
                    and start <= address
                    and address + size <= start + min(virtual_size, file_size)
                    and file_offset + address - start == loads[0][0]
                ):
                    return True
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return False

    @staticmethod
    def _elf_arm32_page_layout_supported(binary: Any, address: int, size: int) -> bool:  # noqa: PLR0911
        if size <= 0 or address < 0 or address + size > _U32_ADDRESS_LIMIT:
            return False
        try:
            raw = binary.path.read_bytes()
            runtime_address = address + SelfModifyingCodePass._elf_arm32_runtime_bias(binary, raw)
            if runtime_address % _ELF32_ARM_PAGE_SIZE:
                return False
            phoff = struct.unpack_from("<I", raw, 28)[0]
            phentsize, phnum = struct.unpack_from("<HH", raw, 42)
            if (
                phentsize != _ELF32_PROGRAM_HEADER_SIZE_BYTES
                or not phnum
                or phnum > _ELF32_MAX_TABLE_ENTRIES
                or phoff + phentsize * phnum > len(raw)
            ):
                return False
            page_start = runtime_address & ~(_ELF32_ARM_PAGE_SIZE - 1)
            page_end = (runtime_address + size + _ELF32_ARM_PAGE_SIZE - 1) & ~(_ELF32_ARM_PAGE_SIZE - 1)
            loads = []
            for index in range(phnum):
                kind, offset, virtual_address, _, file_size, memory_size, flags, alignment = struct.unpack_from(
                    "<IIIIIIII", raw, phoff + index * phentsize
                )
                if kind != _ELF32_PT_LOAD:
                    continue
                if (
                    offset > len(raw)
                    or file_size > len(raw) - offset
                    or file_size > memory_size
                    or virtual_address + memory_size > _U32_ADDRESS_LIMIT
                    or (virtual_address - offset) % _ELF32_ARM_PAGE_SIZE
                    or (
                        alignment > 1
                        and (alignment & (alignment - 1) or virtual_address % alignment != offset % alignment)
                    )
                ):
                    return False
                mapped_start = virtual_address & ~(_ELF32_ARM_PAGE_SIZE - 1)
                mapped_end = (virtual_address + memory_size + _ELF32_ARM_PAGE_SIZE - 1) & ~(_ELF32_ARM_PAGE_SIZE - 1)
                file_page_start = offset & ~(_ELF32_ARM_PAGE_SIZE - 1)
                file_page_end = (offset + file_size + _ELF32_ARM_PAGE_SIZE - 1) & ~(_ELF32_ARM_PAGE_SIZE - 1)
                loads.append(
                    (virtual_address, file_size, mapped_start, mapped_end, file_page_start, file_page_end, flags)
                )
            owners = [load for load in loads if load[2] < page_end and page_start < load[3]]
            if len(owners) != 1:
                return False
            owner = owners[0]
            file_page_start = owner[4] + (page_start - owner[2])
            file_page_end = file_page_start + page_end - page_start
            if any(load is not owner and load[4] < file_page_end and file_page_start < load[5] for load in loads):
                return False
            return (
                owner[6] & (_ELF32_PF_R | _ELF32_PF_X) == (_ELF32_PF_R | _ELF32_PF_X)
                and not owner[6] & _ELF32_PF_W
                and owner[0] <= runtime_address
                and runtime_address + size <= owner[0] + owner[1]
                and owner[2] <= page_start
                and page_end <= owner[3]
            )
        except (AttributeError, OSError, RuntimeError, struct.error, TypeError, ValueError):
            return False

    @classmethod
    def _can_encrypt_elf_arm32_function(cls, binary: Any, function_address: int, function_size: int) -> bool:
        try:
            raw = binary.path.read_bytes()
            entry_address = struct.unpack_from("<I", raw, 24)[0] - cls._elf_arm32_runtime_bias(binary, raw)
        except (AttributeError, OSError, RuntimeError, struct.error, TypeError, ValueError):
            return False
        return (
            cls._elf_arm32_runtime_supported(binary)
            and not function_address <= entry_address < function_address + function_size
            and function_address % _ARM32_INSTRUCTION_SIZE_BYTES == 0
            and _MIN_ENCRYPTABLE_FUNCTION_SIZE_BYTES <= function_size <= _ELF32_ARM_PAGE_SIZE
            and function_size % _ARM32_INSTRUCTION_SIZE_BYTES == 0
            and (function_address + cls._elf_arm32_runtime_bias(binary, raw)) // _ELF32_ARM_PAGE_SIZE
            == (function_address + cls._elf_arm32_runtime_bias(binary, raw) + function_size - 1) // _ELF32_ARM_PAGE_SIZE
            and cls._elf_arm32_text_range_is_file_backed(binary, function_address, function_size)
            and cls._elf_arm32_page_layout_supported(binary, function_address, function_size)
            and cls._has_straight_line_macho_arm32_body(binary, function_address, function_size)
        )

    @classmethod
    def _build_xor_decrypt_stub_elf_arm32(  # noqa: PLR0913
        cls,
        cave_addr: int,
        func_addr: int,
        func_size: int,
        key_byte: int,
        saved_prologue: bytes,
        *,
        runtime_bias: int,
    ) -> bytes | None:
        runtime_function = func_addr + runtime_bias
        if not (
            0 <= runtime_function <= _MAX_U32
            and len(saved_prologue) == _ARM32_INSTRUCTION_SIZE_BYTES
            and _MIN_ENCRYPTABLE_FUNCTION_SIZE_BYTES <= func_size <= _ELF32_ARM_PAGE_SIZE
            and 0 <= key_byte <= _MAX_U8
        ):
            return None
        values = (
            (bytes.fromhex("11" * 4), struct.pack("<I", runtime_function & ~(_ELF32_ARM_PAGE_SIZE - 1))),
            (bytes.fromhex("22" * 4), struct.pack("<I", _ELF32_ARM_PAGE_SIZE)),
            (bytes.fromhex("33" * 4), struct.pack("<I", runtime_function)),
            (bytes.fromhex("44" * 4), struct.pack("<I", func_size)),
            (bytes.fromhex("55" * 4), struct.pack("<I", key_byte)),
            (bytes.fromhex("66" * 4), saved_prologue),
        )
        stub = bytearray(_ELF32_ARM_DECRYPT_STUB)
        for marker, value in values:
            offset = stub.find(marker)
            if offset < 0 or stub.find(marker, offset + 1) >= 0:
                return None
            stub[offset : offset + len(marker)] = value
        back_to_function = cls._encode_arm32_branch(cave_addr + 0xAC, func_addr)
        if back_to_function is None:
            return None
        stub[0xAC:0xB0] = back_to_function
        return bytes(stub)

    @classmethod
    def _elf_arm32_unowned_zero_function(
        cls,
        binary: Any,
        function: dict[str, Any],
        strong_ranges: list[tuple[int, int]],
    ) -> bool:
        name, address, size = function.get("name"), function.get("addr"), function.get("size")
        if (
            not isinstance(name, str)
            or not name.startswith("fcn.")
            or not isinstance(address, int)
            or not isinstance(size, int)
            or size <= 0
            or size > 1 << 20
            or size % _ARM32_INSTRUCTION_SIZE_BYTES
            or any(address < end and start < address + size for start, end in strong_ranges)
        ):
            return False
        try:
            data = binary.read_bytes(address, size)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return len(data) == size and data == bytes(size)

    @classmethod
    def _find_elf_arm32_cave(  # noqa: PLR0911, PLR0912
        cls, injector: CodeCaveInjector, binary: Any, function_address: int, size: int
    ) -> Any:
        try:
            caves = injector.find_executable_caves(min_size=size)
            xrefs, symbols, functions = binary.r2.cmdj("axlj"), binary.r2.cmdj("isj"), binary.get_functions()
            raw = binary.path.read_bytes()
            bias = cls._elf_arm32_runtime_bias(binary, raw)
            entry_address = struct.unpack_from("<I", raw, 24)[0] - bias
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if not all(isinstance(items, list) for items in (xrefs, symbols, functions)) or not symbols:
            return None
        xref_targets: list[int] = []
        for reference in xrefs:
            if not isinstance(reference, dict):
                return None
            target = reference.get("to", reference.get("addr"))
            if not isinstance(target, int):
                return None
            xref_targets.append(target)
        strong_ranges = [(entry_address, entry_address + 1)]
        for symbol in symbols:
            if not isinstance(symbol, dict):
                return None
            address, symbol_size = symbol.get("vaddr"), symbol.get("size", 0)
            if not isinstance(address, int) or not isinstance(symbol_size, int) or address < 0 or symbol_size < 0:
                return None
            if symbol.get("name") not in {"$a", "$d"}:
                strong_ranges.append((address, address + max(symbol_size, 1)))
        for function in functions:
            if not isinstance(function, dict):
                return None
            address, function_size = function.get("addr"), function.get("size")
            if not isinstance(address, int) or not isinstance(function_size, int) or address < 0 or function_size < 0:
                return None
            if not cls._elf_arm32_unowned_zero_function(binary, function, strong_ranges):
                strong_ranges.append((address, address + max(function_size, 1)))
            else:
                # Preserve actual referenced instructions in a broadly
                # auto-created zero function (radare2 can label fallthrough
                # from a preceding function as an xref to this block).
                strong_ranges.extend(
                    (target, target + _ARM32_INSTRUCTION_SIZE_BYTES)
                    for target in xref_targets
                    if address <= target < address + function_size
                )

        # radare2 may classify a zero-filled executable section as one giant
        # anonymous function. CaveFinder correctly refuses to overlap that
        # claimed instruction range, so recover candidates only from file-backed
        # executable section bytes which are entirely zero and unowned by any
        # symbol, real function, or incoming reference.
        for section in binary.get_sections():
            section_name = section.get("name")
            section_address = section.get("vaddr")
            file_size, virtual_size = section.get("size", 0), section.get("vsize", 0)
            section_offset = section.get("paddr")
            permissions = str(section.get("perm", "")).lower()
            if (
                not isinstance(section_name, str)
                or not isinstance(section_address, int)
                or not isinstance(file_size, int)
                or not isinstance(virtual_size, int)
                or not isinstance(section_offset, int)
                or section_address < 0
                or section_offset < 0
                or file_size < size
                or virtual_size < size
                or section_offset > len(raw)
                or file_size > len(raw) - section_offset
                or "x" not in permissions
            ):
                continue
            section_size = min(file_size, virtual_size)
            data = raw[section_offset : section_offset + section_size]
            if len(data) != section_size or not data or any(data):
                continue
            caves.append(CodeCave(section_address, section_size, section_name, True))
        for cave in sorted(caves, key=lambda item: (abs(item.address - function_address), -item.size)):
            if (
                cave.size >= size
                and not cave.address <= entry_address < cave.address + size
                and not any(cave.address < end and start < cave.address + size for start, end in strong_ranges)
                and cave.address // _ELF32_ARM_PAGE_SIZE != function_address // _ELF32_ARM_PAGE_SIZE
                and cls._encode_arm32_branch(function_address, cave.address) is not None
                and cls._elf_arm32_text_range_is_file_backed(binary, cave.address, size)
                and cls._elf_arm32_page_layout_supported(binary, cave.address, size)
                and not any(cave.address <= target < cave.address + size for target in xref_targets)
            ):
                return injector.allocate_from_cave(cave, size, alignment=_ARM32_INSTRUCTION_SIZE_BYTES)
        return None

    @classmethod
    def _write_transformation_elf_arm32(  # noqa: PLR0913, PLR0917
        cls,
        binary: Any,
        func_addr: int,
        cave_addr: int,
        stub_bytes: bytes,
        encrypted_body: bytes,
        original_function: bytes,
    ) -> bytes | None:
        branch = cls._encode_arm32_branch(func_addr, cave_addr)
        if branch is None:
            return None
        original_cave = binary.read_bytes(cave_addr, len(stub_bytes))
        if len(original_cave) != len(stub_bytes):
            return None

        if len(original_function) != _ARM32_INSTRUCTION_SIZE_BYTES + len(encrypted_body):
            return None
        writes = (
            (cave_addr, stub_bytes, original_cave, "decryptor cave"),
            (
                func_addr + _ARM32_INSTRUCTION_SIZE_BYTES,
                encrypted_body,
                original_function[_ARM32_INSTRUCTION_SIZE_BYTES:],
                "encrypted body",
            ),
            (func_addr, branch, original_function[:_ARM32_INSTRUCTION_SIZE_BYTES], "entry branch"),
        )
        return branch if cls._install_transactional_writes(binary, writes) else None

    @staticmethod
    def _elf_arm64_runtime_supported(binary: Any) -> bool:  # noqa: PLR0911
        """Accept static, little-endian ELF64 AArch64 ET_EXEC files only."""
        try:
            raw = binary.path.read_bytes()
            arch = binary.get_arch_info()
            if (
                arch.get("format") not in {"ELF", "ELF64"}
                or arch.get("bits") != _ARM64_BITS
                or arch.get("endian") != "little"
                or len(raw) < _ELF64_HEADER_SIZE_BYTES
                or raw[:7] != b"\x7fELF\x02\x01\x01"
                or struct.unpack_from("<H", raw, 52)[0] != _ELF64_HEADER_SIZE_BYTES
                or struct.unpack_from("<HHI", raw, 16) != (_ELF64_ET_EXEC, _ELF64_EM_AARCH64, 1)
            ):
                return False
            phoff, shoff = struct.unpack_from("<QQ", raw, 32)
            phentsize, phnum = struct.unpack_from("<HH", raw, 54)
            shentsize, shnum = struct.unpack_from("<HH", raw, 58)
            if (
                phentsize != _ELF64_PROGRAM_HEADER_SIZE_BYTES
                or not phnum
                or phnum > _ELF64_MAX_TABLE_ENTRIES
                or phoff + phentsize * phnum > len(raw)
                or shnum > _ELF64_MAX_TABLE_ENTRIES
                or (shnum and (shentsize != _ELF64_SECTION_HEADER_SIZE_BYTES or shoff + shentsize * shnum > len(raw)))
            ):
                return False
            executable = False
            entry_address = struct.unpack_from("<Q", raw, 24)[0]
            entry_owners = 0
            for index in range(phnum):
                kind, flags, offset, virtual_address, _physical, file_size, memory_size, alignment = struct.unpack_from(
                    "<IIQQQQQQ", raw, phoff + index * phentsize
                )
                if kind in {_ELF64_PT_DYNAMIC, _ELF64_PT_INTERP}:
                    return False
                if kind == _ELF64_PT_LOAD and (
                    offset > len(raw)
                    or file_size > len(raw) - offset
                    or file_size > memory_size
                    or (virtual_address - offset) % _ELF64_ARM64_PAGE_SIZE
                    or (
                        alignment > 1
                        and (alignment & (alignment - 1) or virtual_address % alignment != offset % alignment)
                    )
                ):
                    return False
                if (
                    kind == _ELF64_PT_LOAD
                    and flags & _ELF64_PF_X
                    and virtual_address <= entry_address < virtual_address + file_size
                ):
                    entry_owners += 1
                executable |= (
                    kind == _ELF64_PT_LOAD
                    and flags & (_ELF64_PF_R | _ELF64_PF_X) == (_ELF64_PF_R | _ELF64_PF_X)
                    and not bool(flags & _ELF64_PF_W)
                )
            if not executable or entry_owners != 1:
                return False
            for index in range(shnum):
                section_type = struct.unpack_from("<I", raw, shoff + index * shentsize + 4)[0]
                if section_type in {_ELF64_SHT_REL, _ELF64_SHT_RELA}:
                    return False
            return True
        except (AttributeError, OSError, RuntimeError, struct.error, TypeError, ValueError):
            return False

    @staticmethod
    def _elf_arm64_text_range_is_file_backed(binary: Any, address: int, size: int) -> bool:  # noqa: PLR0911
        if size <= 0:
            return False
        try:
            image_size = binary.path.stat().st_size
            raw = binary.path.read_bytes()
            bias = SelfModifyingCodePass._elf_arm64_runtime_bias(binary, raw)
            runtime_address = address + bias
            phoff = struct.unpack_from("<Q", raw, 32)[0]
            phentsize, phnum = struct.unpack_from("<HH", raw, 54)
            if (
                phentsize != _ELF64_PROGRAM_HEADER_SIZE_BYTES
                or not phnum
                or phnum > _ELF64_MAX_TABLE_ENTRIES
                or phoff + phentsize * phnum > len(raw)
            ):
                return False
            loads = []
            for index in range(phnum):
                kind, flags, offset, virtual_address, _, file_size, memory_size, _ = struct.unpack_from(
                    "<IIQQQQQQ", raw, phoff + index * phentsize
                )
                if kind != _ELF64_PT_LOAD:
                    continue
                if (
                    offset > image_size
                    or file_size > image_size - offset
                    or file_size > memory_size
                    or virtual_address + file_size > _U64_ADDRESS_LIMIT
                ):
                    return False
                if virtual_address <= runtime_address and runtime_address + size <= virtual_address + file_size:
                    loads.append((offset + runtime_address - virtual_address, flags))
            if (
                len(loads) != 1
                or loads[0][1] & (_ELF64_PF_R | _ELF64_PF_X) != (_ELF64_PF_R | _ELF64_PF_X)
                or loads[0][1] & _ELF64_PF_W
            ):
                return False
            for section in binary.get_sections():
                start, virtual_size = section.get("vaddr"), section.get("vsize")
                file_size, file_offset = section.get("size"), section.get("paddr")
                if (
                    str(section.get("name", "")) in {".text", ".text.cave", ".text.target"}
                    and isinstance(start, int)
                    and isinstance(virtual_size, int)
                    and isinstance(file_size, int)
                    and isinstance(file_offset, int)
                    and "x" in str(section.get("perm", "")).lower()
                    and 0 <= file_offset <= image_size
                    and 0 <= file_size <= image_size - file_offset
                    and start <= address
                    and address + size <= start + min(virtual_size, file_size)
                    and file_offset + address - start == loads[0][0]
                ):
                    return True
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return False

    @staticmethod
    def _elf_arm64_page_layout_supported(binary: Any, address: int, size: int) -> bool:  # noqa: PLR0911
        """Require every changed page to map through one RX, non-aliased PT_LOAD."""
        if size <= 0 or address < 0 or address + size > _U64_ADDRESS_LIMIT:
            return False
        try:
            raw = binary.path.read_bytes()
            runtime_address = address + SelfModifyingCodePass._elf_arm64_runtime_bias(binary, raw)
            if runtime_address % _ELF64_ARM64_PAGE_SIZE:
                return False
            phoff = struct.unpack_from("<Q", raw, 32)[0]
            phentsize, phnum = struct.unpack_from("<HH", raw, 54)
            if (
                phentsize != _ELF64_PROGRAM_HEADER_SIZE_BYTES
                or not phnum
                or phnum > _ELF64_MAX_TABLE_ENTRIES
                or phoff + phentsize * phnum > len(raw)
            ):
                return False
            page_start = runtime_address & ~(_ELF64_ARM64_PAGE_SIZE - 1)
            page_end = (runtime_address + size + _ELF64_ARM64_PAGE_SIZE - 1) & ~(_ELF64_ARM64_PAGE_SIZE - 1)
            loads = []
            for index in range(phnum):
                kind, flags, offset, virtual_address, _, file_size, memory_size, alignment = struct.unpack_from(
                    "<IIQQQQQQ", raw, phoff + index * phentsize
                )
                if kind != _ELF64_PT_LOAD:
                    continue
                if (
                    offset > len(raw)
                    or file_size > len(raw) - offset
                    or file_size > memory_size
                    or virtual_address + memory_size > _U64_ADDRESS_LIMIT
                    or (virtual_address - offset) % _ELF64_ARM64_PAGE_SIZE
                    or (
                        alignment > 1
                        and (alignment & (alignment - 1) or virtual_address % alignment != offset % alignment)
                    )
                ):
                    return False
                mapped_start = virtual_address & ~(_ELF64_ARM64_PAGE_SIZE - 1)
                mapped_end = (virtual_address + memory_size + _ELF64_ARM64_PAGE_SIZE - 1) & ~(
                    _ELF64_ARM64_PAGE_SIZE - 1
                )
                file_page_start = offset & ~(_ELF64_ARM64_PAGE_SIZE - 1)
                file_page_end = (offset + file_size + _ELF64_ARM64_PAGE_SIZE - 1) & ~(_ELF64_ARM64_PAGE_SIZE - 1)
                loads.append(
                    (
                        virtual_address,
                        file_size,
                        mapped_start,
                        mapped_end,
                        file_page_start,
                        file_page_end,
                        flags,
                    )
                )
            owners = [load for load in loads if load[2] < page_end and page_start < load[3]]
            if len(owners) != 1:
                return False
            owner = owners[0]
            file_page_start = owner[4] + (page_start - owner[2])
            file_page_end = file_page_start + page_end - page_start
            if any(load is not owner and load[4] < file_page_end and file_page_start < load[5] for load in loads):
                return False
            return (
                owner[6] & (_ELF64_PF_R | _ELF64_PF_X) == (_ELF64_PF_R | _ELF64_PF_X)
                and not owner[6] & _ELF64_PF_W
                and owner[0] <= runtime_address
                and runtime_address + size <= owner[0] + owner[1]
                and owner[2] <= page_start
                and page_end <= owner[3]
            )
        except (AttributeError, OSError, RuntimeError, struct.error, TypeError, ValueError):
            return False

    @staticmethod
    def _elf_arm64_runtime_bias(binary: Any, raw: bytes) -> int:
        entry_address: int = struct.unpack_from("<Q", raw, 24)[0]
        entries = binary.r2.cmdj("iej")
        if (
            not isinstance(entries, list)
            or len(entries) != 1
            or not isinstance(entries[0], dict)
            or not isinstance(entries[0].get("vaddr"), int)
        ):
            raise ValueError("radare2 did not provide one validated ELF entrypoint")
        radare_entry_address: int = entries[0]["vaddr"]
        return entry_address - radare_entry_address

    @classmethod
    def _can_encrypt_elf_arm64_function(cls, binary: Any, function_address: int, function_size: int) -> bool:
        try:
            raw = binary.path.read_bytes()
            entry_address = struct.unpack_from("<Q", raw, 24)[0] - cls._elf_arm64_runtime_bias(binary, raw)
        except (AttributeError, OSError, RuntimeError, struct.error, TypeError, ValueError):
            return False
        return (
            cls._elf_arm64_runtime_supported(binary)
            and not function_address <= entry_address < function_address + function_size
            and function_address % _ELF64_ARM64_PAGE_SIZE == 0
            and _MIN_ENCRYPTABLE_FUNCTION_SIZE_BYTES <= function_size <= _ELF64_ARM64_PAGE_SIZE
            and function_size % _ARM64_INSTRUCTION_SIZE_BYTES == 0
            and cls._elf_arm64_text_range_is_file_backed(binary, function_address, function_size)
            and cls._elf_arm64_page_layout_supported(binary, function_address, function_size)
            and cls._has_straight_line_arm64_body(binary, function_address, function_size)
        )

    @classmethod
    def _build_xor_decrypt_stub_elf_arm64(
        cls, cave_addr: int, func_addr: int, func_size: int, key_byte: int, saved_prologue: bytes
    ) -> bytes | None:
        if not (
            func_addr % _ELF64_ARM64_PAGE_SIZE == 0
            and len(saved_prologue) == _ARM64_ENTRY_PATCH_SIZE_BYTES
            and _MIN_ENCRYPTABLE_FUNCTION_SIZE_BYTES <= func_size <= _ELF64_ARM64_PAGE_SIZE
            and func_size % _ARM64_INSTRUCTION_SIZE_BYTES == 0
            and 0 <= key_byte <= _MAX_U8
        ):
            return None
        stub = bytearray(_ARM64_PE_DECRYPT_STUB)
        for marker, value in (
            (bytes.fromhex("11" * 8), struct.pack("<q", func_addr - cave_addr)),
            (bytes.fromhex("44" * 8), struct.pack("<Q", func_size)),
            (bytes.fromhex("55" * 4), struct.pack("<I", key_byte)),
            (bytes.fromhex("66" * 4), saved_prologue),
        ):
            offset = stub.find(marker)
            if offset < 0 or stub.find(marker, offset + 1) >= 0:
                return None
            stub[offset : offset + len(marker)] = value
        struct.pack_into("<I", stub, 0xB8, 0xD2800062)  # mprotect protection: PROT_READ|WRITE
        struct.pack_into("<I", stub, 0x118, 0xD28000A2)  # restore PROT_READ|EXEC
        for offset in (0xC4, 0x128):
            struct.pack_into("<I", stub, offset, 0xD2801C48)  # mov x8, __NR_mprotect
            struct.pack_into("<I", stub, offset + 4, 0xD4000001)  # svc #0
        for offset in (0xCC, 0x130, 0x150):
            instruction = struct.unpack_from("<I", stub, offset)[0]
            if instruction & _ARM64_CBZ_W0_MASK != _ARM64_CBZ_W0:
                return None
            struct.pack_into("<I", stub, offset, instruction | 0x01000000)  # Linux returns zero on success
        for offset in range(0xD0, 0xE4, 4):
            struct.pack_into("<I", stub, offset, 0xD503201F)
        cache_offset = len(stub)
        branch_to_cache = cls._encode_arm64_branch(cave_addr + 0x138, cave_addr + cache_offset)
        cache_return = cls._encode_arm64_branch(
            cave_addr + cache_offset + len(_ELF_ARM64_CACHE_SYNC), cave_addr + 0x154
        )
        back_to_function = cls._encode_arm64_branch(cave_addr + 0x1EC, func_addr)
        if branch_to_cache is None or cache_return is None or back_to_function is None:
            return None
        struct.pack_into("<I", stub, 0x134, 0xAA0103F6)  # mov x22, x1; retain function size for cache sync
        stub[0x138:0x13C] = branch_to_cache
        stub[0x1EC:0x1F0] = back_to_function
        return bytes(stub) + _ELF_ARM64_CACHE_SYNC + cache_return

    @classmethod
    def _find_elf_arm64_cave(  # noqa: PLR0911
        cls, injector: CodeCaveInjector, binary: Any, function_address: int, size: int
    ) -> Any:
        try:
            caves = injector.find_executable_caves(min_size=size)
            xrefs = binary.r2.cmdj("axlj")
            symbols = binary.r2.cmdj("isj")
            functions = binary.get_functions()
            raw = binary.path.read_bytes()
            entry_address = struct.unpack_from("<Q", raw, 24)[0] - cls._elf_arm64_runtime_bias(binary, raw)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if not all(isinstance(items, list) for items in (xrefs, symbols, functions)) or not symbols:
            return None
        targets: list[int] = []
        for ref in xrefs:
            if not isinstance(ref, dict):
                return None
            target = ref.get("to", ref.get("addr"))
            if not isinstance(target, int):
                return None
            targets.append(target)
        owned_ranges: list[tuple[int, int]] = []
        for item in (*symbols, *functions):
            if not isinstance(item, dict):
                return None
            address = item.get("vaddr", item.get("addr"))
            function_size = item.get("size", 0)
            if not isinstance(address, int) or not isinstance(function_size, int) or address < 0 or function_size < 0:
                return None
            name = str(item.get("name", ""))
            if function_size == 0:
                symbol_type = str(item.get("type", "")).upper()
                is_mapping_symbol = name in {"$x", "$d"} or name.startswith(("$x.", "$d."))
                if symbol_type == "SECT" or is_mapping_symbol:
                    continue
            owned_ranges.append((address, address + max(function_size, 1)))
        for cave in sorted(caves, key=lambda item: (abs(item.address - function_address), -item.size)):
            if (
                cave.size >= size
                and not cave.address <= entry_address < cave.address + size
                and not any(cave.address < end and start < cave.address + size for start, end in owned_ranges)
                and cave.address // _ELF64_ARM64_PAGE_SIZE != function_address // _ELF64_ARM64_PAGE_SIZE
                and cls._encode_arm64_branch(function_address, cave.address) is not None
                and cls._elf_arm64_text_range_is_file_backed(binary, cave.address, size)
                and cls._elf_arm64_page_layout_supported(binary, cave.address, size)
                and not any(cave.address <= target < cave.address + size for target in targets)
            ):
                return injector.allocate_from_cave(cave, size, alignment=_ARM64_INSTRUCTION_SIZE_BYTES)
        return None

    @classmethod
    def _write_transformation_elf_arm64(  # noqa: PLR0913, PLR0917
        cls,
        binary: Any,
        func_addr: int,
        cave_addr: int,
        stub_bytes: bytes,
        encrypted_body: bytes,
        original_function: bytes,
    ) -> bytes | None:
        branch = cls._encode_arm64_branch(func_addr, cave_addr)
        if branch is None:
            return None
        original_cave = binary.read_bytes(cave_addr, len(stub_bytes))
        if len(original_cave) != len(stub_bytes):
            return None
        if len(original_function) != _ARM64_ENTRY_PATCH_SIZE_BYTES + len(encrypted_body):
            return None
        writes = (
            (cave_addr, stub_bytes, original_cave, "decryptor cave"),
            (
                func_addr + _ARM64_ENTRY_PATCH_SIZE_BYTES,
                encrypted_body,
                original_function[_ARM64_ENTRY_PATCH_SIZE_BYTES:],
                "encrypted body",
            ),
            (func_addr, branch, original_function[:_ARM64_ENTRY_PATCH_SIZE_BYTES], "entry branch"),
        )
        return branch if cls._install_transactional_writes(binary, writes) else None

    @staticmethod
    def _restore_elf_arm64_transformation(
        binary: Any, func_addr: int, cave_addr: int, original_function: bytes, original_cave: bytes
    ) -> None:
        if not (
            binary.write_bytes(func_addr, original_function)
            and binary.read_bytes(func_addr, len(original_function)) == original_function
            and binary.write_bytes(cave_addr, original_cave)
            and binary.read_bytes(cave_addr, len(original_cave)) == original_cave
        ):
            raise RuntimeError("ELF AArch64 self-modifying-code rollback verification failed")

    @classmethod
    def _can_encrypt_macho_arm64_function(cls, binary: Any, function_address: int, function_size: int) -> bool:
        return (
            function_address % _ARM64_INSTRUCTION_SIZE_BYTES == 0
            and _MIN_ENCRYPTABLE_FUNCTION_SIZE_BYTES <= function_size <= _WINDOWS_PAGE_SIZE
            and function_size % _ARM64_INSTRUCTION_SIZE_BYTES == 0
            and (function_address & (_MACHO_ARM64_PAGE_SIZE - 1)) + function_size <= _MACHO_ARM64_PAGE_SIZE
            and cls._macho_arm64_text_range_is_file_backed(binary, function_address, function_size)
            and cls._has_straight_line_arm64_body(binary, function_address, function_size)
        )

    @staticmethod
    def _macho_arm64_text_range_is_file_backed(binary: Any, address: int, size: int) -> bool:
        if size <= 0:
            return False
        try:
            sections = binary.get_sections()
            image_size = binary.path.stat().st_size
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        for section in sections:
            name = str(section.get("name", ""))
            start = section.get("vaddr")
            virtual_size = section.get("vsize")
            file_size = section.get("size")
            file_offset = section.get("paddr")
            permissions = str(section.get("perm", "")).lower()
            if (
                name.endswith(".__TEXT.__text")
                and isinstance(start, int)
                and isinstance(virtual_size, int)
                and isinstance(file_size, int)
                and isinstance(file_offset, int)
                and "x" in permissions
                and 0 <= file_offset <= image_size
                and 0 <= file_size <= image_size - file_offset
                and start <= address
                and address + size <= start + min(virtual_size, file_size)
            ):
                return True
        return False

    @classmethod
    def _find_macho_arm64_cave(cls, injector: CodeCaveInjector, binary: Any, function_address: int, size: int) -> Any:
        try:
            caves = injector.find_executable_caves(min_size=size)
            xrefs = binary.r2.cmdj("axlj")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if not isinstance(xrefs, list):
            return None
        for cave in sorted(caves, key=lambda item: (abs(item.address - function_address), -item.size)):
            if (
                not str(cave.section).endswith(".__TEXT.__text")
                or cave.size < size
                or cls._encode_arm64_branch(function_address, cave.address) is None
                or not cls._macho_arm64_text_range_is_file_backed(binary, cave.address, size)
            ):
                continue
            safe = True
            for ref in xrefs:
                if not isinstance(ref, dict):
                    return None
                target = ref.get("to", ref.get("addr"))
                if not isinstance(target, int):
                    return None
                if cave.address <= target < cave.address + size:
                    safe = False
                    break
            if safe:
                return injector.allocate_from_cave(cave, size, alignment=_ARM64_INSTRUCTION_SIZE_BYTES)
        return None

    @staticmethod
    def _pe_arm64_range_has_relocations(binary: Any, address: int, size: int) -> bool:
        runtime = SelfModifyingCodePass._pe_arm64_runtime_info(binary)
        if runtime is None:
            return True
        _image_base, _image_size, _vp_iat, _flush_iat, address_base = runtime
        start_rva = address - address_base if address_base else address
        try:
            return any(
                start_rva <= int(item["address"]) < start_rva + size
                for item in PEHandler(binary.path).get_relocations()
            )
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return True

    @staticmethod
    def _encode_arm64_branch(address: int, target: int) -> bytes | None:
        displacement = target - address
        if (
            displacement % _ARM64_INSTRUCTION_SIZE_BYTES
            or not _ARM64_BRANCH_MIN_BYTES <= displacement <= _ARM64_BRANCH_MAX_BYTES
        ):
            return None
        return struct.pack("<I", 0x14000000 | ((displacement >> 2) & 0x03FFFFFF))

    @classmethod
    def _build_xor_decrypt_stub_pe_arm64(  # noqa: PLR0913
        cls,
        cave_addr: int,
        func_addr: int,
        func_size: int,
        key_byte: int,
        saved_prologue: bytes,
        *,
        image_base: int,
        image_size: int,
        virtual_protect_iat: int,
        flush_instruction_cache_iat: int,
        address_base: int,
    ) -> bytes | None:
        """Build a position-independent ARM64 decryptor with protection/cache calls."""
        if not (
            image_base > 0
            and image_size > 0
            and image_base + image_size <= _U64_ADDRESS_LIMIT
            and 0 <= address_base <= _U64_ADDRESS_LIMIT - image_size
            and len(saved_prologue) == _ARM64_ENTRY_PATCH_SIZE_BYTES
            and 0 <= key_byte <= _MAX_U8
            and _MIN_ENCRYPTABLE_FUNCTION_SIZE_BYTES <= func_size <= _WINDOWS_PAGE_SIZE
        ):
            return None
        function_rva = func_addr - address_base
        cave_rva = cave_addr - address_base
        if not (
            0 <= function_rva < image_size
            and function_rva + func_size <= image_size
            and 0 <= cave_rva <= image_size - len(_ARM64_PE_DECRYPT_STUB)
            and image_base < virtual_protect_iat < image_base + image_size - 8
            and image_base < flush_instruction_cache_iat < image_base + image_size - 8
        ):
            return None

        stub = bytearray(_ARM64_PE_DECRYPT_STUB)
        branch_marker = struct.pack("<I", 0x14000000)
        branch_offset = stub.find(branch_marker)
        if branch_offset < 0 or stub.find(branch_marker, branch_offset + 1) >= 0:
            return None
        replacements = (
            (bytes.fromhex("11" * 8), struct.pack("<q", function_rva - cave_rva)),
            (bytes.fromhex("22" * 8), struct.pack("<q", virtual_protect_iat - image_base - cave_rva)),
            (bytes.fromhex("33" * 8), struct.pack("<q", flush_instruction_cache_iat - image_base - cave_rva)),
            (bytes.fromhex("44" * 8), struct.pack("<Q", func_size)),
            (bytes.fromhex("55" * 4), struct.pack("<I", key_byte)),
            (bytes.fromhex("66" * 4), saved_prologue),
        )
        for marker, value in replacements:
            offset = stub.find(marker)
            if offset < 0 or stub.find(marker, offset + 1) >= 0:
                return None
            stub[offset : offset + len(marker)] = value

        branch = cls._encode_arm64_branch(cave_addr + branch_offset, func_addr)
        if branch is None:
            return None
        stub[branch_offset : branch_offset + 4] = branch
        return bytes(stub)

    @classmethod
    def _build_xor_decrypt_stub_macho_arm64(  # noqa: PLR0913
        cls,
        cave_addr: int,
        func_addr: int,
        func_size: int,
        key_byte: int,
        saved_prologue: bytes,
        *,
        runtime_base: int,
        mprotect_stub_addr: int,
        icache_stub_addr: int,
    ) -> bytes | None:
        """Adapt the state-preserving AArch64 decryptor to Darwin's mprotect ABI."""
        func_is_preferred_va = func_addr >= runtime_base
        cave_is_preferred_va = cave_addr >= runtime_base
        func_rva = func_addr - runtime_base if func_is_preferred_va else func_addr
        cave_rva = cave_addr - runtime_base if cave_addr >= runtime_base else cave_addr
        if not (
            runtime_base > 0
            and func_is_preferred_va == cave_is_preferred_va
            and 0 <= func_addr < _U64_ADDRESS_LIMIT
            and 0 <= cave_addr < _U64_ADDRESS_LIMIT
            and 0 <= func_rva < _U64_ADDRESS_LIMIT - runtime_base
            and 0 <= cave_rva < _U64_ADDRESS_LIMIT - runtime_base
            and runtime_base < mprotect_stub_addr < _U64_ADDRESS_LIMIT
            and runtime_base < icache_stub_addr < _U64_ADDRESS_LIMIT
            and len(saved_prologue) == _ARM64_ENTRY_PATCH_SIZE_BYTES
            and 0 <= key_byte <= _MAX_U8
            and _MIN_ENCRYPTABLE_FUNCTION_SIZE_BYTES <= func_size <= _WINDOWS_PAGE_SIZE
            and (func_rva & (_MACHO_ARM64_PAGE_SIZE - 1)) + func_size <= _MACHO_ARM64_PAGE_SIZE
        ):
            return None

        stub = bytearray(_ARM64_PE_DECRYPT_STUB)
        branch_marker = struct.pack("<I", 0x14000000)
        branch_offset = stub.find(branch_marker)
        if branch_offset < 0 or stub.find(branch_marker, branch_offset + 1) >= 0:
            return None
        replacements = (
            (bytes.fromhex("11" * 8), struct.pack("<q", func_rva - cave_rva)),
            (bytes.fromhex("22" * 8), struct.pack("<q", mprotect_stub_addr - runtime_base - cave_rva)),
            (bytes.fromhex("33" * 8), struct.pack("<q", icache_stub_addr - runtime_base - cave_rva)),
            (bytes.fromhex("44" * 8), struct.pack("<Q", func_size)),
            (bytes.fromhex("55" * 4), struct.pack("<I", key_byte)),
            (bytes.fromhex("66" * 4), saved_prologue),
        )
        for marker, value in replacements:
            offset = stub.find(marker)
            if offset < 0 or stub.find(marker, offset + 1) >= 0:
                return None
            stub[offset : offset + len(marker)] = value

        # Darwin arm64 uses 16 KiB pages; mprotect returns zero on success.
        struct.pack_into("<I", stub, 0xA4, 0x9272C695)  # and x21, x20, #0xffffffffffffc000
        struct.pack_into("<I", stub, 0xB4, 0xD28000E2)  # mov x2, #7
        for offset in range(0xD0, 0xE0, 4):
            struct.pack_into("<I", stub, offset, 0xD503201F)  # nop; no VirtualProtect old-protection check
        struct.pack_into("<I", stub, 0xE0, 0xD503201F)  # nop; no stale condition-flag check
        for offset in (0xCC, 0x130):
            branch = struct.unpack_from("<I", stub, offset)[0]
            if branch & _ARM64_CBZ_W0_MASK != _ARM64_CBZ_W0:  # cbz w0, failure
                return None
            struct.pack_into("<I", stub, offset, branch | 0x01000000)  # cbnz: mprotect failure is -1
        for offset in (0xC4, 0x128, 0x148):
            struct.pack_into("<I", stub, offset, 0xAA1103F0)  # mov x16, x17; call the PC-relative import stub
        struct.pack_into("<I", stub, 0x118, 0x528000A2)  # mov w2, #5; restore __TEXT RX
        struct.pack_into("<I", stub, 0x134, 0xAA1403E0)  # mov x0, x20; icache start
        struct.pack_into("<I", stub, 0x138, 0xD503201F)  # nop; discard VirtualProtect's failure value
        size_load = struct.unpack_from("<I", stub, 0x13C)[0] & ~0x1F | 1
        struct.pack_into("<I", stub, 0x13C, size_load)  # ldr x1, function size
        struct.pack_into("<I", stub, 0x150, 0xD503201F)  # nop; sys_icache_invalidate returns void
        branch = cls._encode_arm64_branch(runtime_base + cave_rva + branch_offset, runtime_base + func_rva)
        if branch is None:
            return None
        stub[branch_offset : branch_offset + 4] = branch
        return bytes(stub)

    @classmethod
    def _write_transformation_pe_arm64(  # noqa: PLR0913, PLR0917
        cls,
        binary: Any,
        func_addr: int,
        cave_addr: int,
        stub_bytes: bytes,
        encrypted_body: bytes,
        original_function: bytes,
    ) -> bytes | None:
        branch = cls._encode_arm64_branch(func_addr, cave_addr)
        if branch is None:
            return None
        try:
            original_cave = binary.read_bytes(cave_addr, len(stub_bytes))
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if len(original_cave) != len(stub_bytes):
            return None
        if len(original_function) != _ARM64_ENTRY_PATCH_SIZE_BYTES + len(encrypted_body):
            return None
        writes = (
            (cave_addr, stub_bytes, original_cave, "decryptor cave"),
            (
                func_addr + _ARM64_ENTRY_PATCH_SIZE_BYTES,
                encrypted_body,
                original_function[_ARM64_ENTRY_PATCH_SIZE_BYTES:],
                "encrypted body",
            ),
            (func_addr, branch, original_function[:_ARM64_ENTRY_PATCH_SIZE_BYTES], "entry branch"),
        )
        return branch if cls._install_transactional_writes(binary, writes) else None

    @classmethod
    def _write_transformation_macho_arm64(  # noqa: PLR0913, PLR0917
        cls,
        binary: Any,
        func_addr: int,
        cave_addr: int,
        stub_bytes: bytes,
        encrypted_body: bytes,
        original_function: bytes,
    ) -> bytes | None:
        branch = cls._encode_arm64_branch(func_addr, cave_addr)
        if branch is None:
            return None
        original_cave = binary.read_bytes(cave_addr, len(stub_bytes))
        if len(original_cave) != len(stub_bytes):
            return None

        if len(original_function) != _ARM64_ENTRY_PATCH_SIZE_BYTES + len(encrypted_body):
            return None
        writes = (
            (cave_addr, stub_bytes, original_cave, "decryptor cave"),
            (
                func_addr + _ARM64_ENTRY_PATCH_SIZE_BYTES,
                encrypted_body,
                original_function[_ARM64_ENTRY_PATCH_SIZE_BYTES:],
                "encrypted body",
            ),
            (func_addr, branch, original_function[:_ARM64_ENTRY_PATCH_SIZE_BYTES], "entry branch"),
        )
        return branch if cls._install_transactional_writes(binary, writes) else None

    @staticmethod
    def _position_fixed_image_bits(binary: Any) -> int | None:  # noqa: PLR0911, PLR0912
        """Return the supported execution mode when embedded addresses remain fixed."""
        try:
            image_info = binary.r2.cmdj("ij") or {}
        except (AttributeError, OSError, RuntimeError, ValueError):
            return None
        core_info = image_info.get("core") or {}
        binary_info = image_info.get("bin") or {}
        binary_format = str(core_info.get("format", "")).lower()
        arch = str(binary_info.get("arch", "")).lower()
        bits = binary_info.get("bits")
        if binary_format.startswith("pe"):
            if (
                arch == "x86"
                and bits == ARCH_BITS_32
                and SelfModifyingCodePass._pe_x86_runtime_info(binary) is not None
            ):
                return ARCH_BITS_32
            if (
                arch in {"x86", "x86_64"}
                and bits == ARCH_BITS_64
                and SelfModifyingCodePass._pe_x64_runtime_info(binary) is not None
            ):
                return ARCH_BITS_64
            if (
                arch == "arm"
                and bits == _THUMB_BITS
                and SelfModifyingCodePass._pe_armnt_runtime_info(binary) is not None
            ):
                return ARCH_BITS_32
            if (
                arch == "arm"
                and bits == _ARM64_BITS
                and SelfModifyingCodePass._pe_arm64_runtime_info(binary) is not None
            ):
                return ARCH_BITS_64
            return None

        if binary_format.startswith("mach"):
            if arch == "arm" and bits == ARCH_BITS_32 and SelfModifyingCodePass._macho_arm32_runtime_info(binary):
                return ARCH_BITS_32
            if arch == "x86" and bits == ARCH_BITS_32 and SelfModifyingCodePass._macho_i386_runtime_info(binary):
                return ARCH_BITS_32
            if arch == "arm" and bits == _ARM64_BITS and SelfModifyingCodePass._macho_arm64_runtime_info(binary):
                return _ARM64_BITS
            info = SelfModifyingCodePass._macho_x64_runtime_info(binary)
            if arch == "x86" and bits == ARCH_BITS_64 and info is not None:
                return ARCH_BITS_64
            return None

        image_type = str(core_info.get("type", "")).upper()
        if (
            "DYN" in image_type
            or "PIE" in image_type
            or not binary_format.startswith("elf")
            or str(binary_info.get("os", "")).lower() != "linux"
        ):
            return None
        image_class = str(binary_info.get("class", "")).upper()
        if image_class == "ELF64" and bits == ARCH_BITS_64 and arch in {"x86", "x86_64"}:
            return ARCH_BITS_64
        if (
            image_class == "ELF64"
            and bits == _ARM64_BITS
            and arch == "arm"
            and SelfModifyingCodePass._elf_arm64_runtime_supported(binary)
        ):
            return _ARM64_BITS
        if (
            image_class == "ELF32"
            and bits == ARCH_BITS_32
            and arch == "arm"
            and SelfModifyingCodePass._elf_arm32_runtime_supported(binary)
        ):
            return ARCH_BITS_32
        if image_class == "ELF32" and bits == ARCH_BITS_32 and arch in {"x86", "i386"}:
            return ARCH_BITS_32
        return None

    @staticmethod
    def _macho_i386_runtime_info(binary: Any) -> tuple[int, int] | None:  # noqa: PLR0911, PLR0912, PLR0915
        """Resolve an i386 Mach-O mprotect stub from its explicit import tables.

        This only proves the static Mach-O import/stub relationship. Runtime
        behavior still requires a loader model (as the Unicorn preview does).
        """
        try:
            image_info = binary.r2.cmdj("ij") or {}
            core = image_info.get("core") or {}
            arch = image_info.get("bin") or {}
            if (
                not str(core.get("format", "")).lower().startswith("mach")
                or str(core.get("type", "")).lower() != "executable file"
                or str(arch.get("arch", "")).lower() != "x86"
                or arch.get("bits") != ARCH_BITS_32
            ):
                return None
            image = binary.path.read_bytes()
            if len(image) < _MACHO_I386_HEADER_SIZE_BYTES or image[:4] != b"\xce\xfa\xed\xfe":
                return None
            _magic, cpu_type, _subtype, file_type, command_count, command_bytes, flags = struct.unpack_from(
                "<IiiIIII", image
            )
            if cpu_type != _MACHO_CPU_TYPE_X86 or file_type != _MACHO_MH_EXECUTE or flags & _MACHO_MH_PIE:
                return None

            commands_end = _MACHO_I386_HEADER_SIZE_BYTES + command_bytes
            if commands_end > len(image):
                return None
            cursor = _MACHO_I386_HEADER_SIZE_BYTES
            runtime_base = None
            text_initprot = None
            sections: list[tuple[bytes, bytes, int, int, int, int, int, int]] = []
            symtab: tuple[int, int, int, int] | None = None
            dysymtab: tuple[int, int] | None = None
            for _ in range(command_count):
                if cursor + _MACHO_LOAD_COMMAND_HEADER_SIZE_BYTES > commands_end:
                    return None
                command, command_size = struct.unpack_from("<II", image, cursor)
                if command_size < _MACHO_LOAD_COMMAND_HEADER_SIZE_BYTES or cursor + command_size > commands_end:
                    return None
                if command == _MACHO_LC_SEGMENT:
                    if command_size < _MACHO_SEGMENT_SIZE_BYTES:
                        return None
                    segment_name, vmaddr, _vmsize, fileoff, _filesize, _maxprot, initprot, nsects, _segflags = (
                        struct.unpack_from("<16sIIIIiiII", image, cursor + 8)
                    )
                    if segment_name.split(b"\0", 1)[0] == b"__TEXT" and vmaddr >= fileoff:
                        runtime_base = vmaddr - fileoff
                        text_initprot = initprot
                    section_end = _MACHO_SEGMENT_SIZE_BYTES + nsects * _MACHO_SECTION_SIZE_BYTES
                    if section_end > command_size:
                        return None
                    for index in range(nsects):
                        offset = cursor + _MACHO_SEGMENT_SIZE_BYTES + index * _MACHO_SECTION_SIZE_BYTES
                        section_fields = struct.unpack_from("<16s16sIIIIIIIII", image, offset)
                        (
                            sectname,
                            segname,
                            address,
                            size,
                            file_offset,
                            _align,
                            _reloff,
                            _nreloc,
                            sectflags,
                            reserved1,
                            reserved2,
                        ) = section_fields
                        sections.append(
                            (
                                sectname.split(b"\0", 1)[0],
                                segname.split(b"\0", 1)[0],
                                address,
                                size,
                                file_offset,
                                sectflags,
                                reserved1,
                                reserved2,
                            )
                        )
                elif command == _MACHO_LC_SYMTAB and command_size >= _MACHO_SYMTAB_COMMAND_SIZE_BYTES:
                    symtab = struct.unpack_from("<IIII", image, cursor + 8)
                elif command == _MACHO_LC_DYSYMTAB and command_size >= _MACHO_DYSYMTAB_COMMAND_SIZE_BYTES:
                    indirect_offset, indirect_count = struct.unpack_from("<II", image, cursor + 8 + 48)
                    dysymtab = (indirect_offset, indirect_count)
                cursor += command_size
            if (
                cursor != commands_end
                or runtime_base is None
                or runtime_base == 0
                or int(arch.get("baddr", 0)) not in {0, runtime_base}
                or text_initprot != _MACHO_VM_PROT_READ_EXECUTE
                or symtab is None
                or dysymtab is None
            ):
                return None
            symoff, nsyms, stroff, strsize = symtab
            indirect_offset, indirect_count = dysymtab
            if symoff + nsyms * 12 > len(image) or stroff + strsize > len(image):
                return None
            if indirect_offset + indirect_count * 4 > len(image):
                return None
            strings = image[stroff : stroff + strsize]
            for sectname, segname, address, size, file_offset, sectflags, reserved1, stub_size in sections:
                section_type = sectflags & 0xFF
                if (
                    sectname != b"__stubs"
                    or segname != b"__TEXT"
                    or section_type != _MACHO_S_SYMBOL_STUBS
                    or stub_size == 0
                    or size % stub_size
                ):
                    continue
                stub_count = size // stub_size
                if reserved1 + stub_count > indirect_count:
                    continue
                for stub_index in range(stub_count):
                    symbol_index = struct.unpack_from("<I", image, indirect_offset + (reserved1 + stub_index) * 4)[0]
                    if symbol_index >= nsyms:
                        continue
                    str_index, n_type, _n_sect, _n_desc, _value = struct.unpack_from(
                        "<IBBHI", image, symoff + symbol_index * 12
                    )
                    if (
                        str_index >= len(strings)
                        or n_type & _MACHO_N_STAB
                        or n_type & _MACHO_N_TYPE != _MACHO_N_UNDF
                        or n_type & _MACHO_N_EXT != _MACHO_N_EXT
                    ):
                        continue
                    end = strings.find(b"\0", str_index)
                    if end < 0 or strings[str_index:end] != b"_mprotect":
                        continue
                    relative_stub = address - runtime_base + stub_index * stub_size
                    stub_file_offset = file_offset + stub_index * stub_size
                    if relative_stub < 0 or stub_file_offset + stub_size > len(image):
                        return None
                    if address + stub_index * stub_size > _MAX_U32:
                        return None
                    return runtime_base, relative_stub
            return None
        except (AttributeError, OSError, RuntimeError, struct.error, TypeError, ValueError):
            return None

    @staticmethod
    def _macho_x64_runtime_info(binary: Any) -> tuple[int, int] | None:  # noqa: PLR0911, PLR0912
        """Return the fixed runtime base and mprotect stub for supported Mach-O x64 images."""
        try:
            image_info = binary.r2.cmdj("ij") or {}
            core = image_info.get("core") or {}
            arch = image_info.get("bin") or {}
            if (
                not str(core.get("format", "")).lower().startswith("mach")
                or str(core.get("type", "")).lower() != "executable file"
                or str(arch.get("arch", "")).lower() != "x86"
                or arch.get("bits") != ARCH_BITS_64
            ):
                return None

            image = binary.path.read_bytes()
            if len(image) < _MACHO_HEADER_SIZE_BYTES or image[:4] != b"\xcf\xfa\xed\xfe":
                return None
            _magic, cpu_type, _subtype, file_type, command_count, command_bytes, flags, _reserved = struct.unpack_from(
                "<IiiIIIII", image
            )
            if cpu_type != _MACHO_CPU_TYPE_X86_64 or file_type != _MACHO_MH_EXECUTE or flags & _MACHO_MH_PIE:
                return None

            commands_end = _MACHO_HEADER_SIZE_BYTES + command_bytes
            cursor = _MACHO_HEADER_SIZE_BYTES
            runtime_base = None
            for _ in range(command_count):
                if cursor + _MACHO_LOAD_COMMAND_HEADER_SIZE_BYTES > min(commands_end, len(image)):
                    return None
                command, command_size = struct.unpack_from("<II", image, cursor)
                if command_size < _MACHO_LOAD_COMMAND_HEADER_SIZE_BYTES or cursor + command_size > min(
                    commands_end, len(image)
                ):
                    return None
                if command == _MACHO_LC_SEGMENT_64 and command_size >= _MACHO_SEGMENT_64_SIZE_BYTES:
                    segment_name, vmaddr, _vmsize, fileoff = struct.unpack_from(
                        "<16sQQQ", image, cursor + _MACHO_LOAD_COMMAND_HEADER_SIZE_BYTES
                    )
                    if segment_name.split(b"\0", 1)[0] == b"__TEXT" and vmaddr >= fileoff:
                        runtime_base = vmaddr - fileoff
                        break
                cursor += command_size
            if runtime_base is None or runtime_base == 0:
                return None
            if int(arch.get("baddr", 0)) not in {0, runtime_base}:
                return None

            imports = binary.r2.cmdj("iij") or []
            for entry in imports:
                if not isinstance(entry, dict) or str(entry.get("name", "")).lstrip("_") != "mprotect":
                    continue
                reported_stub = entry.get("plt") or entry.get("vaddr")
                stub_address = SelfModifyingCodePass._macho_x64_analysis_address_to_va(
                    reported_stub, runtime_base, len(image)
                )
                if stub_address is None:
                    continue
                for section in binary.get_sections():
                    if not str(section.get("name", "")).endswith(".__stubs"):
                        continue
                    section_start = SelfModifyingCodePass._macho_x64_analysis_address_to_va(
                        section.get("vaddr"), runtime_base, len(image)
                    )
                    section_size = section.get("size")
                    if (
                        section_start is not None
                        and isinstance(section_size, int)
                        and section_size > 0
                        and section_start <= stub_address < section_start + section_size
                    ):
                        return runtime_base, stub_address
            return None
        except (AttributeError, OSError, RuntimeError, struct.error, TypeError, ValueError):
            return None

    @staticmethod
    def _macho_x64_analysis_address_to_va(address: Any, runtime_base: int, image_size: int) -> int | None:
        """Normalize a radare2 Mach-O address reported as image-relative or preferred VA."""
        if not isinstance(address, int) or address <= 0 or image_size <= 0:
            return None
        if 0 < address < image_size:
            return runtime_base + address
        if runtime_base <= address < runtime_base + image_size:
            return address
        return None

    @staticmethod
    def _macho_runtime_address(address: int, runtime_base: int, analysis_base: int) -> int | None:
        """Map a radare2 address into the Mach-O runtime VA domain."""
        if analysis_base not in {0, runtime_base} or address < analysis_base:
            return None
        return runtime_base + address - analysis_base

    @staticmethod
    def _macho_arm64_runtime_info(binary: Any) -> tuple[int, int, int] | None:  # noqa: PLR0911, PLR0912, PLR0915
        """Resolve PC-relative mprotect and instruction-cache import stubs."""
        try:
            image_info = binary.r2.cmdj("ij") or {}
            core = image_info.get("core") or {}
            arch = image_info.get("bin") or {}
            if (
                not str(core.get("format", "")).lower().startswith("mach")
                or str(core.get("type", "")).lower() != "executable file"
                or str(arch.get("arch", "")).lower() != "arm"
                or arch.get("bits") != _ARM64_BITS
            ):
                return None
            image = bytes(binary.path.read_bytes())
            if len(image) < _MACHO_HEADER_SIZE_BYTES or image[:4] != b"\xcf\xfa\xed\xfe":
                return None
            _magic, cpu_type, _subtype, file_type, command_count, command_bytes, _flags, _reserved = struct.unpack_from(
                "<IiiIIIII", image
            )
            if (
                cpu_type != _MACHO_CPU_TYPE_ARM64
                or file_type != _MACHO_MH_EXECUTE
                or command_count > _MACHO_MAX_LOAD_COMMAND_COUNT
            ):
                return None
            commands_end = _MACHO_HEADER_SIZE_BYTES + command_bytes
            if commands_end > len(image):
                return None

            cursor = _MACHO_HEADER_SIZE_BYTES
            runtime_base = None
            text_sections: list[tuple[int, int, int, int]] = []
            stubs_sections: list[tuple[int, int, int, int, int]] = []
            pointer_sections: list[tuple[int, int, int, int]] = []
            symbol_table: tuple[int, int, int, int] | None = None
            indirect_table: tuple[int, int] | None = None
            for _ in range(command_count):
                if cursor + _MACHO_LOAD_COMMAND_HEADER_SIZE_BYTES > commands_end:
                    return None
                command, command_size = struct.unpack_from("<II", image, cursor)
                if command_size < _MACHO_LOAD_COMMAND_HEADER_SIZE_BYTES or cursor + command_size > commands_end:
                    return None
                if command == _MACHO_LC_SYMTAB:
                    if command_size < _MACHO_SYMTAB_COMMAND_SIZE_BYTES or symbol_table is not None:
                        return None
                    symbol_table = struct.unpack_from("<IIII", image, cursor + 8)
                if command == _MACHO_LC_DYSYMTAB:
                    if command_size < _MACHO_DYSYMTAB_COMMAND_SIZE_BYTES or indirect_table is not None:
                        return None
                    dysymtab = struct.unpack_from("<18I", image, cursor + 8)
                    indirect_offset, indirect_count = dysymtab[12:14]
                    if indirect_offset + indirect_count * 4 > len(image):
                        return None
                    indirect_table = (indirect_offset, indirect_count)
                if command == _MACHO_LC_SEGMENT_64:
                    if command_size < _MACHO_SEGMENT_64_SIZE_BYTES:
                        return None
                    (
                        segment_name,
                        vmaddr,
                        vmsize,
                        fileoff,
                        filesize,
                        _maxprot,
                        initprot,
                        section_count,
                        _segment_flags,
                    ) = struct.unpack_from("<16sQQQQIIII", image, cursor + _MACHO_LOAD_COMMAND_HEADER_SIZE_BYTES)
                    if section_count > (command_size - _MACHO_SEGMENT_64_SIZE_BYTES) // 80:
                        return None
                    segment = segment_name.split(b"\0", 1)[0]
                    if fileoff + filesize > len(image) or filesize > vmsize or vmaddr + vmsize > _U64_ADDRESS_LIMIT:
                        return None
                    if segment == b"__TEXT":
                        if runtime_base is not None or vmaddr < fileoff or initprot != _MACHO_VM_PROT_READ_EXECUTE:
                            return None
                        runtime_base = vmaddr - fileoff
                    for index in range(section_count):
                        section_offset = cursor + _MACHO_SEGMENT_64_SIZE_BYTES + index * 80
                        (
                            section_name,
                            section_segment,
                            section_address,
                            section_size,
                            section_file_offset,
                            _align,
                            _relocation_offset,
                            relocation_count,
                            section_flags,
                            reserved1,
                            stub_size,
                            _reserved3,
                        ) = struct.unpack_from("<16s16sQQIIIIIIII", image, section_offset)
                        name = section_name.split(b"\0", 1)[0]
                        owner = section_segment.split(b"\0", 1)[0]
                        if section_file_offset + section_size > len(image):
                            return None
                        if owner == b"__TEXT" and name == b"__text":
                            if (
                                relocation_count
                                or section_address < vmaddr
                                or section_address + section_size > vmaddr + filesize
                                or section_file_offset < fileoff
                                or section_file_offset + section_size > fileoff + filesize
                            ):
                                return None
                            if section_address - vmaddr != section_file_offset - fileoff:
                                return None
                            text_sections.append((section_address, section_size, section_file_offset, section_flags))
                        if owner == b"__TEXT" and name == b"__stubs":
                            if (
                                section_flags & 0xFF != _MACHO_S_SYMBOL_STUBS
                                or stub_size != _ARM64_MACHO_STUB_SIZE_BYTES
                                or section_size % stub_size
                                or section_address < vmaddr
                                or section_address + section_size > vmaddr + filesize
                                or section_file_offset < fileoff
                                or section_file_offset + section_size > fileoff + filesize
                                or section_address - vmaddr != section_file_offset - fileoff
                            ):
                                return None
                            stubs_sections.append(
                                (section_address, section_size, section_file_offset, stub_size, reserved1)
                            )
                        if owner in {b"__DATA", b"__DATA_CONST"} and section_flags & _MACHO_SECTION_TYPE_MASK in {
                            _MACHO_S_NON_LAZY_SYMBOL_POINTERS,
                            _MACHO_S_LAZY_SYMBOL_POINTERS,
                        }:
                            if (
                                section_size % _MACHO_POINTER_SIZE_BYTES
                                or section_address < vmaddr
                                or section_address + section_size > vmaddr + filesize
                                or section_file_offset < fileoff
                                or section_file_offset + section_size > fileoff + filesize
                                or section_address - vmaddr != section_file_offset - fileoff
                            ):
                                return None
                            pointer_sections.append((section_address, section_size, section_file_offset, reserved1))
                cursor += command_size
            if (
                cursor != commands_end
                or runtime_base is None
                or runtime_base == 0
                or runtime_base % _MACHO_ARM64_PAGE_SIZE
                or len(text_sections) != 1
                or not stubs_sections
                or not pointer_sections
                or symbol_table is None
                or indirect_table is None
            ):
                return None

            symbol_offset, symbol_count, string_offset, string_size = symbol_table
            indirect_offset, indirect_count = indirect_table
            if symbol_offset + symbol_count * _MACHO_NLIST_64_SIZE_BYTES > len(
                image
            ) or string_offset + string_size > len(image):
                return None

            def indirect_symbol(index: int) -> int | None:
                if index < 0 or index >= indirect_count:
                    return None
                value = int(struct.unpack_from("<I", image, indirect_offset + index * 4)[0])
                if value & (_MACHO_INDIRECT_SYMBOL_LOCAL | _MACHO_INDIRECT_SYMBOL_ABS):
                    return None
                return value

            def undefined_symbol_name(index: int) -> bytes | None:
                if index < 0 or index >= symbol_count:
                    return None
                string_index, symbol_type, _section, _description, _value = struct.unpack_from(
                    "<IBBHQ", image, symbol_offset + index * _MACHO_NLIST_64_SIZE_BYTES
                )
                string_index = int(string_index)
                symbol_type = int(symbol_type)
                if (
                    symbol_type & _MACHO_N_STAB
                    or symbol_type & _MACHO_N_TYPE != _MACHO_N_UNDF
                    or not symbol_type & _MACHO_N_EXT
                    or string_index >= string_size
                ):
                    return None
                start = string_offset + string_index
                end = image.find(b"\0", start, string_offset + string_size)
                if end < 0:
                    return None
                return image[start:end]

            import_stubs: dict[str, int] = {}
            required_imports = {b"_mprotect": "mprotect", b"_sys_icache_invalidate": "sys_icache_invalidate"}
            for section_address, section_size, section_file_offset, stub_size, reserved1 in stubs_sections:
                for stub_index in range(section_size // stub_size):
                    symbol_index = indirect_symbol(reserved1 + stub_index)
                    if symbol_index is None:
                        continue
                    symbol_name = undefined_symbol_name(symbol_index)
                    name = required_imports.get(symbol_name) if symbol_name is not None else None
                    if name is None:
                        continue
                    if name in import_stubs:
                        return None
                    stub_file_offset = section_file_offset + stub_index * stub_size
                    if stub_file_offset + stub_size > len(image):
                        return None
                    adrp, load, branch = struct.unpack_from("<III", image, stub_file_offset)
                    if (
                        adrp & _ARM64_MACHO_STUB_ADRP_MASK != _ARM64_MACHO_STUB_ADRP_X16
                        or load & _ARM64_MACHO_STUB_LDR_X16_MASK != _ARM64_MACHO_STUB_LDR_X16
                        or branch != _ARM64_MACHO_STUB_BR_X16
                    ):
                        return None
                    page_delta = (((adrp >> 5) & 0x7FFFF) << 2) | ((adrp >> 29) & 0x3)
                    if page_delta & (1 << 20):
                        page_delta -= 1 << 21
                    stub_address = section_address + stub_index * stub_size
                    pointer_address = (
                        (stub_address & ~0xFFF)
                        + (page_delta << 12)
                        + (((load >> 10) & 0xFFF) * _MACHO_POINTER_SIZE_BYTES)
                    )
                    pointer_matches = 0
                    for pointer_address_base, pointer_size, _pointer_file_offset, pointer_reserved1 in pointer_sections:
                        if (
                            not pointer_address_base
                            <= pointer_address
                            <= (pointer_address_base + pointer_size - _MACHO_POINTER_SIZE_BYTES)
                        ):
                            continue
                        if (pointer_address - pointer_address_base) % _MACHO_POINTER_SIZE_BYTES:
                            return None
                        pointer_index = (pointer_address - pointer_address_base) // _MACHO_POINTER_SIZE_BYTES
                        if indirect_symbol(pointer_reserved1 + pointer_index) != symbol_index:
                            return None
                        pointer_matches += 1
                    if pointer_matches != 1:
                        return None
                    import_stubs[name] = stub_address
            if set(import_stubs) != {"mprotect", "sys_icache_invalidate"}:
                return None
            return runtime_base, import_stubs["mprotect"], import_stubs["sys_icache_invalidate"]
        except (AttributeError, OSError, RuntimeError, struct.error, TypeError, ValueError):
            return None

    @staticmethod
    def _macho_arm32_runtime_info(binary: Any) -> tuple[int, int, int] | None:  # noqa: PLR0911, PLR0912, PLR0915
        """Resolve synthetic A32 mprotect and cache invalidation imports from Mach-O tables.

        This proves the static import/stub contract only. The bounded preview
        uses explicit Unicorn hooks and does not claim dyld binding or macOS
        execution for ARMv7.
        """
        try:
            image_info = binary.r2.cmdj("ij") or {}
            core = image_info.get("core") or {}
            arch = image_info.get("bin") or {}
            if (
                not str(core.get("format", "")).lower().startswith("mach")
                or str(core.get("type", "")).lower() != "executable file"
                or str(arch.get("arch", "")).lower() != "arm"
                or arch.get("bits") != ARCH_BITS_32
            ):
                return None
            image = bytes(binary.path.read_bytes())
            if len(image) < _MACHO_I386_HEADER_SIZE_BYTES or image[:4] != b"\xce\xfa\xed\xfe":
                return None
            _magic, cpu_type, cpu_subtype, file_type, command_count, command_bytes, flags = struct.unpack_from(
                "<IiiIIII", image
            )
            if (
                cpu_type != _MACHO_CPU_TYPE_ARM
                or cpu_subtype & 0xFFFFFF != _MACHO_ARM_V7_SUBTYPE
                or file_type != _MACHO_MH_EXECUTE
                or flags & _MACHO_MH_PIE
                or command_count > _MACHO_MAX_LOAD_COMMAND_COUNT
            ):
                return None
            commands_end = _MACHO_I386_HEADER_SIZE_BYTES + command_bytes
            if commands_end > len(image):
                return None

            cursor = _MACHO_I386_HEADER_SIZE_BYTES
            runtime_base = None
            text_sections: list[tuple[int, int, int, int]] = []
            stubs: list[tuple[int, int, int, int, int]] = []
            pointers: list[tuple[int, int, int, int]] = []
            symtab: tuple[int, int, int, int] | None = None
            indirect: tuple[int, int] | None = None
            has_dylib = False
            for _ in range(command_count):
                if cursor + 8 > commands_end:
                    return None
                command, command_size = struct.unpack_from("<II", image, cursor)
                if command_size < _MACHO_LOAD_COMMAND_HEADER_SIZE_BYTES or cursor + command_size > commands_end:
                    return None
                if command == _MACHO_LC_SEGMENT:
                    if command_size < _MACHO_SEGMENT_SIZE_BYTES:
                        return None
                    name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _segflags = struct.unpack_from(
                        "<16sIIIIiiII", image, cursor + 8
                    )
                    if nsects > (command_size - _MACHO_SEGMENT_SIZE_BYTES) // _MACHO_SECTION_SIZE_BYTES:
                        return None
                    segment = name.split(b"\0", 1)[0]
                    if fileoff + filesize > len(image) or filesize > vmsize or vmaddr + vmsize > _U32_ADDRESS_LIMIT:
                        return None
                    if segment == b"__TEXT":
                        if (
                            runtime_base is not None
                            or vmaddr < fileoff
                            or initprot != _MACHO_VM_PROT_READ_EXECUTE
                            or maxprot != _MACHO_VM_PROT_ALL
                        ):
                            return None
                        runtime_base = vmaddr - fileoff
                    for index in range(nsects):
                        offset = cursor + _MACHO_SEGMENT_SIZE_BYTES + index * _MACHO_SECTION_SIZE_BYTES
                        (
                            secname,
                            secseg,
                            addr,
                            size,
                            file_offset,
                            _align,
                            _reloff,
                            nreloc,
                            secflags,
                            reserved1,
                            reserved2,
                        ) = struct.unpack_from("<16s16sIIIIIIIII", image, offset)
                        secname = secname.split(b"\0", 1)[0]
                        secseg = secseg.split(b"\0", 1)[0]
                        if file_offset + size > len(image):
                            return None
                        if secseg == b"__TEXT" and secname == b"__text":
                            if (
                                nreloc
                                or addr < vmaddr
                                or addr + size > vmaddr + filesize
                                or file_offset < fileoff
                                or file_offset + size > fileoff + filesize
                                or addr - vmaddr != file_offset - fileoff
                            ):
                                return None
                            text_sections.append((addr, size, file_offset, secflags))
                        elif secseg == b"__TEXT" and secname == b"__stubs":
                            if (
                                secflags & _MACHO_SECTION_TYPE_MASK != _MACHO_S_SYMBOL_STUBS
                                or reserved2 != _MACHO_ARM32_STUB_SIZE_BYTES
                                or size % reserved2
                                or addr < vmaddr
                                or addr + size > vmaddr + filesize
                                or file_offset < fileoff
                                or file_offset + size > fileoff + filesize
                                or addr - vmaddr != file_offset - fileoff
                            ):
                                return None
                            stubs.append((addr, size, file_offset, reserved1, reserved2))
                        elif secseg in {b"__DATA", b"__DATA_CONST"} and secflags & _MACHO_SECTION_TYPE_MASK in {
                            _MACHO_S_NON_LAZY_SYMBOL_POINTERS,
                            _MACHO_S_LAZY_SYMBOL_POINTERS,
                        }:
                            if (
                                size % 4
                                or addr < vmaddr
                                or addr + size > vmaddr + filesize
                                or file_offset < fileoff
                                or file_offset + size > fileoff + filesize
                                or addr - vmaddr != file_offset - fileoff
                            ):
                                return None
                            pointers.append((addr, size, file_offset, reserved1))
                elif command == _MACHO_LC_SYMTAB:
                    if command_size < _MACHO_SYMTAB_COMMAND_SIZE_BYTES or symtab is not None:
                        return None
                    symtab = struct.unpack_from("<IIII", image, cursor + 8)
                elif command == _MACHO_LC_DYSYMTAB:
                    if command_size < _MACHO_DYSYMTAB_COMMAND_SIZE_BYTES or indirect is not None:
                        return None
                    dysym = struct.unpack_from("<18I", image, cursor + 8)
                    indirect_offset, indirect_count = dysym[12:14]
                    if indirect_offset + indirect_count * 4 > len(image):
                        return None
                    indirect = (indirect_offset, indirect_count)
                elif command == _MACHO_LC_LOAD_DYLIB:
                    if command_size < _MACHO_SYMTAB_COMMAND_SIZE_BYTES:
                        return None
                    has_dylib = True
                cursor += command_size
            if (
                cursor != commands_end
                or not runtime_base
                or runtime_base % _MACHO_ARM32_PAGE_SIZE
                or len(text_sections) != 1
                or not stubs
                or not pointers
                or symtab is None
                or indirect is None
                or not has_dylib
            ):
                return None
            symoff, nsyms, stroff, strsize = symtab
            indirect_offset, indirect_count = indirect
            if symoff + nsyms * _MACHO_NLIST_32_SIZE_BYTES > len(image) or stroff + strsize > len(image):
                return None

            def symbol_name(index: int) -> bytes | None:
                if not 0 <= index < nsyms:
                    return None
                string_index, symbol_type, _section, _description, _value = struct.unpack_from(
                    "<IBBHI", image, symoff + index * _MACHO_NLIST_32_SIZE_BYTES
                )
                if (
                    symbol_type & _MACHO_N_STAB
                    or symbol_type & _MACHO_N_TYPE != _MACHO_N_UNDF
                    or not symbol_type & _MACHO_N_EXT
                    or string_index >= strsize
                ):
                    return None
                start = stroff + string_index
                end = image.find(b"\0", start, stroff + strsize)
                return None if end < 0 else image[start:end]

            def indirect_symbol(index: int) -> int | None:
                if not 0 <= index < indirect_count:
                    return None
                value = int(struct.unpack_from("<I", image, indirect_offset + index * 4)[0])
                if value & (_MACHO_INDIRECT_SYMBOL_LOCAL | _MACHO_INDIRECT_SYMBOL_ABS):
                    return None
                return value

            resolved: dict[str, int] = {}
            for address, size, file_offset, first_indirect, stub_size in stubs:
                for index in range(size // stub_size):
                    symbol_index = indirect_symbol(first_indirect + index)
                    name = symbol_name(symbol_index) if symbol_index is not None else None
                    if name not in {b"_mprotect", b"_sys_icache_invalidate"}:
                        continue
                    stub_file_offset = file_offset + index * stub_size
                    instruction_a, instruction_b, pointer = struct.unpack_from("<III", image, stub_file_offset)
                    if instruction_a != _MACHO_ARM32_LDR_IP_PC or instruction_b != _MACHO_ARM32_LDR_PC_IP:
                        return None
                    pointer_matches = 0
                    for pointer_address, pointer_size, pointer_file_offset, pointer_indirect in pointers:
                        if not pointer_address <= pointer < pointer_address + pointer_size:
                            continue
                        if (pointer - pointer_address) % 4:
                            return None
                        pointer_index = (pointer - pointer_address) // 4
                        if indirect_symbol(pointer_indirect + pointer_index) != symbol_index:
                            return None
                        pointer_file = pointer_file_offset + pointer_index * 4
                        if pointer_file + 4 > len(image):
                            return None
                        pointer_matches += 1
                    if pointer_matches != 1:
                        return None
                    name_text = name.decode("ascii").lstrip("_")
                    if name_text in resolved:
                        return None
                    resolved[name_text] = address + index * stub_size - runtime_base
            if set(resolved) != {"mprotect", "sys_icache_invalidate"}:
                return None
            return runtime_base, resolved["mprotect"], resolved["sys_icache_invalidate"]
        except (AttributeError, OSError, RuntimeError, struct.error, TypeError, ValueError):
            return None

    @staticmethod
    def _pe_x86_runtime_info(binary: Any) -> tuple[int, int, int, int] | None:
        """Return the fixed PE image bounds and verified VirtualProtect IAT VA."""
        try:
            pe_info = PEHandler(binary.path).get_fixed_x86_virtual_protect_iat()
            if pe_info is None:
                return None
            image_base, image_size, virtual_protect_iat = pe_info
            image_info = binary.r2.cmdj("ij") or {}
            address_base = int((image_info.get("bin") or {}).get("baddr", 0))
            if address_base not in (0, image_base):
                return None
            return image_base, image_size, virtual_protect_iat, address_base
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None

    @staticmethod
    def _pe_x64_runtime_info(binary: Any) -> tuple[int, int, int, int] | None:
        """Return fixed PE32+ bounds and the verified VirtualProtect IAT VA."""
        try:
            pe_info = PEHandler(binary.path).get_fixed_x64_virtual_protect_iat()
            if pe_info is None:
                return None
            image_base, image_size, virtual_protect_iat = pe_info
            image_info = binary.r2.cmdj("ij") or {}
            address_base = int((image_info.get("bin") or {}).get("baddr", 0))
            if address_base not in (0, image_base):
                return None
            return image_base, image_size, virtual_protect_iat, address_base
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None

    @staticmethod
    def _pe_armnt_runtime_info(binary: Any) -> tuple[int, int, int, int] | None:
        """Return fixed PE ARMNT bounds and a verified VirtualProtect IAT VA."""
        try:
            pe_info = PEHandler(binary.path).get_fixed_armnt_virtual_protect_iat()
            if pe_info is None:
                return None
            image_base, image_size, virtual_protect_iat = pe_info
            image_info = binary.r2.cmdj("ij") or {}
            address_base = int((image_info.get("bin") or {}).get("baddr", 0))
            if address_base not in (0, image_base):
                return None
            return image_base, image_size, virtual_protect_iat, address_base
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None

    @staticmethod
    def _pe_arm64_runtime_info(binary: Any) -> tuple[int, int, int, int, int] | None:
        """Return PE ARM64 bounds, both runtime imports, and verified radare2 address base."""
        try:
            image_info = binary.r2.cmdj("ij") or {}
            pe_handler = PEHandler(binary.path)
            image_base, image_size, virtual_protect_iat, flush_instruction_cache_iat = (
                pe_handler.get_arm64_self_modifying_code_imports() or (0, 0, 0, 0)
            )
            if not image_base or not image_size:
                return None
            binary_info = image_info.get("bin") or {}
            if (
                str((image_info.get("core") or {}).get("format", "")).lower() not in {"pe", "pe64"}
                or str(binary_info.get("arch", "")).lower() != "arm"
                or binary_info.get("bits") != _ARM64_BITS
                or str(binary_info.get("class", "")).upper() != "PE32+"
            ):
                return None
            address_base = int(binary_info.get("baddr", 0))
            if not SelfModifyingCodePass._pe_arm64_address_base_matches_sections(
                binary, pe_handler, address_base, image_size
            ):
                return None
            return image_base, image_size, virtual_protect_iat, flush_instruction_cache_iat, address_base
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None

    @staticmethod
    def _pe_arm64_address_base_matches_sections(  # noqa: PLR0911
        binary: Any, pe_handler: PEHandler, address_base: int, image_size: int
    ) -> bool:
        """Prove radare2's PE address bias from section RVAs before using it in stubs."""
        if address_base < 0 or image_size <= 0 or address_base + image_size > _U64_ADDRESS_LIMIT:
            return False
        try:
            pe_sections = pe_handler.get_sections()
            analysis_sections = binary.get_sections()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        if not isinstance(pe_sections, list) or not isinstance(analysis_sections, list):
            return False

        analysis_by_name: dict[str, list[dict[str, Any]]] = {}
        for section in analysis_sections:
            if not isinstance(section, dict):
                return False
            analysis_by_name.setdefault(str(section.get("name", "")), []).append(section)

        matched_sections = 0
        for section in pe_sections:
            name = str(section.get("name", ""))
            rva = section.get("virtual_address")
            if not name or not isinstance(rva, int) or not 0 <= rva < image_size:
                return False
            matches = analysis_by_name.get(name, [])
            if len(matches) != 1:
                return False
            analysis_address = matches[0].get("vaddr")
            if not isinstance(analysis_address, int) or analysis_address != address_base + rva:
                return False
            matched_sections += 1
        return matched_sections > 0

    @staticmethod
    def _encode_thumb_mov_immediate(register: int, immediate: int, *, top: bool = False) -> bytes:
        """Encode a Thumb-2 MOVW/MOVT immediate without changing flags."""
        if not 0 <= register <= _MAX_THUMB_REGISTER or not 0 <= immediate <= _MAX_U16:
            raise ValueError("Thumb MOVW/MOVT operand is outside its supported range")
        first = (0xF2C0 if top else 0xF240) | (((immediate >> 11) & 1) << 10) | (immediate >> 12)
        second = (((immediate >> 8) & 7) << 12) | (register << 8) | (immediate & 0xFF)
        return struct.pack("<HH", first, second)

    @classmethod
    def _build_xor_decrypt_stub_pe_armnt(  # noqa: PLR0913
        cls,
        cave_addr: int,
        func_addr: int,
        func_size: int,
        key_byte: int,
        saved_prologue: bytes,
        *,
        image_base: int,
        image_size: int,
        virtual_protect_iat: int,
        address_base: int,
    ) -> bytes | None:
        """Build a Thumb decryptor that verifies and restores page protection."""
        if not (
            0 < image_base <= _MAX_U32
            and 0 < image_size <= _U32_ADDRESS_LIMIT - image_base
            and 0 < virtual_protect_iat <= _MAX_U32
            and address_base in (0, image_base)
            and 0 <= key_byte <= _MAX_U8
            and len(saved_prologue) == _THUMB_ENTRY_PATCH_SIZE_BYTES
            and _THUMB_ENTRY_PATCH_SIZE_BYTES < func_size <= _WINDOWS_PAGE_SIZE
        ):
            return None

        if address_base == image_base:
            func_va = func_addr
        else:
            if not (0 <= func_addr < image_size):
                return None
            func_va = image_base + func_addr
        if not (image_base <= func_va < image_base + image_size and func_va + func_size <= image_base + image_size):
            return None
        if (func_va & (_WINDOWS_PAGE_SIZE - 1)) + func_size > _WINDOWS_PAGE_SIZE:
            return None

        page_address = func_va & ~(_WINDOWS_PAGE_SIZE - 1)
        decrypt_start = func_va + _THUMB_ENTRY_PATCH_SIZE_BYTES
        decrypt_size = func_size - _THUMB_ENTRY_PATCH_SIZE_BYTES
        original_first_instruction = int.from_bytes(saved_prologue[:2], "little")
        original_second_instruction = int.from_bytes(saved_prologue[2:], "little")
        stub = bytearray(_THUMB_ARMNT_DECRYPT_STUB)
        immediates = (
            page_address,
            page_address,
            func_size,
            virtual_protect_iat,
            virtual_protect_iat,
            func_va,
            func_va,
            original_first_instruction,
            func_va + 2,
            func_va + 2,
            original_second_instruction,
            decrypt_start,
            decrypt_start,
            decrypt_size,
            page_address,
            page_address,
            func_size,
            virtual_protect_iat,
            virtual_protect_iat,
            func_va | 1,
            func_va | 1,
        )
        for (offset, register), immediate in zip(_THUMB_ARMNT_MOVW_PATCHES, immediates[:-2], strict=True):
            stub[offset : offset + 4] = cls._encode_thumb_mov_immediate(register, immediate & 0xFFFF)
            if offset in {0x12, 0x22, 0x34, 0x44, 0x54, 0x6E, 0x7E, 0x9E}:
                stub[offset : offset + 4] = cls._encode_thumb_mov_immediate(
                    register, (immediate >> 16) & 0xFFFF, top=True
                )
        stub[0x5C] = key_byte
        # A PC-relative load transfers control without clobbering a saved GPR.
        struct.pack_into("<I", stub, 0xA0, func_va | 1)
        return bytes(stub)

    @staticmethod
    def _encode_thumb_branch_wide(address: int, target: int) -> bytes | None:
        displacement = target - (address + 4)
        if displacement & 1 or not _THUMB_BRANCH_MIN_BYTES <= displacement <= _THUMB_BRANCH_MAX_BYTES:
            return None
        immediate = displacement >> 1
        sign = (immediate >> 23) & 1
        i1 = (immediate >> 22) & 1
        i2 = (immediate >> 21) & 1
        j1 = 1 ^ i1 ^ sign
        j2 = 1 ^ i2 ^ sign
        first = 0xF000 | (sign << 10) | ((immediate >> 11) & 0x3FF)
        second = 0x9000 | (j1 << 13) | (j2 << 11) | (immediate & 0x7FF)
        return struct.pack("<HH", first, second)

    @classmethod
    def _write_transformation_pe_armnt(  # noqa: PLR0913, PLR0917
        cls,
        binary: Any,
        func_addr: int,
        cave_addr: int,
        stub_bytes: bytes,
        encrypted_body: bytes,
        original_function: bytes,
    ) -> bytes | None:
        branch = cls._encode_thumb_branch_wide(func_addr, cave_addr)
        if branch is None:
            return None
        try:
            original_cave = binary.read_bytes(cave_addr, len(stub_bytes))
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if len(original_cave) != len(stub_bytes):
            return None
        if len(original_function) != _THUMB_ENTRY_PATCH_SIZE_BYTES + len(encrypted_body):
            return None
        writes = (
            (cave_addr, stub_bytes, original_cave, "decryptor cave"),
            (
                func_addr + _THUMB_ENTRY_PATCH_SIZE_BYTES,
                encrypted_body,
                original_function[_THUMB_ENTRY_PATCH_SIZE_BYTES:],
                "encrypted body",
            ),
            (func_addr, branch, original_function[:_THUMB_ENTRY_PATCH_SIZE_BYTES], "entry branch"),
        )
        return branch if cls._install_transactional_writes(binary, writes) else None

    @classmethod
    def _is_position_fixed_image(cls, binary: Any) -> bool:
        """Require load-time addresses to match the addresses embedded in the stub."""
        return cls._position_fixed_image_bits(binary) is not None

    @staticmethod
    def _has_straight_line_body(binary: Any, function_address: int, function_size: int | None = None) -> bool:
        """Require a contiguous body ending in one return instruction."""
        try:
            instructions = binary.get_function_disasm(function_address)
        except (AttributeError, OSError, RuntimeError, ValueError):
            return False
        if not instructions:
            return False
        cursor = function_address
        saw_return = False
        valid = True
        for instruction in instructions:
            address = instruction.get("offset", instruction.get("addr"))
            size = instruction.get("size")
            if not isinstance(address, int) or not isinstance(size, int) or size < 1 or address != cursor:
                valid = False
                break
            mnemonic = str(instruction.get("disasm", "")).lower().split(maxsplit=1)[0]
            if saw_return:
                valid = False
                break
            if mnemonic.startswith(("j", "call")) or mnemonic in {"loop", "loope", "loopne", "syscall", "sysenter"}:
                valid = False
                break
            if "rip" in str(instruction.get("disasm", "")).lower():
                valid = False
                break
            cursor += size
            if mnemonic.startswith("ret"):
                saw_return = True
        return valid and saw_return and (function_size is None or cursor == function_address + function_size)

    @staticmethod
    def _entry_patch_is_instruction_aligned(binary: Any, function_address: int) -> bool:
        """Require the five-byte entry trampoline to end on an instruction boundary."""
        try:
            instructions = binary.get_function_disasm(function_address)
        except (AttributeError, OSError, RuntimeError, ValueError):
            return False
        if not instructions:
            return False

        cursor = function_address
        patch_end = function_address + _RELATIVE_JUMP_SIZE_BYTES
        for instruction in instructions:
            address = instruction.get("offset", instruction.get("addr"))
            size = instruction.get("size")
            if not isinstance(address, int) or not isinstance(size, int) or address != cursor or size < 1:
                return False
            cursor += size
            if cursor == patch_end:
                return True
            if cursor > patch_end:
                return False
        return False

    @staticmethod
    def _fixed_x64_pages_are_read_execute(binary: Any, function_address: int, function_size: int) -> bool:
        """Only restore RX on fixed ELF/Mach-O pages proven to be RX initially."""
        try:
            architecture = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        binary_format = str(architecture.get("format", "")).lower()
        if not (
            binary_format.startswith(("elf", "mach"))
            and architecture.get("bits") == _ARM64_BITS
            and str(architecture.get("arch", "")).lower() in {"x86", "x86_64"}
        ):
            return True

        get_sections = getattr(binary, "get_sections", None)
        if not callable(get_sections) or function_size <= 0:
            return False
        try:
            sections = get_sections()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        if not isinstance(sections, list):
            sections = []

        page_size = _WINDOWS_PAGE_SIZE
        first_page = function_address & ~(page_size - 1)
        page_end = (function_address + function_size + page_size - 1) & ~(page_size - 1)
        for section in sections:
            if not isinstance(section, dict):
                continue
            section_address = section.get("vaddr", section.get("addr", section.get("virtual_address")))
            section_size = section.get("vsize", section.get("size", section.get("virtual_size")))
            permissions = str(section.get("perm", "")).lower()
            if (
                isinstance(section_address, bool)
                or not isinstance(section_address, int)
                or isinstance(section_size, bool)
                or not isinstance(section_size, int)
                or section_size <= 0
                or "r" not in permissions
                or "x" not in permissions
                or "w" in permissions
            ):
                continue
            section_first_page = section_address & ~(page_size - 1)
            section_page_end = (section_address + section_size + page_size - 1) & ~(page_size - 1)
            if section_first_page <= first_page and page_end <= section_page_end:
                return True
        return False

    @classmethod
    def _can_encrypt_function(cls, binary: Any, function_address: int, function_size: int) -> bool:
        return (
            function_size >= _MIN_ENCRYPTABLE_FUNCTION_SIZE_BYTES
            and cls._entry_patch_is_instruction_aligned(binary, function_address)
            and cls._fixed_x64_pages_are_read_execute(binary, function_address, function_size)
        )

    def _build_xor_decrypt_stub(  # noqa: PLR0913, PLR0915, PLR0917
        self,
        cave_addr: int,
        func_addr: int,
        func_size: int,
        key_byte: int,
        saved_prologue: bytes,
        mprotect_stub_addr: int | None = None,
    ) -> bytes | None:
        """
        Build a raw x86_64 XOR decryption stub.

        The stub performs the following at runtime:
        1. Save caller-saved registers before using the syscall scratch set
        2. mprotect the target page to RWX
        3. Restore the original 5-byte prologue at func_addr
        4. XOR-decrypt func_addr+5 through func_addr+func_size
        5. Restore the target page to RX and trap if protection changes fail
        6. Restore the caller-saved register set
        7. Jump to func_addr (now fully decrypted)

        Args:
            cave_addr: Address where this stub will be placed
            func_addr: Address of the encrypted function
            func_size: Total size of the function
            key_byte: Single-byte XOR key
            saved_prologue: Original 5 bytes from func_addr (before jmp overwrite)

        Returns:
            Raw machine code bytes for the stub
        """
        page_size = 0x1000
        page_addr = func_addr & ~(page_size - 1)
        # Cover the case where the function spans a page boundary
        pages_needed = ((func_addr + func_size - page_addr) + page_size - 1) // page_size
        mprotect_size = pages_needed * page_size

        decrypt_start = func_addr + 5
        decrypt_size = func_size - 5

        stub = bytearray()

        # Preserve the complete caller-saved input set while the decryptor
        # prepares and performs the mprotect syscall.
        stub += b"\x50"  # push rax
        stub += b"\x51"  # push rcx
        stub += b"\x52"  # push rdx
        stub += b"\x57"  # push rdi
        stub += b"\x56"  # push rsi
        stub += b"\x41\x50"  # push r8
        stub += b"\x41\x51"  # push r9
        stub += b"\x41\x52"  # push r10
        stub += b"\x41\x53"  # push r11

        if mprotect_stub_addr is not None:
            # Keep one aligned save area around both Darwin mprotect calls.
            # The imported function may clobber caller-saved vector registers.
            stub += b"\x48\x81\xec" + struct.pack("<I", _XMM_SAVE_SIZE_BYTES)
            for index in range(_XMM_REGISTER_COUNT):
                rex = b"\x44" if index >= _XMM_LOW_REGISTER_COUNT else b""
                stub += b"\xf3" + rex + b"\x0f\x7f" + bytes((0x84 | ((index & 7) << 3), 0x24))
                stub += struct.pack("<I", index * _XMM_REGISTER_SIZE_BYTES)

        failure_displacements: list[int] = []

        def append_mprotect(protection: int) -> None:
            stub.extend(b"\x48\xbf" + struct.pack("<Q", page_addr))
            stub.extend(b"\x48\xbe" + struct.pack("<Q", mprotect_size))
            stub.extend(b"\xba" + struct.pack("<I", protection))
            if mprotect_stub_addr is None:
                # Linux SYS_mprotect; negative errno is reported in EAX.
                stub.extend(b"\xb8" + struct.pack("<I", 10))
                stub.extend(b"\x0f\x05")
            else:
                # Darwin uses an imported libSystem mprotect thunk.
                stub.extend(b"\x48\xb8" + struct.pack("<Q", mprotect_stub_addr))
                stub.extend(b"\xff\xd0")  # call rax

            # Linux returns a negative errno and Darwin's mprotect returns -1.
            # Either failure must stop execution before encrypted or RWX code
            # can be reached as a normal function.
            stub.extend(b"\x85\xc0\x0f\x88")  # test eax, eax; js rel32
            failure_displacements.append(len(stub))
            stub.extend(b"\x00\x00\x00\x00")

        append_mprotect(7)  # PROT_READ | PROT_WRITE | PROT_EXEC

        # --- Restore original 5-byte prologue at func_addr ---
        # mov rsi, func_addr
        stub += b"\x48\xbe" + struct.pack("<Q", func_addr)
        for i, byte_val in enumerate(saved_prologue):
            # mov byte [rsi + i], byte_val
            stub += b"\xc6\x46" + struct.pack("b", i) + struct.pack("B", byte_val)

        # --- XOR decrypt loop over func_addr+5 .. func_addr+func_size ---
        if decrypt_size > 0:
            # lea rsi, [func_addr + 5]  => mov rsi, imm64
            stub += b"\x48\xbe" + struct.pack("<Q", decrypt_start)
            # mov ecx, decrypt_size
            stub += b"\xb9" + struct.pack("<I", decrypt_size)
            # XOR loop:
            # .loop:
            #   xor byte [rsi], key_byte   ; 80 36 <key>
            #   inc rsi                     ; 48 ff c6
            #   dec ecx                     ; ff c9
            #   jnz .loop                   ; 75 f6 (-10)
            loop_body = (
                b"\x80\x36"
                + struct.pack("B", key_byte)  # xor byte [rsi], key
                + b"\x48\xff\xc6"  # inc rsi
                + b"\xff\xc9"  # dec ecx
            )
            jnz_offset = -(len(loop_body) + 2)  # +2 for jnz itself
            loop_body += b"\x75" + struct.pack("b", jnz_offset)
            stub += loop_body

        append_mprotect(5)  # Restore the ELF/Mach-O text page to PROT_READ | PROT_EXEC.

        if mprotect_stub_addr is not None:
            for index in range(_XMM_REGISTER_COUNT):
                rex = b"\x44" if index >= _XMM_LOW_REGISTER_COUNT else b""
                stub += b"\xf3" + rex + b"\x0f\x6f" + bytes((0x84 | ((index & 7) << 3), 0x24))
                stub += struct.pack("<I", index * _XMM_REGISTER_SIZE_BYTES)
            stub += b"\x48\x81\xc4" + struct.pack("<I", _XMM_SAVE_SIZE_BYTES)

        # Restore the entry register state before transferring control. The
        # original function must observe the same ABI inputs as before.
        stub += b"\x41\x5b"  # pop r11
        stub += b"\x41\x5a"  # pop r10
        stub += b"\x41\x59"  # pop r9
        stub += b"\x41\x58"  # pop r8
        stub += b"\x5e"  # pop rsi
        stub += b"\x5f"  # pop rdi
        stub += b"\x5a"  # pop rdx
        stub += b"\x59"  # pop rcx
        stub += b"\x58"  # pop rax

        # Skip the failure trap on success; failed mprotect branches enter UD2.
        stub += b"\xeb\x02\x0f\x0b"
        failure_trap_offset = len(stub) - 2

        # --- Jump to original function (now decrypted) ---
        jmp_target = func_addr
        # Offset is relative to the address after the jmp instruction
        jmp_from = cave_addr + len(stub) + _RELATIVE_JUMP_SIZE_BYTES
        rel_offset = jmp_target - jmp_from
        if rel_offset < _SIGNED_32_MIN or rel_offset > _SIGNED_32_MAX:
            logger.debug(f"Stub jmp rel32 out of range ({rel_offset}) for func 0x{func_addr:x}; skipping")
            return None
        stub += b"\xe9" + struct.pack("<i", rel_offset)

        for displacement_offset in failure_displacements:
            displacement = failure_trap_offset - (displacement_offset + 4)
            if not _SIGNED_32_MIN <= displacement <= _SIGNED_32_MAX:
                return None
            struct.pack_into("<i", stub, displacement_offset, displacement)

        return bytes(stub)

    def _build_xor_decrypt_stub_macho_x64(  # noqa: PLR0913
        self,
        cave_addr: int,
        func_addr: int,
        func_size: int,
        key_byte: int,
        saved_prologue: bytes,
        *,
        runtime_base: int,
        analysis_base: int,
        mprotect_stub_addr: int,
    ) -> bytes | None:
        """Build the x64 decryptor using a fixed Mach-O image's mprotect stub."""
        if runtime_base <= 0 or mprotect_stub_addr <= 0:
            return None
        runtime_cave = self._macho_runtime_address(cave_addr, runtime_base, analysis_base)
        runtime_function = self._macho_runtime_address(func_addr, runtime_base, analysis_base)
        if runtime_cave is None or runtime_function is None:
            return None
        return self._build_xor_decrypt_stub(
            cave_addr=runtime_cave,
            func_addr=runtime_function,
            func_size=func_size,
            key_byte=key_byte,
            saved_prologue=saved_prologue,
            mprotect_stub_addr=mprotect_stub_addr,
        )

    @staticmethod
    def _build_xor_decrypt_stub_macho_i386(  # noqa: PLR0911, PLR0913
        cave_addr: int,
        func_addr: int,
        func_size: int,
        key_byte: int,
        saved_prologue: bytes,
        *,
        runtime_base: int,
        analysis_base: int,
        mprotect_stub_addr: int,
    ) -> bytes | None:
        """Build a cdecl i386 stub for a fixed Mach-O image's imported mprotect.

        The stub restores RX permissions after decryption and traps if either
        modeled mprotect call fails. The import itself is resolved by dyld in a
        native process; preview tests provide an explicit Unicorn import hook.
        """
        if not (0 <= runtime_base <= _MAX_U32):
            return None
        runtime_cave = SelfModifyingCodePass._macho_runtime_address(cave_addr, runtime_base, analysis_base)
        runtime_function = SelfModifyingCodePass._macho_runtime_address(func_addr, runtime_base, analysis_base)
        if runtime_cave is None or runtime_function is None:
            return None
        if not all(0 <= addr <= _MAX_U32 for addr in (runtime_cave, runtime_function, mprotect_stub_addr)):
            return None
        if not (0 <= key_byte <= _MAX_U8 and len(saved_prologue) == _RELATIVE_JUMP_SIZE_BYTES):
            return None
        if not (0 < func_size <= _MAX_U32 and runtime_function + func_size <= _U32_ADDRESS_LIMIT):
            return None
        page_size = 0x1000
        page_address = runtime_function & ~(page_size - 1)
        page_length = ((runtime_function + func_size - page_address + page_size - 1) // page_size) * page_size
        decrypt_start = runtime_function + _RELATIVE_JUMP_SIZE_BYTES
        decrypt_size = func_size - _RELATIVE_JUMP_SIZE_BYTES
        if page_length > _MAX_U32:
            return None

        stub = bytearray(b"\x9c\x60")  # pushfd; pushad
        failure_branches: list[int] = []

        def append_mprotect(protection: int) -> bool:
            # Darwin i386 mprotect(addr, len, prot) uses cdecl.
            stub.extend(b"\x6a" + bytes((protection,)))
            stub.extend(b"\x68" + struct.pack("<I", page_length))
            stub.extend(b"\x68" + struct.pack("<I", page_address))
            next_ip = runtime_cave + len(stub) + _RELATIVE_JUMP_SIZE_BYTES
            displacement = mprotect_stub_addr - next_ip
            if not _SIGNED_32_MIN <= displacement <= _SIGNED_32_MAX:
                return False
            stub.extend(b"\xe8" + struct.pack("<i", displacement))
            stub.extend(b"\x83\xc4\x0c\x85\xc0")  # add esp, 12; test eax, eax
            stub.extend(b"\x0f\x85\x00\x00\x00\x00")  # jne failure
            failure_branches.append(len(stub) - 4)
            return True

        if not append_mprotect(7):  # PROT_READ | PROT_WRITE | PROT_EXEC
            return None
        for index, value in enumerate(saved_prologue):
            stub.extend(b"\xc6\x05" + struct.pack("<I", runtime_function + index) + bytes((value,)))
        for index in range(decrypt_size):
            stub.extend(b"\x80\x35" + struct.pack("<I", decrypt_start + index) + bytes((key_byte,)))
        if not append_mprotect(5):  # PROT_READ | PROT_EXEC
            return None

        stub.extend(b"\x61\x9d")  # popad; popfd
        return_offset = len(stub)
        next_ip = runtime_cave + return_offset + _RELATIVE_JUMP_SIZE_BYTES
        displacement = runtime_function - next_ip
        if not _SIGNED_32_MIN <= displacement <= _SIGNED_32_MAX:
            return None
        stub.extend(b"\xe9" + struct.pack("<i", displacement))
        failure_offset = len(stub)
        stub.extend(b"\x0f\x0b")  # ud2: never execute encrypted code on API failure
        for branch_offset in failure_branches:
            branch_ip = runtime_cave + branch_offset + _RELATIVE_CONDITIONAL_JUMP_SIZE_BYTES
            struct.pack_into("<i", stub, branch_offset, runtime_cave + failure_offset - branch_ip)
        return bytes(stub)

    @staticmethod
    def _build_xor_decrypt_stub_x86(
        cave_addr: int,
        func_addr: int,
        func_size: int,
        key_byte: int,
        saved_prologue: bytes,
    ) -> bytes | None:
        """Build an i386 Linux decryptor using the int 0x80 mprotect ABI."""
        if not (0 <= func_addr <= _MAX_U32 and 0 <= cave_addr <= _MAX_U32):
            return None
        if not (0 <= key_byte <= _MAX_U8 and len(saved_prologue) == _RELATIVE_JUMP_SIZE_BYTES):
            return None
        if not (0 < func_size <= _MAX_U32 and func_addr + func_size <= _U32_ADDRESS_LIMIT):
            return None

        page_size = 0x1000
        page_addr = func_addr & ~(page_size - 1)
        pages_needed = ((func_addr + func_size - page_addr) + page_size - 1) // page_size
        mprotect_size = pages_needed * page_size
        decrypt_start = func_addr + _RELATIVE_JUMP_SIZE_BYTES
        decrypt_size = func_size - _RELATIVE_JUMP_SIZE_BYTES
        if not (0 < mprotect_size <= _MAX_U32):
            return None

        stub = bytearray(b"\x9c\x60")  # pushfd; pushad
        stub += b"\xbb" + struct.pack("<I", page_addr)  # mov ebx, page_addr
        stub += b"\xb9" + struct.pack("<I", mprotect_size)  # mov ecx, page count
        stub += b"\xba\x07\x00\x00\x00"  # mov edx, PROT_READ|WRITE|EXEC
        stub += b"\xb8\x7d\x00\x00\x00\xcd\x80"  # mprotect (i386 syscall 125)
        stub += b"\xbf" + struct.pack("<I", func_addr)  # mov edi, function
        for byte_val in saved_prologue:
            stub += b"\xc6\x07" + struct.pack("B", byte_val)  # mov byte [edi], imm8
            stub += b"\x47"  # inc edi

        if decrypt_size > 0:
            stub += b"\xbe" + struct.pack("<I", decrypt_start)  # mov esi, decrypt_start
            stub += b"\xb9" + struct.pack("<I", decrypt_size)  # mov ecx, decrypt_size
            # xor byte [esi], key; inc esi; dec ecx; jnz loop
            loop = b"\x80\x36" + struct.pack("B", key_byte) + b"\x46\x49\x75\xf9"
            stub += loop

        stub += b"\x61\x9d"  # popad; popfd
        rel_offset = func_addr - (cave_addr + len(stub) + _RELATIVE_JUMP_SIZE_BYTES)
        if not _SIGNED_32_MIN <= rel_offset <= _SIGNED_32_MAX:
            return None
        stub += b"\xe9" + struct.pack("<i", rel_offset)
        return bytes(stub)

    @staticmethod
    def _build_xor_decrypt_stub_pe_x86(  # noqa: PLR0911, PLR0912, PLR0913, PLR0915
        cave_addr: int,
        func_addr: int,
        func_size: int,
        key_byte: int,
        saved_prologue: bytes,
        *,
        image_base: int,
        image_size: int,
        virtual_protect_iat: int,
        address_base: int,
    ) -> bytes | None:
        """Build an i386 Windows stub using the verified VirtualProtect IAT."""
        if not (
            0 <= image_base <= _MAX_U32
            and 0 < image_size <= _U32_ADDRESS_LIMIT - image_base
            and 0 <= virtual_protect_iat <= _MAX_U32
            and address_base in (0, image_base)
        ):
            return None
        if not (0 <= func_addr <= _MAX_U32 and 0 <= cave_addr <= _MAX_U32):
            return None
        if not (0 <= key_byte <= _MAX_U8 and len(saved_prologue) == _RELATIVE_JUMP_SIZE_BYTES):
            return None
        if not (0 < func_size <= _WINDOWS_PAGE_SIZE and func_addr + func_size <= _U32_ADDRESS_LIMIT):
            return None

        image_end = image_base + image_size
        if address_base == image_base:
            func_va, cave_va = func_addr, cave_addr
        else:
            func_va, cave_va = image_base + func_addr, image_base + cave_addr
        if not (image_base <= func_va < image_end and func_va + func_size <= image_end):
            return None
        if not (image_base <= cave_va < image_end and cave_va <= _MAX_U32):
            return None
        if (func_va & (_WINDOWS_PAGE_SIZE - 1)) + func_size > _WINDOWS_PAGE_SIZE:
            return None

        decrypt_start = func_va + _RELATIVE_JUMP_SIZE_BYTES
        decrypt_size = func_size - _RELATIVE_JUMP_SIZE_BYTES
        page_address = func_va & ~(_WINDOWS_PAGE_SIZE - 1)
        stub = bytearray(b"\x9c\x60")  # pushfd; pushad
        stub += b"\x89\xe5"  # mov ebp, esp (restore stack after fxrstor)
        stub += b"\x81\xec" + struct.pack("<I", 544)  # space for aligned FXSAVE and locals
        stub += b"\x83\xe4\xf0"  # and esp, -16
        stub += b"\x0f\xae\x04\x24"  # fxsave [esp]

        def reserve_failure_branch() -> int:
            stub.extend(b"\x0f\x84\x00\x00\x00\x00")  # jz fail
            return len(stub) - 4

        failure_branches: list[int] = []
        stub += b"\xc7\x84\x24" + struct.pack("<I", 512) + b"\x00\x00\x00\x00"
        stub += b"\x8d\x84\x24" + struct.pack("<I", 512)  # lea eax, [esp + 512]
        stub += b"\x50"  # push old-protection pointer
        stub += b"\x68\x40\x00\x00\x00"  # push PAGE_EXECUTE_READWRITE
        stub += b"\x68" + struct.pack("<I", func_size)  # push size
        stub += b"\x68" + struct.pack("<I", page_address)  # push page address
        stub += b"\xff\x15" + struct.pack("<I", virtual_protect_iat)  # call [VirtualProtect IAT]
        stub += b"\x85\xc0"  # test eax, eax
        failure_branches.append(reserve_failure_branch())

        stub += b"\xbf" + struct.pack("<I", func_va)  # mov edi, function
        for byte_val in saved_prologue:
            stub += b"\xc6\x07" + struct.pack("B", byte_val)  # mov byte [edi], imm8
            stub += b"\x47"  # inc edi

        if decrypt_size:
            stub += b"\xbe" + struct.pack("<I", decrypt_start)  # mov esi, decrypt_start
            stub += b"\xb9" + struct.pack("<I", decrypt_size)  # mov ecx, decrypt_size
            stub += b"\x80\x36" + struct.pack("B", key_byte) + b"\x46\x49\x75\xf9"

        # Restore the protection value saved by the first VirtualProtect call.
        stub += b"\x8b\x84\x24" + struct.pack("<I", 512)  # mov eax, [esp + 512]
        stub += b"\xc7\x84\x24" + struct.pack("<I", 516) + b"\x00\x00\x00\x00"
        stub += b"\x8d\x8c\x24" + struct.pack("<I", 516)  # lea ecx, [esp + 516]
        stub += b"\x51"  # push old-protection output pointer
        stub += b"\x50"  # push original protection
        stub += b"\x68" + struct.pack("<I", func_size)
        stub += b"\x68" + struct.pack("<I", page_address)
        stub += b"\xff\x15" + struct.pack("<I", virtual_protect_iat)
        stub += b"\x85\xc0"
        failure_branches.append(reserve_failure_branch())

        stub += b"\x0f\xae\x0c\x24"  # fxrstor [esp]
        stub += b"\x89\xec"  # mov esp, ebp
        stub += b"\x61\x9d"  # popad; popfd
        rel_offset = func_va - (cave_va + len(stub) + _RELATIVE_JUMP_SIZE_BYTES)
        if not _SIGNED_32_MIN <= rel_offset <= _SIGNED_32_MAX:
            return None
        stub += b"\xe9" + struct.pack("<i", rel_offset)

        # Distinct traps identify whether changing or restoring page protection failed.
        failure_addresses = (len(stub), len(stub) + 3)
        stub += b"\xcc\xeb\xfd"  # breakpoint; loop if execution resumes
        stub += b"\x0f\x0b\xeb\xfc"  # invalid opcode; loop if execution resumes
        for displacement_offset, failure_address in zip(failure_branches, failure_addresses, strict=True):
            struct.pack_into("<i", stub, displacement_offset, failure_address - (displacement_offset + 4))
        return bytes(stub)

    @staticmethod
    def _build_xor_decrypt_stub_pe_x64(  # noqa: PLR0911, PLR0912, PLR0913, PLR0915
        cave_addr: int,
        func_addr: int,
        func_size: int,
        key_byte: int,
        saved_prologue: bytes,
        *,
        image_base: int,
        image_size: int,
        virtual_protect_iat: int,
        address_base: int,
    ) -> bytes | None:
        """Build a Win64 decryptor that preserves entry state and restores page protection."""
        if not (
            0 < image_base <= _MAX_U64
            and 0 < image_size <= _U64_ADDRESS_LIMIT - image_base
            and 0 < virtual_protect_iat <= _MAX_U64
            and address_base in (0, image_base)
        ):
            return None
        if not (0 <= key_byte <= _MAX_U8 and len(saved_prologue) == _RELATIVE_JUMP_SIZE_BYTES):
            return None
        if not (0 < func_size <= _WINDOWS_PAGE_SIZE and func_size > _RELATIVE_JUMP_SIZE_BYTES):
            return None

        image_end = image_base + image_size
        if address_base == image_base:
            func_va, cave_va = func_addr, cave_addr
        else:
            if not (0 <= func_addr < image_size and 0 <= cave_addr < image_size):
                return None
            func_va, cave_va = image_base + func_addr, image_base + cave_addr
        if not (image_base <= func_va < image_end and func_va + func_size <= image_end):
            return None
        if not (image_base <= cave_va < image_end):
            return None
        if (func_va & (_WINDOWS_PAGE_SIZE - 1)) + func_size > _WINDOWS_PAGE_SIZE:
            return None

        decrypt_start = func_va + _RELATIVE_JUMP_SIZE_BYTES
        decrypt_size = func_size - _RELATIVE_JUMP_SIZE_BYTES
        page_address = func_va & ~(_WINDOWS_PAGE_SIZE - 1)
        stub = bytearray(b"\x9c")  # pushfq
        stub += b"\x50\x51\x52\x57\x56\x55"  # save rax, rcx, rdx, rdi, rsi, rbp
        stub += b"\x41\x50\x41\x51\x41\x52\x41\x53"  # save r8-r11
        stub += b"\x48\x81\xec" + struct.pack("<I", 576)  # aligned locals and Win64 shadow space
        stub += b"\x48\x0f\xae\x44\x24\x20"  # fxsave64 [rsp + 32]

        def reserve_failure_branch() -> int:
            stub.extend(b"\x0f\x84\x00\x00\x00\x00")  # jz fail
            return len(stub) - 4

        def append_virtual_protect_call() -> bool:
            call_offset = len(stub)
            stub.extend(b"\xff\x15\x00\x00\x00\x00")  # call qword ptr [rip + disp32]
            displacement = virtual_protect_iat - (cave_va + call_offset + 6)
            if not _SIGNED_32_MIN <= displacement <= _SIGNED_32_MAX:
                return False
            struct.pack_into("<i", stub, call_offset + 2, displacement)
            return True

        failure_branches: list[int] = []
        stub += b"\xc7\x84\x24\x20\x02\x00\x00\x00\x00\x00\x00"  # old protection = 0
        stub += b"\x48\xb9" + struct.pack("<Q", page_address)  # rcx = page
        stub += b"\xba" + struct.pack("<I", func_size)  # edx = region size
        stub += b"\x41\xb8\x40\x00\x00\x00"  # r8d = PAGE_EXECUTE_READWRITE
        stub += b"\x4c\x8d\x8c\x24\x20\x02\x00\x00"  # r9 = &old protection
        if not append_virtual_protect_call():
            return None
        stub += b"\x85\xc0\x0f\x84\x00\x00\x00\x00"  # test eax,eax; jz fail
        failure_branches.append(len(stub) - 4)

        stub += b"\x48\xbf" + struct.pack("<Q", func_va)  # rdi = function
        for byte_val in saved_prologue:
            stub += b"\xc6\x07" + struct.pack("B", byte_val)  # restore original prologue
            stub += b"\x48\xff\xc7"  # inc rdi

        stub += b"\x48\xbe" + struct.pack("<Q", decrypt_start)  # rsi = encrypted body
        stub += b"\xb9" + struct.pack("<I", decrypt_size)  # ecx = byte count
        stub += b"\x80\x36" + struct.pack("B", key_byte) + b"\x48\xff\xc6\xff\xc9\x75\xf6"

        stub += b"\x8b\x84\x24\x20\x02\x00\x00"  # eax = original protection
        stub += b"\xc7\x84\x24\x24\x02\x00\x00\x00\x00\x00\x00"  # zero output
        stub += b"\x4c\x8d\x8c\x24\x24\x02\x00\x00"  # r9 = &restore output
        stub += b"\x48\xb9" + struct.pack("<Q", page_address)  # rcx = page
        stub += b"\xba" + struct.pack("<I", func_size)  # edx = region size
        stub += b"\x41\x89\xc0"  # r8d = original protection
        if not append_virtual_protect_call():
            return None
        stub += b"\x85\xc0\x0f\x84\x00\x00\x00\x00"  # test eax,eax; jz fail
        failure_branches.append(len(stub) - 4)

        stub += b"\x48\x0f\xae\x4c\x24\x20"  # fxrstor64 [rsp + 32]
        stub += b"\x48\x81\xc4" + struct.pack("<I", 576)  # release locals and shadow space
        stub += b"\x41\x5b\x41\x5a\x41\x59\x41\x58"  # restore r11-r8
        stub += b"\x5d\x5e\x5f\x5a\x59\x58\x9d"  # restore rbp,rsi,rdi,rdx,rcx,rax,flags
        rel_offset = func_va - (cave_va + len(stub) + _RELATIVE_JUMP_SIZE_BYTES)
        if not _SIGNED_32_MIN <= rel_offset <= _SIGNED_32_MAX:
            return None
        stub += b"\xe9" + struct.pack("<i", rel_offset)

        failure_addresses = (len(stub), len(stub) + 3)
        stub += b"\xcc\xeb\xfd"  # first protection change failed
        stub += b"\x0f\x0b\xeb\xfc"  # protection restoration failed
        for displacement_offset, failure_address in zip(failure_branches, failure_addresses, strict=True):
            struct.pack_into("<i", stub, displacement_offset, failure_address - (displacement_offset + 4))
        return bytes(stub)

    @staticmethod
    def _write_transformation(  # noqa: PLR0913, PLR0917
        binary: Any,
        func_addr: int,
        cave_addr: int,
        stub_bytes: bytes,
        encrypted_body: bytes,
        original_function: bytes,
    ) -> bytes | None:
        """Install the decryptor, encrypted body, and entry jump transactionally."""
        jump_offset = cave_addr - (func_addr + _RELATIVE_JUMP_SIZE_BYTES)
        if not _SIGNED_32_MIN <= jump_offset <= _SIGNED_32_MAX:
            logger.debug(f"func->cave jmp rel32 out of range ({jump_offset}) for func 0x{func_addr:x}; skipping")
            return None

        if len(original_function) != _RELATIVE_JUMP_SIZE_BYTES + len(encrypted_body):
            logger.error("Refusing self-modifying write with mismatched original and encrypted function sizes")
            return None

        original_cave = binary.read_bytes(cave_addr, len(stub_bytes))
        if (
            len(original_cave) != len(stub_bytes)
            or binary.read_bytes(func_addr, len(original_function)) != original_function
        ):
            logger.debug(f"Could not snapshot complete code cave at 0x{cave_addr:x}")
            return None

        jump_bytes = b"\xe9" + struct.pack("<i", jump_offset)
        original_entry = original_function[:_RELATIVE_JUMP_SIZE_BYTES]
        original_body = original_function[_RELATIVE_JUMP_SIZE_BYTES:]
        writes = (
            (cave_addr, stub_bytes, original_cave, "stub"),
            (func_addr + _RELATIVE_JUMP_SIZE_BYTES, encrypted_body, original_body, "encrypted body"),
            (func_addr, jump_bytes, original_entry, "entry jump"),
        )
        attempted: list[tuple[int, bytes, str]] = []

        def rollback() -> None:
            failures: list[Exception] = []
            for address, original, label in reversed(attempted):
                try:
                    binary.write_bytes(address, original)
                    restored = binary.read_bytes(address, len(original)) == original
                except Exception as error:
                    restored = False
                    failures.append(error)
                if not restored:
                    failures.append(OSError(f"self-modifying-code {label} rollback failed at 0x{address:x}"))
            if failures:
                rollback_error = MutationRollbackError(
                    "Self-modifying-code rollback could not verify all modified bytes; binary must not be saved"
                )
                raise rollback_error from failures[0]

        for address, replacement, original, label in writes:
            attempted.append((address, original, label))
            try:
                write_succeeded = binary.write_bytes(address, replacement)
                write_matches = binary.read_bytes(address, len(replacement)) == replacement
            except Exception as error:
                try:
                    rollback()
                except MutationRollbackError as rollback_error:
                    raise rollback_error from error
                raise
            if not write_succeeded or not write_matches:
                logger.debug("Failed to verify self-modifying-code %s write at 0x%x", label, address)
                rollback()
                return None
        return jump_bytes

    def apply(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0912, PLR0915
        """
        Apply self-modifying code transformation.

        Encrypts selected functions in-place with XOR, writes a decryption
        stub into a code cave, and patches the function entry to jump to
        the stub. At runtime, the stub decrypts the function and transfers
        control to it.

        Args:
            binary: Binary to transform

        Returns:
            Statistics dictionary
        """
        self._reset_random()
        logger.info("Applying self-modifying code transformation")

        injector = CodeCaveInjector(binary)
        try:
            image_info = binary.r2.cmdj("ij") or {}
        except (AttributeError, OSError, RuntimeError, ValueError):
            image_info = {}
        image_format = str((image_info.get("core") or {}).get("format", "")).lower()
        try:
            macho_analysis_base = int((image_info.get("bin") or {}).get("baddr", 0))
        except (TypeError, ValueError):
            macho_analysis_base = -1
        pe_armnt_runtime_info = self._pe_armnt_runtime_info(binary) if image_format.startswith("pe") else None
        pe_arm64_runtime_info = self._pe_arm64_runtime_info(binary) if image_format.startswith("pe") else None
        pe_x86_runtime_info = self._pe_x86_runtime_info(binary) if image_format.startswith("pe") else None
        pe_x64_runtime_info = self._pe_x64_runtime_info(binary) if image_format.startswith("pe") else None
        macho_i386_runtime_info = self._macho_i386_runtime_info(binary) if image_format.startswith("mach") else None
        macho_runtime_info = self._macho_x64_runtime_info(binary) if image_format.startswith("mach") else None
        macho_arm64_runtime_info = self._macho_arm64_runtime_info(binary) if image_format.startswith("mach") else None
        macho_arm32_runtime_info = self._macho_arm32_runtime_info(binary) if image_format.startswith("mach") else None
        macho_arm32_address_bias = (
            self._macho_arm32_address_bias(binary, macho_arm32_runtime_info[0])
            if macho_arm32_runtime_info is not None
            else None
        )
        elf_arm32 = image_format.startswith("elf") and self._elf_arm32_runtime_supported(binary)
        elf_arm64 = image_format.startswith("elf") and self._elf_arm64_runtime_supported(binary)
        if (elf_arm32 or elf_arm64) and not self.config.get("single_threaded_initialization", False):
            logger.warning("ELF ARM self-modification requires single_threaded_initialization=True")
            return {
                "functions_encrypted": 0,
                "total_bytes_encrypted": 0,
                "encryption_scheme": self.encryption_scheme.value,
                "key_size": self.key_size,
                "polymorphic": self.polymorphic,
                "average_stub_size": 0,
                "skipped": True,
                "reason": "single-threaded initialization opt-in is required",
            }
        armnt_thumb = pe_armnt_runtime_info is not None
        pe_arm64 = pe_arm64_runtime_info is not None
        macho_arm64 = macho_arm64_runtime_info is not None
        macho_arm32 = macho_arm32_runtime_info is not None and macho_arm32_address_bias is not None
        build_stub: Any
        if image_format.startswith("pe") and pe_armnt_runtime_info is not None:
            image_base, image_size, virtual_protect_iat, address_base = pe_armnt_runtime_info
            build_stub = partial(
                self._build_xor_decrypt_stub_pe_armnt,
                image_base=image_base,
                image_size=image_size,
                virtual_protect_iat=virtual_protect_iat,
                address_base=address_base,
            )
        elif image_format.startswith("pe") and pe_arm64_runtime_info is not None:
            (
                image_base,
                image_size,
                virtual_protect_iat,
                flush_instruction_cache_iat,
                address_base,
            ) = pe_arm64_runtime_info
            build_stub = partial(
                self._build_xor_decrypt_stub_pe_arm64,
                image_base=image_base,
                image_size=image_size,
                virtual_protect_iat=virtual_protect_iat,
                flush_instruction_cache_iat=flush_instruction_cache_iat,
                address_base=address_base,
            )
        elif image_format.startswith("pe") and pe_x86_runtime_info is not None:
            image_base, image_size, virtual_protect_iat, address_base = pe_x86_runtime_info
            build_stub = partial(
                self._build_xor_decrypt_stub_pe_x86,
                image_base=image_base,
                image_size=image_size,
                virtual_protect_iat=virtual_protect_iat,
                address_base=address_base,
            )
        elif image_format.startswith("pe") and pe_x64_runtime_info is not None:
            image_base, image_size, virtual_protect_iat, address_base = pe_x64_runtime_info
            build_stub = partial(
                self._build_xor_decrypt_stub_pe_x64,
                image_base=image_base,
                image_size=image_size,
                virtual_protect_iat=virtual_protect_iat,
                address_base=address_base,
            )
        elif image_format.startswith("mach") and macho_runtime_info is not None:
            runtime_base, mprotect_stub_addr = macho_runtime_info
            build_stub = partial(
                self._build_xor_decrypt_stub_macho_x64,
                runtime_base=runtime_base,
                analysis_base=macho_analysis_base,
                mprotect_stub_addr=mprotect_stub_addr,
            )
        elif image_format.startswith("mach") and macho_i386_runtime_info is not None:
            runtime_base, mprotect_stub_offset = macho_i386_runtime_info
            mprotect_stub_addr = runtime_base + mprotect_stub_offset
            build_stub = partial(
                self._build_xor_decrypt_stub_macho_i386,
                runtime_base=runtime_base,
                analysis_base=macho_analysis_base,
                mprotect_stub_addr=mprotect_stub_addr,
            )
        elif image_format.startswith("mach") and macho_arm64_runtime_info is not None:
            runtime_base, mprotect_stub_addr, icache_stub_addr = macho_arm64_runtime_info
            build_stub = partial(
                self._build_xor_decrypt_stub_macho_arm64,
                runtime_base=runtime_base,
                mprotect_stub_addr=mprotect_stub_addr,
                icache_stub_addr=icache_stub_addr,
            )
        elif (
            image_format.startswith("mach")
            and macho_arm32_runtime_info is not None
            and macho_arm32_address_bias is not None
        ):
            runtime_base, mprotect_stub_offset, icache_stub_offset = macho_arm32_runtime_info
            build_stub = partial(
                self._build_xor_decrypt_stub_macho_arm32,
                runtime_base=runtime_base,
                runtime_address_bias=macho_arm32_address_bias,
                mprotect_stub_addr=runtime_base + mprotect_stub_offset,
                icache_stub_addr=runtime_base + icache_stub_offset,
            )
        elif elf_arm64:
            build_stub = self._build_xor_decrypt_stub_elf_arm64
        elif elf_arm32:
            try:
                runtime_bias = self._elf_arm32_runtime_bias(binary, binary.path.read_bytes())
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                runtime_bias = -1
            build_stub = partial(self._build_xor_decrypt_stub_elf_arm32, runtime_bias=runtime_bias)
        elif self._position_fixed_image_bits(binary) == ARCH_BITS_32:
            build_stub = self._build_xor_decrypt_stub_x86
        else:
            build_stub = self._build_xor_decrypt_stub
        encryptable = self._find_encryptable_functions(binary)
        encrypted_count = 0
        total_size = 0
        stub_sizes: list[int] = []

        for func in encryptable:
            if encrypted_count >= self.max_functions:
                break

            if not random.chance(self.probability):
                continue

            func_addr = func.get("addr", 0)
            func_size = func.get("size", 0)

            can_encrypt = (
                self._can_encrypt_thumb_function(binary, func_addr, func_size)
                if armnt_thumb
                else (
                    self._can_encrypt_elf_arm32_function(binary, func_addr, func_size)
                    if elf_arm32
                    else (
                        self._can_encrypt_macho_arm32_function(binary, func_addr, func_size)
                        if macho_arm32
                        else (
                            self._can_encrypt_arm64_function(binary, func_addr, func_size)
                            if pe_arm64
                            else (
                                self._can_encrypt_macho_arm64_function(binary, func_addr, func_size)
                                if macho_arm64
                                else (
                                    self._can_encrypt_elf_arm64_function(binary, func_addr, func_size)
                                    if elf_arm64
                                    else self._can_encrypt_function(binary, func_addr, func_size)
                                )
                            )
                        )
                    )
                )
            )
            if not can_encrypt:
                logger.debug("Skipping function at 0x%x: entry patch precondition is unproven", func_addr)
                continue

            key = self._generate_key(size=1)
            key_byte = key[0]

            try:
                original_bytes = binary.read_bytes(func_addr, func_size)
            except Exception as e:
                logger.debug(f"Could not read function at 0x{func_addr:x}: {e}")
                continue

            entry_patch_size = (
                _THUMB_ENTRY_PATCH_SIZE_BYTES
                if armnt_thumb or pe_arm64 or macho_arm64 or macho_arm32 or elf_arm64 or elf_arm32
                else _RELATIVE_JUMP_SIZE_BYTES
            )
            if not original_bytes or len(original_bytes) < entry_patch_size:
                continue

            saved_prologue = original_bytes[:entry_patch_size]

            body_bytes = original_bytes[entry_patch_size:]
            encrypted_body = self._encrypt_data(body_bytes, key, EncryptionScheme.XOR_KEY)

            # Build a provisional stub only to measure its size before a
            # cave is known. The size is constant regardless of cave_addr
            # (the final jmp is always a 5-byte rel32), so pass
            # cave_addr=func_addr: that keeps the provisional rel32 in
            # range (a dummy cave_addr=0 would make rel_offset ~= func_addr
            # and overflow int32 for any high-address binary).
            provisional_stub = build_stub(
                cave_addr=func_addr,
                func_addr=func_addr,
                func_size=func_size,
                key_byte=key_byte,
                saved_prologue=saved_prologue,
            )
            if provisional_stub is None:
                continue
            stub_size = len(provisional_stub)

            # Find a code cave for the stub
            if elf_arm32:
                cave = self._find_elf_arm32_cave(injector, binary, func_addr, stub_size)
            elif macho_arm64:
                cave = self._find_macho_arm64_cave(injector, binary, func_addr, stub_size)
            elif elf_arm64:
                cave = self._find_elf_arm64_cave(injector, binary, func_addr, stub_size)
            elif macho_arm32:
                cave = self._find_macho_arm32_cave(injector, binary, func_addr, stub_size)
            else:
                cave = injector.find_cave_for_code(stub_size, require_executable=True)
            if cave is None:
                logger.debug(f"No code cave ({stub_size} bytes) for function at 0x{func_addr:x}")
                continue

            cave_addr = cave.address

            # Rebuild stub with the real cave_addr (updates the final jmp offset)
            stub_bytes = build_stub(
                cave_addr=cave_addr,
                func_addr=func_addr,
                func_size=func_size,
                key_byte=key_byte,
                saved_prologue=saved_prologue,
            )
            if stub_bytes is None:
                continue

            original_cave = b""
            if armnt_thumb or pe_arm64 or image_format.startswith("mach"):
                try:
                    original_cave = binary.read_bytes(cave_addr, len(stub_bytes))
                except Exception as error:
                    logger.debug("Could not snapshot decryptor cave at 0x%x: %s", cave_addr, error)
                    continue
                if len(original_cave) != len(stub_bytes):
                    continue

            jmp_bytes = (
                self._write_transformation_pe_armnt(
                    binary,
                    func_addr,
                    cave_addr,
                    stub_bytes,
                    encrypted_body,
                    original_bytes,
                )
                if armnt_thumb
                else (
                    self._write_transformation_elf_arm32(
                        binary, func_addr, cave_addr, stub_bytes, encrypted_body, original_bytes
                    )
                    if elf_arm32
                    else (
                        self._write_transformation_elf_arm64(
                            binary, func_addr, cave_addr, stub_bytes, encrypted_body, original_bytes
                        )
                        if elf_arm64
                        else (
                            self._write_transformation_macho_arm64(
                                binary, func_addr, cave_addr, stub_bytes, encrypted_body, original_bytes
                            )
                            if macho_arm64
                            else (
                                self._write_transformation_macho_arm32(
                                    binary, func_addr, cave_addr, stub_bytes, encrypted_body, original_bytes
                                )
                                if macho_arm32
                                else (
                                    self._write_transformation_pe_arm64(
                                        binary, func_addr, cave_addr, stub_bytes, encrypted_body, original_bytes
                                    )
                                    if pe_arm64
                                    else self._write_transformation(
                                        binary, func_addr, cave_addr, stub_bytes, encrypted_body, original_bytes
                                    )
                                )
                            )
                        )
                    )
                )
            )
            if jmp_bytes is None:
                continue

            # Record the mutation
            record_index = len(self._records)
            record = self._record_mutation(
                function_address=func_addr,
                start_address=func_addr,
                end_address=func_addr + func_size - 1,
                original_bytes=original_bytes,
                mutated_bytes=jmp_bytes + encrypted_body,
                original_disasm=f"function ({func_size} bytes)",
                mutated_disasm=f"encrypted+stub ({func_size} bytes, cave@0x{cave_addr:x})",
                mutation_kind="self_modifying_code",
                metadata={
                    "cave_address": cave_addr,
                    "stub_size": len(stub_bytes),
                    "key": key.hex(),
                    "encryption_scheme": EncryptionScheme.XOR_KEY.value,
                },
            )

            if (armnt_thumb or pe_arm64 or image_format.startswith("mach")) and self._validation_manager is not None:
                try:
                    outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
                except Exception as validation_error:
                    try:
                        if pe_arm64:
                            self._rollback_pe_arm64_mutation(
                                binary, func_addr, original_bytes, cave_addr, original_cave
                            )
                        elif armnt_thumb:
                            self._rollback_pe_armnt_mutation(
                                binary, func_addr, original_bytes, cave_addr, original_cave
                            )
                        else:
                            self._rollback_macho_mutation(binary, func_addr, original_bytes, cave_addr, original_cave)
                    except Exception as rollback_error:
                        del self._records[record_index:]
                        raise rollback_error from validation_error
                    del self._records[record_index:]
                    raise
                if not outcome.passed:
                    try:
                        if pe_arm64:
                            self._rollback_pe_arm64_mutation(
                                binary, func_addr, original_bytes, cave_addr, original_cave
                            )
                        elif armnt_thumb:
                            self._rollback_pe_armnt_mutation(
                                binary, func_addr, original_bytes, cave_addr, original_cave
                            )
                        else:
                            self._rollback_macho_mutation(binary, func_addr, original_bytes, cave_addr, original_cave)
                    finally:
                        del self._records[record_index:]
                    continue

            encrypted_count += 1
            total_size += func_size
            stub_sizes.append(len(stub_bytes))

            logger.debug(
                f"Encrypted function at 0x{func_addr:x}: {func_size} bytes, "
                f"stub at 0x{cave_addr:x} ({len(stub_bytes)} bytes)"
            )

        return {
            "functions_encrypted": encrypted_count,
            "total_bytes_encrypted": total_size,
            "encryption_scheme": self.encryption_scheme.value,
            "key_size": self.key_size,
            "polymorphic": self.polymorphic,
            "average_stub_size": sum(stub_sizes) / max(len(stub_sizes), 1),
        }


__all__ = [
    "DecryptStub",
    "EncryptedSection",
    "EncryptionScheme",
    "SelfModifyingCodePass",
    "add_sub_encrypt",
    "calculate_unpacking_offset",
    "create_packed_binary",
    "generate_polymorphic_stub_x64",
    "generate_xor_decrypt_stub_x64",
    "generate_xor_decrypt_stub_x86",
    "rc4_crypt",
    "rc4_init",
    "rol_encrypt",
    "xor_encrypt",
    "xor_rolling_encrypt",
]
