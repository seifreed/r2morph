"""Pure API hashing resolver assembly generators."""

from __future__ import annotations

import importlib

from r2morph.mutations.api_hashing_hashes import HASH_ALGORITHMS

_SUPPORTED_HASH_ALGORITHMS = {"ror13", "ror7", "djb2", "fnv1a", "crc32"}
_TWO_OPERANDS = 2
_X86_CONDITIONAL_OPCODES = {
    "ja": 0x87,
    "jae": 0x83,
    "jb": 0x82,
    "jbe": 0x86,
    "jc": 0x82,
    "je": 0x84,
    "jg": 0x8F,
    "jge": 0x8D,
    "jl": 0x8C,
    "jle": 0x8E,
    "jne": 0x85,
    "jnc": 0x83,
    "jno": 0x81,
    "jnp": 0x8B,
    "jns": 0x89,
    "jnz": 0x85,
    "jo": 0x80,
    "jp": 0x8A,
    "js": 0x88,
    "jz": 0x84,
}


def _assemble_labeled_x86(source: str, mode: int, base_address: int) -> bytes:  # noqa: PLR0912, PLR0915
    """Assemble Intel syntax and explicitly encode rel32 label branches."""
    try:
        keystone = importlib.import_module("keystone")
    except ImportError as error:  # pragma: no cover - package dependency in supported installs
        raise RuntimeError("API hash resolution requires keystone-engine") from error

    assembler = keystone.Ks(keystone.KS_ARCH_X86, mode)
    entries: list[tuple[str, str, int, bytes | None]] = []
    labels: dict[str, int] = {}
    offset = 0
    for raw_line in source.splitlines():
        line = raw_line.split(";", 1)[0].strip()
        if not line:
            continue
        if line.endswith(":"):
            label = line[:-1]
            if label in labels:
                raise ValueError(f"duplicate API resolver label: {label}")
            labels[label] = offset
            continue
        parts = line.split(None, 1)
        mnemonic = parts[0].lower()
        operand = parts[1].strip() if len(parts) == _TWO_OPERANDS else ""
        if mnemonic == "jmp" and operand.startswith("."):
            entries.append(("branch", operand, 5, None))
            offset += 5
            continue
        if mnemonic in _X86_CONDITIONAL_OPCODES and operand.startswith("."):
            entries.append((mnemonic, operand, 6, None))
            offset += 6
            continue
        encoding, _ = assembler.asm(line, base_address + offset)
        encoded = bytes(encoding)
        entries.append(("bytes", line, len(encoded), encoded))
        offset += len(encoded)

    output = bytearray()
    offset = 0
    for kind, operand, size, item_data in entries:
        if kind == "bytes":
            if item_data is None:
                raise ValueError(f"missing bytes for API resolver instruction: {operand}")
            output.extend(item_data)
        else:
            if operand not in labels:
                raise ValueError(f"unresolved API resolver label: {operand}")
            displacement = labels[operand] - (offset + size)
            if not -(1 << 31) <= displacement < (1 << 31):
                raise ValueError(f"API resolver branch out of range: {operand}")
            encoded_displacement = displacement.to_bytes(4, "little", signed=True)
            if kind == "branch":
                output.extend(b"\xe9" + encoded_displacement)
            else:
                output.extend(bytes((0x0F, _X86_CONDITIONAL_OPCODES[kind])) + encoded_displacement)
        offset += size
    return bytes(output)


def _hash_loop(algorithm: str) -> str:
    """Return x64 instructions that hash the NUL-terminated export name in RCX."""
    if algorithm not in _SUPPORTED_HASH_ALGORITHMS:
        raise ValueError(f"unsupported API hash algorithm: {algorithm}")
    lower = algorithm != "djb2"
    # Keep syntax Intel/Keystone compatible and use labels local to each resolver.
    normalize = (
        """
    cmp dl, 0x41
    jb .hash_normalized
    cmp dl, 0x5a
    ja .hash_normalized
    add dl, 0x20
.hash_normalized:
"""
        if lower
        else ""
    )
    if algorithm in {"ror13", "ror7"}:
        update = f"    ror eax, {13 if algorithm == 'ror13' else 7}\n    add eax, edx\n"
    elif algorithm == "djb2":
        update = "    imul eax, eax, 33\n    add eax, edx\n"
    elif algorithm == "fnv1a":
        update = "    xor eax, edx\n    imul eax, eax, 0x01000193\n"
    else:
        update = """    xor eax, edx
    mov r8d, 8
.crc_bit:
    shr eax, 1
    jnc .crc_next
    xor eax, 0xedb88320
.crc_next:
    dec r8d
    jnz .crc_bit
"""
    finish = "    not eax\n" if algorithm == "crc32" else ""
    initial = {
        "ror13": "xor eax, eax",
        "ror7": "xor eax, eax",
        "djb2": "mov eax, 5381",
        "fnv1a": "mov eax, 0x811c9dc5",
        "crc32": "mov eax, 0xffffffff",
    }[algorithm]
    return (
        "    mov ecx, dword ptr [r13 + rbx*4]\n"
        "    add rcx, rdi\n" + f"    {initial}\n" + ".hash_char:\n"
        "    movzx edx, byte ptr [rcx]\n"
        "    test dl, dl\n"
        "    jz .hash_done\n" + normalize + update + "    inc rcx\n"
        "    jmp .hash_char\n"
        ".hash_done:\n" + finish
    )


def _hash_loop_x86(algorithm: str) -> str:
    """Return x86 instructions that hash the name pointer stored at [esp+64]."""
    if algorithm not in _SUPPORTED_HASH_ALGORITHMS:
        raise ValueError(f"unsupported API hash algorithm: {algorithm}")
    lower = algorithm != "djb2"
    normalize = (
        """
    cmp cl, 0x41
    jb .hash_normalized
    cmp cl, 0x5a
    ja .hash_normalized
    add cl, 0x20
.hash_normalized:
"""
        if lower
        else ""
    )
    if algorithm in {"ror13", "ror7"}:
        update = f"    ror eax, {13 if algorithm == 'ror13' else 7}\n    add eax, ecx\n"
    elif algorithm == "djb2":
        update = "    imul eax, eax, 33\n    add eax, ecx\n"
    elif algorithm == "fnv1a":
        update = "    xor eax, ecx\n    imul eax, eax, 0x01000193\n"
    else:
        update = """    xor eax, ecx
    mov esi, 8
.crc_bit:
    shr eax, 1
    jnc .crc_next
    xor eax, 0xedb88320
.crc_next:
    dec esi
    jnz .crc_bit
"""
    initial = {
        "ror13": "xor eax, eax",
        "ror7": "xor eax, eax",
        "djb2": "mov eax, 5381",
        "fnv1a": "mov eax, 0x811c9dc5",
        "crc32": "mov eax, 0xffffffff",
    }[algorithm]
    finish = "    not eax\n" if algorithm == "crc32" else ""
    return (
        "    mov ecx, dword ptr [esp + 56]\n"
        "    mov edx, dword ptr [esp + 60]\n"
        "    mov ecx, dword ptr [ecx + edx*4]\n"
        "    add ecx, edi\n"
        "    mov dword ptr [esp + 64], ecx\n"
        f"    {initial}\n"
        ".hash_char:\n"
        "    mov ecx, dword ptr [esp + 64]\n"
        "    movzx ecx, byte ptr [ecx]\n"
        "    test cl, cl\n"
        "    jz .hash_done\n" + normalize + update + "    inc dword ptr [esp + 64]\n"
        "    jmp .hash_char\n"
        ".hash_done:\n" + finish
    )


def _normalized_module_name(module_name: str) -> str:
    normalized = module_name.replace("/", "\\").rsplit("\\", 1)[-1].lower()
    return normalized if "." in normalized else f"{normalized}.dll"


def _module_hash_code(algorithm: str, *, is_64: bool) -> str:
    """Hash the loader's UTF-16 module basename with case-insensitive semantics."""
    if algorithm not in _SUPPORTED_HASH_ALGORITHMS:
        raise ValueError(f"unsupported API hash algorithm: {algorithm}")
    initial = {
        "ror13": "xor eax, eax",
        "ror7": "xor eax, eax",
        "djb2": "mov eax, 5381",
        "fnv1a": "mov eax, 0x811c9dc5",
        "crc32": "mov eax, 0xffffffff",
    }[algorithm]
    if algorithm in {"ror13", "ror7"}:
        update = f"    ror eax, {13 if algorithm == 'ror13' else 7}\n    add eax, edx\n"
    elif algorithm == "djb2":
        update = "    imul eax, eax, 33\n    add eax, edx\n"
    elif algorithm == "fnv1a":
        update = "    xor eax, edx\n    imul eax, eax, 0x01000193\n"
    elif algorithm == "crc32":
        scratch = "r8d" if is_64 else "ebx"
        update = f"""    xor eax, edx
    mov {scratch}, 8
.module_crc_bit:
    shr eax, 1
    jnc .module_crc_next
    xor eax, 0xedb88320
.module_crc_next:
    dec {scratch}
    jnz .module_crc_bit
"""
    else:
        raise ValueError(f"unsupported API hash algorithm: {algorithm}")
    finish = "    not eax\n" if algorithm == "crc32" else ""
    if is_64:
        setup = "    movzx r9d, word ptr [rsi + 0x48]\n    shr r9d, 1\n    mov rcx, qword ptr [rsi + 0x50]\n"
        count, advance = "r9d", "add rcx, 2"
        char = "    movzx edx, word ptr [rcx]\n"
    else:
        setup = (
            "    movzx eax, word ptr [esi + 0x24]\n    shr eax, 1\n"
            "    mov dword ptr [esp + 52], eax\n"
            "    mov ecx, dword ptr [esi + 0x28]\n"
            "    mov dword ptr [esp + 64], ecx\n"
        )
        count, advance = "dword ptr [esp + 52]", "add dword ptr [esp + 64], 2"
        char = "    mov ecx, dword ptr [esp + 64]\n    movzx edx, word ptr [ecx]\n"
    return (
        setup
        + f"    {initial}\n.module_hash_char:\n    cmp {count}, 0\n    je .module_hash_done\n"
        + char
        + "    cmp dl, 0x41\n    jb .module_hash_normalized\n"
        "    cmp dl, 0x5a\n    ja .module_hash_normalized\n"
        "    add dl, 0x20\n.module_hash_normalized:\n"
        + update
        + f"    {advance}\n    dec {count}\n    jmp .module_hash_char\n.module_hash_done:\n"
        + finish
    )


def generate_pe_resolver_stub_x64(
    hash_value: int,
    algorithm: str = "ror13",
    module_name: str = "kernel32.dll",
    fallback_rva: int = 0,
    fallback_is_iat: bool = False,
) -> str:
    """Generate a Windows x64 tail-call resolver that finds a unique direct export by hash.

    The resolver selects the importing module by its case-insensitive loader name,
    then searches that module's exports for the API hash. If it cannot resolve a
    direct export, it tail-jumps through the original verified import thunk or IAT
    slot so the Windows loader retains responsibility for forwarded exports and API sets.
    Incoming Windows x64 argument registers are restored before either tail call.
    """
    hash_value &= 0xFFFFFFFF
    module_name = _normalized_module_name(module_name)
    module_hash = HASH_ALGORITHMS[algorithm](module_name)
    hash_code = _hash_loop(algorithm)
    module_hash_code = _module_hash_code(algorithm, is_64=True)
    return f"""
api_resolver_entry:
    mov qword ptr [rsp + 8], rcx
    mov qword ptr [rsp + 16], rdx
    mov qword ptr [rsp + 24], r8
    mov qword ptr [rsp + 32], r9
    push rbx
    push rbp
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    xor r11d, r11d
    xor r10d, r10d
    mov rax, qword ptr gs:[0x60]
    test rax, rax
    jnz .peb_available
    jmp .resolve_done
.peb_available:
    mov rax, qword ptr [rax + 0x18]
    test rax, rax
    jnz .loader_available
    jmp .resolve_done
.loader_available:
    lea rbp, [rax + 0x20]
    mov rsi, qword ptr [rbp]
.module_loop:
    cmp rsi, rbp
    jne .module_available
    jmp .resolve_done
.module_available:
    mov rdi, qword ptr [rsi + 0x20]
    test rdi, rdi
    jnz .module_base_available
    jmp .next_module
.module_base_available:
{module_hash_code}
    cmp eax, 0x{module_hash:08x}
    jne .next_module
    mov eax, dword ptr [rdi + 0x3c]
    cmp eax, 0x1000
    jb .header_in_bounds
    jmp .next_module
.header_in_bounds:
    mov eax, dword ptr [rdi + rax + 0x88]
    test eax, eax
    jnz .export_directory_available
    jmp .next_module
.export_directory_available:
    lea r12, [rdi + rax]
    mov r13d, dword ptr [r12 + 0x20]
    add r13, rdi
    mov r14d, dword ptr [r12 + 0x24]
    add r14, rdi
    mov r15d, dword ptr [r12 + 0x1c]
    add r15, rdi
    mov r9d, dword ptr [r12 + 0x18]
    xor ebx, ebx
.name_loop:
    cmp ebx, r9d
    jb .name_index_in_bounds
    jmp .next_module
.name_index_in_bounds:
{hash_code}
    cmp eax, 0x{hash_value:08x}
    jne .next_name
    movzx eax, word ptr [r14 + rbx*2]
    cmp eax, dword ptr [r12 + 0x14]
    jae .next_name
    mov eax, dword ptr [r15 + rax*4]
    test eax, eax
    jz .next_name
    ; A function RVA inside the export directory is a forwarder string.
    mov ecx, dword ptr [rdi + 0x3c]
    mov edx, dword ptr [rdi + rcx + 0x88]
    mov ecx, dword ptr [rdi + rcx + 0x8c]
    cmp eax, edx
    jb .direct_export
    add edx, ecx
    cmp eax, edx
    jb .next_name
.direct_export:
    add rax, rdi
    test r10d, r10d
    jnz .next_name
    test r11, r11
    jz .save_export
    cmp r11, rax
    jne .ambiguous
    jmp .next_name
.save_export:
    mov r11, rax
.next_name:
    inc ebx
    jmp .name_loop
.next_module:
    mov rsi, qword ptr [rsi]
    jmp .module_loop
.ambiguous:
    xor r11d, r11d
    mov r10d, 1
.resolve_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    mov rcx, qword ptr [rsp + 8]
    mov rdx, qword ptr [rsp + 16]
    mov r8, qword ptr [rsp + 24]
    mov r9, qword ptr [rsp + 32]
    test r10d, r10d
    jnz .not_found
    test r11, r11
    jz .not_found
    jmp r11
.not_found:
    mov rax, qword ptr gs:[0x60]
    mov rax, qword ptr [rax + 0x10]
    add rax, 0x{fallback_rva & 0xFFFFFFFF:08x}
    {"mov rax, qword ptr [rax]" if fallback_is_iat else ""}
    jmp rax
"""


def generate_pe_resolver_stub_x86(
    hash_value: int,
    algorithm: str = "ror13",
    module_name: str = "kernel32.dll",
    fallback_rva: int = 0,
    fallback_is_iat: bool = False,
) -> str:
    """Generate a module-scoped Windows x86 resolver with a loader-thunk fallback."""
    hash_value &= 0xFFFFFFFF
    module_name = _normalized_module_name(module_name)
    module_hash = HASH_ALGORITHMS[algorithm](module_name)
    hash_code = _hash_loop_x86(algorithm)
    module_hash_code = _module_hash_code(algorithm, is_64=False)
    return f"""
api_resolver_entry:
    sub esp, 40
    pushad
    mov dword ptr [esp + 32], 0
    mov dword ptr [esp + 44], 0
    mov eax, dword ptr fs:[0x30]
    test eax, eax
    jz .resolve_done
    mov eax, dword ptr [eax + 0x0c]
    test eax, eax
    jz .resolve_done
    lea ebp, [eax + 0x14]
    mov esi, dword ptr [ebp]
    mov dword ptr [esp + 36], ebp
    mov dword ptr [esp + 40], esi
.module_loop:
    mov esi, dword ptr [esp + 40]
    cmp esi, dword ptr [esp + 36]
    je .resolve_done
    mov edi, dword ptr [esi + 0x10]
    test edi, edi
    jz .next_module
{module_hash_code}
    cmp eax, 0x{module_hash:08x}
    jne .next_module
    mov eax, dword ptr [edi + 0x3c]
    cmp eax, 0x1000
    jae .next_module
    mov eax, dword ptr [edi + eax + 0x78]
    test eax, eax
    jz .next_module
    lea ebx, [edi + eax]
    mov dword ptr [esp + 48], ebx
    mov ecx, dword ptr [ebx + 0x20]
    add ecx, edi
    mov dword ptr [esp + 56], ecx
    mov eax, dword ptr [ebx + 0x18]
    mov dword ptr [esp + 52], eax
    mov dword ptr [esp + 60], 0
.name_loop:
    mov edx, dword ptr [esp + 60]
    cmp edx, dword ptr [esp + 52]
    jae .next_module
{hash_code}
    cmp eax, 0x{hash_value:08x}
    jne .next_name
    mov ebx, dword ptr [esp + 48]
    mov ecx, dword ptr [ebx + 0x24]
    add ecx, edi
    mov edx, dword ptr [esp + 60]
    movzx ecx, word ptr [ecx + edx*2]
    cmp ecx, dword ptr [ebx + 0x14]
    jae .next_name
    mov eax, dword ptr [ebx + 0x1c]
    add eax, edi
    mov eax, dword ptr [eax + ecx*4]
    test eax, eax
    jz .next_name
    mov ebp, dword ptr [edi + 0x3c]
    mov ecx, dword ptr [edi + ebp + 0x78]
    mov ebp, dword ptr [edi + ebp + 0x7c]
    cmp eax, ecx
    jb .direct_export
    add ecx, ebp
    cmp eax, ecx
    jb .next_name
.direct_export:
    add eax, edi
    cmp dword ptr [esp + 44], 0
    jne .next_name
    cmp dword ptr [esp + 32], 0
    je .save_export
    cmp dword ptr [esp + 32], eax
    jne .ambiguous
    jmp .next_name
.save_export:
    mov dword ptr [esp + 32], eax
.next_name:
    inc dword ptr [esp + 60]
    jmp .name_loop
.next_module:
    mov esi, dword ptr [esp + 40]
    mov esi, dword ptr [esi]
    mov dword ptr [esp + 40], esi
    jmp .module_loop
.ambiguous:
    mov dword ptr [esp + 32], 0
    mov dword ptr [esp + 44], 1
.resolve_done:
    popad
    mov eax, dword ptr [esp]
    cmp dword ptr [esp + 12], 0
    jne .not_found
    test eax, eax
    jz .not_found
    add esp, 40
    push eax
    ret
.not_found:
    add esp, 40
    mov eax, dword ptr fs:[0x30]
    mov eax, dword ptr [eax + 0x08]
    add eax, 0x{fallback_rva & 0xFFFFFFFF:08x}
    {"mov eax, dword ptr [eax]" if fallback_is_iat else ""}
    jmp eax
"""


def assemble_pe_resolver_stub(  # noqa: PLR0913
    arch: str,
    hash_value: int,
    algorithm: str = "ror13",
    module_name: str = "kernel32.dll",
    fallback_rva: int = 0,
    *,
    fallback_is_iat: bool = False,
) -> bytes:
    """Assemble an integrated PE resolver tail-call stub with Keystone."""
    if arch in {"x64", "amd64", "x86_64"}:
        mode = 8
        source = generate_pe_resolver_stub_x64(hash_value, algorithm, module_name, fallback_rva, fallback_is_iat)
    elif arch in {"x86", "i386"}:
        mode = 4
        source = generate_pe_resolver_stub_x86(hash_value, algorithm, module_name, fallback_rva, fallback_is_iat)
    else:
        raise ValueError(f"unsupported PE API resolver architecture: {arch}")
    return _assemble_labeled_x86(source, mode, 0)


def generate_resolver_x64(hash_value: int, dll_name: str = "kernel32.dll") -> str:
    """
    Generate x64 assembly for PEB-based API resolution by hash.
    """
    asm = f"""
; API Hash Resolver - resolving hash 0x{hash_value:08X}
; Target: {dll_name}
; Uses GS:[0x60] to access PEB on x64

resolve_api_{hash_value:08X}:
    push rbx                    ; save non-volatile registers
    push rsi
    push rdi
    push r12
    push r13
    push r14

    mov rax, gs:[0x60]          ; PEB
    mov rax, [rax + 0x18]       ; PEB->Ldr
    mov rax, [rax + 0x20]       ; Ldr->InMemoryOrderModuleList
    mov rdx, [rax]              ; first entry (ntdll.dll)
    mov rdx, [rdx]              ; second entry (kernel32.dll usually)
    mov rsi, [rdx + 0x20]        ; base address

    ; Walk exports
    mov eax, [rsi + 0x3C]        ; e_lfanew (PE header offset)
    mov eax, [rsi + rax + 0x88]  ; Export table RVA
    add rax, rsi                 ; Export table address

    mov r12d, [rax + 0x18]       ; NumberOfNames
    mov r13d, [rax + 0x20]       ; AddressOfNames RVA
    mov r14d, [rax + 0x24]       ; AddressOfNameOrdinals RVA
    add r13, rsi                 ; AddressOfNames address
    add r14, rsi                 ; AddressOfNameOrdinals address

    xor ebx, ebx                 ; counter

.loop_{hash_value:08X}:
    mov edx, 0x{hash_value:08X}  ; target hash
    mov ecx, [r13 + rbx*4]       ; Name RVA
    add rcx, rsi                 ; Name address

    ; inline hash comparison
    xor edi, edi                 ; hash accumulator
    mov r8, rcx                  ; name pointer

.hash_loop_{hash_value:08X}:
    movzx eax, byte [r8]
    test al, al
    jz .hash_done_{hash_value:08X}
    ror edi, 13
    add edi, eax
    and edi, 0xFFFFFFFF
    inc r8
    jmp .hash_loop_{hash_value:08X}

.hash_done_{hash_value:08X}:
    cmp edi, edx
    je .found_{hash_value:08X}
    inc rbx
    cmp ebx, r12d
    jb .loop_{hash_value:08X}
    xor rax, rax                 ; not found, return 0
    jmp .done_{hash_value:08X}

.found_{hash_value:08X}:
    movzx eax, word [r14 + rbx*2]  ; ordinal
    mov ecx, [rax + 0x1C]          ; AddressOfFunctions RVA
    mov eax, [rcx + rax*4]         ; function RVA
    add rax, rsi                   ; function address

.done_{hash_value:08X}:
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
"""
    return asm


def generate_resolver_x86(hash_value: int, dll_name: str = "kernel32.dll") -> str:
    """
    Generate x86 (32-bit) assembly for PEB-based API resolution by hash.
    """
    asm = f"""
; API Hash Resolver (x86) - resolving hash 0x{hash_value:08X}
; Target: {dll_name}
; Uses FS:[0x30] to access PEB on x86

resolve_api_{hash_value:08X}:
    push ebx
    push esi
    push edi
    push ebp

    mov eax, fs:[0x30]           ; PEB
    mov eax, [eax + 0xC]         ; PEB->Ldr
    mov eax, [eax + 0x14]        ; Ldr->InMemoryOrderModuleList
    mov edx, [eax]               ; first entry
    mov edx, [edx]               ; second entry (kernel32.dll)
    mov esi, [edx + 0x10]        ; base address

    ; Walk exports
    mov eax, [esi + 0x3C]        ; e_lfanew
    mov eax, [esi + eax + 0x78]  ; Export table RVA
    add eax, esi                 ; Export table address

    mov ebp, [eax + 0x18]        ; NumberOfNames
    mov ebx, [eax + 0x20]        ; AddressOfNames RVA
    add ebx, esi                 ; AddressOfNames address
    mov ecx, [eax + 0x24]        ; AddressOfNameOrdinals RVA
    add ecx, esi                 ; AddressOfNameOrdinals address

    xor edx, edx                 ; counter

.loop_{hash_value:08X}:
    mov eax, 0x{hash_value:08X}  ; target hash
    push eax                     ; save target hash
    mov eax, [ebx + edx*4]       ; Name RVA
    add eax, esi                 ; Name address

    ; inline hash comparison
    xor edi, edi                 ; hash accumulator
    push eax                     ; save name pointer
    push edi                     ; save hash accumulator

    mov ebp, esp                 ; save stack frame pointer

.hash_loop_{hash_value:08X}:
    mov eax, [ebp + 4]           ; get name pointer from saved location
    movzx eax, byte [eax]        ; get char from name
    test al, al
    jz .hash_done_{hash_value:08X}
    ror edi, 13
    add edi, eax
    and edi, 0xFFFFFFFF
    inc dword [ebp + 4]         ; increment name pointer
    jmp .hash_loop_{hash_value:08X}

.hash_done_{hash_value:08X}:
    pop edi                      ; restore hash accumulator
    pop eax                      ; name pointer (discard)
    pop eax                      ; restore target hash
    cmp edi, eax
    je .found_{hash_value:08X}
    inc edx
    cmp edx, ebp
    jb .loop_{hash_value:08X}
    xor eax, eax                ; not found
    jmp .done_{hash_value:08X}

.found_{hash_value:08X}:
    movzx eax, word [ecx + edx*2]  ; ordinal
    mov edx, [esi + 0x3C]
    mov edx, [esi + edx + 0x78]    ; Export table RVA
    mov edx, [edx + 0x1C]          ; AddressOfFunctions RVA
    add edx, esi                   ; AddressOfFunctions address
    mov eax, [edx + eax*4]        ; function RVA
    add eax, esi                   ; function address

.done_{hash_value:08X}:
    pop ebp
    pop edi
    pop esi
    pop ebx
    ret
"""
    return asm


def generate_resolve_function(arch: str = "x64") -> str:
    """
    Generate a single resolve function that takes hash as argument.
    """
    if arch == "x64":
        return """
; Generic API resolver - takes hash in RCX, returns address in RAX
resolve_api_hash:
    push rbx
    push rsi
    push rdi
    push r12
    push r13

    mov r12, rcx                ; save target hash

    mov rax, gs:[0x60]          ; PEB
    mov rax, [rax + 0x18]       ; PEB->Ldr
    mov rax, [rax + 0x20]       ; InMemoryOrderModuleList

    ; Walk module list to find kernel32
.find_kernel32:
    mov rdx, [rax]              ; next entry
    mov rsi, [rdx + 0x20]        ; base address
    mov edi, [rsi + 0x3C]        ; e_lfanew
    mov edi, [rsi + rdi + 0x88]  ; Export RVA
    test edi, edi
    jz .next_module
    jmp .walk_exports

.next_module:
    mov rax, rdx
    jmp .find_kernel32

.walk_exports:
    add rdi, rsi                 ; Export table
    mov ebx, [rdi + 0x18]        ; NumberOfNames
    mov r13d, [rdi + 0x20]       ; AddressOfNames RVA
    add r13, rsi
    mov r11d, [rdi + 0x24]       ; AddressOfNameOrdinals RVA
    add r11, rsi

    xor edx, edx                 ; counter

.hash_loop:
    mov ecx, [r13 + rdx*4]       ; Name RVA
    add rcx, rsi                 ; Name address
    xor eax, eax                 ; hash accumulator

.name_loop:
    movzx ebx, byte [rcx]
    test bl, bl
    jz .compare_hash
    ror eax, 13
    add eax, ebx
    and eax, 0xFFFFFFFF
    inc rcx
    jmp .name_loop

.compare_hash:
    cmp eax, r12d
    je .found

    inc edx
    mov ebx, [rdi + 0x18]
    cmp edx, ebx
    jb .hash_loop

    xor rax, rax                 ; not found
    jmp .done

.found:
    movzx eax, word [r11 + rdx*2]
    mov ecx, [rdi + 0x1C]        ; AddressOfFunctions RVA
    add ecx, rsi
    mov eax, [ecx + eax*4]       ; function RVA
    add rax, rsi                 ; function address

.done:
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
"""
    return """
; Generic API resolver (x86) - takes hash on stack, returns address in EAX
resolve_api_hash:
    push ebx
    push esi
    push edi
    push ebp

    mov ebp, [esp + 0x14]        ; target hash from stack

    mov eax, fs:[0x30]           ; PEB
    mov eax, [eax + 0xC]         ; PEB->Ldr
    mov eax, [eax + 0x14]        ; InMemoryOrderModuleList

    ; Find kernel32.dll
.find_kernel32:
    mov edx, [eax]
    mov esi, [edx + 0x10]        ; base address

.walk_exports:
    mov eax, [esi + 0x3C]        ; e_lfanew
    mov eax, [esi + eax + 0x78]  ; Export RVA
    add eax, esi

    mov ebx, [eax + 0x18]        ; NumberOfNames
    mov ecx, [eax + 0x20]        ; AddressOfNames
    add ecx, esi
    push ecx
    mov edx, [eax + 0x24]        ; AddressOfNameOrdinals
    add edx, esi

    xor ecx, ecx                 ; counter

.hash_loop:
    mov eax, [esp]
    mov eax, [eax + ecx*4]       ; Name RVA
    add eax, esi                 ; Name address
    push edx
    xor edx, edx                 ; hash accumulator

.name_loop:
    movzx ebx, byte [eax]
    test bl, bl
    jz .compare
    ror edx, 13
    add edx, ebx
    and edx, 0xFFFFFFFF
    inc eax
    jmp .name_loop

.compare:
    cmp edx, ebp
    pop edx
    je .found

    inc ecx
    cmp ecx, [eax + 0x18]        ; compare with NumberOfNames
    jb .hash_loop

    xor eax, eax
    jmp .done

.found:
    movzx eax, word [edx + ecx*2]
    mov ecx, [esi + 0x3C]
    mov ecx, [esi + ecx + 0x78]
    mov ecx, [ecx + 0x1C]        ; AddressOfFunctions
    add ecx, esi
    mov eax, [ecx + eax*4]
    add eax, esi

.done:
    pop ecx
    pop ebp
    pop edi
    pop esi
    pop ebx
    ret 4
"""


__all__ = [
    "generate_resolve_function",
    "generate_resolver_x64",
    "generate_resolver_x86",
]
