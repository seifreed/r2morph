"""Fault injection for architecture-neutral opaque-predicate transactions."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from r2morph.mutations.base import MutationRecord, MutationRollbackError
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from tests.utils.assertions import expect

_SECOND_BATCH_ADDRESS = 0x8400


class _MemoryBinary:
    def __init__(self, regions: dict[int, bytes], fail_write: int | None = None) -> None:
        self.memory = {address: bytearray(data) for address, data in regions.items()}
        self.originals = regions
        self.fail_write = fail_write
        self.write_count = 0
        self.fail_restore = False

    def read_bytes(self, address: int, size: int) -> bytes:
        return bytes(self.memory[address][:size])

    def get_sections(self) -> list[dict[str, object]]:
        return []

    def write_bytes(self, address: int, data: bytes) -> bool:
        self.write_count += 1
        region = self.memory[address]
        if self.fail_restore and data == self.originals[address] and data != bytes(region):
            region[0] ^= 0xFF
            return False
        if self.write_count == self.fail_write:
            region[: max(1, len(data) // 2)] = data[: max(1, len(data) // 2)]
            return False
        region[: len(data)] = data
        return True


@pytest.mark.parametrize(
    ("branch", "writes"),
    [
        ("ELF ARM32 A32", [(0x1000, b"N" * 12, b"A" * 12, "entry")]),
        ("PE ARMNT Thumb", [(0x2000, b"T" * 6, b"B" * 6, "entry")]),
        (
            "Mach-O/PE ARM64 trampoline",
            [(0x3000, b"C" * 24, b"P" * 24, "cave"), (0x4000, b"N" * 4, b"J" * 4, "entry")],
        ),
    ],
)
def test_architecture_write_failure_restores_every_attempted_range(
    branch: str, writes: list[tuple[int, bytes, bytes, str]]
) -> None:
    del branch  # The case label documents which production branch uses this transaction shape.
    originals = {address: original for address, original, _replacement, _label in writes}
    binary = _MemoryBinary(originals, fail_write=1 if len(writes) == 1 else 2)
    journal: list[tuple[int, bytes, str]] = []

    result = OpaquePredicatePass()._write_predicate_ranges(binary, writes, journal)

    expect(result is False)
    expect({address: binary.read_bytes(address, len(data)) for address, data in originals.items()} == originals)
    expect(journal == [])


def test_validation_rejection_rolls_back_without_session_checkpoint() -> None:
    original = b"NOP!"
    binary = _MemoryBinary({0x5000: original})
    journal: list[tuple[int, bytes, str]] = []
    mutation_pass = OpaquePredicatePass()
    mutation_pass._validation_manager = SimpleNamespace(validate_mutation=lambda *_args: SimpleNamespace(passed=False))
    mutation_pass._records.append(
        MutationRecord(
            pass_name="opaque_predicate",  # noqa: S106
            function_address=None,
            start_address=0x5000,
            end_address=0x5003,
            original_bytes=original.hex(),
            mutated_bytes="4a4d5021",
            original_disasm="nop",
            mutated_disasm="jmp",
            mutation_kind="opaque_predicate",
        )
    )
    expect(mutation_pass._write_predicate_ranges(binary, [(0x5000, original, b"JMP!", "entry")], journal))

    result = mutation_pass._validate_predicate_batch(binary, journal, 0)

    expect(result is False)
    expect(binary.read_bytes(0x5000, len(original)) == original)
    expect(mutation_pass._records == [])


def test_unverifiable_architecture_rollback_raises_closed_error() -> None:
    original = b"NOP!"
    binary = _MemoryBinary({0x6000: original}, fail_write=1)
    binary.fail_restore = True

    with pytest.raises(MutationRollbackError, match="must not be saved"):
        OpaquePredicatePass()._write_predicate_ranges(binary, [(0x6000, original, b"JMP!", "entry")], [])


@pytest.mark.parametrize("failure", ("raise", "readback"))
def test_architecture_write_exception_or_bad_readback_restores_original(failure: str) -> None:
    original = b"NOP!"
    binary = _MemoryBinary({0x7000: original})
    write = binary.write_bytes

    def injected_write(address: int, data: bytes) -> bool:
        if binary.write_count == 0:
            binary.write_count += 1
            binary.memory[address][: len(data)] = data
            if failure == "raise":
                raise OSError("partial write")
            binary.memory[address][0] ^= 0xFF
            return True
        return write(address, data)

    binary.write_bytes = injected_write  # type: ignore[method-assign]
    journal: list[tuple[int, bytes, str]] = []

    result = OpaquePredicatePass()._write_predicate_ranges(binary, [(0x7000, original, b"JMP!", "entry")], journal)

    expect(result is False)
    expect(binary.read_bytes(0x7000, len(original)) == original)
    expect(journal == [])


def test_validation_exception_rolls_back_without_session_checkpoint() -> None:
    original = b"NOP!"
    binary = _MemoryBinary({0x8000: original})
    mutation_pass = OpaquePredicatePass()
    mutation_pass._validation_manager = SimpleNamespace(
        validate_mutation=lambda *_args: (_ for _ in ()).throw(RuntimeError("validation failed"))
    )
    mutation_pass._records.append(
        MutationRecord(
            pass_name="opaque_predicate",  # noqa: S106
            function_address=None,
            start_address=0x8000,
            end_address=0x8003,
            original_bytes=original.hex(),
            mutated_bytes="4a4d5021",
            original_disasm="nop",
            mutated_disasm="jmp",
            mutation_kind="opaque_predicate",
        )
    )
    journal: list[tuple[int, bytes, str]] = []
    expect(mutation_pass._write_predicate_ranges(binary, [(0x8000, original, b"JMP!", "entry")], journal))

    with pytest.raises(RuntimeError, match="validation failed"):
        mutation_pass._validate_predicate_batch(binary, journal, 0)

    expect(binary.read_bytes(0x8000, len(original)) == original)
    expect(mutation_pass._records == [])


def test_validation_checks_every_record_in_a_predicate_batch() -> None:
    originals = {0x8100: b"AAAA", 0x8200: b"BBBB"}
    binary = _MemoryBinary(originals)
    validated_addresses: list[int] = []
    mutation_pass = OpaquePredicatePass()
    mutation_pass._validation_manager = SimpleNamespace(
        validate_mutation=lambda _binary, record: (
            validated_addresses.append(record["start_address"]) or SimpleNamespace(passed=True)
        )
    )
    journal: list[tuple[int, bytes, str]] = []
    for address, original in originals.items():
        replacement = b"CCCC"
        expect(mutation_pass._write_predicate_ranges(binary, [(address, original, replacement, "entry")], journal))
        mutation_pass._records.append(
            MutationRecord(
                pass_name="opaque_predicates",  # noqa: S106
                function_address=0x8000,
                start_address=address,
                end_address=address + len(original) - 1,
                original_bytes=original.hex(),
                mutated_bytes=replacement.hex(),
                original_disasm="nop",
                mutated_disasm="opaque predicate",
                mutation_kind="opaque_predicate",
            )
        )

    result = mutation_pass._validate_predicate_batch(binary, journal, 0)

    expect(result)
    expect(validated_addresses == list(originals))


def test_rejection_of_any_record_rolls_back_the_whole_predicate_batch() -> None:
    originals = {0x8300: b"AAAA", 0x8400: b"BBBB"}
    binary = _MemoryBinary(originals)
    validated_addresses: list[int] = []

    def reject_second_record(_binary, record):
        validated_addresses.append(record["start_address"])
        return SimpleNamespace(passed=record["start_address"] != _SECOND_BATCH_ADDRESS)

    mutation_pass = OpaquePredicatePass()
    mutation_pass._validation_manager = SimpleNamespace(validate_mutation=reject_second_record)
    journal: list[tuple[int, bytes, str]] = []
    for address, original in originals.items():
        replacement = b"CCCC"
        expect(mutation_pass._write_predicate_ranges(binary, [(address, original, replacement, "entry")], journal))
        mutation_pass._records.append(
            MutationRecord(
                pass_name="opaque_predicates",  # noqa: S106
                function_address=0x8000,
                start_address=address,
                end_address=address + len(original) - 1,
                original_bytes=original.hex(),
                mutated_bytes=replacement.hex(),
                original_disasm="nop",
                mutated_disasm="opaque predicate",
                mutation_kind="opaque_predicate",
            )
        )

    result = mutation_pass._validate_predicate_batch(binary, journal, 0)

    expect(result is False)
    expect(validated_addresses == list(originals))
    expect({address: binary.read_bytes(address, len(data)) for address, data in originals.items()} == originals)
    expect(mutation_pass._records == [])


@pytest.mark.parametrize(
    ("insert_name", "safe_name", "assemble_name", "original", "replacement", "guard"),
    [
        (
            "_insert_macho_arm32_a32_predicate",
            "_safe_macho_arm32_a32_predicate_blocks",
            "_assemble_arm32_complementary_predicate",
            b"\x00\xf0\x20\xe3" * 3,
            b"\x00\x00\x00\x0a" * 3,
            None,
        ),
        (
            "_insert_pe_armnt_thumb_predicate",
            "_safe_pe_armnt_thumb_predicate_blocks",
            "_assemble_pe_armnt_thumb_complementary_predicate",
            b"\x00\xbf" * 3,
            b"\x00\xd0\x00\xe0\x00\xbf",
            None,
        ),
        (
            "_insert_elf_arm32_a32_predicate",
            "_safe_elf_arm32_a32_predicate_blocks",
            "_assemble_arm32_complementary_predicate",
            b"\x00\xf0\x20\xe3" * 3,
            b"\x00\x00\x00\x0a" * 3,
            "_is_static_elf32_arm_executable",
        ),
    ],
)
def test_arm32_and_thumb_insertion_branches_recover_partial_writes(  # noqa: PLR0913, PLR0917
    monkeypatch: pytest.MonkeyPatch,
    insert_name: str,
    safe_name: str,
    assemble_name: str,
    original: bytes,
    replacement: bytes,
    guard: str | None,
) -> None:
    address = 0x9000
    binary = _MemoryBinary({address: original}, fail_write=1)
    mutation_pass = OpaquePredicatePass()
    mutation_pass.probability = 1.0
    monkeypatch.setattr(mutation_pass, safe_name, lambda *_args: [address])
    monkeypatch.setattr(mutation_pass, assemble_name, lambda *_args: replacement)
    if guard:
        monkeypatch.setattr(mutation_pass, guard, lambda *_args: True)

    result = getattr(mutation_pass, insert_name)(binary, 0x9000, [], 1)

    expect(result == 0)
    expect(binary.read_bytes(address, len(original)) == original)
    expect(mutation_pass._records == [])


def test_macho_arm32_a32_rejects_reference_into_rewritten_predicate_bytes() -> None:
    address = 0x9000
    original = b"\x00\xf0\x20\xe3" * 3

    class _InteriorReferenceBinary:
        class _R2:
            @staticmethod
            def cmdj(command: str):
                if command.startswith("pdj 3"):
                    return [
                        {"offset": address + index * 4, "size": 4, "disasm": "nop", "reloc": False}
                        for index in range(3)
                    ]
                if command == f"axtj @ {address + 4}":
                    return [{"from": address + 0x20, "type": "CODE"}]
                return []

        r2 = _R2()

        def __init__(self) -> None:
            self.memory = bytearray(original)
            self.write_count = 0

        @staticmethod
        def get_sections() -> list[dict[str, object]]:
            return [{"name": "__TEXT.__text", "vaddr": address, "size": len(original), "perm": "r-x"}]

        def read_bytes(self, read_address: int, size: int) -> bytes:
            offset = read_address - address
            return bytes(self.memory[offset : offset + size])

        def write_bytes(self, write_address: int, data: bytes) -> bool:
            self.write_count += 1
            offset = write_address - address
            self.memory[offset : offset + len(data)] = data
            return True

    binary = _InteriorReferenceBinary()
    mutation_pass = OpaquePredicatePass(config={"probability": 1.0})

    result = mutation_pass._insert_macho_arm32_a32_predicate(
        binary,
        address,
        [{"addr": address, "size": len(original)}],
        1,
    )

    expect(result == 0)
    expect(binary.write_count == 0)
    expect(binary.read_bytes(address, len(original)) == original)


@pytest.mark.parametrize("relocate_name", ("_relocate_macho_arm64_predicate", "_relocate_pe_arm64_predicate"))
def test_arm64_trampoline_branches_restore_cave_when_entry_write_fails(
    monkeypatch: pytest.MonkeyPatch, relocate_name: str
) -> None:
    cave_address, entry_address = 0xA000, 0xB000
    original_cave, original_entry = b"C" * 24, b"\x1f\x20\x03\xd5"
    binary = _MemoryBinary({cave_address: original_cave, entry_address: original_entry}, fail_write=2)
    if relocate_name == "_relocate_pe_arm64_predicate":
        monkeypatch.setattr(
            binary,
            "get_sections",
            lambda: [{"name": ".text", "vaddr": cave_address, "size": 0x2000, "perm": "rx"}],
        )
    injector = SimpleNamespace(
        find_cave_for_code=lambda *_args, **_kwargs: SimpleNamespace(address=cave_address, section=".text"),
        allocate_from_cave=lambda *_args, **_kwargs: SimpleNamespace(address=cave_address),
    )
    mutation_pass = OpaquePredicatePass()
    monkeypatch.setattr(mutation_pass, "_assemble_arm64_predicate", lambda *_args: b"P" * 24)

    result = getattr(mutation_pass, relocate_name)(binary, injector, entry_address, "always_true", [])

    expect(result is None)
    expect(binary.read_bytes(cave_address, len(original_cave)) == original_cave)
    expect(binary.read_bytes(entry_address, len(original_entry)) == original_entry)


def test_elf_arm64_inline_branch_restores_partial_write(monkeypatch: pytest.MonkeyPatch) -> None:
    address = 0xC000
    original = b"\x1f\x20\x03\xd5" * 6
    binary = _MemoryBinary({address: original}, fail_write=1)
    monkeypatch.setattr(
        binary,
        "get_sections",
        lambda: [{"name": ".text", "vaddr": address, "size": 0x100, "perm": "rx"}],
    )
    mutation_pass = OpaquePredicatePass()
    monkeypatch.setattr(mutation_pass, "_assemble_arm64_predicate", lambda *_args: b"P" * 24)

    result = mutation_pass._mutate_elf_arm64_predicate(binary, address, "always_true", [])

    expect(result is None)
    expect(binary.read_bytes(address, len(original)) == original)
