"""Native differential coverage for short-jump patching on ELF x86-64."""

from __future__ import annotations

import platform
import shutil
import struct
from pathlib import Path
from subprocess import CompletedProcess

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "short_jump_patching_elf_x86_64.s"
_RFLAGS_MASK = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11)
_EXPECTED_OUTPUT_SIZE = 32
_EXPECTED_PATCH_COUNT = 2
_EXPECTED_TAKEN_FLAGS = 0x85
_EXPECTED_FALL_THROUGH_FLAGS = 0x44


def _build_fixture(
    output: Path,
    *,
    unsupported_only: bool = False,
    branch_mnemonic: str | None = None,
) -> Path:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86-64 short-jump validation requires Linux x86-64")
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("ELF x86-64 short-jump fixture requires gcc or clang")
    command = [compiler, "-x", "assembler-with-cpp", "-nostdlib", "-no-pie", "-Wl,-e,_start", "-Wl,--build-id=none"]
    if unsupported_only:
        command.append("-DUNSUPPORTED_ONLY")
    if branch_mnemonic is not None:
        command.append(f"-DBRANCH_INSTRUCTION={branch_mnemonic}")
    run_command([*command, str(_FIXTURE), "-o", str(output)], check=True, capture_output=True)
    return output


def _execute(path: Path) -> CompletedProcess[bytes]:
    return run_command([path], check=False, capture_output=True, timeout=30)


@pytest.mark.integration
def test_elf_x86_64_short_jump_patching_preserves_native_branch_and_flags(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path / "short_jump_elf_x86_64")
    original = _execute(binary_path)
    expect(original.returncode == 0, f"original fixture failed: {original!r}")
    expect(len(original.stdout) == _EXPECTED_OUTPUT_SIZE, f"unexpected flag output: {original.stdout!r}")
    original_flags_taken, original_taken, _, original_flags_not_taken, original_not_taken, _ = struct.unpack(
        "<QIIQII", original.stdout
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261212})
        result = mutation.apply(binary)
        records = [record.to_dict() for record in mutation.get_records()]
        binary.save()

    updated = _execute(binary_path)
    expect(updated.returncode == original.returncode == 0, f"exit status changed: {original!r} -> {updated!r}")
    expect(updated.stdout == original.stdout, "native branch outcomes or captured flags changed")
    expect(result["total_patched"] == _EXPECTED_PATCH_COUNT, f"both real LOOPNE branches must be patched: {result!r}")
    expect(len(records) == _EXPECTED_PATCH_COUNT, f"expected two recorded short-jump mutations: {records!r}")
    expect(all(row["metadata"]["original_mnemonic"] == "loopne" for row in records), records)
    expect(all(row["original_bytes"] != row["mutated_bytes"] for row in records), records)
    expect((original_taken, original_not_taken) == (1, 0), "fixture did not exercise taken and fall-through paths")
    expect(
        original_flags_taken & _RFLAGS_MASK == _EXPECTED_TAKEN_FLAGS,
        f"unexpected taken-path flags: {original_flags_taken:#x}",
    )
    expect(
        original_flags_not_taken & _RFLAGS_MASK == _EXPECTED_FALL_THROUGH_FLAGS,
        f"unexpected fall-through-path flags: {original_flags_not_taken:#x}",
    )


@pytest.mark.parametrize(
    ("mnemonic", "expected_taken", "expected_not_taken"),
    (("loop", 1, 1), ("loope", 0, 1)),
)
@pytest.mark.integration
def test_elf_x86_64_short_jump_patching_preserves_loop_and_loope_conditions(
    tmp_path: Path,
    mnemonic: str,
    expected_taken: int,
    expected_not_taken: int,
) -> None:
    binary_path = _build_fixture(
        tmp_path / f"short_jump_{mnemonic}_elf_x86_64",
        branch_mnemonic=mnemonic,
    )
    original = _execute(binary_path)
    expect(original.returncode == 0, f"original {mnemonic} fixture failed: {original!r}")
    expect(len(original.stdout) == _EXPECTED_OUTPUT_SIZE, f"unexpected {mnemonic} output: {original.stdout!r}")
    _, original_taken, _, _, original_not_taken, _ = struct.unpack("<QIIQII", original.stdout)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261212})
        result = mutation.apply(binary)
        records = [record.to_dict() for record in mutation.get_records()]
        binary.save()

    updated = _execute(binary_path)
    expect(updated.returncode == original.returncode == 0, f"{mnemonic} exit changed: {original!r} -> {updated!r}")
    expect(updated.stdout == original.stdout, f"{mnemonic} branch result or flags changed")
    expect(result["total_patched"] == _EXPECTED_PATCH_COUNT, f"expected both {mnemonic} branches patched: {result!r}")
    expect(len(records) == _EXPECTED_PATCH_COUNT, f"expected two recorded {mnemonic} patches: {records!r}")
    expect(all(row["metadata"]["original_mnemonic"] == mnemonic for row in records), records)
    expect(
        (original_taken, original_not_taken) == (expected_taken, expected_not_taken),
        f"fixture {mnemonic} outcomes wrong",
    )


@pytest.mark.integration
def test_elf_x86_64_unsupported_short_conditions_are_rejected_without_writes(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path / "unsupported_short_conditions_elf_x86_64", unsupported_only=True)
    before = binary_path.read_bytes()
    original = _execute(binary_path)
    expect(original.returncode == 0, f"unsupported-branch fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261212})
        result = mutation.apply(binary)
        records = mutation.get_records()

    after = binary_path.read_bytes()
    updated = _execute(binary_path)
    expect(result["total_patched"] == 0 and not records, f"unsupported branches were patched: {result!r}")
    expect(after == before, "unsupported branches caused file writes")
    expect(updated.returncode == original.returncode and updated.stdout == original.stdout, "no-op changed execution")
