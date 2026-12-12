"""ELF x86-64 rollback checks for self-modifying function installation."""

from __future__ import annotations

import platform
import shutil
import subprocess
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "self_modifying_code_elf_x86_64_rollback.S"
_ENTRY_PATCH_SIZE_BYTES = 5
_MIN_WRITE_ATTEMPTS_FOR_ROLLBACK = 5
_EXPECTED_EXIT_CODE = 42


def _build_fixture(tmp_path: Path) -> Path:
    if not (platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}):
        pytest.skip("the ELF x86-64 write-failure regression requires Linux x86-64")
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("an x86-64 Linux toolchain is required to build the fixture")
    executable = tmp_path / "self_modifying_code_elf_x86_64_rollback"
    compile_result = subprocess.run(  # noqa: S603
        [compiler, "-nostdlib", "-no-pie", "-Wl,-e,_start", str(_FIXTURE), "-o", str(executable)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    expect(compile_result.returncode == 0, f"failed to compile ELF fixture: {compile_result.stderr}")
    executable.chmod(0o700)
    return executable


@pytest.mark.integration
def test_elf_x86_64_self_modifying_code_rolls_back_when_entry_write_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executable = _build_fixture(tmp_path)
    original_file = executable.read_bytes()

    with Binary(executable, writable=True) as binary:
        binary.analyze("aaa")
        target = next(function for function in binary.get_functions() if function.get("name") == "sym.compute")
        target_address = int(target["addr"])
        original_function = binary.read_bytes(target_address, int(target["size"]))
        real_write = binary.write_bytes
        write_attempts: list[tuple[int, int]] = []
        failed_entry_write = False

        def fail_entry_write_once(address: int, data: bytes) -> bool:
            nonlocal failed_entry_write
            write_attempts.append((address, len(data)))
            if address == target_address and len(data) == _ENTRY_PATCH_SIZE_BYTES and not failed_entry_write:
                failed_entry_write = True
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_entry_write_once)
        mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)
        binary.save()

        expect(failed_entry_write, "the fixture did not reach the entry-jump write after staging the mutation")
        expect(result["functions_encrypted"] == 0 and not mutation_pass.get_records(), result)
        expect(binary.read_bytes(target_address, len(original_function)) == original_function)
        expect(len(write_attempts) >= _MIN_WRITE_ATTEMPTS_FOR_ROLLBACK, write_attempts)

    expect(executable.read_bytes() == original_file, "failed ELF x86-64 transformation left modified file bytes")


@pytest.mark.integration
def test_elf_x86_64_self_modifying_code_decrypts_and_executes_function(tmp_path: Path) -> None:
    executable = _build_fixture(tmp_path)
    original_file = executable.read_bytes()
    original = subprocess.run([executable], capture_output=True, text=True, timeout=30, check=False)  # noqa: S603
    expect(
        original.returncode == _EXPECTED_EXIT_CODE,
        f"native self-modifying fixture failed before mutation: {original!r}",
    )

    with Binary(executable, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    mutated = subprocess.run([executable], capture_output=True, text=True, timeout=30, check=False)  # noqa: S603
    expect(result["functions_encrypted"] == 1, f"ELF x86-64 function was not encrypted: {result!r}")
    expect(len(records) == 1, f"ELF x86-64 encrypted function was not recorded: {records!r}")
    expect(executable.read_bytes() != original_file, "SelfModifyingCode reported success without changing ELF bytes")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (_EXPECTED_EXIT_CODE, "", ""),
        f"ELF x86-64 runtime decrypt changed native behavior: {original=}, {mutated=}, {result=}",
    )
