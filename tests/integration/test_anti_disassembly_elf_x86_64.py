"""ELF x86-64 regression for branches targeting the interior of a NOP cave."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations import anti_disassembly
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from r2morph.mutations.anti_disassembly_snippets import SAFE_PADDING_X64
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "anti_disassembly_elf_x86_64_branch_into_padding.s"
_SAFE_PADDING_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "anti_disassembly_elf_x86_64_safe_padding.s"
_PADDING_SIZE = 4
_SAFE_EXPECTED = (42, "anti-disassembly-elf64-ok\n", "")


class _SafePaddingOnlyPass(AntiDisassemblyPass):
    def _get_snippets_for_arch(self, _arch: str):
        return SAFE_PADDING_X64.copy()


def _build_fixture(tmp_path: Path, source: Path = _FIXTURE) -> Path:
    if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
        compiler = shutil.which("cc")
        target_flags: list[str] = []
    elif platform.system() == "Darwin":
        compiler = shutil.which("clang")
        target_flags = ["-target", "x86_64-linux-gnu", "-fuse-ld=lld"]
    else:
        pytest.skip("ELF x86-64 anti-disassembly fixture requires Linux x86-64 or clang cross-linking")
    if compiler is None:
        pytest.skip("ELF x86-64 anti-disassembly fixture requires a linker toolchain")

    output = tmp_path / "anti_disassembly_branch_into_padding"
    built = run_command(
        [compiler, *target_flags, "-nostdlib", "-static", "-Wl,-e,_start", "-o", output, source],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    expect(built.returncode == 0, f"failed to build ELF x86-64 fixture: {built.stderr}")
    return output


def _run(binary: Path) -> tuple[int, str, str]:
    result = run_command([binary], check=False, capture_output=True, text=True, timeout=30)
    return result.returncode, result.stdout, result.stderr


@pytest.mark.integration
def test_elf_x86_64_anti_disassembly_rejects_nop_cave_with_interior_branch_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary_path = _build_fixture(tmp_path)
    original_bytes = binary_path.read_bytes()
    native_linux_x86_64 = platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}
    baseline = _run(binary_path) if native_linux_x86_64 else None

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        functions = binary.get_functions()
        expect(functions, "fixture function was not discovered")
        instructions = binary.get_function_disasm(functions[0]["addr"])
        branch = next((item for item in instructions if str(item.get("opcode", "")).startswith("jne ")), None)
        expect(branch is not None, f"fixture conditional branch was not disassembled: {instructions!r}")
        target = int(str(branch["opcode"]).rsplit(" ", 1)[1], 16)
        padding = next(item for item in instructions if item.get("addr") == target - 2 and item.get("opcode") == "nop")
        expect(target == padding["addr"] + 2, "fixture branch must enter the NOP run at byte offset two")
        monkeypatch.setattr(anti_disassembly.random, "random", lambda: 0.0)
        result = _SafePaddingOnlyPass({"probability": 1.0, "max_injections": 1, "seed": 2143}).apply(binary)
        binary.save()

    expect(result["total_injections"] == 0, f"interior-targeted NOP cave was mutated: {result!r}")
    expect(binary_path.read_bytes() == original_bytes, "interior branch target bytes were overwritten")
    if baseline is not None:
        expect(baseline == _run(binary_path) == (42, "", ""), f"fixture behavior changed: {baseline!r}")


@pytest.mark.integration
def test_elf_x86_64_anti_disassembly_applies_decoy_in_unreferenced_nop_cave(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86-64 anti-disassembly execution requires Linux x86-64")
    binary_path = _build_fixture(tmp_path, _SAFE_PADDING_FIXTURE)
    original_bytes = binary_path.read_bytes()
    baseline = _run(binary_path)
    expect(baseline == _SAFE_EXPECTED, f"unexpected baseline behavior: {baseline!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        functions = binary.get_functions()
        expect(functions, "fixture function was not discovered")
        monkeypatch.setattr(anti_disassembly.random, "random", lambda: 0.0)
        mutation_pass = _SafePaddingOnlyPass({"probability": 1.0, "max_injections": 1, "seed": 2143})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    mutated = _run(binary_path)
    expect(result["total_injections"] == 1, f"safe decoy was not injected: {result!r}")
    expect(len(records) == 1, f"expected one recorded decoy write: {records!r}")
    expect(records[0].original_bytes == "90909090", "mutation record lost the original NOP cave bytes")
    expect(records[0].mutated_bytes == "eb02e800", "unexpected safe-padding decoy encoding")
    expect(binary_path.read_bytes() != original_bytes, "successful decoy injection did not change the ELF image")
    expect(
        mutated == baseline == _SAFE_EXPECTED,
        f"anti-disassembly changed native behavior: {baseline!r}->{mutated!r}",
    )
