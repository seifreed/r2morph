"""Native Linux execution evidence for ELF x86-64 block reordering."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.block_reordering import BlockReorderingPass
from tests.utils.assertions import expect
from tests.utils.platform_binaries import supports_native_elf_x86_64
from tests.utils.process import run_command

_INPUTS = (-9, -2, -1, 0, 2, 5, 10, 18, 21)


def _build_fixture(directory: Path) -> Path:
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("native ELF x86-64 block-reordering test requires a C compiler")

    source = directory / "block_reordering_elf_x86_64.c"
    source.write_text(
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "__attribute__((noinline)) int branchy(int value) {\n"
        "  int result;\n"
        "  if (value < 0) result = value * 3 + 7;\n"
        "  else result = value / 2 - 5;\n"
        "  if (result == 4) result += 11;\n"
        "  else result -= 3;\n"
        "  return result;\n"
        "}\n"
        "int main(int argc, char **argv) {\n"
        "  if (argc != 10) return 125;\n"
        "  for (int index = 1; index < argc; ++index) {\n"
        '    printf("%d\\n", branchy((int)strtol(argv[index], 0, 10)));\n'
        "  }\n"
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    binary = directory / "block_reordering_elf_x86_64"
    run_command(
        [
            compiler,
            "-O0",
            "-fno-inline",
            "-fno-pie",
            "-no-pie",
            "-Wl,--build-id=none",
            "-o",
            str(binary),
            str(source),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return binary


def _run(binary: Path) -> tuple[int, bytes, bytes]:
    result = run_command(
        [str(binary), *(str(value) for value in _INPUTS)],
        check=False,
        capture_output=True,
        timeout=30,
    )
    return result.returncode, result.stdout, result.stderr


def _branchy_function(binary: Binary) -> dict[str, object]:
    return next(function for function in binary.get_functions() if function.get("name", "").endswith("branchy"))


@pytest.mark.integration
def test_elf_x86_64_block_reordering_preserves_native_branch_outcomes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not supports_native_elf_x86_64():
        pytest.skip("native ELF x86-64 block-reordering evidence requires Linux x86-64")

    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run(binary_path)
    expect(original[0] == 0, f"original ELF fixture failed: {original!r}")
    expect(len(set(original[1].splitlines())) > 1, "fixture inputs did not exercise distinct branch outcomes")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        target = _branchy_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 2})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    expect(result["functions_mutated"] == 1, f"branchy ELF function was not reordered: {result!r}")
    expect(result["total_blocks_reordered"] > 1, f"no basic-block relocation occurred: {result!r}")
    expect(records, "successful ELF block reordering did not record mutation evidence")
    expect(binary_path.read_bytes() != original_image, "successful ELF block reordering did not change the image")
    mutated = _run(binary_path)
    expect(
        mutated == original,
        f"ELF x86-64 block reordering changed native outcomes: {original!r} -> {mutated!r}",
    )


@pytest.mark.integration
def test_elf_x86_64_block_reordering_probability_zero_is_byte_noop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not supports_native_elf_x86_64():
        pytest.skip("native ELF x86-64 block-reordering evidence requires Linux x86-64")

    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run(binary_path)
    expect(original[0] == 0, f"original ELF fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        target = _branchy_function(binary)
        mutation_pass = BlockReorderingPass({"probability": 0.0, "max_functions": 1, "seed": 2})
        # Restrict the no-op check to the same known branchy candidate as the
        # positive case, so probability=0 is exercised after candidate discovery.
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    expect(result["functions_mutated"] == 0, f"probability=0 reordered a function: {result!r}")
    expect(result["total_blocks_reordered"] == 0, f"probability=0 reordered blocks: {result!r}")
    expect(not records, "probability=0 retained mutation records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the ELF image")
    expect(_run(binary_path) == original, "probability=0 changed native fixture behavior")
