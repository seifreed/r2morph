"""Exercise ELF32 import obfuscation with a real PLT import."""

from __future__ import annotations

from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from tests.integration.test_api_hashing_elf_x86_32 import _build_fixture, _run_with_plt_import
from tests.utils.assertions import expect


@pytest.mark.integration
def test_elf_x86_32_import_obfuscation_preserves_real_plt_import_observables(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path)
    original = _run_with_plt_import(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass(config={"probability": 1.0, "max_imports": 1, "seed": 20261205})
        imports = mutation_pass._get_imports_elf(binary)
        expect(any(item["name"] == "puts" for item in imports), f"real puts import not discovered: {imports!r}")
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    mutated = _run_with_plt_import(binary_path)
    expect(result["imports_obfuscated"] == 1, f"ELF32 import was not obfuscated: {result!r}")
    expect(result["call_sites_patched"] == 1, f"ELF32 call site was not redirected: {result!r}")
    expect(
        any(record["metadata"].get("import_name") == "puts" for record in records)
        and original == mutated == (42, ("puts",)),
        f"ELF32 import obfuscation changed behavior: {original=}, {mutated=}, {records=}",
    )
