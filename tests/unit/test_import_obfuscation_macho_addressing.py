"""Address-domain normalization for Mach-O import stub metadata."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from tests.utils.assertions import expect


@pytest.mark.parametrize(
    ("section_vaddr", "import_address", "expected_address"),
    [
        (0x440, 0x440, 0x440),
        (0x1440, 0x440, 0x1440),
        (0x1440, 0x1440, 0x1440),
    ],
    ids=("relative", "absolute-section-file-offset-import", "absolute"),
)
def test_macho_import_stub_address_uses_section_address_domain(
    section_vaddr: int, import_address: int, expected_address: int
) -> None:
    binary: Any = SimpleNamespace(
        r2=SimpleNamespace(cmdj=lambda command: [{"name": "puts", "plt": import_address}] if command == "iij" else []),
        get_sections=lambda: [
            {
                "name": "1.__TEXT.__stubs",
                "paddr": 0x440,
                "vaddr": section_vaddr,
                "size": 12,
                "vsize": 12,
            }
        ],
    )

    imports = ImportTableObfuscationPass()._get_imports_macho(binary)

    expect(imports == [{"name": "puts", "address": expected_address, "type": "import", "section": ""}])
