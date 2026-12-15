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


def test_arm32_macho_import_matching_fails_closed_when_radare2_metadata_raises() -> None:
    def fail_cmdj(_command: str) -> Any:
        raise RuntimeError("injected missing import metadata")

    binary: Any = SimpleNamespace(r2=SimpleNamespace(cmdj=fail_cmdj))
    stubs = {
        "file_offset": 0x440,
        "r2_address": 0x440,
        "virtual_address": 0x1440,
        "size": 12,
    }

    matched = ImportTableObfuscationPass._macho_arm32_import_matches(
        binary, plt_addr=0x440, stub_offset=0x440, stubs=stubs, image_base=0x1000
    )

    expect(not matched, "ARM32 synthetic fallback accepted unavailable import metadata")
