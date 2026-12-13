"""Transactional checks for the fixed PE x86-64 self-modifying-code profile."""

from __future__ import annotations

import platform
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from tests.integration.test_self_modifying_code_native import _compile_pe_x64
from tests.utils.assertions import expect

_FAILING_WRITE_CALL = 2
_EXPECTED_MINIMUM_ROLLBACK_WRITE_CALLS = 4


def _fixed_pe_x64(tmp_path: Path) -> Path:
    return _compile_pe_x64(
        tmp_path,
        "pe_x64_self_modifying_transaction",
        "--disable-dynamicbase",
        "--disable-reloc-section",
        "--image-base,0x140000000",
    )


def test_pe_x64_self_modifying_code_probability_zero_is_a_byte_noop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("r2morph.mutations.self_modifying_code.random.random", lambda: 0.0)
    binary_path = _fixed_pe_x64(tmp_path)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = SelfModifyingCodePass(config={"max_functions": 1, "probability": 0.0, "seed": 1337}).apply(binary)

    expect(result["functions_encrypted"] == 0, f"probability-zero run encrypted a function: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability-zero run changed the PE image")


def test_pe_x64_self_modifying_code_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if platform.system() != "Windows":
        pytest.skip("native Windows is required to exercise the PE x86-64 mutation transaction")

    binary_path = _fixed_pe_x64(tmp_path)
    original_image = binary_path.read_bytes()
    mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        real_write = binary.write_bytes
        write_count = 0

        def partial_second_write(address: int, data: bytes) -> bool:
            nonlocal write_count
            write_count += 1
            if write_count == _FAILING_WRITE_CALL:
                real_write(address, data[: max(1, len(data) // 2)])
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_second_write)
        result = mutation_pass.apply(binary)

    expect(
        write_count >= _EXPECTED_MINIMUM_ROLLBACK_WRITE_CALLS,
        f"partial-write injection did not reach transaction rollback: {write_count}",
    )
    expect(result["functions_encrypted"] == 0, f"failed transaction was reported as encrypted: {result!r}")
    expect(not mutation_pass.get_records(), "failed PE x86-64 transaction produced a mutation record")
    expect(binary_path.read_bytes() == original_image, "failed PE x86-64 transaction changed the full image")
