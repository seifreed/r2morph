"""Native evidence for bounded AArch64 Mach-O import indirection."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "import_obfuscation_macho_arm64"
_NOP = bytes.fromhex("1f2003d5")
_AARCH64_BRANCH_MASK = 0xFC000000
_AARCH64_B_OPCODE = 0x14000000
_AARCH64_BRANCH_IMMEDIATE_MIN = -(1 << 25)
_AARCH64_BRANCH_IMMEDIATE_MAX = (1 << 25) - 1


def _sign(path: Path) -> None:
    codesign = shutil.which("codesign")
    if codesign is None:
        raise FileNotFoundError("codesign is required for native AArch64 Mach-O execution")
    run_command([codesign, "-s", "-", "--force", path], check=True, timeout=30)


def _run(path: Path):
    return run_command([path], capture_output=True, check=False, text=True, timeout=15)


def _copy_signed_fixture(tmp_path: Path, name: str) -> Path:
    path = tmp_path / name
    shutil.copy2(_FIXTURE, path)
    _sign(path)
    return path


def test_arm64_branch_encoding_checks_alignment_and_range() -> None:
    address = 0x1000
    for immediate in (_AARCH64_BRANCH_IMMEDIATE_MIN, _AARCH64_BRANCH_IMMEDIATE_MAX):
        target = address + immediate * 4
        encoded = ImportTableObfuscationPass._encode_arm64_branch(address, target, link=True)
        expect(encoded is not None)
        expect(ImportTableObfuscationPass._arm64_branch_target(address, int.from_bytes(encoded, "little")) == target)

    expect(
        ImportTableObfuscationPass._encode_arm64_branch(
            address, address + (_AARCH64_BRANCH_IMMEDIATE_MAX + 1) * 4, link=False
        )
        is None
    )
    expect(
        ImportTableObfuscationPass._encode_arm64_branch(
            address, address + (_AARCH64_BRANCH_IMMEDIATE_MIN - 1) * 4, link=False
        )
        is None
    )
    expect(ImportTableObfuscationPass._encode_arm64_branch(address, address + 2, link=False) is None)


@pytest.mark.integration
def test_macho_arm64_import_obfuscation_preserves_native_import_call(tmp_path: Path) -> None:
    if platform.system() != "Darwin" or platform.machine() not in {"arm64", "aarch64"}:
        pytest.skip("native AArch64 Mach-O execution requires Apple Silicon macOS")

    baseline_path = tmp_path / "baseline"
    protected_path = tmp_path / "protected"
    shutil.copy2(_FIXTURE, baseline_path)
    shutil.copy2(_FIXTURE, protected_path)
    _sign(baseline_path)
    baseline = _run(baseline_path)

    with Binary(protected_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        imported = next(item for item in mutation_pass._get_imports_macho(binary) if item["name"] == "puts")
        call_xrefs = mutation_pass._find_call_xrefs(binary, imported["address"])
        expect(len(call_xrefs) == 1, f"expected one puts BL, got {call_xrefs!r}")
        call_site = int(call_xrefs[0]["from"])
        original_call = binary.read_bytes(call_site, 4)
        caves = mutation_pass._find_arm64_macho_caves(binary)
        expect(caves, "expected the guarded AArch64 text cave")
        expected_stub = caves[0].address

        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    _sign(protected_path)
    transformed = _run(protected_path)
    puts_record = next(record for record in records if record["metadata"].get("import_name") == "puts")
    stub_address = int(puts_record["metadata"]["stub_address"])
    with Binary(protected_path, writable=False) as binary:
        binary.analyze("aaa")
        patched_call = binary.read_bytes(call_site, 4)
        stub = binary.read_bytes(stub_address, 4)

    call_word = int.from_bytes(patched_call, "little")
    stub_word = int.from_bytes(stub, "little")
    expect(
        result["format"] == "Mach-O"
        and result["imports_obfuscated"] == 1
        and result["call_sites_patched"] == 1
        and original_call != patched_call
        and ImportTableObfuscationPass._arm64_branch_target(call_site, call_word) == expected_stub
        and stub_word & _AARCH64_BRANCH_MASK == _AARCH64_B_OPCODE
        and ImportTableObfuscationPass._arm64_branch_target(stub_address, stub_word) == imported["address"]
        and (baseline.returncode, baseline.stdout, baseline.stderr)
        == (transformed.returncode, transformed.stdout, transformed.stderr)
        == (0, "macho-import-obfuscation-arm64\n", ""),
        f"{result=}, {puts_record=}, {baseline=}, {transformed=}",
    )


@pytest.mark.integration
def test_macho_arm64_import_obfuscation_rejects_unprotected_cave_without_writes(tmp_path: Path) -> None:
    rejected = tmp_path / "unprotected-cave"
    shutil.copy2(_FIXTURE, rejected)
    with Binary(rejected, writable=True) as binary:
        binary.analyze("aaa")
        guard_address = next(item.address for item in ImportTableObfuscationPass()._find_arm64_macho_caves(binary)) - 4
        expect(binary.write_bytes(guard_address, _NOP), "failed to invalidate cave guard")
        binary.save()

    before = rejected.read_bytes()
    with Binary(rejected, writable=True) as binary:
        binary.analyze("aaa")
        result = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207}).apply(binary)
        binary.save()

    expect(result["imports_obfuscated"] == 0 and rejected.read_bytes() == before)


@pytest.mark.integration
def test_macho_arm64_import_obfuscation_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    if platform.system() != "Darwin" or platform.machine() not in {"arm64", "aarch64"}:
        pytest.skip("native AArch64 Mach-O execution requires Apple Silicon macOS")

    binary_path = _copy_signed_fixture(tmp_path, "probability-zero")
    original_image = binary_path.read_bytes()
    baseline = _run(binary_path)
    mutation_pass = ImportTableObfuscationPass({"probability": 0.0, "max_imports": 1, "seed": 20261207})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["imports_obfuscated"] == 0 and not mutation_pass.get_records(),
        f"probability=0 mutated image: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete Mach-O ARM64 image")
    _sign(binary_path)
    transformed = _run(binary_path)
    expect(
        (transformed.returncode, transformed.stdout, transformed.stderr)
        == (baseline.returncode, baseline.stdout, baseline.stderr),
        f"probability=0 changed native Mach-O ARM64 behavior: {baseline=}, {transformed=}",
    )


@pytest.mark.integration
def test_macho_arm64_import_obfuscation_partial_stub_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Darwin" or platform.machine() not in {"arm64", "aarch64"}:
        pytest.skip("native AArch64 Mach-O execution requires Apple Silicon macOS")

    binary_path = _copy_signed_fixture(tmp_path, "partial-stub-write")
    original_image = binary_path.read_bytes()
    baseline = _run(binary_path)
    write_attempts: list[int] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        cave = mutation_pass._find_arm64_macho_caves(binary)[0]
        original_stub = binary.read_bytes(cave.address, 4)
        write_bytes = binary.write_bytes

        def partial_stub_write(address: int, data: bytes) -> bool:
            if address == cave.address and data != original_stub and not write_attempts:
                write_attempts.append(address)
                expect(write_bytes(address, data[:2]), "could not inject partial Mach-O ARM64 stub write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_stub_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_attempts, "Mach-O ARM64 ImportObfuscation did not attempt a stub write")
    expect(
        result["imports_obfuscated"] == 0 and not mutation_pass.get_records(),
        f"partial stub write was counted: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "partial stub write changed the full Mach-O ARM64 image")
    _sign(binary_path)
    transformed = _run(binary_path)
    expect(
        (transformed.returncode, transformed.stdout, transformed.stderr)
        == (baseline.returncode, baseline.stdout, baseline.stderr),
        f"partial stub rollback changed native behavior: {baseline=}, {transformed=}",
    )


@pytest.mark.integration
def test_macho_arm64_import_obfuscation_partial_callsite_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Darwin" or platform.machine() not in {"arm64", "aarch64"}:
        pytest.skip("native AArch64 Mach-O execution requires Apple Silicon macOS")

    binary_path = _copy_signed_fixture(tmp_path, "partial-callsite-write")
    original_image = binary_path.read_bytes()
    baseline = _run(binary_path)
    write_attempts: list[int] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        imported = next(item for item in mutation_pass._get_imports_macho(binary) if item["name"] == "puts")
        call_xrefs = mutation_pass._find_call_xrefs(binary, imported["address"])
        expect(len(call_xrefs) == 1, f"expected one puts BL, got {call_xrefs!r}")
        call_site = int(call_xrefs[0]["from"])
        original_call = binary.read_bytes(call_site, 4)
        write_bytes = binary.write_bytes

        def partial_callsite_write(address: int, data: bytes) -> bool:
            if address == call_site and data != original_call and not write_attempts:
                write_attempts.append(address)
                expect(write_bytes(address, data[:2]), "could not inject partial Mach-O ARM64 call-site write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_callsite_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_attempts, "Mach-O ARM64 ImportObfuscation did not attempt a call-site write")
    expect(
        result["imports_obfuscated"] == 0 and not mutation_pass.get_records(),
        f"partial call-site write was counted: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "partial call-site write changed the full Mach-O ARM64 image")
    _sign(binary_path)
    transformed = _run(binary_path)
    expect(
        (transformed.returncode, transformed.stdout, transformed.stderr)
        == (baseline.returncode, baseline.stdout, baseline.stderr),
        f"partial call-site rollback changed native behavior: {baseline=}, {transformed=}",
    )


@pytest.mark.integration
def test_macho_arm64_import_obfuscation_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    if platform.system() != "Darwin" or platform.machine() not in {"arm64", "aarch64"}:
        pytest.skip("native AArch64 Mach-O execution requires Apple Silicon macOS")

    original_path = _copy_signed_fixture(tmp_path, "validation-rejection-original")
    original_image = original_path.read_bytes()
    baseline = _run(original_path)
    session = MorphSession(tmp_path / "macho-arm64-import-obfuscation-validation-rejection")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    try:
        with Binary(working_path, writable=True) as binary:
            binary.analyze("aaa")
            result = mutation_pass.apply(binary)
            binary.save()

        checks = {
            "validation reached the native import mutation": bool(validation_calls),
            "rejected import was not counted": result["imports_obfuscated"] == 0,
            "rejected mutation record was discarded": not mutation_pass.get_records(),
            "validation rejection restored the full image": working_path.read_bytes() == original_image,
        }
        expect(all(checks.values()), f"native Mach-O ARM64 import rejection rollback failed: {checks!r}")
        _sign(working_path)
        transformed = _run(working_path)
        expect(
            (transformed.returncode, transformed.stdout, transformed.stderr)
            == (baseline.returncode, baseline.stdout, baseline.stderr),
            f"validation rejection changed native behavior: {baseline=}, {transformed=}",
        )
    finally:
        expect(session.cleanup(), "Mach-O ARM64 ImportObfuscation validation session cleanup failed")


@pytest.mark.integration
def test_macho_arm64_import_obfuscation_validation_exception_restores_full_image(tmp_path: Path) -> None:
    if platform.system() != "Darwin" or platform.machine() not in {"arm64", "aarch64"}:
        pytest.skip("native AArch64 Mach-O execution requires Apple Silicon macOS")

    original_path = _copy_signed_fixture(tmp_path, "validation-exception-original")
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "macho-arm64-import-obfuscation-validation-exception")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    validation_error = RuntimeError("injected validation failure")

    def fail_validation(_binary: Binary, record: dict[str, object]) -> object:
        validation_calls.append(record)
        raise validation_error

    mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=fail_validation,
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    try:
        with Binary(working_path, writable=True) as binary:
            binary.analyze("aaa")
            with pytest.raises(RuntimeError) as raised:
                mutation_pass.apply(binary)
            binary.save()

        checks = {
            "validation exception was propagated unchanged": raised.value is validation_error,
            "validation reached the native import mutation": bool(validation_calls),
            "failed mutation record was discarded": not mutation_pass.get_records(),
            "validation exception restored the full image": working_path.read_bytes() == original_image,
        }
        expect(all(checks.values()), f"native Mach-O ARM64 import exception rollback failed: {checks!r}")
    finally:
        expect(session.cleanup(), "Mach-O ARM64 ImportObfuscation validation-exception cleanup failed")
