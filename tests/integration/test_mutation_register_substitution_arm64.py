import platform
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.platform.codesign import CodeSigner
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command


def _require_native_macos_arm64() -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O execution requires an Apple Silicon macOS host")


def _build_register_substitution_binary(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang not available")
    source = tmp_path / "arm64_register_substitution.c"
    source.write_text(
        "__attribute__((naked, noinline)) int transform(int value) {\n"
        '    __asm__("add w8, w0, #2\\n"\n'
        '            "mov w0, w8\\n"\n'
        '            "ret\\n");\n'
        "}\n"
        "int main(void) { return transform(40) == 42 ? 0 : 1; }\n"
    )
    binary_path = tmp_path / "arm64_register_substitution"
    run_command(
        [clang, "-arch", "arm64", "-O0", "-fno-inline", "-o", str(binary_path), str(source)],
        check=True,
        text=True,
    )
    return binary_path


def test_register_substitution_arm64_real_binary_skips_implicit_link_register(tmp_path: Path):
    binary_path = Path("fixtures/dataset/macho_arm64")
    if not binary_path.exists():
        pytest.skip("Mach-O binary not available")

    temp_binary = tmp_path / "arm64_reg_sub"
    shutil.copy(binary_path, temp_binary)

    with Binary(temp_binary, writable=True) as bin_obj:
        bin_obj.analyze()
        pass_obj = RegisterSubstitutionPass(config={"probability": 1.0, "seed": 1337})
        result = pass_obj.apply(bin_obj)

    expect(result.get("mutations_applied", 0) == 0)


def test_register_substitution_arm64_preserves_generated_native_execution(tmp_path: Path):
    _require_native_macos_arm64()
    binary_path = _build_register_substitution_binary(tmp_path)
    original = run_command([binary_path], text=True, timeout=30)

    pass_obj = RegisterSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 1, "seed": 1337})
    with Binary(binary_path, writable=True) as bin_obj:
        bin_obj.analyze()
        result = pass_obj.apply(bin_obj)

    expect(CodeSigner().sign(binary_path, adhoc=True), "failed to re-sign mutated Mach-O")
    mutated = run_command([binary_path], text=True, timeout=30)
    mutation_summary = [
        (record.function_address, record.original_disasm, record.mutated_disasm) for record in pass_obj.get_records()
    ]
    expect(result["mutations_applied"] > 0, f"ARM64 register substitution was not applied: {result}")
    expect(
        (mutated.returncode, mutated.stdout, mutated.stderr) == (original.returncode, original.stdout, original.stderr),
        "ARM64 register substitution changed generated native execution: "
        f"original={(original.returncode, original.stdout, original.stderr)!r}; "
        f"mutated={(mutated.returncode, mutated.stdout, mutated.stderr)!r}; result={result!r}; "
        f"mutations={mutation_summary!r}",
    )
    expect((original.returncode, original.stdout, original.stderr) == (0, "", ""), f"unexpected baseline: {original}")


@pytest.mark.integration
def test_register_substitution_arm64_probability_zero_preserves_full_image(tmp_path: Path) -> None:
    _require_native_macos_arm64()
    binary_path = _build_register_substitution_binary(tmp_path)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = RegisterSubstitutionPass({"probability": 0.0, "max_substitutions_per_function": 1, "seed": 1337})
        result = mutation.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied register substitution: {result!r}")
    expect(not mutation.get_records(), "probability=0 produced register-substitution records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the full Mach-O image")


@pytest.mark.integration
def test_register_substitution_arm64_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_macos_arm64()
    binary_path = _build_register_substitution_binary(tmp_path)
    original_image = binary_path.read_bytes()
    original_writes: dict[int, bytes] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if address in original_writes and data == original_writes[address]:
                return original_write(address, data)
            original_writes.setdefault(address, binary.read_bytes(address, len(data)))
            expect(original_write(address, data[: len(data) // 2]), "could not inject partial Mach-O write")
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation = RegisterSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 1, "seed": 1337})
        result = mutation.apply(binary)
        binary.save()

    expect(original_writes, "the fixture did not reach a register-substitution write")
    expect(result["mutations_applied"] == 0, f"partial write was accepted: {result!r}")
    expect(not mutation.get_records(), "partial-write rollback retained register-substitution records")
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the full Mach-O image")


@pytest.mark.integration
def test_register_substitution_arm64_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_native_macos_arm64()
    original_path = _build_register_substitution_binary(tmp_path)
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "macho-arm64-register-substitution-validation-rejection")
    working_path = session.start(original_path)
    validations: list[dict[str, object]] = []

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = RegisterSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 1, "seed": 1337})
        mutation.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation.apply(binary)
        binary.save()

    expect(validations, "the fixture did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"validator-rejected substitution was counted: {result!r}")
    expect(not mutation.get_records(), "validator rejection retained register-substitution records")
    expect(working_path.read_bytes() == original_image, "validator rejection did not restore the full image")
    expect(session.cleanup(), "Mach-O ARM64 register-substitution validation session cleanup failed")
