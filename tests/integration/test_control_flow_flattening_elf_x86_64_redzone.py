"""Linux ELF x86-64 control-flow flattening must respect the System V red zone."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations import control_flow_flattening_strategies as strategies
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "control_flow_flattening_elf_x86_64_redzone.S"
_EXPECTED_EXIT_CODE = 42
_EXPECTED_MINIMUM_BLOCKS = 3
_EXPECTED_PREDICATE_DENSITY = 1
_SEED = 1


def _build_fixture(tmp_path: Path) -> Path:
    if not (platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}):
        pytest.skip("native ELF x86-64 execution requires Linux x86-64")
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("an x86-64 Linux toolchain is required to build the fixture")
    executable = tmp_path / "control_flow_flattening_redzone"
    run_command(
        [compiler, "-nostdlib", "-no-pie", "-Wl,-e,_start", str(_FIXTURE), "-o", str(executable)],
        check=True,
        capture_output=True,
        text=True,
    )
    executable.chmod(0o700)
    return executable


def _run(executable: Path):
    return run_command([str(executable)], check=False, capture_output=True, text=True, timeout=30)


@pytest.mark.integration
def test_elf_x86_64_control_flow_flattening_preserves_live_red_zone_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executable = _build_fixture(tmp_path)
    before = _run(executable)
    expect(before.returncode == _EXPECTED_EXIT_CODE)

    def stack_clobbering_template(_size: int, _bits: int) -> list[str]:
        return ["push rax", "mov rax, 0", "nop", "nop", "pop rax"]

    monkeypatch.setattr(strategies, "generate_x86_dead_code_for_size", stack_clobbering_template)
    with Binary(executable, writable=True) as binary:
        binary.analyze("aaa")
        target = next(function for function in binary.get_functions() if function.get("name") == "sym.target")
        expect(len(binary.get_basic_blocks(int(target["addr"]))) >= _EXPECTED_MINIMUM_BLOCKS)
        mutation_pass = ControlFlowFlatteningPass(
            {
                "probability": 1.0,
                "opaque_predicate_density": _EXPECTED_PREDICATE_DENSITY,
                "min_blocks_required": _EXPECTED_MINIMUM_BLOCKS,
                "seed": _SEED,
            }
        )
        result = mutation_pass.apply(binary)
        binary.save()

    after = _run(executable)
    expect(result["mutations_applied"] > 0, result)
    expect(
        (after.returncode, after.stdout, after.stderr) == (before.returncode, before.stdout, before.stderr),
        "CFF changed native output or the live red-zone value used by target",
    )
