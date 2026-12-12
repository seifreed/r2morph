"""Pipeline rollback evidence for failed PolymorphicEngine subpasses."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph import MorphEngine
from r2morph.core.engine_run import EngineRunOptions
from r2morph.mutations.base import MutationPass
from r2morph.mutations.polymorphic_engine import PolymorphicEnginePass
from r2morph.mutations.polymorphic_engine_models import EngineState
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "polymorphic_engine_elf_x86_64_rollback.S"


class _WriteThenFailPass(MutationPass):
    def __init__(self) -> None:
        super().__init__("WriteThenFail")

    def apply(self, binary):
        function = binary.get_functions()[0]
        function_address = int(function.get("offset", function.get("addr", 0)))
        instruction = binary.get_function_disasm(function_address)[0]
        address = int(instruction.get("addr", instruction.get("offset", 0)))
        original = binary.read_bytes(address, 1)
        expect(len(original) == 1 and binary.write_bytes(address, bytes([original[0] ^ 0xFF])))
        raise RuntimeError("forced failure after the subpass write")


def _build_fixture(tmp_path: Path) -> Path:
    if not (platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}):
        pytest.skip("the ELF x86-64 composition rollback regression requires Linux x86-64")
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("an x86-64 Linux toolchain is required to build the fixture")
    executable = tmp_path / "polymorphic_engine_rollback"
    run_command(
        [compiler, "-nostdlib", "-no-pie", "-Wl,-e,_start", str(_FIXTURE), "-o", str(executable)],
        check=True,
        capture_output=True,
        text=True,
    )
    executable.chmod(0o700)
    return executable


@pytest.mark.integration
def test_elf_x86_64_polymorphic_engine_rolls_back_a_failed_subpass(tmp_path: Path) -> None:
    executable = _build_fixture(tmp_path)
    output = tmp_path / "polymorphic_engine_rollback.output"
    original = executable.read_bytes()
    polymorphic_pass = PolymorphicEnginePass(
        {
            "enable_substitution": False,
            "enable_pattern_substitution": False,
            "enable_dead_code": False,
            "enable_reordering": False,
            "enable_flattening": False,
            "enable_string_obfuscation": False,
            "enable_virtualization": False,
            "enable_mobility": False,
            "enable_outlining": False,
        }
    )
    polymorphic_pass.engine.transitions.clear()
    polymorphic_pass.engine.mutations.clear()
    polymorphic_pass.register_mutation("WriteThenFail", _WriteThenFailPass())
    polymorphic_pass.engine.add_transition(EngineState.INIT, EngineState.SUBSTITUTED, "WriteThenFail")

    with MorphEngine() as engine:
        engine.load_binary(executable).analyze()
        engine.add_mutation(polymorphic_pass)
        result = engine.run(EngineRunOptions(validation_mode="off"))
        engine.save(output)

    pass_result = result["pass_results"]["PolymorphicEngine"]
    expect(result["failed_passes"] == 1 and pass_result["status"] == "failed", result)
    expect(pass_result["rolled_back"] is True, pass_result)
    expect(output.read_bytes() == original, "failed composed transition left a partially rewritten ELF")
