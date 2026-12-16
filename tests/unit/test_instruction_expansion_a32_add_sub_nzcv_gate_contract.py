"""Workflow contract for exact ELF A32 ADD/SUB NZCV liveness evidence."""

from pathlib import Path

import yaml

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_PROFILE_CASES = (
    "test_elf_arm32_instruction_expansion_add_sub_flags_dead_preserves_state[add]",
    "test_elf_arm32_instruction_expansion_add_sub_flags_dead_preserves_state[sub]",
    "test_elf_arm32_instruction_expansion_rejects_add_sub_when_flags_live[add]",
    "test_elf_arm32_instruction_expansion_rejects_add_sub_when_flags_live[sub]",
)
_ARTIFACT_RETENTION_DAYS = 7


def test_elf_arm32_a32_add_sub_requires_exact_qemu_junit_cases() -> None:
    workflow_path = _ROOT / ".github" / "workflows" / "elf-arm32-a32-add-sub-nzcv-evidence.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    job = workflow["jobs"]["qemu-expansion"]
    steps = job["steps"]
    run = next(step for step in steps if step.get("name") == "Run exact A32 ADD/SUB NZCV liveness cases")
    gate = next(step for step in steps if step.get("name") == "Require exact no-skip JUnit evidence")
    upload = next(step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@"))

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and "gcc-arm-linux-gnueabihf" in " ".join(step.get("run", "") for step in steps)
        and "qemu-user" in " ".join(step.get("run", "") for step in steps)
        and all(f"tests/integration/test_elf_arm32_native.py::{case}" in run["run"] for case in _PROFILE_CASES)
        and '--junitxml="${RUNNER_TEMP}/elf-arm32-a32-add-sub-nzcv-liveness.xml"' in run["run"]
        and gate["if"] == "always()"
        and "--profile elf-arm32-a32-add-sub-nzcv-liveness" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["if-no-files-found"] == "error"
        and upload["with"]["retention-days"] == _ARTIFACT_RETENTION_DAYS
        and upload["with"]["path"] == "${{ runner.temp }}/elf-arm32-a32-add-sub-nzcv-liveness.xml"
    )
