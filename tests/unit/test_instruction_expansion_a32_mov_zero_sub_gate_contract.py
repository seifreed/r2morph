"""Workflow contract for the exact ELF A32 MOV-zero to SUB profile."""

from pathlib import Path

import yaml

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_PROFILE_CASES = (
    "test_elf_arm32_a32_mov_zero_to_sub_preserves_registers_and_all_nzcv",
    "test_elf_arm32_a32_mov_zero_to_sub_probability_zero_is_full_image_noop",
    "test_elf_arm32_a32_mov_zero_to_sub_partial_write_restores_full_image",
    "test_elf_arm32_a32_mov_zero_to_sub_validator_rejection_restores_full_image",
)
_ARTIFACT_RETENTION_DAYS = 7


def test_elf_arm32_a32_mov_zero_sub_requires_exact_qemu_junit_cases() -> None:
    workflow_path = _ROOT / ".github" / "workflows" / "elf-arm32-a32-mov-zero-sub-expansion.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    job = workflow["jobs"]["qemu-expansion"]
    steps = job["steps"]
    run = next(step for step in steps if step.get("name") == "Run exact A32 MOV-zero to SUB QEMU profile")
    gate = next(step for step in steps if step.get("name") == "Require exact no-skip JUnit evidence")
    upload = next(step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@"))

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and "gcc-arm-linux-gnueabihf" in " ".join(step.get("run", "") for step in steps)
        and "qemu-user" in " ".join(step.get("run", "") for step in steps)
        and "arm-linux-gnueabihf-gcc --version" in " ".join(step.get("run", "") for step in steps)
        and "qemu-arm --version" in " ".join(step.get("run", "") for step in steps)
        and all(
            f"tests/integration/test_instruction_expansion_elf_arm32_a32_mov_zero_sub.py::{case}" in run["run"]
            for case in _PROFILE_CASES
        )
        and '--junitxml="${RUNNER_TEMP}/elf-arm32-a32-mov-zero-sub-expansion.xml"' in run["run"]
        and gate["if"] == "always()"
        and "--profile elf-arm32-a32-mov-zero-sub-expansion" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["if-no-files-found"] == "error"
        and upload["with"]["retention-days"] == _ARTIFACT_RETENTION_DAYS
        and upload["with"]["path"] == "${{ runner.temp }}/elf-arm32-a32-mov-zero-sub-expansion.xml"
    )
