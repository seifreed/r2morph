from pathlib import Path

import yaml

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_DEPENDENCY_WORKFLOWS = (
    _ROOT / ".github" / "workflows" / "ci.yml",
    _ROOT / ".github" / "workflows" / "release.yml",
    _ROOT / ".github" / "workflows" / "adversarial-benchmark.yml",
)
_EXPECTED_CROSS_PLATFORM_TIMEOUT_MINUTES = 30
_EXPECTED_NATIVE_MACHO_SMOKE_TIMEOUT_MINUTES = 5
_EXPECTED_WINDOWS_ARM64_SMOKE_TIMEOUT_MINUTES = 30
_EXPECTED_WINDOWS_PE_X86_NOP_TIMEOUT_MINUTES = 10
_EXPECTED_ADVERSARIAL_MAX_PARALLEL = 8


def test_ubuntu_package_index_updates_are_time_bounded() -> None:
    for workflow_path in _DEPENDENCY_WORKFLOWS:
        commands = workflow_path.read_text(encoding="utf-8").splitlines()
        updates = [line.strip() for line in commands if "sudo apt-get" in line and line.rstrip().endswith(" update")]

        expect(
            updates
            and all(
                line.startswith(
                    "timeout 10m sudo apt-get -o Acquire::Retries=3 "
                    "-o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 update"
                )
                for line in updates
            )
        )


def test_ubuntu_dependency_installations_are_time_bounded() -> None:
    for workflow_path in _DEPENDENCY_WORKFLOWS:
        commands = workflow_path.read_text(encoding="utf-8").splitlines()
        installs = [line.strip() for line in commands if "sudo apt-get" in line and "install -y" in line]

        expect(
            installs
            and all(
                line.startswith("timeout ")
                and line.split()[1] in {"15m", "30m"}
                and line.startswith(
                    "timeout " + line.split()[1] + " sudo apt-get -o Acquire::Retries=3 "
                    "-o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 install -y"
                )
                for line in installs
            )
        )


def test_adversarial_workflow_preserves_active_campaigns() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "adversarial-benchmark.yml").read_text(encoding="utf-8")

    expect("group: adversarial-benchmark-${{ github.ref }}" in workflow and "cancel-in-progress: false" in workflow)


def test_adversarial_campaign_yields_runner_capacity_to_ci() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "adversarial-benchmark.yml").read_text(encoding="utf-8")
    )

    expect(
        workflow["concurrency"]["group"] == "adversarial-benchmark-${{ github.ref }}"
        and workflow["jobs"]["benchmark"]["strategy"]["max-parallel"] == _EXPECTED_ADVERSARIAL_MAX_PARALLEL
    )


def test_adversarial_campaign_installs_hash_pinned_binary_triton() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "adversarial-benchmark.yml").read_text(encoding="utf-8")
    )
    steps = workflow["jobs"]["benchmark"]["steps"]
    triton_step_index = next(
        index
        for index, step in enumerate(steps)
        if step.get("name") == "Install and verify required Triton binary analyzer"
    )
    triton_run = steps[triton_step_index]["run"]
    benchmark_step_index = next(index for index, step in enumerate(steps) if step.get("name") == "Run benchmark")

    expect(
        triton_step_index < benchmark_step_index
        and "triton-library==1.0.0rc4" in triton_run
        and "e0f828c8c1c037ccf8881d1b9e2a8565791e31d1594bd548b168bbfddcc653a5" in triton_run
        and "pip install --only-binary=:all: --require-hashes" in triton_run
        and "context.processing(instruction)" in triton_run
    )


def test_ci_supersedes_obsolete_push_validation() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    expect(
        "group: ${{ github.workflow }}-${{ github.ref }}-" in workflow
        and "github.event_name == 'push' && 'push' || github.run_id" in workflow
        and "cancel-in-progress: true" in workflow
    )


def test_ci_bounds_cross_platform_unit_test_step() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    step = next(
        step
        for step in workflow["jobs"]["cross-platform-tests"]["steps"]
        if step.get("name") == "Run cross-platform unit tests"
    )

    expect(
        step["timeout-minutes"] == _EXPECTED_CROSS_PLATFORM_TIMEOUT_MINUTES and "faulthandler_timeout=60" in step["run"]
    )


def test_arm64_macho_smoke_is_bounded_and_uploads_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("name") == "Run native ARM64 Mach-O string smoke")
    upload = next(step for step in steps if step.get("name") == "Upload native ARM64 Mach-O string evidence")

    expect(
        smoke["if"] == "runner.os == 'macOS' && runner.arch == 'ARM64' && matrix.python-version == '3.12'"
        and smoke["timeout-minutes"] == _EXPECTED_NATIVE_MACHO_SMOKE_TIMEOUT_MINUTES
        and "macho-arm64-native-previews.xml" in smoke["run"]
        and "always()" in upload["if"]
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm64-native-previews.xml"
    )


def test_native_windows_arm64_pe_smoke_uses_arm_runner_and_python_315() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["windows-arm64-pe-nop-smoke"]
    setup_python = next(step for step in job["steps"] if step.get("name") == "Set up Python 3.15 x64")
    install = next(step for step in job["steps"] if step.get("name") == "Install package and test dependencies")
    smoke = next(step for step in job["steps"] if step.get("name") == "Run native ARM64 PE NOP smoke")
    gate = next(step for step in job["steps"] if step.get("name") == "Require native ARM64 PE mutation cases")
    upload = next(step for step in job["steps"] if step.get("name") == "Upload native ARM64 PE NOP evidence")

    expect(
        job["runs-on"] == "windows-11-arm"
        and job["timeout-minutes"] == _EXPECTED_WINDOWS_ARM64_SMOKE_TIMEOUT_MINUTES
        and setup_python["with"]["python-version"] == "3.15"
        and setup_python["with"]["architecture"] == "x64"
        and "pytest pytest-cov" in install["run"]
        and "unicorn" in install["run"]
        and smoke["env"]["R2MORPH_EXPECT_PE_ARM64_NATIVE"] == "1"
        and smoke["env"]["R2MORPH_RUNNER_ARCH"] == "${{ runner.arch }}"
        and "--junitxml=windows-arm64-pe-nop.xml" in smoke["run"]
        and "test_pe_arm64_nop_insertion_preserves_native_exit_code" in smoke["run"]
        and '"test_pe_arm64_nop_insertion_preserves_native_exit_code[rdata-self-move]"' in gate["run"]
        and '"test_pe_arm64_nop_insertion_preserves_native_exit_code[nop-and-multiple-self-moves]"' in gate["run"]
        and '"test_pe_arm64_nop_insertion_zero_probability_is_a_noop[rdata-self-move]"' in gate["run"]
        and '"test_pe_arm64_nop_insertion_zero_probability_is_a_noop[nop-and-multiple-self-moves]"' in gate["run"]
        and "test_pe_arm64_string_obfuscation_preserves_native_exit_code" in smoke["run"]
        and "test_pe_arm64_register_substitution_preserves_native_exit_code" in smoke["run"]
        and "test_pe_arm64_instruction_substitution_preserves_native_exit_code" in smoke["run"]
        and '"test_pe_arm64_instruction_substitution_preserves_native_exit_code"' in gate["run"]
        and "test_pe_arm64_constant_unfolding_preserves_native_exit_code" in smoke["run"]
        and '"test_pe_arm64_constant_unfolding_preserves_native_exit_code"' in gate["run"]
        and "test_pe_arm64_instruction_expansion_preserves_native_exit_code" in smoke["run"]
        and '"test_pe_arm64_instruction_expansion_preserves_native_exit_code"' in gate["run"]
        and "test_pe_arm64_dead_code_injection_preserves_native_exit_code" in smoke["run"]
        and '"test_pe_arm64_dead_code_injection_preserves_native_exit_code"' in gate["run"]
        and "always()" in upload["if"]
        and upload["with"]["path"] == "windows-arm64-pe-nop.xml"
    )


def test_native_windows_pe_x86_nop_has_required_junit_cases() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("name") == "Run required native PE x86 NOP cases")
    gate = next(step for step in steps if step.get("name") == "Require complete native PE x86 NOP JUnit evidence")
    upload = next(step for step in steps if step.get("name") == "Upload native PE x86 NOP evidence")
    expected_cases = (
        "test_nop_insertion_pe_x86_preserves_native_execution[0]",
        "test_nop_insertion_pe_x86_preserves_native_execution[2]",
        "test_nop_insertion_pe_x86_probability_zero_is_a_noop",
        "test_nop_insertion_pe_x86_validation_rejection_restores_full_image",
    )

    expect(
        smoke["if"] == "runner.os == 'Windows' && matrix.python-version == '3.12'"
        and smoke["timeout-minutes"] == _EXPECTED_WINDOWS_PE_X86_NOP_TIMEOUT_MINUTES
        and '--junitxml="$RUNNER_TEMP/windows-pe-x86-nop.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in expected_cases)
        and gate["if"] == "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"
        and gate["shell"] == "pwsh"
        and '"//failure|//error|//skipped"' in gate["run"]
        and "$cases.Count -ne $expected.Count" in gate["run"]
        and all(f'"{case}"' in gate["run"] for case in expected_cases)
        and upload["if"] == "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-x86-nop.xml"
    )


def test_fuzz_supersedes_obsolete_push_campaigns() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "fuzz.yml").read_text(encoding="utf-8")

    expect(
        "group: continuous-fuzz-${{ github.ref }}-" in workflow
        and "github.event_name == 'push' && 'push' || github.run_id" in workflow
        and "cancel-in-progress: true" in workflow
    )
