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
_EXPECTED_NATIVE_MACHO_NOP_TIMEOUT_MINUTES = 10
_EXPECTED_NATIVE_MACHO_BLOCK_REORDERING_JOB_TIMEOUT_MINUTES = 45
_EXPECTED_NATIVE_MACHO_BLOCK_REORDERING_INSTALL_TIMEOUT_MINUTES = 5
_EXPECTED_NATIVE_MACHO_BLOCK_REORDERING_TEST_TIMEOUT_MINUTES = 10
_EXPECTED_WINDOWS_ARM64_SMOKE_TIMEOUT_MINUTES = 30
_EXPECTED_WINDOWS_PE_X86_NOP_TIMEOUT_MINUTES = 10
_EXPECTED_WINDOWS_PE_X86_64_NOP_TIMEOUT_MINUTES = 10
_EXPECTED_NATIVE_ELF_ARM64_TIMEOUT_MINUTES = 45
_EXPECTED_NATIVE_ELF_X86_32_NOP_TIMEOUT_MINUTES = 30
_EXPECTED_ELF_ARM32_API_HASHING_GATE_TIMEOUT_MINUTES = 5
_EXPECTED_ELF_API_IMPORT_GATE_TIMEOUT_MINUTES = 10
_EXPECTED_ELF_AARCH64_ANTI_DISASSEMBLY_GATE_TIMEOUT_MINUTES = 30
_EXPECTED_ELF_AARCH64_ANTI_DISASSEMBLY_APT_COMMANDS = 2
_EXPECTED_ADVERSARIAL_MAX_PARALLEL = 8


def test_independent_windows_pe_evidence_suites_survive_other_test_failures() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    required = {
        "Run native PE x86-64 DataFlowMutation transactional cases",
        "Run native PE OpaquePredicates transactional cases",
        "Run native PE PatternSubstitution cases",
        "Run native PE x86 and x86-64 ControlFlowFlattening transaction cases",
        "Run native PE x86-64 RegisterSubstitution cases",
        "Run native PE x86-64 ImportObfuscation transactional cases",
        "Run native PE x86 ImportObfuscation transactional cases",
        "Run native PE x86-64 SelfModifyingCode smoke",
    }
    selected = [step for step in steps if step["name"] in required]
    expect({step["name"] for step in selected} == required)
    for step in selected:
        expect(step["if"].startswith("always() && runner.os == 'Windows'"), step["name"])
        expect("steps." not in step["if"], step["name"])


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


def test_arm64_macho_nop_smoke_requires_native_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    native_guard = next(step for step in steps if step.get("name") == "Verify native macOS ARM64 host for NOP evidence")
    smoke = next(step for step in steps if step.get("name") == "Run native ARM64 Mach-O NOP cases")
    gate = next(step for step in steps if step.get("name") == "Require complete native ARM64 Mach-O NOP JUnit evidence")
    upload = next(step for step in steps if step.get("name") == "Upload native ARM64 Mach-O NOP evidence")
    expected_cases = (
        "test_nop_insertion_arm64_preserves_native_output",
        "test_nop_insertion_arm64_probability_zero_is_a_byte_noop",
        "test_nop_insertion_arm64_restores_partial_instruction_write",
        "test_nop_insertion_arm64_validation_rejection_restores_full_image",
    )
    native_condition = "runner.os == 'macOS' && runner.arch == 'ARM64' && matrix.python-version == '3.12'"
    smoke_run = smoke["run"]
    gate_run = gate["run"]

    expect(
        native_guard["if"] == native_condition
        and 'platform.system() != "Darwin"' in native_guard["run"]
        and "platform.machine().lower()" in native_guard["run"]
        and '"arm64", "aarch64"' in native_guard["run"]
        and smoke["if"] == native_condition
        and smoke["timeout-minutes"] == _EXPECTED_NATIVE_MACHO_NOP_TIMEOUT_MINUTES
        and '--junitxml="${RUNNER_TEMP}/macho-arm64-nop-native.xml"' in smoke_run
        and all(f"test_mutation_nop_insertion_arm64.py::{case}" in smoke_run for case in expected_cases)
        and gate["if"] == f"always() && {native_condition}"
        and "macho-arm64-nop-native.xml" in gate_run
        and "//failure" in gate_run
        and "//error" in gate_run
        and "//skipped" in gate_run
        and "len(cases) != len(required)" in gate_run
        and all(f'"{case}"' in gate_run for case in expected_cases)
        and upload["if"] == f"always() && {native_condition}"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm64-nop-native.xml"
    )


def test_x86_64_macho_nop_smoke_requires_native_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["cross-platform-tests"]
    matrix = job["strategy"]["matrix"]
    steps = job["steps"]
    native_guard = next(
        step for step in steps if step.get("name") == "Verify native macOS x86-64 host for NOP evidence"
    )
    smoke = next(step for step in steps if step.get("name") == "Run native x86-64 Mach-O NOP cases")
    gate = next(
        step for step in steps if step.get("name") == "Require complete native x86-64 Mach-O NOP JUnit evidence"
    )
    upload = next(step for step in steps if step.get("name") == "Upload native x86-64 Mach-O NOP evidence")
    expected_cases = (
        "test_x86_nop_insertion_preserves_native_exit_code",
        "test_x86_nop_insertion_probability_zero_is_a_byte_noop",
        "test_x86_nop_insertion_validation_rejection_restores_full_image",
        "test_x86_nop_insertion_validator_exception_restores_full_image",
        "test_x86_nop_insertion_restores_partial_write",
        "test_x86_nop_insertion_restores_failed_instruction_readback",
    )
    native_condition = "matrix.os == 'macos-15-intel' && matrix.python-version == '3.12'"
    native_host_ready = "steps.verify_native_macho_x86_64.outcome == 'success'"
    native_setup_ready = (
        "steps.macos_system_dependencies.outcome == 'success' && "
        "steps.install_radare2_unix.outcome == 'success' && "
        "steps.install_python_dependencies.outcome == 'success'"
    )
    smoke_run = smoke["run"]
    gate_run = gate["run"]

    expect(
        "macos-15-intel" in matrix["os"]
        and "3.12" in matrix["python-version"]
        and native_guard["if"] == f"always() && {native_condition} && {native_setup_ready}"
        and 'platform.system() != "Darwin"' in native_guard["run"]
        and "platform.machine().lower()" in native_guard["run"]
        and '"x86_64", "amd64"' in native_guard["run"]
        and smoke["if"] == f"always() && {native_condition} && {native_host_ready}"
        and smoke["timeout-minutes"] == _EXPECTED_NATIVE_MACHO_NOP_TIMEOUT_MINUTES
        and '--junitxml="${RUNNER_TEMP}/macho-x86-64-nop-native.xml"' in smoke_run
        and all(f"test_mutations_x86_compiled_binary.py::{case}" in smoke_run for case in expected_cases)
        and gate["if"] == f"always() && {native_condition} && {native_host_ready}"
        and "macho-x86-64-nop-native.xml" in gate_run
        and "//failure" in gate_run
        and "//error" in gate_run
        and "//skipped" in gate_run
        and "len(cases) != len(required)" in gate_run
        and all(f'"{case}"' in gate_run for case in expected_cases)
        and upload["if"] == f"always() && {native_condition} && {native_host_ready}"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-x86-64-nop-native.xml"
    )


def test_native_windows_arm64_pe_smoke_uses_arm_runner_and_python_315() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["windows-arm64-pe-nop-smoke"]
    setup_python = next(step for step in job["steps"] if step.get("name") == "Set up Python 3.15 x64")
    install = next(step for step in job["steps"] if step.get("name") == "Install package and test dependencies")
    smoke = next(step for step in job["steps"] if step.get("name") == "Run native ARM64 PE NOP smoke")
    gate = next(step for step in job["steps"] if step.get("name") == "Require native ARM64 PE mutation cases")
    upload = next(step for step in job["steps"] if step.get("name") == "Upload native ARM64 PE NOP evidence")
    gate_cases = gate["run"] + (_ROOT / ".github" / "scripts" / "require_native_arm64_pe_cases.ps1").read_text(
        encoding="utf-8"
    )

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
        and '"test_pe_arm64_nop_insertion_preserves_native_exit_code[rdata-self-move]"' in gate_cases
        and '"test_pe_arm64_nop_insertion_preserves_native_exit_code[nop-and-multiple-self-moves]"' in gate_cases
        and '"test_pe_arm64_nop_insertion_zero_probability_is_a_noop[rdata-self-move]"' in gate_cases
        and '"test_pe_arm64_nop_insertion_zero_probability_is_a_noop[nop-and-multiple-self-moves]"' in gate_cases
        and "test_pe_arm64_register_substitution_preserves_native_exit_code[pe_arm64_string_obfuscation]"
        in smoke["run"]
        and "test_pe_arm64_register_substitution_preserves_native_exit_code[pe_arm64_dead_code]" in smoke["run"]
        and '"test_pe_arm64_register_substitution_preserves_native_exit_code[pe_arm64_string_obfuscation]"'
        in gate_cases
        and '"test_pe_arm64_register_substitution_preserves_native_exit_code[pe_arm64_dead_code]"' in gate_cases
        and "test_pe_arm64_register_substitution_probability_zero_is_byte_noop" in smoke["run"]
        and '"test_pe_arm64_register_substitution_probability_zero_is_byte_noop"' in gate_cases
        and "test_pe_arm64_register_substitution_validation_rejection_rolls_back_full_image" in smoke["run"]
        and '"test_pe_arm64_register_substitution_validation_rejection_rolls_back_full_image"' in gate_cases
        and "test_pe_arm64_register_substitution_partial_write_restores_full_image" in smoke["run"]
        and '"test_pe_arm64_register_substitution_partial_write_restores_full_image"' in gate_cases
        and "test_pe_arm64_string_obfuscation_preserves_native_exit_code" in smoke["run"]
        and "test_pe_arm64_register_substitution_preserves_native_exit_code" in smoke["run"]
        and "test_pe_arm64_instruction_substitution_preserves_native_exit_code" in smoke["run"]
        and '"test_pe_arm64_instruction_substitution_preserves_native_exit_code"' in gate_cases
        and "test_pe_arm64_instruction_substitution_probability_zero_is_byte_noop" in smoke["run"]
        and '"test_pe_arm64_instruction_substitution_probability_zero_is_byte_noop"' in gate_cases
        and "test_pe_arm64_instruction_substitution_validation_rejection_rolls_back_full_image" in smoke["run"]
        and '"test_pe_arm64_instruction_substitution_validation_rejection_rolls_back_full_image"' in gate_cases
        and "test_pe_arm64_instruction_substitution_partial_write_restores_full_image" in smoke["run"]
        and '"test_pe_arm64_instruction_substitution_partial_write_restores_full_image"' in gate_cases
        and "test_pe_arm64_constant_unfolding_preserves_native_exit_code" in smoke["run"]
        and '"test_pe_arm64_constant_unfolding_preserves_native_exit_code"' in gate_cases
        and "test_pe_arm64_instruction_expansion_preserves_native_exit_code" in smoke["run"]
        and '"test_pe_arm64_instruction_expansion_preserves_native_exit_code"' in gate_cases
        and "test_pe_arm64_dead_code_injection_preserves_native_exit_code" in smoke["run"]
        and '"test_pe_arm64_dead_code_injection_preserves_native_exit_code"' in gate_cases
        and "test_pe_arm64_opaque_predicates_preserve_native_process_result" in smoke["run"]
        and '"test_pe_arm64_opaque_predicates_preserve_native_process_result"' in gate_cases
        and "test_pe_arm64_anti_disassembly_preserves_native_process_result" in smoke["run"]
        and '"test_pe_arm64_anti_disassembly_preserves_native_process_result"' in gate_cases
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


def test_native_windows_x64_pe_nop_has_exact_required_junit_cases() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["cross-platform-tests"]
    matrix = job["strategy"]["matrix"]
    steps = job["steps"]
    host = next(step for step in steps if step.get("name") == "Verify native Windows x64 host for PE NOP evidence")
    smoke = next(step for step in steps if step.get("name") == "Run native PE x86-64 NOP cases")
    gate = next(step for step in steps if step.get("name") == "Require complete native PE x86-64 NOP JUnit evidence")
    upload = next(step for step in steps if step.get("name") == "Upload native PE x86-64 NOP evidence")
    expected_cases = (
        "test_native_pe_x86_64_nop_preserves_execution_and_exact_recorded_write[0]",
        "test_native_pe_x86_64_nop_preserves_execution_and_exact_recorded_write[2]",
        "test_native_pe_x86_64_nop_probability_zero_is_a_byte_noop",
        "test_native_pe_x86_64_nop_validation_rejection_restores_and_executes_original_image",
        "test_native_pe_x86_64_nop_partial_write_failure_restores_and_executes_original_image[write-false]",
        "test_native_pe_x86_64_nop_partial_write_failure_restores_and_executes_original_image[write-true]",
    )
    native_condition = "runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
    smoke_run = smoke["run"]
    gate_run = gate["run"]

    expect(
        "windows-latest" in matrix["os"]
        and "3.12" in matrix["python-version"]
        and host["if"] == native_condition
        and host["shell"] == "pwsh"
        and "platform.system()" in host["run"]
        and "platform.machine()" in host["run"]
        and "amd64" in host["run"]
        and smoke["if"] == native_condition
        and smoke["timeout-minutes"] == _EXPECTED_WINDOWS_PE_X86_64_NOP_TIMEOUT_MINUTES
        and smoke["shell"] == "bash"
        and "windows-pe-x86-64-nop.xml" in smoke_run
        and all(case in smoke_run for case in expected_cases)
        and gate["if"] == f"always() && {native_condition}"
        and gate["shell"] == "pwsh"
        and "windows-pe-x86-64-nop.xml" in gate_run
        and '"//failure|//error|//skipped"' in gate_run
        and "$cases.Count -ne $expected.Count" in gate_run
        and all(f'"{case}"' in gate_run for case in expected_cases)
        and upload["if"] == f"always() && {native_condition}"
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-x86-64-nop.xml"
    )


def test_elf_aarch64_anti_disassembly_emulator_gate_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-aarch64-anti-disassembly-emulator"]
    steps = job["steps"]
    dependencies = next(step for step in steps if step.get("name") == "Install system build dependencies")
    radare2 = next(step for step in steps if step.get("name") == "Install radare2")
    install = next(step for step in steps if step.get("name") == "Install project and test dependencies")
    smoke = next(step for step in steps if step.get("name") == "Run ELF AArch64 AntiDisassembly emulator cases")
    gate = next(
        step
        for step in steps
        if step.get("name") == "Require complete ELF AArch64 AntiDisassembly emulator JUnit evidence"
    )
    upload = next(step for step in steps if step.get("name") == "Upload ELF AArch64 AntiDisassembly emulator evidence")
    selectors = (
        "test_elf_arm64_anti_disassembly_preserves_full_state",
        "test_elf_arm64_anti_disassembly_probability_zero_is_full_image_noop",
        "test_elf_arm64_anti_disassembly_rejects_non_nop_bytes_without_writes",
        "test_elf_arm64_anti_disassembly_rejects_xref_into_decoy_without_writes",
        "test_elf_arm64_anti_disassembly_restores_partial_write",
        "test_elf_arm64_anti_disassembly_restores_validator_rejection_without_checkpoint",
        "test_elf_arm64_anti_disassembly_restores_validator_exception_without_checkpoint",
    )
    smoke_run = smoke["run"]
    gate_run = gate["run"]

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _EXPECTED_ELF_AARCH64_ANTI_DISASSEMBLY_GATE_TIMEOUT_MINUTES
        and dependencies["run"].count("sudo apt-get") == _EXPECTED_ELF_AARCH64_ANTI_DISASSEMBLY_APT_COMMANDS
        and all(tool in dependencies["run"] for tool in ("clang", "lld"))
        and radare2["run"] == "bash .github/scripts/install_radare2.sh"
        and all(package in install["run"] for package in ("pytest", "pytest-cov", "unicorn"))
        and all(selector in smoke_run for selector in selectors)
        and "elf-aarch64-anti-disassembly-emulator.xml" in smoke_run
        and gate["if"] == "always()"
        and "elf-aarch64-anti-disassembly-emulator.xml" in gate_run
        and "//failure" in gate_run
        and "//error" in gate_run
        and "//skipped" in gate_run
        and "len(cases) != len(required)" in gate_run
        and all(f'"{selector}"' in gate_run for selector in selectors)
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-aarch64-anti-disassembly-emulator.xml"
    )


def test_native_linux_elf_arm64_nop_smoke_requires_native_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-arm64-nop-native"]
    steps = job["steps"]
    native_guard = next(
        step for step in steps if step.get("name") == "Require a native Linux ARM64 runner and compiler"
    )
    setup_python = next(step for step in steps if step.get("name") == "Set up Python 3.12 ARM64")
    system_dependencies = next(step for step in steps if step.get("name") == "Install system build dependencies")
    radare2 = next(step for step in steps if step.get("name") == "Install radare2")
    install = next(step for step in steps if step.get("name") == "Install project and test dependencies")
    smoke = next(
        step for step in steps if step.get("name") == "Run native ELF ARM64 NOP and register-substitution cases"
    )
    gate = next(step for step in steps if step.get("name") == "Require complete native ELF ARM64 JUnit evidence")
    upload = next(step for step in steps if step.get("name") == "Upload native ELF ARM64 evidence")
    expected_cases = (
        "test_elf_arm64_nop_insertion_preserves_native_exit_code",
        "test_elf_arm64_nop_insertion_probability_zero_is_a_noop",
        "test_elf_arm64_nop_insertion_rejects_unsafe_branch_without_writes",
        "test_elf_arm64_nop_insertion_restores_partial_instruction_write",
        "test_elf_arm64_nop_insertion_validation_rejection_restores_full_image",
        "test_elf_arm64_register_substitution_preserves_carry_and_multiple_inputs[40-40]",
        "test_elf_arm64_register_substitution_preserves_carry_and_multiple_inputs[4294967294-0]",
        "test_elf_arm64_register_substitution_probability_zero_is_a_noop",
        "test_elf_arm64_register_substitution_validation_rejection_restores_full_image",
        "test_elf_arm64_register_substitution_partial_write_restores_full_image",
        "test_elf_arm64_instruction_expansion_mov_xzr_to_eor_preserves_native_exit_code",
        "test_elf_arm64_instruction_expansion_mov_xzr_probability_zero_is_full_image_noop",
        "test_elf_arm64_instruction_expansion_mov_xzr_partial_write_restores_full_image",
        "test_elf_arm64_instruction_expansion_mov_xzr_validation_rejection_restores_full_image",
        "test_elf_arm64_instruction_expansion_mov_zero_to_eor_preserves_native_exit_code",
        "test_elf_arm64_instruction_expansion_mov_zero_probability_zero_is_full_image_noop",
        "test_elf_arm64_instruction_expansion_mov_zero_partial_write_restores_full_image",
        "test_elf_arm64_instruction_expansion_mov_zero_validation_rejection_restores_full_image",
        "test_elf_arm64_instruction_expansion_unsupported_add_sub_one_aliases_are_full_image_noop",
    )
    smoke_selectors = (
        "test_elf_arm64_nop_insertion_preserves_native_exit_code",
        "test_elf_arm64_nop_insertion_probability_zero_is_a_noop",
        "test_elf_arm64_nop_insertion_rejects_unsafe_branch_without_writes",
        "test_elf_arm64_nop_insertion_restores_partial_instruction_write",
        "test_elf_arm64_nop_insertion_validation_rejection_restores_full_image",
        "test_elf_arm64_register_substitution_preserves_carry_and_multiple_inputs",
        "test_elf_arm64_register_substitution_probability_zero_is_a_noop",
        "test_elf_arm64_register_substitution_validation_rejection_restores_full_image",
        "test_elf_arm64_register_substitution_partial_write_restores_full_image",
        "test_elf_arm64_instruction_expansion_mov_xzr_to_eor_preserves_native_exit_code",
        "test_elf_arm64_instruction_expansion_mov_xzr_probability_zero_is_full_image_noop",
        "test_elf_arm64_instruction_expansion_mov_xzr_partial_write_restores_full_image",
        "test_elf_arm64_instruction_expansion_mov_xzr_validation_rejection_restores_full_image",
        "test_elf_arm64_instruction_expansion_mov_zero_to_eor_preserves_native_exit_code",
        "test_elf_arm64_instruction_expansion_mov_zero_probability_zero_is_full_image_noop",
        "test_elf_arm64_instruction_expansion_mov_zero_partial_write_restores_full_image",
        "test_elf_arm64_instruction_expansion_mov_zero_validation_rejection_restores_full_image",
        "test_elf_arm64_instruction_expansion_unsupported_add_sub_one_aliases_are_full_image_noop",
    )
    smoke_run = smoke["run"]
    gate_run = gate["run"]

    expect(
        job["runs-on"] == "ubuntu-24.04-arm"
        and job["timeout-minutes"] == _EXPECTED_NATIVE_ELF_ARM64_TIMEOUT_MINUTES
        and "if" not in job
        and job.get("continue-on-error") is not True
        and native_guard["run"].count("aarch64") >= 1
        and '"$(uname -m)"' in native_guard["run"]
        and "cc -dumpmachine" in native_guard["run"]
        and setup_python["uses"] == "actions/setup-python@v6"
        and setup_python["with"]["python-version"] == "3.12"
        and setup_python["with"]["architecture"] == "arm64"
        and all(package in system_dependencies["run"] for package in ("build-essential", "cmake", "pkg-config"))
        and steps.index(system_dependencies) < steps.index(native_guard) < steps.index(radare2) < steps.index(install)
        and "--editable . pytest pytest-cov unicorn" in install["run"]
        and "elf-arm64-native.xml" in smoke_run
        and "qemu" not in smoke_run.lower()
        and all(case in smoke_run for case in smoke_selectors)
        and gate["if"] == "always()"
        and "//failure" in gate_run
        and "//error" in gate_run
        and "//skipped" in gate_run
        and "len(cases) != len(required)" in gate_run
        and all(case in gate_run for case in expected_cases)
        and upload["if"] == "always()"
        and upload["with"]["name"] == "elf-arm64-native-${{ github.run_id }}-${{ github.run_attempt }}"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-arm64-native.xml"
    )


def test_native_linux_elf_x86_32_nop_smoke_requires_i386_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-x86-32-nop-native"]
    steps = job["steps"]
    setup_python = next(step for step in steps if step.get("name") == "Set up Python 3.12")
    system_dependencies = next(step for step in steps if step.get("name") == "Install system build dependencies")
    host_guard = next(step for step in steps if step.get("name") == "Require Linux x86-64 with native i386 execution")
    radare2 = next(step for step in steps if step.get("name") == "Install radare2")
    install = next(step for step in steps if step.get("name") == "Install project and test dependencies")
    smoke = next(step for step in steps if step.get("name") == "Run native ELF x86-32 NOP cases")
    gate = next(step for step in steps if step.get("name") == "Require complete native ELF x86-32 NOP JUnit evidence")
    upload = next(step for step in steps if step.get("name") == "Upload native ELF x86-32 NOP evidence")
    register_smoke = next(
        step for step in steps if step.get("name") == "Run native ELF x86-32 RegisterSubstitution cases"
    )
    register_gate = next(
        step
        for step in steps
        if step.get("name") == "Require complete native ELF x86-32 RegisterSubstitution JUnit evidence"
    )
    register_upload = next(
        step for step in steps if step.get("name") == "Upload native ELF x86-32 RegisterSubstitution evidence"
    )
    function_outlining_smoke = next(
        step for step in steps if step.get("name") == "Run native ELF x86-32 FunctionOutlining cases"
    )
    function_outlining_gate = next(
        step
        for step in steps
        if step.get("name") == "Require complete native ELF x86-32 FunctionOutlining JUnit evidence"
    )
    function_outlining_upload = next(
        step for step in steps if step.get("name") == "Upload native ELF x86-32 FunctionOutlining evidence"
    )
    selectors = (
        "test_elf_x86_32_nop_insertion_preserves_native_exit_code",
        "test_elf_x86_32_nop_rewrites_supported_forms_and_rejects_subregisters",
        "test_elf_x86_32_nop_insertion_preserves_optimized_compiler_output",
        "test_elf_x86_32_nop_disassembly_failure_leaves_image_unchanged",
        "test_elf_x86_32_nop_probability_zero_is_a_full_image_noop",
        "test_elf_x86_32_nop_partial_write_restores_full_image",
        "test_elf_x86_32_nop_validation_rejection_rolls_back_full_image",
    )
    expected_cases = (
        "test_elf_x86_32_nop_insertion_preserves_native_exit_code",
        "test_elf_x86_32_nop_rewrites_supported_forms_and_rejects_subregisters[nop_mov_eax-89c0]",
        "test_elf_x86_32_nop_rewrites_supported_forms_and_rejects_subregisters[nop_lea_eax-8d00]",
        "test_elf_x86_32_nop_rewrites_supported_forms_and_rejects_subregisters[nop_xchg_ecx-87c9]",
        "test_elf_x86_32_nop_rewrites_supported_forms_and_rejects_subregisters[nop_unsafe_subregister-None]",
        "test_elf_x86_32_nop_insertion_preserves_optimized_compiler_output",
        "test_elf_x86_32_nop_disassembly_failure_leaves_image_unchanged",
        "test_elf_x86_32_nop_probability_zero_is_a_full_image_noop",
        "test_elf_x86_32_nop_partial_write_restores_full_image",
        "test_elf_x86_32_nop_validation_rejection_rolls_back_full_image",
    )
    register_cases = (
        "test_elf_x86_32_register_substitution_preserves_native_exit_code",
        "test_elf_x86_32_register_substitution_probability_zero_is_full_image_noop",
        "test_elf_x86_32_register_substitution_partial_write_restores_full_image",
    )
    function_outlining_cases = (
        "test_elf_x86_32_function_outlining_preserves_execution",
        "test_elf_x86_32_function_outlining_probability_zero_is_full_image_noop",
        "test_elf_x86_32_function_outlining_partial_write_restores_full_image",
        "test_elf_x86_32_function_outlining_validation_rejection_restores_full_image",
        "test_elf_x86_32_function_outlining_validation_exception_restores_full_image",
    )
    smoke_run = smoke["run"]
    gate_run = gate["run"]
    register_smoke_run = register_smoke["run"]
    register_gate_run = register_gate["run"]
    function_outlining_smoke_run = function_outlining_smoke["run"]
    function_outlining_gate_run = function_outlining_gate["run"]

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _EXPECTED_NATIVE_ELF_X86_32_NOP_TIMEOUT_MINUTES
        and "if" not in job
        and job.get("continue-on-error") is not True
        and setup_python["uses"] == "actions/setup-python@v6"
        and setup_python["with"]["python-version"] == "3.12"
        and all(package in system_dependencies["run"] for package in ("clang", "lld", "binutils"))
        and steps.index(system_dependencies) < steps.index(host_guard) < steps.index(radare2) < steps.index(install)
        and '"$(uname -m)"' in host_guard["run"]
        and "x86_64|amd64" in host_guard["run"]
        and "clang -dumpmachine" in host_guard["run"]
        and "-target i386-linux-gnu" in host_guard["run"]
        and "readelf -h" in host_guard["run"]
        and '"${RUNNER_TEMP}/i386-compat-smoke"' in host_guard["run"]
        and "--editable . pytest pytest-cov unicorn" in install["run"]
        and smoke["env"]["R2MORPH_REQUIRE_NATIVE_ELF_X86_32"] == "1"
        and "elf-x86-32-nop-native.xml" in smoke_run
        and "qemu" not in smoke_run.lower()
        and all(f"test_elf_x86_32_native.py::{selector}" in smoke_run for selector in selectors)
        and gate["if"] == "always()"
        and "//failure" in gate_run
        and "//error" in gate_run
        and "//skipped" in gate_run
        and "len(cases) != len(required)" in gate_run
        and all(case in gate_run for case in expected_cases)
        and upload["if"] == "always()"
        and upload["with"]["name"] == "elf-x86-32-nop-native-${{ github.run_id }}-${{ github.run_attempt }}"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-x86-32-nop-native.xml"
        and register_smoke["env"]["R2MORPH_REQUIRE_NATIVE_ELF_X86_32"] == "1"
        and "elf-x86-32-register-substitution-native.xml" in register_smoke_run
        and all(f"test_elf_x86_32_native.py::{case}" in register_smoke_run for case in register_cases)
        and register_gate["if"] == "always()"
        and all(marker in register_gate_run for marker in ("//failure", "//error", "//skipped"))
        and "len(cases) != len(required)" in register_gate_run
        and all(case in register_gate_run for case in register_cases)
        and register_upload["if"] == "always()"
        and register_upload["with"]["name"]
        == "elf-x86-32-register-substitution-native-${{ github.run_id }}-${{ github.run_attempt }}"
        and register_upload["with"]["path"] == "${{ runner.temp }}/elf-x86-32-register-substitution-native.xml"
        and function_outlining_smoke["env"]["R2MORPH_REQUIRE_NATIVE_ELF_X86_32"] == "1"
        and "elf-x86-32-function-outlining-native.xml" in function_outlining_smoke_run
        and all(
            f"test_elf_x86_32_native.py::{case}" in function_outlining_smoke_run for case in function_outlining_cases
        )
        and function_outlining_gate["if"] == "always()"
        and all(marker in function_outlining_gate_run for marker in ("//failure", "//error", "//skipped"))
        and "len(cases) != len(required)" in function_outlining_gate_run
        and all(case in function_outlining_gate_run for case in function_outlining_cases)
        and function_outlining_upload["if"] == "always()"
        and function_outlining_upload["with"]["name"]
        == "elf-x86-32-function-outlining-native-${{ github.run_id }}-${{ github.run_attempt }}"
        and function_outlining_upload["with"]["path"] == "${{ runner.temp }}/elf-x86-32-function-outlining-native.xml"
    )


def test_native_linux_elf_x86_32_instruction_substitution_gates_exact_rule_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-x86-32-nop-native"]
    steps = job["steps"]
    smoke = next(step for step in steps if step.get("name") == "Run native ELF x86-32 InstructionSubstitution cases")
    gate = next(
        step
        for step in steps
        if step.get("name") == "Require complete native ELF x86-32 InstructionSubstitution JUnit evidence"
    )
    upload = next(
        step for step in steps if step.get("name") == "Upload native ELF x86-32 InstructionSubstitution evidence"
    )
    exact_cases = (
        "test_elf_x86_32_instruction_substitution_test_or_preserves_native_flags_and_results",
        "test_elf_x86_32_instruction_substitution_test_or_probability_zero_is_full_image_noop",
        "test_elf_x86_32_instruction_substitution_test_or_partial_write_restores_full_image",
        "test_elf_x86_32_instruction_substitution_test_or_validation_rejection_restores_full_image",
        "test_elf_x86_32_instruction_substitution_and_test_preserves_native_flags_and_results",
        "test_elf_x86_32_instruction_substitution_and_test_probability_zero_is_full_image_noop",
        "test_elf_x86_32_instruction_substitution_and_test_partial_write_restores_full_image",
        "test_elf_x86_32_instruction_substitution_and_test_validation_rejection_restores_full_image",
        "test_elf_x86_32_instruction_substitution_add_one_inc_preserves_native_results",
        "test_elf_x86_32_instruction_substitution_add_inc_with_live_cf_is_full_image_noop",
        "test_elf_x86_32_instruction_substitution_add_inc_probability_zero_is_full_image_noop",
        "test_elf_x86_32_instruction_substitution_add_inc_write_failure_restores_full_image",
        "test_elf_x86_32_instruction_substitution_add_inc_validation_rejection_restores_full_image",
        "test_elf_x86_32_instruction_substitution_sub_one_dec_preserves_native_results",
        "test_elf_x86_32_instruction_substitution_sub_dec_with_live_cf_is_full_image_noop",
        "test_elf_x86_32_instruction_substitution_sub_dec_probability_zero_is_full_image_noop",
        "test_elf_x86_32_instruction_substitution_sub_dec_write_failure_restores_full_image",
        "test_elf_x86_32_instruction_substitution_sub_dec_validation_rejection_restores_full_image",
        "test_elf_x86_32_instruction_substitution_mov_one_xor_inc_preserves_native_results",
        "test_elf_x86_32_instruction_substitution_mov_one_with_live_cf_is_full_image_noop",
        "test_elf_x86_32_instruction_substitution_mov_one_probability_zero_is_full_image_noop",
        "test_elf_x86_32_instruction_substitution_mov_one_partial_write_restores_full_image",
        "test_elf_x86_32_instruction_substitution_mov_one_validation_rejection_restores_full_image",
        "test_elf_x86_32_instruction_substitution_self_move_xchg_preserves_native_state",
        "test_elf_x86_32_instruction_substitution_self_move_probability_zero_is_full_image_noop",
        "test_elf_x86_32_instruction_substitution_self_move_partial_write_restores_full_image",
        "test_elf_x86_32_instruction_substitution_self_move_validation_rejection_restores_full_image",
        "test_elf_x86_32_instruction_substitution_xor_sub_zero_preserves_native_results",
        "test_elf_x86_32_instruction_substitution_xor_sub_zero_probability_zero_is_full_image_noop",
        "test_elf_x86_32_instruction_substitution_xor_sub_zero_partial_write_restores_full_image",
        "test_elf_x86_32_instruction_substitution_xor_sub_zero_validation_rejection_restores_full_image",
        "test_elf_x86_32_instruction_substitution_xor_sub_zero_covers_all_gprs",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job.get("continue-on-error") is not True
        and job.get("if") is None
        and smoke["env"]["R2MORPH_REQUIRE_NATIVE_ELF_X86_32"] == "1"
        and all(case in smoke["run"] for case in exact_cases)
        and gate["if"] == "always()"
        and all(
            marker in gate["run"] for marker in (".//failure", ".//error", ".//skipped", "len(cases) != len(required)")
        )
        and all(
            case in gate["run"]
            for case in exact_cases
            if not any(marker in case for marker in ("_mov_one_", "_add_one_", "_add_inc_", "_sub_one_", "_sub_dec_"))
        )
        and all(
            marker in gate["run"]
            for marker in (
                '"xor_inc_preserves_native_results"',
                '"with_live_cf_is_full_image_noop"',
                '"probability_zero_is_full_image_noop"',
                '"partial_write_restores_full_image"',
                '"validation_rejection_restores_full_image"',
                '"add_one_inc_preserves_native_results"',
                '"add_inc_with_live_cf_is_full_image_noop"',
                '"add_inc_probability_zero_is_full_image_noop"',
                '"add_inc_write_failure_restores_full_image"',
                '"add_inc_validation_rejection_restores_full_image"',
                '"sub_one_dec_preserves_native_results"',
                '"sub_dec_with_live_cf_is_full_image_noop"',
                '"sub_dec_probability_zero_is_full_image_noop"',
                '"sub_dec_write_failure_restores_full_image"',
                '"sub_dec_validation_rejection_restores_full_image"',
                '"eax", "ebx", "ecx", "edx"',
                '"esi", "edi"',
            )
        )
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-x86-32-instruction-substitution-native.xml"
    )


def test_fuzz_supersedes_obsolete_push_campaigns() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "fuzz.yml").read_text(encoding="utf-8")

    expect(
        "group: continuous-fuzz-${{ github.ref }}-" in workflow
        and "github.event_name == 'push' && 'push' || github.run_id" in workflow
        and "cancel-in-progress: true" in workflow
    )


def test_elf_arm32_api_hashing_emulator_gate_requires_complete_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["integration-tests"]
    steps = job["steps"]
    run = next(step for step in steps if step.get("name") == "Run ELF ARM32 A32 APIHashing emulator evidence cases")
    gate = next(
        step for step in steps if step.get("name") == "Require complete ELF ARM32 A32 APIHashing emulator evidence"
    )
    upload = next(step for step in steps if step.get("name") == "Upload ELF ARM32 A32 APIHashing emulator evidence")
    expected_cases = (
        "test_elf_arm32_a32_hash_dispatch_preserves_import_calls_and_arguments",
        "test_elf_arm32_rejects_non_jump_slot_imports_without_writes",
        "test_elf_arm32_rejects_position_independent_images_without_writes",
        "test_elf_arm32_resolves_radare2_address_bias_from_text_mapping",
        "test_elf_arm32_import_bounds_accepts_relative_and_preferred_radare2_addresses",
        "test_elf_arm32_partial_write_rolls_back_or_aborts_save[False-cave]",
        "test_elf_arm32_partial_write_rolls_back_or_aborts_save[False-callsite]",
        "test_elf_arm32_partial_write_rolls_back_or_aborts_save[True-cave]",
        "test_elf_arm32_partial_write_rolls_back_or_aborts_save[True-callsite]",
        "test_arm32_hash_dispatch_restores_every_attempted_write[partial-false-cave-elf]",
        "test_arm32_hash_dispatch_restores_every_attempted_write[partial-false-first-call-elf]",
        "test_arm32_hash_dispatch_restores_every_attempted_write[partial-false-second-call-elf]",
        "test_arm32_hash_dispatch_restores_every_attempted_write[partial-true-cave-elf]",
        "test_arm32_hash_dispatch_restores_every_attempted_write[partial-true-first-call-elf]",
        "test_arm32_hash_dispatch_restores_every_attempted_write[partial-true-second-call-elf]",
        "test_arm32_hash_dispatch_restores_every_attempted_write[partial-raises-cave-elf]",
        "test_arm32_hash_dispatch_restores_every_attempted_write[partial-raises-first-call-elf]",
        "test_arm32_hash_dispatch_restores_every_attempted_write[partial-raises-second-call-elf]",
        "test_arm32_hash_dispatch_rejects_validation_without_checkpoint[elf]",
        "test_arm32_hash_dispatch_restores_when_validation_raises_without_checkpoint[elf]",
        "test_arm32_hash_dispatch_aborts_if_rollback_cannot_be_verified[elf]",
        "test_arm32_hash_dispatch_records_only_verified_writes[elf]",
    )
    run_command = run["run"]
    gate_command = gate["run"]

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and run["timeout-minutes"] == _EXPECTED_ELF_ARM32_API_HASHING_GATE_TIMEOUT_MINUTES
        and run["continue-on-error"] is True
        and '-k "not macho"' in run_command
        and "tests/integration/test_api_hashing_elf_arm32_a32.py" in run_command
        and "tests/unit/test_api_hashing_arm32_transaction.py" in run_command
        and gate["if"] == "always()"
        and "//failure" in gate_command
        and "//error" in gate_command
        and "//skipped" in gate_command
        and "len(cases) != len(required)" in gate_command
        and all(f'"{case}"' in gate_command for case in expected_cases)
        and upload["if"] == "always()"
        and upload["with"]["name"]
        == "linux-elf-arm32-a32-api-hashing-emulator-${{ github.run_id }}-${{ github.run_attempt }}"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-arm32-a32-api-hashing.xml"
    )


def test_elf_x86_64_api_and_import_obfuscation_require_native_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["integration-tests"]["steps"]
    run = next(step for step in steps if step.get("name") == "Run ELF APIHashing and ImportObfuscation evidence cases")
    gate = next(
        step
        for step in steps
        if step.get("name") == "Require complete ELF APIHashing and ImportObfuscation JUnit evidence"
    )
    expected_cases = (
        "test_elf_x86_64_api_hashing_preserves_variadic_rax_argument",
        "test_elf_x86_64_api_hashing_restores_dispatcher_after_callsite_write_failure",
        "test_elf_x86_64_import_obfuscation_preserves_native_import_and_records_real_cave_bytes",
        "test_elf_x86_64_import_obfuscation_rolls_back_stub_when_call_patch_fails",
    )
    run_command = run["run"]
    gate_command = gate["run"]

    expect(
        run["timeout-minutes"] == _EXPECTED_ELF_API_IMPORT_GATE_TIMEOUT_MINUTES
        and all(case in run_command for case in expected_cases)
        and all(f'"{case}"' in gate_command for case in expected_cases)
        and 'findall(".//skipped")' in gate_command
        and "len(cases) != len(required)" in gate_command
    )


def test_x86_64_macho_block_reordering_has_an_isolated_native_junit_gate() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["macho-x86-64-block-reordering-native"]
    steps = job["steps"]
    host_guard = next(step for step in steps if step.get("name") == "Verify native macOS x86-64 host")
    radare2 = next(step for step in steps if step.get("name") == "Install pinned radare2 release package")
    dependencies = next(step for step in steps if step.get("name") == "Install Python dependencies")
    run = next(step for step in steps if step.get("name") == "Run native x86-64 Mach-O BlockReordering cases")
    gate = next(
        step
        for step in steps
        if step.get("name") == "Require complete native x86-64 Mach-O BlockReordering JUnit evidence"
    )
    upload = next(step for step in steps if step.get("name") == "Upload native x86-64 Mach-O BlockReordering evidence")
    expected_cases = (
        "test_macho_x86_64_block_reordering_preserves_native_observables",
        "test_macho_x86_64_block_reordering_probability_zero_is_full_image_noop",
        "test_macho_x86_64_block_reordering_partial_write_restores_full_image",
        "test_macho_x86_64_block_reordering_validation_rejection_rolls_back_full_image",
    )
    run_command = run["run"]
    gate_command = gate["run"]
    setup_names = " ".join(step.get("name", "") + step.get("run", "") for step in steps).lower()

    expect(
        job["runs-on"] == "macos-15-intel"
        and job["timeout-minutes"] == _EXPECTED_NATIVE_MACHO_BLOCK_REORDERING_JOB_TIMEOUT_MINUTES
        and 'platform.system() != "Darwin"' in host_guard["run"]
        and 'platform.machine().lower() not in {"x86_64", "amd64"}' in host_guard["run"]
        and radare2["timeout-minutes"] == _EXPECTED_NATIVE_MACHO_BLOCK_REORDERING_INSTALL_TIMEOUT_MINUTES
        and "radare2-x64-6.2.6.pkg" in radare2["run"]
        and "3552c95c3f0408588ca4711045044c26f380832e54d20f60db863a9ed6d4f6fd" in radare2["run"]
        and "sudo installer -pkg" in radare2["run"]
        and steps.index(radare2) < steps.index(dependencies) < steps.index(run)
        and run["timeout-minutes"] == _EXPECTED_NATIVE_MACHO_BLOCK_REORDERING_TEST_TIMEOUT_MINUTES
        and "keystone" not in setup_names
        and all(case in run_command for case in expected_cases)
        and gate["if"] == "always()"
        and all(marker in gate_command for marker in ("//failure", "//error", "//skipped"))
        and "len(cases) != len(required)" in gate_command
        and all(f'"{case}"' in gate_command for case in expected_cases)
        and upload["if"] == "always()"
        and upload["with"]["name"]
        == "native-macho-x86-64-block-reordering-${{ github.run_id }}-${{ github.run_attempt }}"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-x86-64-block-reordering-native.xml"
    )


def test_bounded_cross_format_profiles_require_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["integration-tests"]["steps"]
    expected_cases = {
        "ELF ARM32 A32 DataFlowMutation": (
            "test_elf_arm32_a32_data_flow_mutates_only_supported_leaf_and_preserves_abi",
            "test_elf_arm32_a32_data_flow_probability_zero_is_full_image_noop",
            "test_elf_arm32_a32_data_flow_partial_write_restores_full_image",
            "test_elf_arm32_a32_data_flow_unrecoverable_rollback_is_fatal",
            "test_elf_arm32_a32_data_flow_validation_rejection_restores_full_image",
            "test_elf_arm32_a32_data_flow_validator_exception_restores_full_image",
            "test_elf_arm32_a32_gate_rejects_other_targets_and_instruction_classes",
        ),
        "Mach-O x86-64 CodeVirtualization": (
            "test_fixed_image_macho_x64_preview_preserves_abi_observables_and_limits_writes",
            "test_preview_rejects_pie_image_without_mutation",
            "test_preview_normalizes_absolute_radare2_section_addresses",
            "test_preview_rejects_truncated_load_commands_without_mutation",
            "test_preview_rejects_unwind_section_without_mutation",
            "test_failed_trampoline_write_restores_both_macho_write_sites",
            "test_probability_zero_is_a_full_image_noop",
            "test_failed_macho_cave_write_restores_full_image[partial_write]",
            "test_failed_macho_cave_write_restores_full_image[readback_mismatch]",
            "test_validator_rejection_restores_full_image",
            "test_validator_exception_restores_full_image",
        ),
        "ELF ARM32 A32 ControlFlowFlattening": (
            "test_elf_arm32_a32_control_flow_flattening_preserves_emulated_state",
            "test_elf_arm32_a32_control_flow_flattening_rejects_relocatable_object",
            "test_elf_arm32_a32_control_flow_flattening_probability_zero_is_full_image_noop",
            "test_elf_arm32_a32_control_flow_flattening_partial_write_restores_full_image",
            "test_elf_arm32_a32_control_flow_flattening_validation_rejection_restores_full_image",
            "test_elf_arm32_a32_control_flow_flattening_validator_exception_restores_full_image",
        ),
        "ELF ARM32 Register and Instruction Mutation": (
            "test_elf_arm32_instruction_substitution_preserves_emulated_exit_code",
            "test_elf_arm32_register_substitution_preserves_emulated_exit_code",
            "test_elf_arm32_instruction_expansion_preserves_emulated_exit_code",
            "test_elf_arm32_instruction_expansion_add_sub_flags_dead_preserves_state[add]",
            "test_elf_arm32_instruction_expansion_add_sub_flags_dead_preserves_state[sub]",
            "test_elf_arm32_instruction_expansion_rejects_add_sub_when_flags_live[add]",
            "test_elf_arm32_instruction_expansion_rejects_add_sub_when_flags_live[sub]",
            "test_elf_arm32_instruction_expansion_register_move_preserves_state_and_live_flags",
            "test_elf_arm32_dead_code_injection_preserves_emulated_exit_code",
            "test_elf_arm32_leaf_profiles_probability_zero_preserves_full_image",
            "test_elf_arm32_leaf_profiles_partial_write_restores_full_image",
            "test_elf_arm32_leaf_profiles_validator_rejection_restores_full_image",
            "test_elf_arm32_leaf_profiles_validator_exception_restores_full_image",
        ),
    }
    run_step_names = {
        "ELF ARM32 A32 DataFlowMutation": "Run ELF ARM32 A32 DataFlowMutation transactional cases",
        "Mach-O x86-64 CodeVirtualization": "Run Mach-O x86-64 CodeVirtualization bounded cases",
        "ELF ARM32 A32 ControlFlowFlattening": "Run ELF ARM32 A32 ControlFlowFlattening transactional cases",
        "ELF ARM32 Register and Instruction Mutation": (
            "Run ELF ARM32 register and instruction mutation transaction cases"
        ),
    }
    gate_step_names = {
        "ELF ARM32 A32 DataFlowMutation": "Require complete ELF ARM32 A32 DataFlowMutation JUnit evidence",
        "Mach-O x86-64 CodeVirtualization": "Require complete Mach-O x86-64 CodeVirtualization JUnit evidence",
        "ELF ARM32 A32 ControlFlowFlattening": "Require complete ELF ARM32 A32 ControlFlowFlattening JUnit evidence",
        "ELF ARM32 Register and Instruction Mutation": (
            "Require complete ELF ARM32 register and instruction mutation JUnit evidence"
        ),
    }
    upload_step_names = {
        "ELF ARM32 A32 DataFlowMutation": "Upload ELF ARM32 A32 DataFlowMutation evidence",
        "Mach-O x86-64 CodeVirtualization": "Upload Mach-O x86-64 CodeVirtualization evidence",
        "ELF ARM32 A32 ControlFlowFlattening": "Upload ELF ARM32 A32 ControlFlowFlattening evidence",
        "ELF ARM32 Register and Instruction Mutation": "Upload ELF ARM32 register and instruction mutation evidence",
    }
    run_markers = {
        "ELF ARM32 A32 DataFlowMutation": ("tests/integration/test_data_flow_mutation_elf_arm32_a32.py",),
        "Mach-O x86-64 CodeVirtualization": ("tests/integration/test_code_virtualization_macho_x64_preview.py",),
        "ELF ARM32 A32 ControlFlowFlattening": ("tests/integration/test_control_flow_flattening_elf_arm32_a32.py",),
        "ELF ARM32 Register and Instruction Mutation": (
            "tests/integration/test_elf_arm32_native.py",
            *expected_cases["ELF ARM32 Register and Instruction Mutation"],
        ),
    }

    for profile, cases in expected_cases.items():
        run = next(step for step in steps if step.get("name") == run_step_names[profile])
        gate = next(step for step in steps if step.get("name") == gate_step_names[profile])
        upload = next(step for step in steps if step.get("name") == upload_step_names[profile])
        if profile == "ELF ARM32 Register and Instruction Mutation":
            expected_gate_markers = (
                'f"test_elf_arm32_leaf_profiles_probability_zero_preserves_full_image[{profile}]"',
                'f"test_elf_arm32_leaf_profiles_partial_write_restores_full_image[{profile}]"',
                'f"test_elf_arm32_leaf_profiles_validator_rejection_restores_full_image[{profile}]"',
                'f"test_elf_arm32_leaf_profiles_validator_exception_restores_full_image[{profile}]"',
                '"instruction-substitution"',
                '"register-substitution"',
                '"instruction-expansion"',
                '"dead-code-injection"',
            )
        else:
            expected_gate_markers = tuple(f'"{case}"' for case in cases)
        expect(
            "--junitxml=" in run["run"]
            and gate["if"] == "always()"
            and "//failure" in gate["run"]
            and "//error" in gate["run"]
            and "//skipped" in gate["run"]
            and "len(cases) != len(expected)" in gate["run"]
            and all(marker in gate["run"] for marker in expected_gate_markers)
            and all(marker in run["run"] for marker in run_markers[profile])
            and upload["if"] == "always()"
        )
