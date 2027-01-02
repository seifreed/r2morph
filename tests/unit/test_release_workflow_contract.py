"""Regression contracts for release workflow bootstrap ordering."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_EXPECTED_PUBLIC_SURFACE_CONTRACT_WORKFLOW_OCCURRENCES = 2
_RELEASE_FUZZ_TIMEOUT_MINUTES = 120


def test_release_tag_must_target_a_commit_reachable_from_main() -> None:
    workflow: dict[str, Any] = yaml.safe_load((_ROOT / ".github" / "workflows" / "release.yml").read_text())
    steps = workflow["jobs"]["validate-release"]["steps"]
    checkout = next(step for step in steps if step.get("name") == "Checkout")
    main_gate = next((step for step in steps if step.get("name") == "Require release commit on main"), None)

    expect(
        checkout.get("with", {}).get("fetch-depth") == 0
        and main_gate is not None
        and 'git merge-base --is-ancestor "$GITHUB_SHA" origin/main' in main_gate["run"]
        and steps.index(main_gate)
        < next(index for index, step in enumerate(steps) if step.get("name") == "Validate support contract")
    )


def test_validate_release_installs_checker_dependencies_before_running_contract() -> None:
    workflow: dict[str, Any] = yaml.safe_load((_ROOT / ".github" / "workflows" / "release.yml").read_text())
    steps = workflow["jobs"]["validate-release"]["steps"]
    dependency_step = next(
        (index for index, step in enumerate(steps) if step.get("name") == "Install release dependencies"), None
    )
    contract_step = next(
        (index for index, step in enumerate(steps) if step.get("name") == "Validate support contract"), None
    )

    expect(
        dependency_step is not None
        and contract_step is not None
        and dependency_step < contract_step
        and "pip install -r requirements.txt" in steps[dependency_step]["run"]
    )


def test_stable_readiness_gate_runs_before_release_build_and_publish() -> None:
    workflow: dict[str, Any] = yaml.safe_load((_ROOT / ".github" / "workflows" / "release.yml").read_text())
    validation_steps = workflow["jobs"]["validate-release"]["steps"]
    support_contract_step = next(step for step in validation_steps if step.get("name") == "Validate support contract")
    green_ci_step = next(
        step for step in validation_steps if step.get("name") == "Require green validation workflows for release commit"
    )

    expect(
        workflow["jobs"]["validate-release"]["timeout-minutes"] == _RELEASE_FUZZ_TIMEOUT_MINUTES
        and "python scripts/check_release_contract.py" in support_contract_step["run"]
        and validation_steps.index(support_contract_step) < validation_steps.index(green_ci_step)
        and all(
            workflow in green_ci_step["run"]
            for workflow in (
                "ci.yml",
                "fuzz.yml",
                "differential-corpus.yml",
                "adversarial-benchmark.yml",
                "independent-review.yml",
            )
        )
        and 'if [[ "$workflow_file" == fuzz.yml ]]; then' in green_ci_step["run"]
        and '[[ "$status" == completed ]] && break' in green_ci_step["run"]
        and workflow["jobs"]["build"]["needs"] == "validate-release"
        and "validate-release" in workflow["jobs"]["publish-pypi"]["needs"]
        and "validate-release" in workflow["jobs"]["create-release"]["needs"]
    )


def test_release_artifacts_are_attested_before_pypi_publish() -> None:
    workflow: dict[str, Any] = yaml.safe_load((_ROOT / ".github" / "workflows" / "release.yml").read_text())
    jobs = workflow["jobs"]
    attest = jobs["attest"]
    attestation_step = next(step for step in attest["steps"] if step.get("name") == "Attest release artifacts")

    expect(
        attest["needs"] == ["validate-release", "build", "test"]
        and attest["permissions"]["attestations"] == "write"
        and attest["permissions"]["id-token"] == "write"
        and attestation_step["uses"] == "actions/attest-build-provenance@v4"
        and all(
            path in attestation_step["with"]["subject-path"]
            for path in (
                "dist/*.whl",
                "dist/*.tar.gz",
                "dist/sbom.cdx.json",
                "dist/release-manifest.json",
                "dist/SHA256SUMS",
            )
        )
        and "attest" in jobs["publish-pypi"]["needs"]
        and "Attest release artifacts" not in [step.get("name") for step in jobs["create-release"]["steps"]]
    )


def test_release_workflow_limits_write_permissions_to_required_jobs() -> None:
    workflow: dict[str, Any] = yaml.safe_load((_ROOT / ".github" / "workflows" / "release.yml").read_text())
    jobs = workflow["jobs"]

    expect(
        workflow["permissions"] == {"contents": "read", "actions": "read"}
        and jobs["create-release"]["permissions"]["contents"] == "write"
        and all(
            job.get("permissions", {}).get("contents", "read") == "read"
            for name, job in jobs.items()
            if name != "create-release"
        )
    )


def test_installed_wheel_jobs_run_the_public_api_and_cli_contract() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    expect(
        workflow.count("tests/unit/test_public_surface_contract.py")
        == _EXPECTED_PUBLIC_SURFACE_CONTRACT_WORKFLOW_OCCURRENCES
    )


def test_release_wheel_review_contract_reads_source_without_shadowing_installed_package() -> None:
    workflow: dict[str, Any] = yaml.safe_load((_ROOT / ".github" / "workflows" / "release.yml").read_text())
    test_steps = workflow["jobs"]["test"]["steps"]
    run_step = next(step for step in test_steps if step.get("name") == "Run tests against installed wheel")
    run_script = run_step["run"]

    expect(
        'mkdir -p "$test_root/r2morph/mutations"' in run_script
        and 'cp r2morph/mutations/code_virtualization.py "$test_root/r2morph/mutations/"' in run_script
        and "r2morph/__init__.py" not in run_script
    )


def test_release_manifest_is_created_after_sbom_and_verified_before_use() -> None:
    workflow: dict[str, Any] = yaml.safe_load((_ROOT / ".github" / "workflows" / "release.yml").read_text())
    jobs = workflow["jobs"]
    build_steps = jobs["build"]["steps"]
    sbom_index = next(index for index, step in enumerate(build_steps) if step.get("name") == "Generate SBOM")
    manifest_index = next(
        index for index, step in enumerate(build_steps) if step.get("name") == "Create release artifact manifest"
    )

    expect(manifest_index > sbom_index)
    for job_name, later_step_name in (
        ("test", "Install package"),
        ("attest", "Attest release artifacts"),
        ("publish-pypi", "Publish to PyPI"),
        ("create-release", "Verify release checksums"),
    ):
        steps = jobs[job_name]["steps"]
        dependency_index = next(
            index for index, step in enumerate(steps) if step.get("name") == "Install release manifest dependency"
        )
        verify_index = next(
            index for index, step in enumerate(steps) if step.get("name") == "Verify release artifact manifest"
        )
        use_index = next(index for index, step in enumerate(steps) if step.get("name") == later_step_name)
        verify_step = steps[verify_index]
        expect(
            dependency_index < verify_index < use_index
            and steps[dependency_index]["run"] == "python -m pip install packaging"
            and "scripts/release_manifest.py verify" in verify_step["run"]
            and '--source-sha "$GITHUB_SHA"' in verify_step["run"]
        )


def test_release_notes_preflight_blocks_build_and_pypi_on_failure() -> None:
    workflow: dict[str, Any] = yaml.safe_load((_ROOT / ".github/workflows/release.yml").read_text())
    jobs = workflow["jobs"]
    steps = jobs["validate-release"]["steps"]
    notes_step = next(step for step in steps if step.get("name") == "Validate release notes")
    version_step = next(step for step in steps if step.get("name") == "Validate tag matches package version")
    final_notes = next(step for step in jobs["create-release"]["steps"] if step.get("name") == "Generate changelog")

    expect(
        steps.index(version_step) < steps.index(notes_step)
        and notes_step["run"] == final_notes["run"]
        and notes_step["env"]["RELEASE_VERSION"] == "${{ steps.get_version.outputs.version }}"
        and "scripts/release_notes.py" in notes_step["run"]
        and "continue-on-error" not in notes_step
        and "if" not in notes_step
        and "continue-on-error" not in jobs["validate-release"]
        and jobs["build"]["needs"] == "validate-release"
        and "validate-release" in jobs["publish-pypi"]["needs"]
        and "if" not in jobs["build"]
        and "always()" not in jobs["publish-pypi"].get("if", "")
    )


def test_recovery_uses_same_notes_parser_before_attestation_and_release() -> None:
    workflow: dict[str, Any] = yaml.safe_load((_ROOT / ".github/workflows/release-recovery.yml").read_text())
    steps = workflow["jobs"]["recover-release"]["steps"]
    names = [step.get("name") for step in steps]
    notes_step = steps[names.index("Generate changelog")]
    tooling_checkout = steps[names.index("Checkout release notes tooling")]

    expect(
        names.index("Checkout release notes tooling")
        < names.index("Preserve release notes tooling")
        < names.index("Checkout immutable release tag")
        < names.index("Validate source run")
        < names.index("Generate changelog")
        < names.index("Attest release artifacts")
        < names.index("Create Release")
        and 'python "$RUNNER_TEMP/r2morph-release-notes.py" --version "$release_version" --output /tmp/changes.md'
        in notes_step["run"]
        and tooling_checkout["with"] == {"ref": "${{ github.workflow_sha }}"}
        and steps[names.index("Preserve release notes tooling")]["run"]
        == 'cp scripts/release_notes.py "$RUNNER_TEMP/r2morph-release-notes.py"'
        and "awk" not in notes_step["run"]
        and "continue-on-error" not in notes_step
        and "if" not in notes_step
    )
