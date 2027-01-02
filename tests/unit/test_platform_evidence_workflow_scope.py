"""Focused platform evidence must not masquerade as the full differential campaign."""

from pathlib import Path

import yaml

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_WORKFLOWS = _ROOT / ".github" / "workflows"
_PLATFORM_JOBS = {
    "cross-platform-differential",
    "cross-platform-differential-macos-x86-64",
    "cross-platform-format-windows",
    "elf-arm64-native",
    "elf-x86-32-native",
    "elf-arm-32-native",
    "elf-x86-64-native",
    "windows-arm64-pe-native",
}


def test_focused_platform_evidence_keeps_a_separate_workflow_identity() -> None:
    focused = yaml.safe_load((_WORKFLOWS / "platform-evidence.yml").read_text())
    full = yaml.safe_load((_WORKFLOWS / "differential-corpus.yml").read_text())
    release = (_WORKFLOWS / "release.yml").read_text()

    expect(focused["name"] != full["name"])
    expect(focused["on"] == {"workflow_dispatch": None})
    expect(focused["permissions"] == {"contents": "read", "actions": "read"})
    expect(
        focused["jobs"]["platform-evidence"]
        == {
            "uses": "./.github/workflows/differential-corpus.yml",
            "with": {"platform_only": True},
        }
    )
    expect(full["on"]["workflow_dispatch"] is None)
    expect(full["on"]["workflow_call"]["inputs"]["platform_only"]["default"] is False)
    expect("for workflow_file in ci.yml fuzz.yml differential-corpus.yml" in release)
    expect('--workflow "$workflow_file"' in release)
    expect("platform-evidence.yml" not in release)
    expect("${{ github.run_id }}" in full["concurrency"]["group"])


def test_focused_platform_evidence_preserves_all_eight_required_targets() -> None:
    workflow = yaml.safe_load((_WORKFLOWS / "differential-corpus.yml").read_text())
    jobs = workflow["jobs"]
    aggregate = jobs["aggregate-platform-differential"]

    expect(set(aggregate["needs"]) == _PLATFORM_JOBS)
    expect(aggregate["if"] == "${{ always() && !cancelled() }}")
    for name in _PLATFORM_JOBS:
        expect("platform_only" not in jobs[name].get("if", ""), name)
    for name in (
        "differential-corpus",
        "vm-semantic-campaign",
        "vm-semantic-campaign-aggregate",
        "aggregate-differential-corpus",
        "public-compatibility-corpus",
    ):
        expect("!inputs.platform_only" in jobs[name]["if"], name)
    expect(jobs["aggregate-public-compatibility-corpus"]["needs"] == "public-compatibility-corpus")
