"""Gate stable-major releases on explicit, linked 1.0 evidence."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

try:
    from scripts.release_contract_common import OPTIONAL_ADVERSARIAL_TOOL_SLOTS, REQUIRED_ADVERSARIAL_TOOL_SLOTS
except ModuleNotFoundError:
    from release_contract_common import OPTIONAL_ADVERSARIAL_TOOL_SLOTS, REQUIRED_ADVERSARIAL_TOOL_SLOTS

_REQUIRED_CRITERIA = {
    "cross_platform_parity",
    "all_named_adversarial_analyzers",
    "documented_resistance_scope",
    "stable_api_cli",
    "complete_compatibility_contract",
    "published_correctness_results",
    "published_cost_results",
}
_INFORMATIONAL_CRITERIA = {"published_resistance_results"}
_VALID_CRITERION_STATUSES = {"open", "in_progress", "complete"}
_PLATFORM_SMOKE_TARGETS = {
    "elf-arm-32",
    "elf-arm64",
    "elf-x86-32",
    "elf-x86-64",
    "macos-arm64",
    "macos-x86-64",
    "windows-arm64-pe",
    "windows-pe",
}


def check_one_zero_release_gate(
    version: str,
    readiness_path: Path,
    evidence_root: Path,
    *,
    candidate_source_sha: str | None = None,
) -> None:
    """Reject a stable-major package version until its evidence ledger is complete."""
    report = json.loads(readiness_path.read_text(encoding="utf-8"))
    criteria = report.get("criteria")
    if report.get("schema_version") != 1 or not isinstance(criteria, dict):
        raise ValueError("1.0 readiness report has an invalid schema")
    if set(criteria) != _REQUIRED_CRITERIA | _INFORMATIONAL_CRITERIA:
        raise ValueError("1.0 readiness report has an incomplete criterion inventory")
    if report.get("non_goals") != ["published_resistance_results"]:
        raise ValueError("resistance results must remain explicitly outside the 1.0 objectives")
    resistance = criteria["published_resistance_results"]
    if not isinstance(resistance, dict) or resistance.get("status") != "not-in-scope":
        raise ValueError("published resistance results are excluded from 1.0 objectives")
    evidence = resistance.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        raise ValueError("historical resistance evidence must remain linked")
    _validate_evidence_paths("published_resistance_results", evidence, evidence_root)

    blockers = _validate_criteria(criteria, evidence_root)
    expected_status = "blocked" if blockers else "ready"
    if report.get("status") != expected_status or report.get("blocking_criteria") != blockers:
        raise ValueError("1.0 readiness status must match its criterion evidence")

    major = int(version.split(".", 1)[0])
    if major >= 1 and blockers:
        raise ValueError(f"stable-major release blocked by incomplete 1.0 criteria: {', '.join(blockers)}")
    if major >= 1:
        if not isinstance(candidate_source_sha, str) or re.fullmatch(r"[0-9a-f]{40}", candidate_source_sha) is None:
            raise ValueError("stable-major release needs the candidate source SHA")
        if criteria["cross_platform_parity"].get("source_sha") != candidate_source_sha:
            raise ValueError("cross-platform evidence source SHA does not match the release candidate")


def _validate_criteria(criteria: dict[str, Any], evidence_root: Path) -> list[str]:
    blockers: list[str] = []
    for name in sorted(_REQUIRED_CRITERIA):
        criterion = criteria[name]
        if not isinstance(criterion, dict) or criterion.get("status") not in _VALID_CRITERION_STATUSES:
            raise ValueError(f"1.0 readiness criterion has an invalid status: {name}")
        evidence = criterion.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            raise ValueError(f"1.0 readiness criterion needs linked evidence: {name}")
        _validate_evidence_paths(name, evidence, evidence_root)
        if name == "cross_platform_parity":
            if criterion.get("scope") != "bounded-eight-group-platform-smoke":
                raise ValueError("cross-platform parity must declare the bounded eight-group smoke scope")
            if criterion["status"] == "complete":
                _validate_platform_smoke_evidence(criterion, evidence_root)
        if name in _REQUIRED_CRITERIA and criterion["status"] != "complete":
            blockers.append(name)
        if name == "all_named_adversarial_analyzers":
            optional = criterion.get("optional_analyzers")
            required = criterion.get("required_analyzers")
            if not isinstance(optional, list) or set(optional) != OPTIONAL_ADVERSARIAL_TOOL_SLOTS:
                raise ValueError("adversarial analyzer policy must list Binary Ninja as optional")
            if not isinstance(required, list) or set(required) != REQUIRED_ADVERSARIAL_TOOL_SLOTS:
                raise ValueError("adversarial analyzer policy must require every non-optional analyzer")
    return blockers


def _validate_platform_smoke_evidence(criterion: dict[str, Any], evidence_root: Path) -> None:
    expected_sha = criterion.get("source_sha")
    if not isinstance(expected_sha, str) or re.fullmatch(r"[0-9a-f]{40}", expected_sha) is None:
        raise ValueError("completed platform smoke must pin its measured source SHA")
    summaries = []
    for reference in criterion.get("evidence", []):
        if not isinstance(reference, str) or not reference.endswith(".json"):
            continue
        try:
            report = json.loads((evidence_root / reference).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if (
            isinstance(report, dict)
            and report.get("measurement") == "cross-platform-differential-smoke"
            and isinstance(report.get("workflow_run"), dict)
        ):
            summaries.append(report)
    if len(summaries) != 1:
        raise ValueError("completed platform smoke needs exactly one aggregated platform report")
    report = summaries[0]
    workflow_run = report.get("workflow_run")
    summary = report.get("summary")
    platforms = report.get("platforms")
    if (
        report.get("schema_version") != 1
        or not isinstance(workflow_run, dict)
        or type(workflow_run.get("run_id")) is not int
        or workflow_run["run_id"] <= 0
        or type(workflow_run.get("run_attempt")) is not int
        or workflow_run["run_attempt"] <= 0
        or workflow_run.get("source_sha") != expected_sha
        or not isinstance(summary, dict)
        or summary.get("status") != "complete"
        or type(summary.get("platform_count")) is not int
        or summary["platform_count"] != len(_PLATFORM_SMOKE_TARGETS)
        or type(summary.get("complete_platforms")) is not int
        or summary["complete_platforms"] != len(_PLATFORM_SMOKE_TARGETS)
        or summary.get("incomplete_platforms") != []
        or not isinstance(platforms, dict)
        or set(platforms) != _PLATFORM_SMOKE_TARGETS
    ):
        raise ValueError("completed platform smoke evidence is incomplete or does not match its source SHA")
    for platform in platforms.values():
        if (
            not isinstance(platform, dict)
            or platform.get("status") != "complete"
            or type(platform.get("case_count")) is not int
            or platform["case_count"] <= 0
            or type(platform.get("failure_count")) is not int
            or platform["failure_count"] != 0
            or type(platform.get("error_count")) is not int
            or platform["error_count"] != 0
            or type(platform.get("skipped_count")) is not int
            or platform["skipped_count"] != 0
            or not platform.get("required_case_present")
            or platform.get("missing_required_cases")
            or not isinstance(platform.get("pass_evidence"), dict)
            or not platform["pass_evidence"]
            or any(
                not isinstance(row, dict) or row.get("status") != "complete"
                for row in platform["pass_evidence"].values()
            )
        ):
            raise ValueError("completed platform smoke contains an incomplete target report")


def _validate_evidence_paths(name: str, evidence: list[Any], evidence_root: Path) -> None:
    resolved_root = evidence_root.resolve()
    for reference in evidence:
        if not isinstance(reference, str) or not reference.strip():
            raise ValueError(f"1.0 readiness criterion has an invalid evidence path: {name}")
        path = Path(reference)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError(f"1.0 readiness evidence file is missing or unsafe: {name}: {reference}")
        try:
            resolved_path = (evidence_root / path).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ValueError(f"1.0 readiness evidence file is missing or unsafe: {name}: {reference}") from exc
        if not resolved_path.is_relative_to(resolved_root) or not resolved_path.is_file():
            raise ValueError(f"1.0 readiness evidence file is missing or unsafe: {name}: {reference}")
