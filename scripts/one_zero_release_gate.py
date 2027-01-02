"""Gate stable-major releases on explicit, linked 1.0 evidence."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    from scripts.release_contract_common import OPTIONAL_ADVERSARIAL_TOOL_SLOTS, REQUIRED_ADVERSARIAL_TOOL_SLOTS
except ModuleNotFoundError:
    from release_contract_common import OPTIONAL_ADVERSARIAL_TOOL_SLOTS, REQUIRED_ADVERSARIAL_TOOL_SLOTS

_REQUIRED_CRITERIA = {
    "cross_platform_parity",
    "scale_representativeness",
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
_SCALE_LANGUAGES = {"C", "C++", "Rust", "Go"}
_SCALE_SIZE_CLASSES = {"below-50-MiB", "at-or-above-50-MiB"}
_SCALE_PASSES = {"ControlFlowFlattening", "RegisterSubstitution", "DeadCodeInjection"}
_SCALE_TARGET = "linux-elf-x86_64"
_SCALE_THRESHOLD_BYTES = 50 * 1024 * 1024
_MIN_SCALE_REPEATS = 3
_PLATFORM_EVIDENCE_ONLY_PATHS = {
    "docs/one-zero-readiness.json",
    "docs/release-blockers.md",
    "docs/scale-results.json",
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
        measured_source_sha = criteria["cross_platform_parity"].get("source_sha")
        if not isinstance(measured_source_sha, str) or not _platform_source_matches_candidate(
            measured_source_sha, candidate_source_sha, evidence_root
        ):
            raise ValueError("cross-platform evidence source SHA does not match the release candidate")
        _validate_scale_evidence(
            criteria["scale_representativeness"]["evidence"],
            evidence_root,
            candidate_source_sha=candidate_source_sha,
        )


def _validate_criteria(criteria: dict[str, Any], evidence_root: Path) -> list[str]:  # noqa: PLR0912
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
        if name == "scale_representativeness":
            if criterion.get("scope") != "independent-linux-elf-x86_64-corpus":
                raise ValueError("scale evidence must declare the independent Linux ELF x86-64 corpus scope")
            if criterion["status"] == "complete":
                _validate_scale_evidence(evidence, evidence_root)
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


def _validate_scale_evidence(  # noqa: PLR0912, PLR0915 - explicit report trust-boundary checks.
    evidence: list[Any], evidence_root: Path, *, candidate_source_sha: str | None = None
) -> None:
    reports = []
    for reference in evidence:
        if not isinstance(reference, str) or not reference.endswith(".json"):
            continue
        try:
            report = json.loads((evidence_root / reference).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(report, dict) and report.get("measurement") == "r2morph-large-binary-scale":
            reports.append(report)
    if len(reports) != 1:
        raise ValueError("completed scale evidence needs exactly one scale benchmark report")

    report = reports[0]
    results = report.get("results")
    profiles: set[tuple[str, bool, str]] = set()
    binary_hashes: set[str] = set()
    projects: set[str] = set()
    seen_ids: set[str] = set()
    applied_runs_by_pass = {pass_name: 0 for pass_name in _SCALE_PASSES}
    environment = report.get("environment")
    if (
        report.get("schema_version") != 1
        or report.get("threshold_bytes") != _SCALE_THRESHOLD_BYTES
        or not isinstance(environment, dict)
        or any(
            not isinstance(environment.get(key), str) or not environment[key]
            for key in ("os", "os_release", "machine", "python")
        )
        or (
            environment.get("logical_cpu_count") is not None
            and (type(environment["logical_cpu_count"]) is not int or environment["logical_cpu_count"] < 1)
        )
        or not isinstance(report.get("source_commit"), str)
        or re.fullmatch(r"[0-9a-f]{40}", report["source_commit"]) is None
        or not isinstance(report.get("manifest_sha256"), str)
        or re.fullmatch(r"[0-9a-f]{64}", report["manifest_sha256"]) is None
        or not isinstance(results, list)
    ):
        raise ValueError("scale benchmark report has invalid metadata")
    if candidate_source_sha is not None and not _platform_source_matches_candidate(
        report["source_commit"], candidate_source_sha, evidence_root
    ):
        raise ValueError("scale benchmark source commit does not match the release candidate")

    for result in results:
        binary = result.get("binary") if isinstance(result, dict) else None
        measurements = result.get("measurements") if isinstance(result, dict) else None
        if not isinstance(binary, dict) or not isinstance(measurements, list):
            raise ValueError("scale benchmark result has invalid binary or measurement metadata")
        language = binary.get("language")
        symbols = binary.get("symbols")
        size_bytes = binary.get("size_bytes")
        size_class = binary.get("size_class")
        project = binary.get("project")
        identifier = binary.get("id")
        revision = binary.get("revision")
        source_url = binary.get("source_url")
        license_name = binary.get("license")
        binary_hash = binary.get("sha256")
        try:
            parsed_source_url = urlparse(source_url) if isinstance(source_url, str) else None
        except ValueError:
            parsed_source_url = None
        if (
            not isinstance(language, str)
            or language not in _SCALE_LANGUAGES
            or type(symbols) is not bool
            or type(size_bytes) is not int
            or size_bytes < 0
            or size_class != ("at-or-above-50-MiB" if size_bytes >= _SCALE_THRESHOLD_BYTES else "below-50-MiB")
            or binary.get("target", _SCALE_TARGET) != _SCALE_TARGET
            or not isinstance(project, str)
            or not project
            or not isinstance(identifier, str)
            or not identifier
            or identifier in seen_ids
            or not isinstance(revision, str)
            or not revision
            or parsed_source_url is None
            or parsed_source_url.scheme != "https"
            or not parsed_source_url.netloc
            or parsed_source_url.username is not None
            or parsed_source_url.password is not None
            or not isinstance(license_name, str)
            or not license_name.strip()
            or not isinstance(binary_hash, str)
            or re.fullmatch(r"[0-9a-f]{64}", binary_hash) is None
            or binary_hash in binary_hashes
        ):
            raise ValueError("scale benchmark corpus metadata is incomplete or duplicated")
        binary_hashes.add(binary_hash)
        seen_ids.add(identifier)
        projects.add(project)
        profiles.add((language, symbols, size_class))

        measured_passes: set[str] = set()
        for measurement in measurements:
            if not isinstance(measurement, dict):
                raise ValueError("scale benchmark measurement is invalid")
            pass_name = measurement.get("pass")
            runs = measurement.get("runs")
            summary = measurement.get("summary")
            applied_runs = summary.get("applied_runs") if isinstance(summary, dict) else None
            omitted_runs = summary.get("omitted_runs") if isinstance(summary, dict) else None
            if (
                not isinstance(pass_name, str)
                or pass_name not in _SCALE_PASSES
                or pass_name in measured_passes
                or not isinstance(runs, list)
                or len(runs) < _MIN_SCALE_REPEATS
                or not isinstance(summary, dict)
                or type(summary.get("sample_count")) is not int
                or summary["sample_count"] != len(runs)
                or type(summary.get("requested_runs")) is not int
                or summary["requested_runs"] < _MIN_SCALE_REPEATS
                or measurement.get("measurement_errors") != []
                or type(summary.get("measurement_error_runs")) is not int
                or summary["measurement_error_runs"] != 0
                or type(summary.get("error_runs")) is not int
                or summary["error_runs"] != 0
                or type(summary.get("runtime_divergence_runs")) is not int
                or summary["runtime_divergence_runs"] != 0
                or type(summary.get("comparable_runtime_runs")) is not int
                or summary["comparable_runtime_runs"] < 1
                or type(applied_runs) is not int
                or applied_runs < 0
                or type(omitted_runs) is not int
                or omitted_runs < 0
                or applied_runs + omitted_runs != len(runs)
            ):
                raise ValueError("scale benchmark measurements are incomplete or contain errors")
            applied_runs_by_pass[pass_name] += applied_runs
            measured_passes.add(pass_name)
        if measured_passes != _SCALE_PASSES:
            raise ValueError("scale benchmark must cover all three representative mutation passes")

    expected_profiles = {
        (language, symbols, size_class)
        for language in _SCALE_LANGUAGES
        for symbols in (True, False)
        for size_class in _SCALE_SIZE_CLASSES
    }
    if profiles != expected_profiles or len(results) != len(expected_profiles) or len(projects) < len(_SCALE_LANGUAGES):
        raise ValueError("scale benchmark must cover all 16 language, symbol, and size profiles")
    if any(applied_runs_by_pass[pass_name] < 1 for pass_name in _SCALE_PASSES):
        raise ValueError(
            "scale benchmark must apply every representative mutation pass at least once across the corpus"
        )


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


def _platform_source_matches_candidate(source_sha: str, candidate_sha: str, repo: Path) -> bool:
    """Permit only evidence publication after the tested source commit."""
    if re.fullmatch(r"[0-9a-f]{40}", source_sha) is None or re.fullmatch(r"[0-9a-f]{40}", candidate_sha) is None:
        return False
    if source_sha == candidate_sha:
        return True
    git = shutil.which("git")
    if git is None:
        return False
    try:
        ancestor = subprocess.run(  # noqa: S603 - resolved git executable and validated commit IDs.
            [git, "merge-base", "--is-ancestor", source_sha, candidate_sha],
            cwd=repo,
            capture_output=True,
            check=False,
        )
        if ancestor.returncode != 0:
            return False
        diff = subprocess.run(  # noqa: S603 - resolved git executable and validated commit IDs.
            [git, "diff", "--no-renames", "--name-only", "-z", source_sha, candidate_sha],
            cwd=repo,
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    changed = diff.stdout.decode("utf-8", errors="surrogateescape").split("\0")
    return all(not path or _is_platform_evidence_only_path(path) for path in changed)


def _is_platform_evidence_only_path(path: str) -> bool:
    return (
        path in _PLATFORM_EVIDENCE_ONLY_PATHS
        or (path.startswith("docs/platform-evidence-summary-") and path.endswith(".json"))
        or (path.startswith("tests/unit/test_published_platform_smoke_") and path.endswith(".py"))
    )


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
