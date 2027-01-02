#!/usr/bin/env python3
"""Measure two immutable checkouts on the same runner, one paired seed at a time."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

if __package__:
    from scripts.merge_scale_reports import merge_reports
    from scripts.scale_benchmark import (
        DEFAULT_PASSES,
        SIZE_THRESHOLD_BYTES,
        _redact_local_paths,
        compare_reports,
        load_manifest,
        sha256,
        summarize_runs,
    )
else:
    from merge_scale_reports import merge_reports
    from scale_benchmark import (
        DEFAULT_PASSES,
        SIZE_THRESHOLD_BYTES,
        _redact_local_paths,
        compare_reports,
        load_manifest,
        sha256,
        summarize_runs,
    )

_FIRST_SEED = 20261217
_MAX_MATRIX_JOBS = 256
_PROTOCOL_FILES = (
    "scripts/scale_benchmark.py",
    "scripts/merge_scale_reports.py",
    "scripts/protection_maturity_baseline.py",
    "scripts/protection_maturity_worker.py",
    "tests/integration/elf_emulator.py",
    ".github/scripts/install_radare2.sh",
)
_METHOD = "one isolated baseline worker per pass and seed; p50/p95 use linear interpolation"
_PROBE = """
import json, sys
from pathlib import Path
import r2morph
from scripts import scale_benchmark as scale
from scripts import protection_maturity_baseline as baseline
from scripts import protection_maturity_worker as worker
from tests.integration import elf_emulator
binary = scale.load_manifest(Path(sys.argv[1]), binary_id=sys.argv[2])[0]
print(json.dumps({
    'imports': {'r2morph': r2morph.__file__, 'scale': scale.__file__, 'baseline': baseline.__file__,
                'worker': worker.__file__, 'emulator': elf_emulator.__file__},
    'root': str(scale.ROOT), 'baseline_script': str(scale.BASELINE),
    'environment': scale.environment_metadata(), 'manifest_sha256': scale.sha256(Path(sys.argv[1])),
    'binary': binary,
}))
"""


def _git(root: Path, *arguments: str) -> str:
    return subprocess.run(  # noqa: S603 - fixed Git command; refs are validated before use.
        ["git", "-C", str(root), *arguments],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _full_sha(value: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{40}", value) is None:
        raise ValueError("paired sources must be full immutable lowercase commit SHAs")
    return value


def validate_checkout(root: Path, expected_sha: str) -> str:
    root = root.resolve()
    if Path(_git(root, "rev-parse", "--show-toplevel")).resolve() != root:
        raise ValueError("paired checkout must name its actual repository root")
    actual = _git(root, "rev-parse", "HEAD")
    if actual != _full_sha(expected_sha):
        raise ValueError("paired checkout HEAD differs from its declared source")
    if _git(root, "status", "--porcelain", "--untracked-files=no"):
        raise ValueError("paired measurement requires clean tracked checkout files")
    return actual


def protocol_fingerprint(root: Path) -> dict[str, Any]:
    root = root.resolve()
    files = {}
    for name in _PROTOCOL_FILES:
        path = (root / name).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            raise ValueError(f"paired measurement protocol file is missing or unsafe: {name}")
        files[name] = sha256(path)
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    dependencies = {
        "build": project.get("build-system", {}).get("requires"),
        "python": project.get("project", {}).get("requires-python"),
        "runtime": project.get("project", {}).get("dependencies"),
        "optional": project.get("project", {}).get("optional-dependencies"),
    }
    files["pyproject.toml:dependency-declarations"] = hashlib.sha256(
        json.dumps(dependencies, sort_keys=True).encode()
    ).hexdigest()
    return {"sha256": hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest(), "files": files}


def validate_sources(baseline: Path, candidate: Path, baseline_sha: str, candidate_sha: str) -> dict[str, Any]:
    validate_checkout(baseline, baseline_sha)
    validate_baseline_reference(candidate, baseline_sha, candidate_sha)

    protocol = protocol_fingerprint(candidate)
    if protocol_fingerprint(baseline) != protocol:
        raise ValueError("paired baseline and candidate measurement protocols or dependencies differ")
    return protocol


def validate_baseline_reference(candidate: Path, baseline_sha: str, candidate_sha: str) -> None:
    validate_checkout(candidate, candidate_sha)
    try:
        _git(candidate, "merge-base", "--is-ancestor", _full_sha(baseline_sha), "origin/main")
    except subprocess.CalledProcessError as error:
        raise ValueError("paired baseline source must be reachable from origin/main") from error


def paired_matrix(shards: Sequence[Mapping[str, Any]], repeats: int) -> list[dict[str, Any]]:
    if type(repeats) is not int or repeats < 1 or len(shards) * repeats > _MAX_MATRIX_JOBS:
        raise ValueError("paired matrix must request positive repeats and at most 256 jobs; work is not truncated")
    return [
        {**shard, "repetition": repetition, "seed": _FIRST_SEED + repetition}
        for shard in shards
        for repetition in range(repeats)
    ]


def _checkout_environment(root: Path) -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": str(root.resolve()), "PYTHONNOUSERSITE": "1"}


def probe_checkout(root: Path, manifest: Path, binary_id: str) -> dict[str, Any]:
    root = root.resolve()
    result = subprocess.run(  # noqa: S603 - fixed probe in a fresh interpreter, with explicit import root.
        [sys.executable, "-c", _PROBE, str(manifest.resolve()), binary_id],
        cwd=root,
        env=_checkout_environment(root),
        capture_output=True,
        text=True,
        check=True,
    )
    probe = json.loads(result.stdout)
    if Path(probe["root"]).resolve() != root or Path(probe["baseline_script"]).resolve() != (
        root / "scripts/protection_maturity_baseline.py"
    ):
        raise ValueError("paired probe resolved the wrong harness ROOT or BASELINE")
    expected = {
        "r2morph": "r2morph/__init__.py",
        "scale": "scripts/scale_benchmark.py",
        "baseline": "scripts/protection_maturity_baseline.py",
        "worker": "scripts/protection_maturity_worker.py",
        "emulator": "tests/integration/elf_emulator.py",
    }
    for name, relative in expected.items():
        if Path(probe["imports"][name]).resolve() != root / relative:
            raise ValueError(f"paired probe imported {name} from the wrong checkout")
    probe["imports"] = expected
    return probe


def _redact_checkout(value: Any, root: Path) -> Any:
    if isinstance(value, dict):
        return {key: _redact_checkout(item, root) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_checkout(item, root) for item in value]
    return value.replace(str(root.resolve()), "<repo>") if isinstance(value, str) else value


def measure_one(
    root: Path, probe: Mapping[str, Any], pass_name: str, repetition: int, timeout: float
) -> dict[str, Any]:
    """Use the selected checkout's existing fixture CLI and supervision protocol."""
    if (
        pass_name not in DEFAULT_PASSES
        or type(repetition) is not int
        or repetition < 0
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("paired pass, repetition, or timeout is invalid")
    root = root.resolve()
    binary = probe["binary"]
    runs: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="r2morph-paired-scale-") as temporary:
        output = Path(temporary) / "fixture.json"
        command = [
            sys.executable,
            str(root / "scripts/protection_maturity_baseline.py"),
            str(binary["path"]),
            "--passes",
            pass_name,
            "--first-seed",
            str(_FIRST_SEED + repetition),
            "--count",
            "1",
            "--workers",
            "1",
            "--fixture-timeout-seconds",
            str(timeout),
            "--output",
            str(output),
        ]
        if binary.get("runtime_args"):
            command.extend(("--runtime-arguments-json", json.dumps(binary["runtime_args"])))
        try:
            completed = subprocess.run(  # noqa: S603 - selected checkout and fixed harness CLI are verified.
                command,
                cwd=root,
                env=_checkout_environment(root),
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout + 90,
            )
        except subprocess.TimeoutExpired:
            failures.append({"repetition": repetition, "error_type": "timeout"})
        else:
            if completed.returncode != 0 or not output.is_file():
                failures.append(
                    {
                        "repetition": repetition,
                        "error_type": "measurement_failed",
                        "returncode": completed.returncode,
                        "stderr": completed.stderr[-2000:]
                        .replace(str(root), "<repo>")
                        .replace(str(binary["path"]), "<binary>"),
                    }
                )
            else:
                try:
                    fixture = json.loads(output.read_text(encoding="utf-8"))["fixtures"][0]
                    measured = _redact_checkout(_redact_local_paths(fixture["runs"][0], str(binary["path"])), root)
                    if measured.get("seed") != _FIRST_SEED + repetition:
                        raise ValueError("paired worker returned a different seed")
                    if fixture["baseline_sha256"] != binary["sha256"]:
                        raise ValueError("paired worker measured a different corpus binary")
                    measured["baseline_sha256"] = fixture["baseline_sha256"]
                    measured["baseline_runtime"] = fixture["baseline_runtime"]
                    measured["baseline_runtime_inputs"] = fixture["baseline_runtime_inputs"]
                    runs.append(measured)
                except (KeyError, IndexError, TypeError, ValueError) as error:
                    failures.append(
                        {"repetition": repetition, "error_type": "invalid_measurement_report", "error": str(error)}
                    )
    summary = summarize_runs(runs, int(binary["size_bytes"]))
    summary.update(
        requested_runs=1, measurement_error_runs=len(failures), measurement_error_percent=100 * len(failures)
    )
    return {"pass": pass_name, "runs": runs, "measurement_errors": failures, "summary": summary}


def _side_report(source: str, probe: Mapping[str, Any], measurement: dict[str, Any]) -> dict[str, Any]:
    binary = {key: value for key, value in probe["binary"].items() if key != "path"}
    binary["filename"] = Path(probe["binary"]["path"]).name
    return {
        "schema_version": 1,
        "measurement": "r2morph-large-binary-scale",
        "source_commit": source,
        "manifest_sha256": probe["manifest_sha256"],
        "environment": probe["environment"],
        "threshold_bytes": SIZE_THRESHOLD_BYTES,
        "method": _METHOD,
        "results": [{"binary": binary, "measurements": [measurement]}],
        "import_provenance": probe["imports"],
    }


def run_pair(  # noqa: PLR0913, PLR0917 - both immutable sources and measurement inputs remain explicit.
    baseline: Path,
    candidate: Path,
    baseline_sha: str,
    candidate_sha: str,
    workflow_sha: str,
    manifest: Path,
    binary_id: str,
    pass_name: str,
    repetition: int,
    repeats: int,
    timeout: float,
) -> dict[str, Any]:
    if (
        type(repetition) is not int
        or type(repeats) is not int
        or not 0 <= repetition < repeats
        or not math.isfinite(timeout)
        or timeout <= 0
        or pass_name not in DEFAULT_PASSES
    ):
        raise ValueError("paired repetition, repeats, pass, or timeout is invalid")
    protocol = validate_sources(baseline, candidate, baseline_sha, candidate_sha)
    workflow = _git(candidate, "rev-parse", "--verify", f"{_full_sha(workflow_sha)}^{{commit}}")
    if workflow != workflow_sha:
        raise ValueError("workflow source must resolve to the declared full commit")
    sides = {}
    probes = {}
    for role, checkout, expected in (("baseline", baseline, baseline_sha), ("candidate", candidate, candidate_sha)):
        source = validate_checkout(checkout, expected)
        probe = probe_checkout(checkout, manifest.resolve(), binary_id)
        probes[role] = probe
        print(
            f"Starting paired {role} {binary_id} {pass_name} seed {_FIRST_SEED + repetition} source {source}",
            flush=True,
        )
        measurement = measure_one(checkout, probe, pass_name, repetition, timeout)
        validate_checkout(checkout, source)
        sides[role] = _side_report(source, probe, measurement)
        print(f"Completed paired {role}; measurement errors: {len(measurement['measurement_errors'])}", flush=True)
    if probes["baseline"]["binary"] != probes["candidate"]["binary"] or (
        probes["baseline"]["manifest_sha256"] != probes["candidate"]["manifest_sha256"]
    ):
        raise ValueError("paired sources measured different corpus inputs")
    return {
        "schema_version": 1,
        "measurement": "r2morph-paired-scale-attempt",
        "baseline_source_commit": sides["baseline"]["source_commit"],
        "candidate_source_commit": sides["candidate"]["source_commit"],
        "workflow_source_commit": workflow,
        "protocol": protocol,
        "repetition": repetition,
        "seed": _FIRST_SEED + repetition,
        "repeats": repeats,
        **sides,
    }


def _combined_environment(environments: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    combined: dict[str, Any] = {}
    for field in ("os", "os_release", "machine", "processor", "logical_cpu_count", "python"):
        values = {environment.get(field) for environment in environments.values()}
        combined[field] = values.pop() if len(values) == 1 else None
        if combined[field] is None and field in {"os", "os_release", "machine", "python"}:
            combined[field] = "varies across paired seed runners"
    combined["paired_seeds"] = dict(environments)
    return combined


def merge_pairs(  # noqa: PLR0912, PLR0915 - raw fragment/provenance checks stay explicit.
    pairs: Sequence[Mapping[str, Any]], *, expected_binary_ids: Sequence[str]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Fold raw attempts, never averages of shard percentiles, into both reports."""
    if not pairs:
        raise ValueError("paired aggregation requires recorded attempts")
    first = pairs[0]
    provenance_keys = (
        "baseline_source_commit",
        "candidate_source_commit",
        "workflow_source_commit",
        "protocol",
        "repeats",
    )
    provenance = {key: first[key] for key in provenance_keys}
    for key in provenance_keys[:3]:
        _full_sha(provenance[key])
    protocol = provenance["protocol"]
    if (
        not isinstance(protocol, Mapping)
        or not isinstance(protocol.get("files"), dict)
        or not protocol["files"]
        or (
            any(
                not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None
                for value in protocol["files"].values()
            )
        )
        or protocol.get("sha256") != hashlib.sha256(json.dumps(protocol["files"], sort_keys=True).encode()).hexdigest()
    ):
        raise ValueError("paired protocol fingerprint is invalid")
    repeats = provenance["repeats"]
    if type(repeats) is not int or repeats < 1:
        raise ValueError("paired repeats must be a positive integer")
    grouped: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for pair in pairs:
        if pair.get("schema_version") != 1 or pair.get("measurement") != "r2morph-paired-scale-attempt":
            raise ValueError("invalid paired attempt schema")
        if any(pair.get(key) != value for key, value in provenance.items()):
            raise ValueError("paired attempts have different sources, workflow, protocol, or repeats")
        repetition = pair.get("repetition")
        if type(repetition) is not int or not 0 <= repetition < repeats or pair.get("seed") != _FIRST_SEED + repetition:
            raise ValueError("paired attempt has an invalid repetition or seed")
        keys = []
        for role in ("baseline", "candidate"):
            report = pair[role]
            if report.get("source_commit") != provenance[f"{role}_source_commit"]:
                raise ValueError("paired fragment source does not match its actual checkout role")
            if (
                any(
                    report.get(field) != first[role].get(field)
                    for field in ("schema_version", "measurement", "manifest_sha256", "threshold_bytes", "method")
                )
                or report.get("schema_version") != 1
                or report.get("measurement") != "r2morph-large-binary-scale"
            ):
                raise ValueError("paired fragment metadata or manifest differs between attempts")
            environment = report.get("environment")
            if (
                not isinstance(environment, dict)
                or any(
                    not isinstance(environment.get(field), str) or not environment[field]
                    for field in ("os", "os_release", "machine", "python")
                )
                or (
                    environment.get("logical_cpu_count") is not None
                    and (type(environment["logical_cpu_count"]) is not int or environment["logical_cpu_count"] < 1)
                )
                or (environment.get("processor") is not None and not isinstance(environment["processor"], str))
            ):
                raise ValueError("paired fragment must preserve complete runner metadata")
            result = report["results"][0]
            measurement = result["measurements"][0]
            if (
                len(report["results"]) != 1
                or len(result["measurements"]) != 1
                or (len(measurement["runs"]) + len(measurement["measurement_errors"]) != 1)
            ):
                raise ValueError("each paired fragment must preserve exactly one attempt or error")
            if any(run.get("seed") != pair["seed"] for run in measurement["runs"]):
                raise ValueError("paired fragment run seed differs from the declared attempt")
            if any(error.get("repetition") != repetition for error in measurement["measurement_errors"]):
                raise ValueError("paired fragment error belongs to a different attempt")
            keys.append((result["binary"]["id"], measurement["pass"]))
        if keys[0] != keys[1] or pair["baseline"]["results"][0]["binary"] != pair["candidate"]["results"][0]["binary"]:
            raise ValueError("paired fragments do not cover the same binary and pass")
        if pair["baseline"]["manifest_sha256"] != pair["candidate"]["manifest_sha256"]:
            raise ValueError("paired fragments do not bind the same manifest")
        grouped.setdefault(keys[0], []).append(pair)
    expected_groups = {(identifier, pass_name) for identifier in expected_binary_ids for pass_name in DEFAULT_PASSES}
    if not expected_groups or set(grouped) != expected_groups:
        raise ValueError("paired aggregation is missing or has unexpected binary/pass groups from the manifest")
    reports = []
    for role in ("baseline", "candidate"):
        shards = []
        for key, attempts in sorted(grouped.items()):
            if sorted(attempt["repetition"] for attempt in attempts) != list(range(repeats)):
                raise ValueError("paired aggregation has missing or duplicate seed attempts")
            ordered_attempts = sorted(attempts, key=lambda attempt: attempt["repetition"])
            template = ordered_attempts[0][role]
            binary = template["results"][0]["binary"]
            runs = []
            errors = []
            environments = {}
            for attempt in ordered_attempts:
                fragment = attempt[role]
                if fragment["results"][0]["binary"] != binary:
                    raise ValueError("paired corpus binary metadata differs between seeds")
                measurement = fragment["results"][0]["measurements"][0]
                runs.extend(measurement["runs"])
                errors.extend(measurement["measurement_errors"])
                environments[str(attempt["seed"])] = fragment["environment"]
            summary = summarize_runs(runs, binary["size_bytes"])
            summary.update(
                requested_runs=repeats,
                measurement_error_runs=len(errors),
                measurement_error_percent=100 * len(errors) / repeats,
            )
            shards.append(
                {
                    **template,
                    "environment": _combined_environment(environments),
                    "results": [
                        {
                            "binary": binary,
                            "measurements": [
                                {"pass": key[1], "runs": runs, "measurement_errors": errors, "summary": summary}
                            ],
                        }
                    ],
                }
            )
        merged = merge_reports(shards)
        merged["paired_provenance"] = provenance
        reports.append(merged)
    return reports[0], reports[1]


def _write(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("validate", "run"):
        command = commands.add_parser(name)
        command.add_argument("--baseline", type=Path, required=True)
        command.add_argument("--candidate", type=Path, required=True)
        command.add_argument("--baseline-sha", required=True)
        command.add_argument("--candidate-sha", required=True)
    reference = commands.add_parser("validate-reference")
    reference.add_argument("--candidate", required=True, type=Path)
    reference.add_argument("--baseline-sha", required=True)
    reference.add_argument("--candidate-sha", required=True)
    run = commands.choices["run"]
    run.add_argument("--workflow-sha", required=True)
    run.add_argument("--manifest", type=Path, required=True)
    run.add_argument("--binary-id", required=True)
    run.add_argument("--pass-name", choices=DEFAULT_PASSES, required=True)
    run.add_argument("--repetition", type=int, required=True)
    run.add_argument("--repeats", type=int, required=True)
    run.add_argument("--timeout-seconds", type=float, default=3600)
    run.add_argument("--output", type=Path, required=True)
    merge = commands.add_parser("merge")
    merge.add_argument("reports", nargs="+", type=Path)
    merge.add_argument("--output-directory", required=True, type=Path)
    merge.add_argument("--baseline-sha", required=True)
    merge.add_argument("--candidate-sha", required=True)
    merge.add_argument("--workflow-sha", required=True)
    merge.add_argument("--manifest", type=Path, required=True)
    return parser


def main() -> None:
    parser = _parser()
    args = parser.parse_args()
    try:
        if args.command == "validate-reference":
            validate_baseline_reference(args.candidate, args.baseline_sha, args.candidate_sha)
        elif args.command == "validate":
            print(json.dumps(validate_sources(args.baseline, args.candidate, args.baseline_sha, args.candidate_sha)))
        elif args.command == "run":
            pair = run_pair(
                args.baseline,
                args.candidate,
                args.baseline_sha,
                args.candidate_sha,
                args.workflow_sha,
                args.manifest,
                args.binary_id,
                args.pass_name,
                args.repetition,
                args.repeats,
                args.timeout_seconds,
            )
            _write(args.output, pair)
            if any(
                pair[role]["results"][0]["measurements"][0]["measurement_errors"] for role in ("baseline", "candidate")
            ):
                raise SystemExit("paired measurement errors preserved in the uploaded attempt")
        else:
            pairs = [json.loads(path.read_text(encoding="utf-8")) for path in args.reports]
            expected_binary_ids = [binary["id"] for binary in load_manifest(args.manifest.resolve())]
            manifest_hash = sha256(args.manifest.resolve())
            for pair in pairs:
                for role, expected in (
                    ("baseline", args.baseline_sha),
                    ("candidate", args.candidate_sha),
                    ("workflow", args.workflow_sha),
                ):
                    if pair.get(f"{role}_source_commit") != _full_sha(expected):
                        raise ValueError("paired fragment source differs from the workflow's expected source")
                if pair.get("protocol") != protocol_fingerprint(Path(__file__).resolve().parents[1]):
                    raise ValueError("paired fragments do not match the aggregation checkout protocol")
                if any(pair[role].get("manifest_sha256") != manifest_hash for role in ("baseline", "candidate")):
                    raise ValueError("paired fragments do not bind the workflow's actual corpus manifest")
            baseline, candidate = merge_pairs(pairs, expected_binary_ids=expected_binary_ids)
            _write(args.output_directory / "scale-baseline-results.json", baseline)
            _write(args.output_directory / "scale-results.json", candidate)
            comparison = compare_reports(candidate, baseline)
            candidate["baseline_comparison"] = comparison
            _write(args.output_directory / "scale-results.json", candidate)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
