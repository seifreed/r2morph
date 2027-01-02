#!/usr/bin/env python3
"""Run isolated, repeatable scale measurements over a provenance manifest."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "scripts" / "protection_maturity_baseline.py"
SIZE_THRESHOLD_BYTES = 50 * 1024 * 1024
_ELF64_HEADER_SIZE = 64
_ELF64_SECTION_HEADER_SIZE = 64
_ELF_MACHINE_X86_64 = 62
_ELF_SHT_SYMTAB = 2
_SHA256_HEX_LENGTH = 64
DEFAULT_PASSES = ("ControlFlowFlattening", "RegisterSubstitution", "DeadCodeInjection")
SUPPORTED_LANGUAGES = {"C", "C++", "Rust", "Go"}


def select_reusable_corpus_artifact(artifacts: Sequence[Mapping[str, Any]], run_id: str) -> str:
    """Prefer the original corpus, falling back to its retained evidence bundle."""
    for name in (f"scale-corpus-{run_id}", f"scale-benchmark-{run_id}"):
        if any(artifact.get("name") == name and artifact.get("expired") is False for artifact in artifacts):
            return name
    raise ValueError("corpus run has no retained corpus or scale evidence artifact")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def environment_metadata() -> dict[str, Any]:
    """Record host details needed to interpret timing and RSS measurements."""
    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "machine": platform.machine(),
        "processor": platform.processor() or None,
        "logical_cpu_count": os.cpu_count(),
        "python": platform.python_version(),
    }


def _redact_local_paths(value: Any, binary_path: str) -> Any:
    if isinstance(value, str):
        for path, replacement in ((binary_path, "<binary>"), (str(ROOT), "<repo>")):
            variants = {path, path.replace("\\", "/"), path.replace("/", "\\")}
            for variant in sorted(variants, key=len, reverse=True):
                if variant:
                    value = re.sub(re.escape(variant), replacement, value, flags=re.IGNORECASE)
        return value
    if isinstance(value, list):
        return [_redact_local_paths(item, binary_path) for item in value]
    if isinstance(value, dict):
        return {key: _redact_local_paths(item, binary_path) for key, item in value.items()}
    return value


def _elf_has_static_symbols(path: Path) -> bool:
    size = path.stat().st_size
    with path.open("rb") as stream:
        header = stream.read(_ELF64_HEADER_SIZE)
        if (
            len(header) != _ELF64_HEADER_SIZE
            or header[:4] != b"\x7fELF"
            or header[4:6] != b"\x02\x01"
            or struct.unpack_from("<H", header, 16)[0] not in {2, 3}
            or struct.unpack_from("<H", header, 18)[0] != _ELF_MACHINE_X86_64
        ):
            raise ValueError(f"not a little-endian ELF x86-64 binary: {path}")
        section_offset = struct.unpack_from("<Q", header, 40)[0]
        section_entry_size, section_count = struct.unpack_from("<HH", header, 58)
        if section_entry_size < _ELF64_SECTION_HEADER_SIZE or section_count == 0:
            raise ValueError(f"unsupported or invalid ELF section table: {path}")
        table_size = section_entry_size * section_count
        if section_offset > size or table_size > size - section_offset:
            raise ValueError(f"ELF section table lies outside the file: {path}")
        stream.seek(section_offset)
        for _ in range(section_count):
            section = stream.read(section_entry_size)
            if len(section) != section_entry_size:
                raise ValueError(f"truncated ELF section table: {path}")
            if struct.unpack_from("<I", section, 4)[0] == _ELF_SHT_SYMTAB:
                return True
    return False


def load_manifest(  # noqa: PLR0912, PLR0915 - manifest trust-boundary checks stay explicit.
    path: Path,
    *,
    binary_id: str | None = None,
) -> list[dict[str, Any]]:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(manifest, Mapping) or manifest.get("schema_version") != 1:
        raise ValueError("manifest schema_version must be 1")
    binaries = manifest.get("binaries")
    if not isinstance(binaries, list) or not binaries:
        raise ValueError("manifest must contain a non-empty binaries list")
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in binaries:
        if not isinstance(row, Mapping):
            raise ValueError("each binary entry must be an object")
        if binary_id is not None and row.get("id") != binary_id:
            continue
        for field in (
            "id",
            "project",
            "revision",
            "source_url",
            "license",
            "language",
            "symbols",
            "path",
            "sha256",
        ):
            if field not in row:
                raise ValueError(f"binary entry is missing {field}")
        identifier = row["id"]
        if not isinstance(identifier, str) or not identifier or identifier in seen:
            raise ValueError("binary ids must be unique non-empty strings")
        if not isinstance(row["language"], str) or row["language"] not in SUPPORTED_LANGUAGES:
            raise ValueError(f"unsupported language for {identifier}: {row['language']}")
        if not isinstance(row["symbols"], bool):
            raise ValueError(f"symbols must be a boolean for {identifier}")
        runtime_args = row.get("runtime_args", [])
        if not isinstance(runtime_args, list) or not all(
            isinstance(argument, str) and "\0" not in argument for argument in runtime_args
        ):
            raise ValueError(f"runtime_args must be a list of strings without NUL for {identifier}")
        if not isinstance(row["project"], str) or not row["project"]:
            raise ValueError(f"project must be a non-empty string for {identifier}")
        if not isinstance(row["revision"], str) or not row["revision"]:
            raise ValueError(f"revision must be a non-empty string for {identifier}")
        source_url = row["source_url"]
        try:
            parsed_source_url = urlparse(source_url) if isinstance(source_url, str) else None
        except ValueError:
            parsed_source_url = None
        if (
            parsed_source_url is None
            or parsed_source_url.scheme != "https"
            or not parsed_source_url.netloc
            or parsed_source_url.username is not None
            or parsed_source_url.password is not None
        ):
            raise ValueError(f"source_url must be an HTTPS URL without embedded credentials for {identifier}")
        if not isinstance(row["license"], str) or not row["license"].strip():
            raise ValueError(f"license must be a non-empty string for {identifier}")
        expected_hash = row["sha256"]
        if (
            not isinstance(expected_hash, str)
            or len(expected_hash) != _SHA256_HEX_LENGTH
            or any(character not in "0123456789abcdef" for character in expected_hash)
        ):
            raise ValueError(f"sha256 must be a lowercase SHA-256 digest for {identifier}")
        binary = Path(str(row["path"]))
        if not binary.is_absolute():
            binary = (path.parent / binary).resolve()
        if not binary.is_file():
            raise ValueError(f"binary does not exist: {binary}")
        actual_hash = sha256(binary)
        if actual_hash != expected_hash:
            raise ValueError(f"sha256 mismatch for {identifier}: expected {expected_hash}, got {actual_hash}")
        actual_symbols = _elf_has_static_symbols(binary)
        if actual_symbols != row["symbols"]:
            raise ValueError(f"static symbol-table metadata does not match binary {identifier}")
        if row.get("target", "linux-elf-x86_64") != "linux-elf-x86_64":
            raise ValueError(f"unsupported target for {identifier}; this harness measures Linux ELF x86-64")
        normalized = dict(row)
        normalized["runtime_args"] = runtime_args
        normalized["path"] = str(binary)
        normalized["size_bytes"] = binary.stat().st_size
        normalized["size_class"] = (
            "at-or-above-50-MiB" if binary.stat().st_size >= SIZE_THRESHOLD_BYTES else "below-50-MiB"
        )
        rows.append(normalized)
        seen.add(identifier)
    if not rows:
        if binary_id is not None:
            raise ValueError(f"binary id is not present in the manifest: {binary_id}")
        raise ValueError("manifest must contain a non-empty binaries list")
    return rows


def percentile(values: Sequence[float], quantile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * quantile
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def _observations_completed(expected: Any, actual: Any) -> bool:
    return (
        isinstance(expected, Mapping)
        and isinstance(actual, Mapping)
        and expected.get("status") == "completed"
        and actual.get("status") == "completed"
    )


def _input_observations_completed(expected: Any, actual: Any) -> bool:
    return (
        isinstance(expected, list)
        and isinstance(actual, list)
        and len(expected) == len(actual)
        and bool(expected)
        and all(_observations_completed(left, right) for left, right in zip(expected, actual, strict=True))
    )


def summarize_runs(runs: Sequence[Mapping[str, Any]], input_size: int) -> dict[str, Any]:
    durations = [
        float(run["transform_duration_seconds"])
        for run in runs
        if isinstance(run.get("transform_duration_seconds"), int | float)
    ]
    memory = [int(run["peak_rss_bytes"]) for run in runs if isinstance(run.get("peak_rss_bytes"), int)]
    deltas = [int(run["output_size"]) - input_size for run in runs if isinstance(run.get("output_size"), int)]
    outcomes = Counter(
        str(transformation.get("status", "unknown"))
        for run in runs
        if isinstance((transformation := run.get("transformation")), Mapping)
    )
    divergences = sum(
        (
            run.get("runtime_observable_equal") is False
            and _observations_completed(run.get("baseline_runtime"), run.get("runtime"))
        )
        or (
            run.get("runtime_input_observable_equal") is False
            and _input_observations_completed(run.get("baseline_runtime_inputs"), run.get("runtime_inputs"))
        )
        for run in runs
    )
    restored_errors = sum(
        run.get("status") == "error" and run.get("output_sha256") == run.get("baseline_sha256") for run in runs
    )
    comparable_runtime_runs = sum(
        _observations_completed(run.get("baseline_runtime"), run.get("runtime"))
        or _input_observations_completed(run.get("baseline_runtime_inputs"), run.get("runtime_inputs"))
        for run in runs
    )
    total_runs = len(runs)
    return {
        "sample_count": len(runs),
        "applied_runs": outcomes["applied"],
        "omitted_runs": outcomes["omitted"],
        "error_runs": outcomes["error"],
        "applied_percent": 100 * outcomes["applied"] / total_runs if total_runs else None,
        "omitted_percent": 100 * outcomes["omitted"] / total_runs if total_runs else None,
        "error_percent": 100 * outcomes["error"] / total_runs if total_runs else None,
        "analysis_scope_counts": dict(
            sorted(
                Counter(
                    (
                        str(scope.get("mode", "unavailable"))
                        if isinstance(scope := run.get("analysis_scope"), Mapping)
                        else "unavailable"
                    )
                    for run in runs
                ).items()
            )
        ),
        "comparable_runtime_runs": comparable_runtime_runs,
        "runtime_divergence_runs": divergences,
        "runtime_divergence_percent": 100 * divergences / comparable_runtime_runs if comparable_runtime_runs else None,
        "restored_after_error_runs": restored_errors,
        "restored_after_error_percent": 100 * restored_errors / outcomes["error"] if outcomes["error"] else None,
        "duration_seconds": {"p50": percentile(durations, 0.50), "p95": percentile(durations, 0.95)},
        "peak_rss_bytes": {"max": max(memory) if memory else None},
        "output_size_delta_bytes": {
            "min": min(deltas) if deltas else None,
            "max": max(deltas) if deltas else None,
            "median": percentile([float(value) for value in deltas], 0.50),
        },
        "evidence_coverage": {
            "duration_runs": len(durations),
            "peak_rss_runs": len(memory),
            "output_size_runs": len(deltas),
        },
    }


def summarize_representativeness(results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Count corpus provenance and profiles independently of seeds and pass shards."""
    binaries = [result["binary"] for result in results]
    classified = [
        binary
        for binary in binaries
        if isinstance(binary.get("project"), str)
        and binary["project"]
        and isinstance(binary.get("source_url"), str)
        and binary["source_url"].startswith("https://")
        and isinstance(binary.get("language"), str)
        and binary["language"] in SUPPORTED_LANGUAGES
        and isinstance(binary.get("symbols"), bool)
        and binary.get("size_class") in ("below-50-MiB", "at-or-above-50-MiB")
    ]
    sources = {binary["source_url"].rstrip("/") for binary in classified}
    profiles = sorted({(binary["language"], binary["symbols"], binary["size_class"]) for binary in classified})
    return {
        "binary_count": len(binaries),
        "unique_binary_sha256_count": len(
            {binary["sha256"] for binary in binaries if isinstance(binary.get("sha256"), str)}
        ),
        "source_project_count": len(sources),
        "source_projects": sorted(sources),
        "languages": sorted({binary["language"] for binary in classified}),
        "covered_profile_count": len(profiles),
        "covered_profiles": [
            {"language": language, "symbols": symbols, "size_class": size_class}
            for language, symbols, size_class in profiles
        ],
        "unclassified_binary_count": len(binaries) - len(classified),
    }


def _relative_change(current: Any, baseline: Any) -> float | None:
    if not isinstance(current, int | float) or not isinstance(baseline, int | float) or baseline == 0:
        return None
    return 100 * (current - baseline) / abs(baseline)


def compare_reports(current: Mapping[str, Any], baseline: Mapping[str, Any]) -> dict[str, Any]:
    if baseline.get("schema_version") != 1 or baseline.get("measurement") != "r2morph-large-binary-scale":
        raise ValueError("baseline is not an r2morph scale report with schema version 1")
    current_environment = current.get("environment")
    baseline_environment = baseline.get("environment")
    if not isinstance(current_environment, Mapping) or not isinstance(baseline_environment, Mapping):
        raise ValueError("scale reports must include runner environment metadata for baseline comparison")
    if current_environment != baseline_environment:
        raise ValueError("scale baseline must use the same runner environment")

    def rows(report: Mapping[str, Any]) -> dict[tuple[str, str], tuple[Mapping[str, Any], Mapping[str, Any]]]:
        indexed: dict[tuple[str, str], tuple[Mapping[str, Any], Mapping[str, Any]]] = {}
        for result in report.get("results", []):
            binary = result["binary"]
            for measurement in result["measurements"]:
                key = (str(binary["id"]), str(measurement["pass"]))
                if key in indexed:
                    raise ValueError(f"duplicate scale report result: {key}")
                indexed[key] = (binary, measurement["summary"])
        return indexed

    current_rows = rows(current)
    baseline_rows = rows(baseline)
    if current_rows.keys() != baseline_rows.keys():
        raise ValueError("scale baseline must cover the same binary and pass combinations")
    comparisons: list[dict[str, Any]] = []
    for key in sorted(current_rows):
        current_binary, current_metrics = current_rows[key]
        baseline_binary, baseline_metrics = baseline_rows[key]
        if current_binary.get("sha256") != baseline_binary.get("sha256"):
            raise ValueError(f"scale baseline binary hash differs for {key[0]}")
        current_duration = current_metrics.get("duration_seconds", {}).get("p50")
        baseline_duration = baseline_metrics.get("duration_seconds", {}).get("p50")
        current_memory = current_metrics.get("peak_rss_bytes", {}).get("max")
        baseline_memory = baseline_metrics.get("peak_rss_bytes", {}).get("max")
        current_size = current_metrics.get("output_size_delta_bytes", {}).get("median")
        baseline_size = baseline_metrics.get("output_size_delta_bytes", {}).get("median")
        current_applied = current_metrics.get("applied_percent")
        baseline_applied = baseline_metrics.get("applied_percent")
        current_omitted = current_metrics.get("omitted_percent")
        baseline_omitted = baseline_metrics.get("omitted_percent")
        current_errors = current_metrics.get("error_runs")
        baseline_errors = baseline_metrics.get("error_runs")
        current_divergences = current_metrics.get("runtime_divergence_runs")
        baseline_divergences = baseline_metrics.get("runtime_divergence_runs")
        comparisons.append(
            {
                "binary_id": key[0],
                "pass": key[1],
                "duration_p50_change_percent": _relative_change(current_duration, baseline_duration),
                "peak_rss_change_percent": _relative_change(current_memory, baseline_memory),
                "output_size_delta_change_bytes": (
                    current_size - baseline_size
                    if isinstance(current_size, int | float) and isinstance(baseline_size, int | float)
                    else None
                ),
                "application_rate_change_percentage_points": (
                    current_applied - baseline_applied
                    if isinstance(current_applied, int | float) and isinstance(baseline_applied, int | float)
                    else None
                ),
                "omission_rate_change_percentage_points": (
                    current_omitted - baseline_omitted
                    if isinstance(current_omitted, int | float) and isinstance(baseline_omitted, int | float)
                    else None
                ),
                "error_run_change": (
                    current_errors - baseline_errors
                    if isinstance(current_errors, int) and isinstance(baseline_errors, int)
                    else None
                ),
                "runtime_divergence_run_change": (
                    current_divergences - baseline_divergences
                    if isinstance(current_divergences, int) and isinstance(baseline_divergences, int)
                    else None
                ),
            }
        )
    return {
        "baseline_source_commit": baseline.get("source_commit"),
        "comparisons": comparisons,
    }


def measure(binary: Mapping[str, Any], pass_name: str, repeats: int, timeout: float) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="r2morph-scale-") as temp_dir:
        work = Path(temp_dir)
        for repetition in range(repeats):
            label = re.sub(r"[\x00-\x1f\x7f]", "?", f"{binary['id']} {pass_name}")[:160]
            progress = f"{label} repeat {repetition + 1}/{repeats}"
            print(f"Starting {progress} (timeout {timeout:g}s)", flush=True)
            report_path = work / f"{repetition}.json"
            command = [
                sys.executable,
                str(BASELINE),
                str(binary["path"]),
                "--passes",
                pass_name,
                "--first-seed",
                str(20261217 + repetition),
                "--count",
                "1",
                "--workers",
                "1",
                "--fixture-timeout-seconds",
                str(timeout),
                "--output",
                str(report_path),
            ]
            runtime_args = binary.get("runtime_args", [])
            if runtime_args:
                command.extend(("--runtime-arguments-json", json.dumps(runtime_args)))
            try:
                completed = subprocess.run(  # noqa: S603 - fixed interpreter and checked-in measurement script.
                    command,
                    check=False,
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=timeout + 90,
                )
            except subprocess.TimeoutExpired:
                failures.append({"repetition": repetition, "error_type": "timeout"})
                print(f"Timed out {progress}", flush=True)
                continue
            if completed.returncode != 0 or not report_path.is_file():
                failures.append(
                    {
                        "repetition": repetition,
                        "error_type": "measurement_failed",
                        "returncode": completed.returncode,
                        "stderr": completed.stderr[-2000:]
                        .replace(str(ROOT), "<repo>")
                        .replace(str(binary["path"]), "<binary>"),
                    }
                )
                print(f"Failed {progress}: measurement_failed", flush=True)
                continue
            report = json.loads(report_path.read_text(encoding="utf-8"))
            measured = _redact_local_paths(report["fixtures"][0]["runs"][0], str(binary["path"]))
            measured["baseline_sha256"] = report["fixtures"][0]["baseline_sha256"]
            measured["baseline_runtime"] = report["fixtures"][0]["baseline_runtime"]
            measured["baseline_runtime_inputs"] = report["fixtures"][0]["baseline_runtime_inputs"]
            runs.append(measured)
            print(f"Completed {progress}", flush=True)
    summary = summarize_runs(runs, int(binary["size_bytes"]))
    summary["requested_runs"] = repeats
    summary["measurement_error_runs"] = len(failures)
    summary["measurement_error_percent"] = 100 * len(failures) / repeats
    return {
        "pass": pass_name,
        "runs": runs,
        "summary": summary,
        "measurement_errors": failures,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="JSON manifest with pinned source and binary hashes")
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--passes", default=",".join(DEFAULT_PASSES))
    parser.add_argument("--binary-id", help="measure only one binary from the manifest")
    parser.add_argument("--timeout-seconds", type=float, default=3600)
    parser.add_argument("--baseline", type=Path, help="compare against a prior report for the identical corpus")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.repeats < 1 or args.timeout_seconds <= 0:
        parser.error("repeats and timeout must be positive")
    try:
        binaries = (
            load_manifest(args.manifest)
            if args.binary_id is None
            else load_manifest(args.manifest, binary_id=args.binary_id)
        )
    except (OSError, ValueError, json.JSONDecodeError) as error:
        parser.error(str(error))
    pass_names = tuple(name.strip() for name in args.passes.split(",") if name.strip())
    if not pass_names:
        parser.error("select at least one pass")
    results = []
    for binary in binaries:
        measurements = [measure(binary, pass_name, args.repeats, args.timeout_seconds) for pass_name in pass_names]
        published_binary = {key: value for key, value in binary.items() if key != "path"}
        published_binary["filename"] = Path(str(binary["path"])).name
        results.append({"binary": published_binary, "measurements": measurements})
    report = {
        "schema_version": 1,
        "measurement": "r2morph-large-binary-scale",
        "source_commit": subprocess.run(
            ["git", "rev-parse", "HEAD"],  # noqa: S607 - fixed, read-only Git query.
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip(),
        "manifest_sha256": sha256(args.manifest.resolve()),
        "environment": environment_metadata(),
        "threshold_bytes": SIZE_THRESHOLD_BYTES,
        "method": "one isolated baseline worker per pass and seed; p50/p95 use linear interpolation",
        "results": results,
        "representativeness": summarize_representativeness(results),
    }
    if args.baseline:
        try:
            baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
            if not isinstance(baseline, Mapping):
                raise ValueError("baseline report must contain a JSON object")
            report["baseline_comparison"] = compare_reports(report, baseline)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            parser.error(str(error))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if any(measurement.get("measurement_errors") for result in results for measurement in result["measurements"]):
        raise SystemExit("measurement errors recorded; see the report and uploaded shard artifact")


if __name__ == "__main__":
    main()
