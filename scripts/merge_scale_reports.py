#!/usr/bin/env python3
"""Merge isolated binary/pass shards into one scale benchmark report."""

from __future__ import annotations

import argparse
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

if __package__:
    from scripts.scale_benchmark import DEFAULT_PASSES, compare_reports, summarize_representativeness
else:
    from scale_benchmark import DEFAULT_PASSES, compare_reports, summarize_representativeness


def merge_reports(  # noqa: PLR0912 - shard trust-boundary checks stay explicit.
    reports: list[dict[str, Any]],
) -> dict[str, Any]:
    if not reports:
        raise ValueError("at least one scale report is required")
    if any(not isinstance(report, dict) for report in reports):
        raise ValueError("each scale shard must be a JSON object")
    first = reports[0]
    required_metadata = (
        "schema_version",
        "measurement",
        "source_commit",
        "manifest_sha256",
        "threshold_bytes",
        "method",
    )
    if any(any(report.get(key) != first.get(key) for key in required_metadata) for report in reports[1:]):
        raise ValueError("scale shards must share schema, source commit, manifest hash, and threshold")

    binaries: dict[str, dict[str, Any]] = {}
    measurements: dict[str, dict[str, dict[str, Any]]] = {}
    environments: dict[str, dict[str, Any]] = {}
    for report in reports:
        environment = report.get("environment")
        results = report.get("results")
        if not isinstance(environment, dict) or not isinstance(results, list) or len(results) != 1:
            raise ValueError("each scale shard must contain one binary and runner environment metadata")
        if any(
            not isinstance(environment.get(field), str) or not environment[field]
            for field in ("os", "os_release", "machine", "python")
        ):
            raise ValueError("each scale shard must have complete runner environment metadata")
        if (environment.get("processor") is not None and not isinstance(environment.get("processor"), str)) or (
            environment.get("logical_cpu_count") is not None
            and (type(environment["logical_cpu_count"]) is not int or environment["logical_cpu_count"] < 1)
        ):
            raise ValueError("each scale shard has invalid optional runner environment metadata")
        result = results[0]
        binary = result.get("binary") if isinstance(result, dict) else None
        rows = result.get("measurements") if isinstance(result, dict) else None
        if not isinstance(binary, dict) or not isinstance(rows, list) or len(rows) != 1:
            raise ValueError("each scale shard must contain one binary/pass measurement")
        identifier = binary.get("id")
        pass_name = rows[0].get("pass") if isinstance(rows[0], dict) else None
        if not isinstance(identifier, str) or pass_name not in DEFAULT_PASSES:
            raise ValueError("scale shard binary id or pass is invalid")
        if identifier in binaries and binaries[identifier] != binary:
            raise ValueError(f"binary metadata differs between shards: {identifier}")
        if pass_name in measurements.setdefault(identifier, {}):
            raise ValueError(f"duplicate binary/pass shard: {identifier}/{pass_name}")
        binaries[identifier] = binary
        measurements[identifier][pass_name] = rows[0]
        environments[f"{identifier}:{pass_name}"] = environment

    if not binaries or any(set(rows) != set(DEFAULT_PASSES) for rows in measurements.values()):
        raise ValueError("every binary must have one shard for each representative pass")

    environment_fields = ("os", "os_release", "machine", "processor", "logical_cpu_count", "python")
    merged_environment: dict[str, Any] = {}
    for field in environment_fields:
        values = {environment.get(field) for environment in environments.values()}
        merged_environment[field] = values.pop() if len(values) == 1 else None
    for field in ("os", "os_release", "machine", "python"):
        if merged_environment[field] is None:
            merged_environment[field] = "varies across shard runners"
    merged_environment["shards"] = environments
    metadata = (
        "schema_version",
        "measurement",
        "source_commit",
        "manifest_sha256",
        "threshold_bytes",
        "method",
    )
    merged = {key: first[key] for key in metadata if key in first}
    merged["environment"] = merged_environment
    merged["results"] = [
        {
            "binary": binaries[identifier],
            "measurements": [measurements[identifier][pass_name] for pass_name in DEFAULT_PASSES],
        }
        for identifier in sorted(binaries)
    ]
    merged["representativeness"] = summarize_representativeness(merged["results"])
    return merged


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path, nargs="+", help="per-binary/pass JSON reports")
    parser.add_argument("--baseline", type=Path, help="compare the merged result with a previous full report")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = merge_reports([json.loads(path.read_text(encoding="utf-8")) for path in args.reports])
        if args.baseline:
            baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
            if not isinstance(baseline, Mapping):
                raise ValueError("baseline report must contain a JSON object")
            report["baseline_comparison"] = compare_reports(report, baseline)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        parser.error(str(error))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
