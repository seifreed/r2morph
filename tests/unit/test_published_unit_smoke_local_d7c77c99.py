"""Keep the local Python 3.15 unit smoke tied to its source revision."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, cast

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/unit-smoke-local-2026-12-19-d7c77c99.json"
_SOURCE_COMMIT = "d7c77c990306f9f5bee4a545644f3ce63741f316"
_LIMITATION_COUNT = 2
_COMMAND = "uv run --no-sync python -W error -m pytest -q tests/unit -m 'not slow' --no-cov --tb=short"
_HOST_PATH = re.compile(r"(?:/Users/|/home/|/private/tmp/|[A-Za-z]:\\Users\\)")


def _report() -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(_REPORT.read_text(encoding="utf-8")))


def test_published_unit_smoke_binds_results_to_source_and_command() -> None:
    report = _report()

    expect(
        report["source_commit"] == _SOURCE_COMMIT
        and report["suite"] == "unit"
        and report["command"] == _COMMAND
        and report["results"]
        == {"collected": 7202, "passed": 7200, "failed": 0, "skipped": 7, "duration_seconds": 278.95}
        and len(report["limitations"]) == _LIMITATION_COUNT
    )


def test_published_unit_smoke_contains_no_local_host_paths() -> None:
    expect(_HOST_PATH.search(_REPORT.read_text(encoding="utf-8")) is None)
