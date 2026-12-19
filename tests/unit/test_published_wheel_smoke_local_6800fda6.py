"""Keep the installed-wheel smoke evidence tied to its source commit."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, cast

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REPORT = _ROOT / "docs/wheel-smoke-local-2026-12-18-6800fda6.json"
_SOURCE_COMMIT = "6800fda633d383dac41e81e7ddac54297d4cf242"
_WHEEL_SHA256 = "be425e451e7d9e951173223840de310841c00384d84f713ea8161acfc5b9887a"
_SDIST_SHA256 = "ac7038b00e6574621dd063e7faa056d2dc5d4d1f41d0fe2ae62e635461e50926"
_LIMITATION_COUNT = 3
_TEST_COMMAND = (
    "python -W error -m pytest -q tests/unit/test_circular_imports.py "
    "tests/unit/test_cli_basic_commands.py::test_cli_version_function "
    "tests/unit/test_public_surface_contract.py --no-cov --tb=short"
)
_HOST_PATH = re.compile(r"(?:/Users/|/home/|/private/tmp/|[A-Za-z]:\\Users\\)")


def _report() -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(_REPORT.read_text(encoding="utf-8")))


def test_published_wheel_smoke_records_hash_bound_artifacts_and_scope() -> None:
    report = _report()
    results = report["installed_wheel_smoke"]

    expect(
        report["source_commit"] == _SOURCE_COMMIT
        and report["package_version"] == "0.4.0-beta.1"
        and report["artifacts"]["wheel"]["sha256"] == _WHEEL_SHA256
        and report["artifacts"]["sdist"]["sha256"] == _SDIST_SHA256
        and report["build"]["wheel"] == report["build"]["sdist"] == "passed"
        and results["imported_from_installed_wheel"] is True
        and results["cli_version"] == "0.4.0-beta.1"
        and results["tests"] == {"command": _TEST_COMMAND, "passed": 318, "failed": 0, "skipped": 0}
        and len(report["limitations"]) == _LIMITATION_COUNT
    )


def test_published_wheel_smoke_contains_no_local_host_paths() -> None:
    expect(_HOST_PATH.search(_REPORT.read_text(encoding="utf-8")) is None)
