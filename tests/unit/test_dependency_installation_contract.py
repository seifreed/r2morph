"""Regression coverage for the supported dependency installation contract."""

from __future__ import annotations

import tomllib
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_ANGR_CONTRACT = (
    'angr>=10.0.7; platform_system != "Windows" ' 'and (platform_system != "Darwin" or platform_machine != "x86_64")'
)
_ANGR_BITSTRING_CONTRACT = 'bitstring>=4.4.0,<5; platform_system != "Windows"'
_ANGR_PYCPARSER_CONTRACT = 'pycparser>=3.11,<3.12; platform_system != "Windows"'
_TRITON_CONTRACT = (
    'triton-library>=1.0.0rc4; platform_system == "Linux" '
    'and platform_machine == "x86_64" and python_version < "3.15"'
)
_EXPECTED_ANGR_COMPATIBILITY_MANIFEST_COUNT = 2
_EXPECTED_ANGR_VERSION_MANIFEST_COUNT = 3
_EXPECTED_TRITON_VERSION_MANIFEST_COUNT = 2


def test_supported_dependency_manifests_include_required_analyzer_packages() -> None:
    requirements = (_ROOT / "requirements.txt").read_text(encoding="utf-8")
    project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    optional_dependencies = project["project"]["optional-dependencies"]
    optional_text = "\n".join(dependency for group in optional_dependencies.values() for dependency in group)

    expect(
        requirements.count(_ANGR_CONTRACT) == 1
        and requirements.count(_TRITON_CONTRACT) == 1
        and optional_text.count(_ANGR_CONTRACT) == _EXPECTED_ANGR_VERSION_MANIFEST_COUNT
        and optional_text.count(_TRITON_CONTRACT) == _EXPECTED_TRITON_VERSION_MANIFEST_COUNT
    )


def test_supported_dependency_manifests_keep_angr_bitstring_api_compatible() -> None:
    requirements = (_ROOT / "requirements.txt").read_text(encoding="utf-8")
    project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    optional_dependencies = project["project"]["optional-dependencies"]
    optional_text = "\n".join(dependency for group in optional_dependencies.values() for dependency in group)

    expect(
        requirements.count(_ANGR_BITSTRING_CONTRACT) == 1
        and optional_text.count(_ANGR_BITSTRING_CONTRACT) == _EXPECTED_ANGR_COMPATIBILITY_MANIFEST_COUNT
        and requirements.count(_ANGR_PYCPARSER_CONTRACT) == 1
        and optional_text.count(_ANGR_PYCPARSER_CONTRACT) == _EXPECTED_ANGR_COMPATIBILITY_MANIFEST_COUNT
    )
