"""Release notes must be usable before any package is published."""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path

import pytest

from scripts.release_notes import extract_release_notes, main
from tests.utils.assertions import expect

_VERSION = "0.4.0-beta.1"
_ROOT = Path(__file__).resolve().parents[2]
_ARGUMENT_ERROR = 2


@pytest.mark.parametrize("suffix", ["", " (candidate)"])
def test_release_notes_accept_one_exact_version_section(suffix: str) -> None:
    changelog = f"# Changelog\n\n## {_VERSION}{suffix}\n\n- Candidate fix.\n\n## 0.3.0\n\n- Older fix.\n"

    expect(extract_release_notes(changelog, _VERSION) == "- Candidate fix.\n")


@pytest.mark.parametrize(
    "changelog",
    [
        "## 0.3.0\n\n- Different version.\n",
        f"## {_VERSION}\n\n## 0.3.0\n\n- Older notes must not be used.\n",
        f"## {_VERSION} (candidate)\n\n  \n",
        f"## {_VERSION}\n\n- First.\n\n## {_VERSION} (candidate)\n\n- Second.\n",
        f"## {_VERSION}\n\n- First.\n\n## {_VERSION}\n\n- Second.\n",
        f"## {_VERSION}-other\n\n- Wrong prerelease.\n",
    ],
)
def test_release_notes_reject_missing_empty_or_ambiguous_sections(changelog: str) -> None:
    with pytest.raises(ValueError, match=r"exactly one release heading|release notes are empty"):
        extract_release_notes(changelog, _VERSION)


def test_release_notes_cli_fails_without_writing_notes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    changelog = tmp_path / "CHANGELOG.md"
    changelog.write_text(f"## {_VERSION} (candidate)\n\n", encoding="utf-8")
    output = tmp_path / "notes.md"
    monkeypatch.setattr(
        sys,
        "argv",
        ["release_notes.py", "--changelog", str(changelog), "--version", _VERSION, "--output", str(output)],
    )

    with pytest.raises(SystemExit) as failure:
        main()

    expect(failure.value.code == _ARGUMENT_ERROR and not output.exists())


def test_current_candidate_has_extractable_release_notes() -> None:
    version = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    notes = extract_release_notes((_ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), version)

    expect(bool(notes.strip()) and "## " not in notes)
