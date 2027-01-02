"""Extract one unambiguous, nonempty version section from the changelog."""

from __future__ import annotations

import argparse
from pathlib import Path


def extract_release_notes(changelog: str, version: str) -> str:
    if not version or version != version.strip() or "\n" in version or "\r" in version:
        raise ValueError("release version must be a nonempty single line")
    headings = {f"## {version}", f"## {version} (candidate)"}
    lines = changelog.splitlines()
    matches = [index for index, line in enumerate(lines) if line in headings]
    if len(matches) != 1:
        raise ValueError(f"changelog must contain exactly one release heading for {version}")
    start = matches[0] + 1
    end = next((index for index in range(start, len(lines)) if lines[index].startswith("## ")), len(lines))
    notes = "\n".join(lines[start:end]).strip()
    if not notes:
        raise ValueError(f"changelog release notes are empty for {version}")
    return notes + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--changelog", type=Path, default=Path("CHANGELOG.md"))
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        notes = extract_release_notes(args.changelog.read_text(encoding="utf-8"), args.version)
        args.output.write_text(notes, encoding="utf-8")
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
