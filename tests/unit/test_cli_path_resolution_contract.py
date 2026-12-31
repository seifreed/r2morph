from __future__ import annotations

from pathlib import Path

import pytest

from r2morph.cli_path_resolution import (
    build_missing_input_help_lines,
    resolve_main_cli_paths,
    validate_output_paths,
)
from tests.utils.assertions import expect


def test_cli_path_resolution_prefers_explicit_options() -> None:
    input_path = Path("input.bin")
    output_path = Path("output.bin")

    resolved_input, resolved_output = resolve_main_cli_paths(
        input_path,
        output_path,
        ["positional-in.bin", "positional-out.bin"],
    )

    expect(resolved_input == input_path)
    expect(resolved_output == output_path)


def test_cli_path_resolution_uses_positionals_when_options_missing() -> None:
    resolved_input, resolved_output = resolve_main_cli_paths(
        None,
        None,
        ["positional-in.bin", "positional-out.bin"],
    )

    expect(resolved_input == Path("positional-in.bin"))
    expect(resolved_output == Path("positional-out.bin"))


def test_cli_path_resolution_keeps_explicit_output_with_positional_input() -> None:
    expect(resolve_main_cli_paths(None, Path("explicit.bin"), ["in.bin", "ignored.bin"])[1] == Path("explicit.bin"))


@pytest.mark.parametrize("collision", ["input-output", "input-report", "output-report", "symlink", "hardlink"])
def test_output_paths_cannot_destroy_input_or_each_other(tmp_path, collision) -> None:
    source = tmp_path / "in.bin"
    output = tmp_path / "out.bin"
    report = tmp_path / "report.json"
    source.write_bytes(b"preserve")
    if collision == "input-output":
        output = source
    elif collision == "input-report":
        report = source
    elif collision == "output-report":
        report = output
    elif collision == "symlink":
        report.symlink_to(source)
    else:
        report.hardlink_to(source)
    with pytest.raises(ValueError, match="different files"):
        validate_output_paths(source, output, report)
    expect(source.read_bytes() == b"preserve")


def test_cli_path_resolution_help_lines_are_stable() -> None:
    expect(
        build_missing_input_help_lines()
        == [
            "[yellow]No input file provided.[/yellow]",
            "\nUsage:",
            "  Simple:   [cyan]r2morph input.exe [output.exe][/cyan]",
            "  Alternative:   [cyan]r2morph -i input.exe -o output.exe[/cyan]",
            "  Aggressive: [cyan]r2morph -i input.exe -o output.exe --aggressive[/cyan]",
            "\nRun [cyan]r2morph --help[/cyan] for more options",
        ]
    )
