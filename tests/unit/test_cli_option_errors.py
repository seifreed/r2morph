from __future__ import annotations

from unittest.mock import patch

import pytest
from rich.text import Text
from typer.testing import CliRunner

from r2morph import cli
from tests.utils.assertions import expect

_USAGE_ERROR = 2


@pytest.mark.parametrize("command", ["morph", "mutate"])
@pytest.mark.parametrize("force_terminal", [False, True])
@pytest.mark.parametrize(
    ("flag", "value"),
    [
        ("--validation-mode", "typo"),
        ("--rollback-policy", "typo"),
        ("--limited-symbolic-policy", "typo"),
        ("--format", "xml"),
        ("--runtime-timeout", "0"),
        ("--cache", None),
    ],
)
def test_mutation_options_fail_before_side_effects(tmp_path, command, flag, value, force_terminal) -> None:
    source = tmp_path / "in.bin"
    source.write_bytes(b"preserve input")
    args = [command, str(source), "--clear-cache", flag]
    if value is not None:
        args.append(value)
    with (
        patch.object(cli, "_run_morph_workflow") as run,
        patch.object(cli, "import_module") as load,
        patch("typer.rich_utils.FORCE_TERMINAL", force_terminal),
    ):
        result = CliRunner().invoke(cli.app, args)
    expect(result.exit_code == _USAGE_ERROR, result.output)
    expect(("\x1b[" in result.output) == force_terminal, result.output)
    expect(flag in Text.from_ansi(result.output).plain, result.output)
    expect(not run.called and not load.called)
    expect(source.read_bytes() == b"preserve input")


def test_report_rejects_unknown_format_before_writing(tmp_path) -> None:
    source = tmp_path / "report.json"
    source.write_text("{}")
    output = tmp_path / "out.xml"
    result = CliRunner().invoke(cli.app, ["report", str(source), "--format", "xml", "-o", str(output)])
    expect(result.exit_code == _USAGE_ERROR and not output.exists(), result.output)


@pytest.mark.parametrize("flag", ["-i", "-o", "-a", "-f", "--seed"])
def test_simple_mode_options_cannot_be_silently_ignored_by_subcommands(flag) -> None:
    args = [flag]
    if flag in {"-i", "-o", "--seed"}:
        args.append("42")
    result = CliRunner().invoke(cli.app, [*args, "version"])
    expect(result.exit_code == _USAGE_ERROR, result.output)


def test_reported_mixed_syntax_is_rejected_without_running(tmp_path) -> None:
    with patch.object(cli, "_run_simple_mode") as simple, patch.object(cli, "_run_morph_workflow") as morph:
        result = CliRunner().invoke(cli.app, ["-i", str(tmp_path / "winmine.exe"), "-a", "-f", "morph"])
    expect(result.exit_code == _USAGE_ERROR and not simple.called and not morph.called, result.output)


@pytest.mark.parametrize("command", ["simple", "morph", "mutate"])
def test_cli_rejects_in_place_output_before_loading(tmp_path, command) -> None:
    source = tmp_path / "in.bin"
    source.write_bytes(b"preserve input")
    args = ["-i"] if command == "simple" else [command]
    with patch("r2morph.cli_workflows.MorphEngine") as engine:
        result = CliRunner().invoke(cli.app, [*args, str(source), "-o", str(source)])
    expect(result.exit_code == 1 and "different files" in result.output and not engine.called, result.output)
    expect(source.read_bytes() == b"preserve input")


@pytest.mark.parametrize("command", ["morph", "mutate"])
@pytest.mark.parametrize("report_target", ["input", "output"])
def test_cli_report_cannot_overwrite_a_binary(tmp_path, command, report_target) -> None:
    source = tmp_path / "in.bin"
    output = tmp_path / "out.bin"
    source.write_bytes(b"preserve input")
    report = source if report_target == "input" else output
    with patch("r2morph.cli_workflows.MorphEngine") as engine:
        result = CliRunner().invoke(cli.app, [command, str(source), "-o", str(output), "--report", str(report)])
    expect(result.exit_code == 1 and "different files" in result.output and not engine.called, result.output)
    expect(source.read_bytes() == b"preserve input" and not output.exists())


@pytest.mark.parametrize("command", ["functions", "validate"])
def test_nonpositive_limits_are_usage_errors(tmp_path, command) -> None:
    source = tmp_path / "in.bin"
    source.write_bytes(b"input")
    args = [command, str(source), "--limit", "-1"]
    if command == "validate":
        args = [command, str(source), str(source), "--timeout", "0"]
    result = CliRunner().invoke(cli.app, args)
    expect(result.exit_code == _USAGE_ERROR, result.output)
