from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from r2morph import cli
from tests.utils.assertions import expect


def test_module_dispatches_experimental_help(monkeypatch, capsys) -> None:
    monkeypatch.setattr(sys, "argv", ["r2morph", "experimental", "--help"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    expect(exc.value.code == 0)
    expect("analyze-enhanced" in capsys.readouterr().out)


def test_positional_mode_preserves_explicit_options(monkeypatch) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        ["r2morph", "in.bin", "ignored.bin", "-o", "out.bin", "-a", "-f", "--seed", "42", "-v", "-d"],
    )
    with patch.object(cli, "_run_simple_mode") as run, pytest.raises(SystemExit) as exc:
        cli.main()
    expect(exc.value.code == 0)
    request = run.call_args.args[0]
    expect(request.input_file == Path("in.bin"))
    expect(request.output_file == Path("out.bin"))
    expect(request.aggressive and request.force and request.verbose and request.debug)
    expect(request.seed == int("42"))


def test_positional_mode_reports_errors_without_traceback(monkeypatch, capsys) -> None:
    monkeypatch.setattr(sys, "argv", ["r2morph", "missing.bin"])
    with (
        patch.object(cli, "_run_simple_mode", side_effect=FileNotFoundError("missing.bin")),
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()
    expect(exc.value.code == 1)
    output = capsys.readouterr()
    expect("Error:" in output.out and "missing.bin" in output.out)
    expect("Traceback" not in output.out)
