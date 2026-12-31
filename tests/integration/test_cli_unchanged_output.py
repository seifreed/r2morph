from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from r2morph.cli import app
from tests.conftest import _compile_elf_x86_64_binary
from tests.utils.assertions import expect


@pytest.fixture
def unchangeable_elf(tmp_path):
    return _compile_elf_x86_64_binary(tmp_path, "unchangeable.elf", ".global _start\n.text\n_start:\nret\n")


@pytest.mark.parametrize("command", ["simple", "morph", "mutate"])
@pytest.mark.parametrize("force", [False, True])
def test_cli_reports_unchanged_output(unchangeable_elf, tmp_path, command, force) -> None:
    original = unchangeable_elf.read_bytes()
    output = tmp_path / "out.elf"
    args = ["-i"] if command == "simple" else [command]
    args.extend([str(unchangeable_elf), "-o", str(output), "-a", "--seed", "42"])
    if command != "simple":
        args.extend(["-m", "nop"])
    if force:
        args.append("-f")
    result = CliRunner().invoke(app, args)
    expect(result.exit_code == (1 if force else 0), result.output)
    expect("NO CHANGES" in result.output and "OK Binary saved" not in result.output)
    expect("Error: 1" not in result.output)
    expect(output.read_bytes() == original == unchangeable_elf.read_bytes())
    payload = json.loads(output.with_suffix(".report.json").read_text())
    expect(payload["summary"]["total_mutations"] == 0)
