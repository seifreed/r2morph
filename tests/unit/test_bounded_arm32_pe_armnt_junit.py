from pathlib import Path

import pytest

from scripts.validate_bounded_arm32_pe_armnt_junit import validate_report
from tests.utils.assertions import expect


def test_bounded_arm32_pe_armnt_gate_rejects_missing_report(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="JUnit report is missing"):
        validate_report(tmp_path / "missing.xml")


def test_bounded_arm32_pe_armnt_gate_rejects_empty_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    report = tmp_path / "empty.xml"
    report.write_text("<testsuite />", encoding="utf-8")

    with pytest.raises(SystemExit) as error:
        validate_report(report)

    expect(error.value.code == 1)
    expect("evidence is incomplete" in capsys.readouterr().err)
