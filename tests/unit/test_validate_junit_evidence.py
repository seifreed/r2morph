from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from scripts.validate_junit_evidence import validate
from tests.utils.assertions import expect


def _report(tmp_path, body: str):
    report = tmp_path / "results.xml"
    report.write_text(body, encoding="utf-8")
    return report


def test_validate_accepts_exact_successful_case_set(tmp_path, capsys) -> None:
    report = _report(
        tmp_path,
        '<testsuite><testcase name="case_a"/><testcase name="case_b"/></testsuite>',
    )

    validate(report, {"case_a", "case_b"}, "fixture")

    expect(capsys.readouterr().out == "Validated 2 fixture cases\n")


@pytest.mark.parametrize(
    "body",
    [
        '<testsuite><testcase name="case_a"/></testsuite>',
        '<testsuite><testcase name="case_a"/><testcase name="case_a"/></testsuite>',
        '<testsuite><testcase name="case_a"/><testcase name="case_b"><failure/></testcase></testsuite>',
        '<testsuite><testcase name="case_a"/><testcase name="case_b"><skipped/></testcase></testsuite>',
    ],
)
def test_validate_rejects_incomplete_or_unsuccessful_cases(tmp_path, body: str) -> None:
    with pytest.raises(ValueError, match="evidence is incomplete"):
        validate(_report(tmp_path, body), {"case_a", "case_b"}, "fixture")


def test_validate_reports_missing_xml(tmp_path) -> None:
    with pytest.raises(ValueError, match="report is missing"):
        validate(tmp_path / "missing.xml", {"case_a"}, "fixture")


def test_validate_reports_malformed_xml(tmp_path) -> None:
    with pytest.raises(ET.ParseError):
        validate(_report(tmp_path, "<testsuite>"), {"case_a"}, "fixture")
