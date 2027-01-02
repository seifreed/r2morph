"""Contract tests for engine run helpers."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.engine_run import EngineRunOptions, run
from r2morph.pipeline import Pipeline
from r2morph.protocols import PipelineRunOptions
from r2morph.utils.logging import setup_logging, shutdown_logging
from tests.utils.assertions import expect, expect_all

_EXPECTED_FAKE_ENGINE_CONFIG_SEED_7 = 7
_EXPECTED_CORRELATION_ID_LENGTH_32 = 32


class _FakeBinary:
    def __init__(self, path: Path, analyzed: bool = False) -> None:
        self.path = path
        self._analyzed = analyzed
        self.reloaded = False

    def is_analyzed(self) -> bool:
        return self._analyzed

    def reload(self) -> None:
        self.reloaded = True


class _FakeRuntimeResult:
    def __init__(self, passed: bool) -> None:
        self.passed = passed

    def to_dict(self) -> dict[str, object]:
        return {"passed": self.passed}


class _FakeRuntimeValidator:
    def __init__(self, passed: bool = True) -> None:
        self.passed = passed
        self.calls: list[tuple[Path, Path]] = []

    def validate(self, original_path: Path, working_path: Path) -> _FakeRuntimeResult:
        self.calls.append((original_path, working_path))
        return _FakeRuntimeResult(self.passed)


class _FakePipeline:
    def __init__(self) -> None:
        self.passes = [SimpleNamespace(config={}), SimpleNamespace(config={})]
        self.calls: list[dict[str, object]] = []

    def run(self, binary: _FakeBinary, options: PipelineRunOptions) -> dict[str, object]:
        self.calls.append(
            {
                "binary": binary,
                "runtime_validate_per_pass": options.runtime_validate_per_pass,
            }
        )
        return {
            "validation": {"all_passed": True},
            "pass_results": {"pass_a": {}},
        }


def test_engine_run_helper_applies_seed_validation_and_report(tmp_path: Path) -> None:
    binary_path = tmp_path / "sample.bin"
    binary_path.write_bytes(b"\x00" * 1024)

    pipeline = _FakePipeline()
    fake_engine = SimpleNamespace(
        binary=_FakeBinary(binary_path, analyzed=False),
        pipeline=pipeline,
        config={},
        _session=SimpleNamespace(),
        _original_path=binary_path,
        _stats={"functions": 2},
        _last_result=None,
        analyze_calls=0,
        saved_reports=[],
    )

    def analyze() -> None:
        fake_engine.analyze_calls += 1
        fake_engine.binary._analyzed = True

    def save_report(output_path: Path, result: dict[str, object]) -> Path:
        fake_engine.saved_reports.append((output_path, result))
        output_path.write_text("{}")
        return output_path

    fake_engine.analyze = analyze
    fake_engine.save_report = save_report

    runtime_validator = _FakeRuntimeValidator()
    report_path = tmp_path / "report.json"

    result = run(
        fake_engine,
        EngineRunOptions(
            validation_mode="structural",
            runtime_validator=runtime_validator,
            report_path=report_path,
            seed=7,
        ),
    )

    expect(fake_engine.analyze_calls == 1)
    expect(fake_engine.config["seed"] == _EXPECTED_FAKE_ENGINE_CONFIG_SEED_7)
    expect([mutation.config["_pass_seed"] for mutation in pipeline.passes] == [7, 8])
    expect([mutation.config["_use_derived_seed"] for mutation in pipeline.passes] == [True, True])
    expect(not (pipeline.calls[0]["runtime_validate_per_pass"] is not False))
    expect(runtime_validator.calls == [(binary_path, binary_path)])
    expect(result["requested_validation_mode"] == "structural")
    expect(result["validation_mode"] == "structural")
    expect(result["input_path"] == str(binary_path))
    expect(result["working_path"] == str(binary_path))
    expect(result["config"] == {"seed": 7})
    expect(fake_engine.saved_reports and fake_engine.saved_reports[0][0] == report_path)


def test_engine_run_emits_correlated_outcome_event(tmp_path: Path) -> None:
    binary_path = tmp_path / "sample.bin"
    binary_path.write_bytes(b"sample")
    stream = StringIO()
    setup_logging(stream=stream, environ={"R2MORPH_LOG_FORMAT": "json"})
    fake_engine = SimpleNamespace(
        binary=_FakeBinary(binary_path, analyzed=True),
        pipeline=_FakePipeline(),
        config={},
        _session=None,
        _original_path=binary_path,
        _stats={},
        _last_result=None,
    )

    try:
        result = run(fake_engine)
    finally:
        shutdown_logging()

    event = json.loads(stream.getvalue().splitlines()[0])
    expect_all(
        result["validation_mode"] == "structural",
        event["event_name"] == "engine.run.completed",
        event["operation"] == "engine.run",
        event["outcome"] == "success",
        event["duration_ms"] >= 0,
        len(event["correlation_id"]) == _EXPECTED_CORRELATION_ID_LENGTH_32,
    )


@pytest.mark.parametrize("passed", [True, False])
@pytest.mark.parametrize("with_session", [True, False])
def test_empty_pipeline_runtime_result_matches_saved_report(tmp_path: Path, passed: bool, with_session: bool) -> None:
    binary = _FakeBinary(tmp_path / "working", analyzed=True)
    original = tmp_path / "original"
    runtime_validator = _FakeRuntimeValidator(passed)
    rollbacks = []
    engine = SimpleNamespace(
        binary=binary,
        pipeline=Pipeline(),
        config={},
        _session=SimpleNamespace(rollback_to=rollbacks.append) if with_session else None,
        _original_path=original,
        _stats={},
        _last_result=None,
        save_report=lambda path, result: path.write_text(json.dumps(result)),
    )
    report_path = tmp_path / "report.json"

    result = run(
        engine,
        EngineRunOptions(validation_mode="runtime", runtime_validator=runtime_validator, report_path=report_path),
    )

    expect(runtime_validator.calls == [(original, binary.path)])
    expect(result["validation"]["runtime"]["passed"] == passed)
    expect(result["validation"]["all_passed"] == passed)
    expect(result["passes_run"] == result["total_mutations"] == result["discarded_mutations"] == 0)
    expect(not result["pass_results"] and not result["mutations"])
    expect(json.loads(report_path.read_text()) == result)
    expect(rollbacks == (["initial"] if with_session and not passed else []))
    expect(binary.reloaded == (with_session and not passed))


def test_empty_pipeline_runtime_fail_fast_raises_validation_error(tmp_path: Path) -> None:
    engine = SimpleNamespace(
        binary=_FakeBinary(tmp_path / "working", analyzed=True),
        pipeline=Pipeline(),
        config={},
        _session=SimpleNamespace(rollback_to=lambda _name: True),
        _original_path=tmp_path / "original",
        _stats={},
    )

    with pytest.raises(RuntimeError, match="Runtime validation failed"):
        run(
            engine,
            EngineRunOptions(
                validation_mode="runtime", runtime_validator=_FakeRuntimeValidator(False), rollback_policy="fail-fast"
            ),
        )
