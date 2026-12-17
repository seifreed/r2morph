"""Regression checks for the validation contract of seifreed/r2morph.

Run in a Linux checkout with project dependencies installed, from the directory
containing this file, with python -m unittest -v test_r2morph_runtime_contract.
The tests create only small Python programs in temporary directories. The two
engine tests use in-memory doubles. They never transform an executable.

Reference revision: ee60384dc9a3a717c1953a803e898927f77a2a85.
Assertions express desired behavior. Six tests should fail on that revision.
"""

from __future__ import annotations

import os
import shlex
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from r2morph.core.engine_run import EngineRunOptions, run
from r2morph.pipeline.pipeline import Pipeline
from r2morph.validation.validator import BinaryValidator, RuntimeComparisonConfig
from r2morph.validation.validator_runtime import ValidationResult

FILE = "result.dat"
WRITE_A = 'from pathlib import Path\nPath("result.dat").write_bytes(b"A")'
WRITE_B = 'from pathlib import Path\nPath("result.dat").write_bytes(b"B")'
WRITE_EMPTY = 'from pathlib import Path\nPath("result.dat").touch()'


@unittest.skipUnless(os.name == "posix", "The fixtures use POSIX shebangs and permissions")
class ObservableTests(unittest.TestCase):
    def setUp(self) -> None:
        work = tempfile.TemporaryDirectory(prefix="r2morph-compare-")
        self.addCleanup(work.cleanup)
        self.base = Path(work.name).resolve()
        self.original = self.base / "original.py"
        self.candidate = self.base / "candidate.py"

    def compare(
        self,
        original: str,
        candidate: str,
        *,
        per_case: bool = False,
        global_files: bool = False,
        explicit_dir: bool = False,
    ) -> ValidationResult:
        for path, body in [(self.original, original), (self.candidate, candidate)]:
            path.write_text(f"#!{shlex.quote(sys.executable)} -I\n{body}\n", encoding="utf-8")
            path.chmod(0o600)
        config = RuntimeComparisonConfig(
            compare_files=per_case or global_files,
            monitored_files=[FILE] if global_files else [],
        )
        validator = BinaryValidator(timeout=10, comparison=config)
        working_dir = self.base / "work"
        working_dir.mkdir()
        validator.load_test_cases(
            [
                {
                    "description": self._testMethodName,
                    "monitored_files": [FILE] if per_case else [],
                    "working_dir": str(working_dir) if explicit_dir else None,
                }
            ]
        )
        result = validator.validate(self.original, self.candidate)
        # A failed launch must never masquerade as detection of a difference.
        self.assertEqual((result.original_exitcode, result.mutated_exitcode), (0, 0), result.errors)
        return result

    def test_control_same_stdout(self) -> None:
        self.assertTrue(self.compare("print(1)", "print(1)").passed)

    def test_control_distinct_stdout(self) -> None:
        self.assertFalse(self.compare("print(1)", "print(2)").passed)

    def test_control_distinct_files_per_case(self) -> None:
        self.assertFalse(self.compare(WRITE_A, WRITE_B, per_case=True).passed)

    def test_control_new_file_in_default_directory(self) -> None:
        self.assertFalse(self.compare(WRITE_A, "pass", per_case=True).passed)

    def test_global_monitored_files_are_collected(self) -> None:
        self.assertFalse(self.compare(WRITE_A, WRITE_B, global_files=True).passed)

    def test_empty_file_differs_from_absence(self) -> None:
        self.assertFalse(self.compare(WRITE_EMPTY, "pass", per_case=True).passed)

    def test_explicit_working_directory_starts_in_same_state(self) -> None:
        self.assertFalse(self.compare(WRITE_A, "pass", per_case=True, explicit_dir=True).passed)

    def test_distinct_non_utf8_stdout_bytes(self) -> None:
        first = "import sys\nsys.stdout.buffer.write(bytes([255]))"
        second = "import sys\nsys.stdout.buffer.write(bytes([254]))"
        self.assertFalse(self.compare(first, second).passed)

    def test_source_permissions_are_preserved(self) -> None:
        self.assertTrue(self.compare("pass", "pass").passed)
        modes = tuple(stat.S_IMODE(path.stat().st_mode) for path in (self.original, self.candidate))
        self.assertEqual(modes, (0o600, 0o600))

    def test_explicit_working_directory_is_not_modified(self) -> None:
        working_dir = self.base / "work"
        working_dir.mkdir()
        initial_file = working_dir / "initial.dat"
        initial_file.write_bytes(b"baseline")
        script = 'from pathlib import Path\nPath("generated.dat").write_bytes(b"result")'
        for path in (self.original, self.candidate):
            path.write_text(f"#!{shlex.quote(sys.executable)} -I\n{script}\n", encoding="utf-8")
            path.chmod(0o600)

        validator = BinaryValidator(
            timeout=10,
            comparison=RuntimeComparisonConfig(compare_files=True, monitored_files=["generated.dat"]),
        )
        validator.load_test_cases([{"working_dir": str(working_dir)}])
        result = validator.validate(self.original, self.candidate)

        self.assertTrue(result.passed, result.errors)
        self.assertEqual(initial_file.read_bytes(), b"baseline")
        self.assertFalse((working_dir / "generated.dat").exists())


class RuntimePolicyTests(unittest.TestCase):
    """Run the real pipeline and engine helpers with a simulated pass and binary."""

    def setUp(self) -> None:
        self.step = Mock()
        self.step.name = "test-observation"
        self.step.get_support.return_value.to_dict.return_value = {}
        self.step.run.return_value = {
            "mutations_applied": 1,
            "mutations": [{"start_address": 0, "end_address": 1, "byte_diff_count": 1}],
        }
        session = Mock()
        session.mutations_count = 0
        session.list_checkpoints.return_value = [
            SimpleNamespace(name="pass_1_test-observation", binary_path=Path("before"))
        ]
        self.engine = SimpleNamespace(
            binary=SimpleNamespace(path=Path("after"), is_analyzed=lambda: True),
            config={},
            pipeline=Pipeline().add_pass(self.step),
            _session=session,
            _original_path=Path("before"),
            _stats={},
        )

    def test_control_supplied_validator_runs(self) -> None:
        validator = Mock()
        validator.validate.return_value.passed = True
        validator.validate.return_value.to_dict.return_value = {"passed": True}
        result = run(self.engine, EngineRunOptions(validation_mode="runtime", runtime_validator=validator))
        self.assertGreaterEqual(validator.validate.call_count, 1)
        self.assertTrue(result["validation"]["runtime"]["passed"])
        self.assertTrue(result["validation"]["all_passed"])

    def test_runtime_cannot_pass_without_a_check(self) -> None:
        try:
            result = run(self.engine, EngineRunOptions(validation_mode="runtime"))
        except ValueError as exc:
            self.assertRegex(str(exc).lower(), "runtime|validat")
            self.step.run.assert_not_called()
            return
        validation = result["validation"]
        checks = validation.get("runtime_passes", [])
        self.assertFalse(
            validation.get("all_passed") and not checks and not validation.get("runtime"),
            "Runtime validation reported success with no recorded runtime checks",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
