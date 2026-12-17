import os
import sys
from pathlib import Path

from r2morph.validation.validator_execution import run_binary
from r2morph.validation.validator_execution_text import hash_text, normalize_output
from r2morph.validation.validator_runtime import ValidationTestCase
from tests.utils.assertions import expect
from tests.utils.process import python_runtime_environment


def test_normalize_output_and_hash_text() -> None:
    expect(normalize_output("foo  \nbar\n", True) == "foo\nbar")
    expect(normalize_output("foo  \nbar\n", False) == "foo  \nbar\n")
    expect(hash_text("abc") == hash_text("abc"))


def test_run_binary_with_runtime_context_returns_observed_result(tmp_path) -> None:
    script = (
        "import os, pathlib, sys\n"
        "valid = sys.argv[1:] == ['--flag'] and sys.stdin.read() == 'input'\n"
        "valid = valid and os.environ.get('R2MORPH_TEST') == '1'\n"
        "pathlib.Path('artifact.txt').write_bytes(b'payload')\n"
        "print('ok' if valid else 'invalid')\n"
        "raise SystemExit(7 if valid else 9)\n"
    )
    run_dir = tmp_path / "run"

    case = ValidationTestCase(
        args=["-c", script, "--flag"],
        stdin="input",
        env={**python_runtime_environment(), "R2MORPH_TEST": "1"},
        expected_exitcode=0,
        description="sample",
        working_dir=str(run_dir),
        monitored_files=["artifact.txt"],
    )

    result = run_binary(Path(sys.executable), case, timeout=3)

    expect(
        result
        == {
            "stdout": f"ok{os.linesep}",
            "stderr": "",
            "stdout_bytes": f"ok{os.linesep}".encode(),
            "stderr_bytes": b"",
            "exitcode": 7,
            "files": {
                "artifact.txt": {
                    "exists": True,
                    "size": 7,
                    "sha256": "239f59ed55e737c77147cf55ad0c1b030b6d7ee748a7426952f9b852d5a935e5",
                }
            },
        }
    )
