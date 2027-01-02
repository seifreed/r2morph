"""Runtime execution helpers for binary validation."""

from __future__ import annotations

import logging
import os
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any

from r2morph.adapters.process import ProcessContext, ProcessTimeoutError, run_process
from r2morph.validation.validator_execution_files import collect_monitored_files
from r2morph.validation.validator_runtime import ValidationTestCase

logger = logging.getLogger(__name__)


def run_binary(
    binary_path: Path,
    test_case: ValidationTestCase,
    timeout: int,
    monitored_files: list[str] | None = None,
) -> dict[str, Any]:
    """
    Run a binary and capture output.

    Args:
        binary_path: Path to binary
        test_case: Test case configuration
        timeout: Maximum runtime in seconds

    Returns:
        Dict with stdout, stderr, exitcode
    """
    run_dir = None

    try:
        source_binary = binary_path.resolve()
        run_dir = Path(tempfile.mkdtemp(prefix="r2morph_runtime_"))
        if test_case.working_dir:
            initial_dir = Path(test_case.working_dir).resolve()
            if initial_dir.is_dir():
                shutil.copytree(initial_dir, run_dir, dirs_exist_ok=True, symlinks=True)
                if any(path.is_symlink() for path in run_dir.rglob("*")):
                    raise ValueError("Runtime working directory snapshots cannot contain symbolic links")

        local_binary = run_dir / binary_path.name
        shutil.copy2(source_binary, local_binary)
        local_binary.chmod((stat.S_IMODE(local_binary.stat().st_mode) & 0o777) | 0o111)
        cmd = [str(local_binary), *test_case.args]

        result = run_process(
            cmd,
            timeout=timeout,
            context=ProcessContext(
                input_bytes=test_case.stdin.encode() if test_case.stdin else None,
                env={**os.environ, **test_case.env},
                cwd=run_dir,
            ),
        )

        return {
            "stdout": result.stdout_text,
            "stderr": result.stderr_text,
            "stdout_bytes": result.stdout,
            "stderr_bytes": result.stderr,
            "exitcode": result.returncode,
            "files": collect_monitored_files(run_dir, monitored_files or test_case.monitored_files),
        }

    except ProcessTimeoutError:
        return {
            "stdout": "",
            "stderr": "Timeout",
            "stdout_bytes": b"",
            "stderr_bytes": b"Timeout",
            "exitcode": -1,
            "files": {},
        }
    except Exception as e:
        return {
            "stdout": "",
            "stderr": str(e),
            "stdout_bytes": b"",
            "stderr_bytes": str(e).encode(),
            "exitcode": -1,
            "files": {},
        }
    finally:
        if run_dir and run_dir.exists():
            try:
                shutil.rmtree(run_dir)
            except OSError as exc:
                logger.debug("Could not remove runtime directory: %s", exc)
