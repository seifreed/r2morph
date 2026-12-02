"""Adapter wrapping r2pipe to implement DisassemblerInterface.

This module provides the concrete implementation of DisassemblerInterface
using r2pipe for actual radare2 interaction.
"""

import io
import logging
import os
from pathlib import Path
from typing import Any

import r2pipe

from r2morph.protocols import DisassemblerInterface

logger = logging.getLogger(__name__)


class _AvailablePipeOutput:
    """Keep Windows pipe reads from waiting to fill r2pipe's 4 KiB request."""

    def __init__(self, stream: Any) -> None:
        self._stream = io.BufferedReader(stream)

    def read(self, size: int = -1) -> bytes:
        return self._stream.read() if size < 0 else self._stream.read1(size)

    def close(self) -> None:
        self._stream.close()


def open_r2pipe(path: str | Path, flags: list[str] | None = None) -> r2pipe.open:
    """Open r2pipe and make its Windows subprocess output return available bytes."""
    r2 = r2pipe.open(str(path), flags=flags or [])
    process = getattr(r2, "process", None)
    if os.name == "nt" and process is not None and process.stdout is not None:
        process.stdout = _AvailablePipeOutput(process.stdout)
    return r2


class R2PipeAdapter:
    """Adapter wrapping r2pipe to implement DisassemblerInterface.

    This adapter provides a clean interface to r2pipe while implementing
    the DisassemblerInterface protocol. It manages the lifecycle of the
    r2pipe connection and provides consistent error handling.

    Example usage:
        adapter = R2PipeAdapter()
        adapter.open(Path("/path/to/binary"))
        try:
            info = adapter.cmdj("ij")
            functions = adapter.cmdj("aflj")
        finally:
            adapter.close()

    Or using context manager pattern (when implemented):
        with R2PipeAdapter() as adapter:
            adapter.open(Path("/path/to/binary"))
            # ... do analysis
    """

    def __init__(self) -> None:
        """Initialize the adapter with no active connection."""
        self._r2: r2pipe.open | None = None

    def open(self, path: Path, flags: list[str] | None = None) -> None:
        """Open a binary for analysis.

        Args:
            path: Path to the binary file to analyze.
            flags: Optional list of flags to pass to r2pipe.
                   Common flags include ["-2"] for quiet mode.

        Raises:
            FileNotFoundError: If the binary file does not exist.
            RuntimeError: If r2pipe fails to open the file.
        """
        if not path.exists():
            raise FileNotFoundError(f"Binary not found: {path}")

        flags = flags or []
        try:
            self._r2 = open_r2pipe(path, flags=flags)
        except Exception as e:
            raise RuntimeError(f"Failed to open binary with r2pipe: {e}") from e

    def close(self) -> None:
        """Close the r2pipe connection.

        This releases the radare2 process and any associated resources.
        Safe to call multiple times.
        """
        if self._r2 is not None:
            try:
                self._r2.quit()
            except Exception as e:
                logger.debug(f"Error closing r2pipe connection: {e}")
            finally:
                self._r2 = None

    def __del__(self) -> None:
        """Finalizer safety net: never leak the radare2 subprocess.

        An adapter whose owner forgot to close() (no context manager, an
        error path, an abandoned reference) would otherwise leak the
        radare2 child process and its stdin/stdout pipe fds, reported as
        an unraisable "Exception ignored while finalizing file <fd>"
        under the mandated pytest -W error and attributed to a random
        later test. Mirrors Binary.__del__; __del__ must never raise.
        """
        r2 = getattr(self, "_r2", None)
        if r2 is None:
            return
        try:
            r2.quit()
        except Exception:
            # Best-effort cleanup of a possibly-dead subprocess at
            # finalization; nothing actionable remains.
            return
        finally:
            self._r2 = None

    def cmd(self, command: str) -> str:
        """Execute a command and return string result.

        Args:
            command: The radare2 command to execute.

        Returns:
            The string output from the command.

        Raises:
            RuntimeError: If the disassembler is not open.
        """
        if self._r2 is None:
            raise RuntimeError("Disassembler not open")
        return str(self._r2.cmd(command))

    def cmdj(self, command: str) -> Any:
        """Execute a command and return JSON result.

        Args:
            command: The radare2 command to execute (typically ending with 'j').

        Returns:
            The parsed JSON output from the command.

        Raises:
            RuntimeError: If the disassembler is not open.
        """
        if self._r2 is None:
            raise RuntimeError("Disassembler not open")
        return self._r2.cmdj(command)

    def is_open(self) -> bool:
        """Check if the r2pipe connection is active.

        Returns:
            True if connected to radare2, False otherwise.
        """
        return self._r2 is not None

    def __enter__(self) -> "R2PipeAdapter":
        """Support context manager protocol."""
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Ensure connection is closed when exiting context."""
        self.close()


# Type assertion to verify R2PipeAdapter implements DisassemblerInterface
def _verify_protocol() -> DisassemblerInterface:
    """Static verification that R2PipeAdapter implements DisassemblerInterface.

    Never called; mypy checks the return type to assert structural
    conformance of R2PipeAdapter to DisassemblerInterface.
    """
    return R2PipeAdapter()
