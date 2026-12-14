"""Helpers for locating LLVM tools across versioned package layouts."""

from __future__ import annotations

import shutil


def find_llvm_tool(name: str) -> str | None:
    """Find an LLVM executable whether its package exposes a generic name or a versioned one."""
    executable = shutil.which(name)
    if executable is not None:
        return executable
    return next(
        (versioned for major in range(50, 9, -1) if (versioned := shutil.which(f"{name}-{major}")) is not None),
        None,
    )
