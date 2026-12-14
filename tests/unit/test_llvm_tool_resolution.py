"""LLVM linker discovery for distro packages with versioned executable names."""

from __future__ import annotations

from tests.utils.assertions import expect
from tests.utils.llvm import find_llvm_tool


def test_find_llvm_tool_prefers_unversioned_executable(monkeypatch) -> None:
    monkeypatch.setattr("tests.utils.llvm.shutil.which", lambda name: "/usr/bin/ld.lld" if name == "ld.lld" else None)

    expect(find_llvm_tool("ld.lld") == "/usr/bin/ld.lld")


def test_find_llvm_tool_resolves_versioned_executable(monkeypatch) -> None:
    monkeypatch.setattr(
        "tests.utils.llvm.shutil.which",
        lambda name: f"/usr/bin/{name}" if name in {"ld.lld-18", "ld.lld-17"} else None,
    )

    expect(find_llvm_tool("ld.lld") == "/usr/bin/ld.lld-18")
