"""Contract tests for binary lifecycle helpers."""

from __future__ import annotations

import time
from pathlib import Path

from r2morph.core.binary import Binary
from tests.utils.assertions import expect

_EXPECTED_LEN_DISASSEMBLER_OPEN_CALLS_2 = 2
_MAX_REAL_R2_CLOSE_SECONDS = 10.0


class _FakeDisassembler:
    def __init__(self) -> None:
        self.open_calls: list[tuple[Path, list[str]]] = []
        self.cmd_calls: list[str] = []
        self.quit_calls = 0
        self.opened = False

    def open(self, path: Path, flags: list[str] | None = None) -> None:
        self.opened = True
        self.open_calls.append((path, list(flags or [])))

    def cmdj(self, command: str):
        if command == "ij":
            return {"core": {"format": "elf"}, "bin": {"arch": "x86_64", "bits": 64}}
        if command == "aflj":
            return [{"name": "main"}] if self.cmd_calls else []
        return []

    def cmd(self, command: str) -> None:
        self.cmd_calls.append(command)

    def quit(self) -> None:
        self.quit_calls += 1
        self.opened = False


def test_binary_lifecycle_open_and_close_with_injected_disassembler(tmp_path: Path) -> None:
    binary_path = tmp_path / "sample.bin"
    binary_path.write_bytes(b"\x00" * 64)
    disassembler = _FakeDisassembler()

    binary = Binary(binary_path, writable=True, disassembler=disassembler)
    binary.open()

    expect(not (binary.r2 is not disassembler))
    expect(disassembler.open_calls[0][0] == binary.path)
    expect(not ("-w" not in disassembler.open_calls[0][1]))

    binary.close()

    expect(disassembler.quit_calls == 1)
    expect(not (binary.r2 is not None))


def test_binary_lifecycle_reload_reopens_and_reanalyzes(tmp_path: Path) -> None:
    binary_path = tmp_path / "sample.bin"
    binary_path.write_bytes(b"\x00" * 64)
    disassembler = _FakeDisassembler()

    binary = Binary(binary_path, disassembler=disassembler)
    binary.open()
    binary.analyze("aaa")
    expect(not (binary.is_analyzed() is not True))

    binary.reload()

    expect(len(disassembler.open_calls) == _EXPECTED_LEN_DISASSEMBLER_OPEN_CALLS_2)
    expect(disassembler.cmd_calls == ["aaa", "aaa"])
    expect(not (binary.is_analyzed() is not True))
    expect(binary.get_functions() == [{"name": "main"}])
    binary.close()


def test_binary_lifecycle_reload_preserves_requested_analysis_level(tmp_path: Path) -> None:
    binary_path = tmp_path / "sample.bin"
    binary_path.write_bytes(b"\x00" * 64)
    disassembler = _FakeDisassembler()

    binary = Binary(binary_path, disassembler=disassembler)
    binary.open()
    binary.analyze("aa")

    binary.reload()

    expect(disassembler.cmd_calls == ["aa", "aa"])
    expect(binary._analysis_level == "aa")
    expect(binary.is_analyzed())
    binary.close()


def test_binary_lifecycle_real_r2_close_is_bounded() -> None:
    binary_path = Path(__file__).parents[2] / "fixtures" / "dataset" / "pe_x86_64.exe"
    binary = Binary(binary_path)
    started = time.monotonic()

    binary.open()
    binary.close()

    expect(time.monotonic() - started < _MAX_REAL_R2_CLOSE_SECONDS)
