import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.adapters import r2pipe_adapter
from r2morph.adapters.r2pipe_adapter import R2PipeAdapter, _AvailablePipeOutput
from r2morph.protocols import DisassemblerInterface
from tests.utils.assertions import expect


def test_available_pipe_output_returns_short_reads_without_filling_buffer() -> None:
    read_fd, write_fd = os.pipe()
    os.write(write_fd, b"ij\x00")
    stream = os.fdopen(read_fd, "rb", buffering=0)
    available = iter((0, 2, 1))
    output = _AvailablePipeOutput(stream, lambda: next(available, 0))
    try:
        expect(output.read(4096) == b"ij")
        expect(output.read(4096) == b"\x00")
    finally:
        output.close()
        os.close(write_fd)


def test_open_r2pipe_uses_child_only_noninteractive_terminal_on_windows(monkeypatch) -> None:
    environment = {"TERM": "xterm-256color"}
    calls = []

    class OpenPipe:
        pass

    def fake_popen(*args, **kwargs):
        calls.append(kwargs)

    def fake_open(path, flags):
        expect(path == "sample.exe" and flags == ["-2"])
        r2pipe_adapter.r2pipe_sync.Popen(["radare2"], shell=False)
        return OpenPipe()

    monkeypatch.setattr(r2pipe_adapter, "os", SimpleNamespace(name="nt", environ=environment))
    monkeypatch.setattr(r2pipe_adapter.r2pipe_sync, "Popen", fake_popen)
    monkeypatch.setattr(r2pipe_adapter.r2pipe, "open", fake_open)

    opened = r2pipe_adapter.open_r2pipe("sample.exe", flags=["-2"])

    expect(isinstance(opened, OpenPipe))
    expect(calls[0]["env"]["TERM"] == "dumb" and environment["TERM"] == "xterm-256color")
    expect(r2pipe_adapter.r2pipe_sync.Popen is fake_popen)


def test_r2pipe_adapter_open_and_commands():
    adapter = R2PipeAdapter()
    binary_path = Path("fixtures/dataset/elf_x86_64")

    adapter.open(binary_path, flags=["-2"])
    expect(not (adapter.is_open() is not True))

    info = adapter.cmdj("ij")
    expect(isinstance(info, dict))
    expect(not ("bin" not in info))

    funcs = adapter.cmdj("aflj")
    expect(isinstance(funcs, list))

    adapter.close()
    expect(not (adapter.is_open() is not False))


def test_r2pipe_adapter_errors_and_protocol():
    adapter = R2PipeAdapter()
    expect(isinstance(adapter, DisassemblerInterface))

    with pytest.raises(RuntimeError):
        adapter.cmd("ij")

    with pytest.raises(RuntimeError):
        adapter.cmdj("ij")

    with pytest.raises(FileNotFoundError):
        adapter.open(Path("does_not_exist.bin"))
