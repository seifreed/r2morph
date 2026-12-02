import os
from pathlib import Path

import pytest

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
