"""Tests for reading exact source blobs from Git evidence."""

import hashlib
from pathlib import Path
from types import SimpleNamespace

from tests.utils import source_evidence
from tests.utils.assertions import expect


class _ShortReadStream:
    def __init__(self, value: bytes) -> None:
        self._value = value

    def read(self, size: int) -> bytes:
        chunk, self._value = self._value[: min(size, 3)], self._value[min(size, 3) :]
        return chunk


def test_source_blob_hash_handles_short_stream_reads(monkeypatch, tmp_path: Path) -> None:
    content = b"source blob split across short reads"
    stream = _ShortReadStream(content)
    repository = SimpleNamespace(
        git=SimpleNamespace(stream_object_data=lambda _spec: ("blob", "blob", len(content), stream))
    )
    monkeypatch.setattr(source_evidence, "Repo", lambda _root: repository)

    digest = source_evidence.source_script_sha256_at_commit(tmp_path, "commit", "source.py")

    expect(digest == hashlib.sha256(content).hexdigest())
