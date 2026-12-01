"""Helpers for verifying immutable source references in published evidence."""

from __future__ import annotations

import hashlib
from pathlib import Path

from git import Repo

_READ_CHUNK_BYTES = 64 * 1024


def source_script_sha256_at_commit(repository_root: Path, commit: str, source_path: str) -> str:
    """Hash a source file from the Git revision that produced its evidence."""
    repository = Repo(repository_root)
    _blob_sha, _object_type, size, stream = repository.git.stream_object_data(f"{commit}:{source_path}")
    digest = hashlib.sha256()
    bytes_left = size
    while bytes_left:
        chunk = stream.read(min(_READ_CHUNK_BYTES, bytes_left))
        if not chunk:
            raise OSError(f"Git returned a truncated blob for {commit}:{source_path}")
        digest.update(chunk)
        bytes_left -= len(chunk)
    return digest.hexdigest()
