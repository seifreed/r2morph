"""Tests for release artifact identity and checksum verification."""

from __future__ import annotations

import tarfile
import zipfile
from pathlib import Path

import pytest

from scripts.release_manifest import create_release_manifest, verify_release_manifest
from tests.utils.assertions import expect

_VERSION = "0.4.0"
_SOURCE_SHA = "a" * 40


def _build_dist(tmp_path: Path) -> tuple[Path, Path]:
    dist = tmp_path / "dist"
    dist.mkdir()
    project = tmp_path / "pyproject.toml"
    project.write_text(f'[project]\nname = "r2morph"\nversion = "{_VERSION}"\n', encoding="utf-8")
    wheel = dist / f"r2morph-{_VERSION}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(
            f"r2morph-{_VERSION}.dist-info/METADATA",
            f"Name: r2morph\nVersion: {_VERSION}\n\n",
        )
    source = dist / f"r2morph-{_VERSION}.tar.gz"
    metadata = tmp_path / f"r2morph-{_VERSION}" / "PKG-INFO"
    metadata.parent.mkdir()
    metadata.write_text(f"Name: r2morph\nVersion: {_VERSION}\n\n", encoding="utf-8")
    egg_metadata = metadata.parent / "r2morph.egg-info" / "PKG-INFO"
    egg_metadata.parent.mkdir()
    egg_metadata.write_text(f"Name: r2morph\nVersion: {_VERSION}\n\n", encoding="utf-8")
    with tarfile.open(source, "w:gz") as archive:
        archive.add(metadata, arcname=f"r2morph-{_VERSION}/PKG-INFO")
        archive.add(egg_metadata, arcname=f"r2morph-{_VERSION}/r2morph.egg-info/PKG-INFO")
    (dist / "sbom.cdx.json").write_text("{}\n", encoding="utf-8")
    return dist, project


def test_release_manifest_binds_candidate_and_package_hashes(tmp_path: Path) -> None:
    dist, project = _build_dist(tmp_path)

    manifest = create_release_manifest(dist, project, _VERSION, _SOURCE_SHA)
    verify_release_manifest(dist, project, _VERSION, _SOURCE_SHA)

    expect(manifest["version"] == _VERSION and manifest["source_sha"] == _SOURCE_SHA)
    expect(
        set(manifest["artifacts"])
        == {f"r2morph-{_VERSION}-py3-none-any.whl", f"r2morph-{_VERSION}.tar.gz", "sbom.cdx.json"}
    )


def test_release_manifest_rejects_artifact_tampering(tmp_path: Path) -> None:
    dist, project = _build_dist(tmp_path)
    create_release_manifest(dist, project, _VERSION, _SOURCE_SHA)
    (dist / "sbom.cdx.json").write_text("tampered\n", encoding="utf-8")

    with pytest.raises(ValueError, match="artifact hashes"):
        verify_release_manifest(dist, project, _VERSION, _SOURCE_SHA)


def test_release_manifest_rejects_different_source_commit(tmp_path: Path) -> None:
    dist, project = _build_dist(tmp_path)
    create_release_manifest(dist, project, _VERSION, _SOURCE_SHA)

    with pytest.raises(ValueError, match="artifact hashes"):
        verify_release_manifest(dist, project, _VERSION, "b" * 40)


def test_release_manifest_rejects_package_version_mismatch(tmp_path: Path) -> None:
    dist, project = _build_dist(tmp_path)

    with pytest.raises(ValueError, match=r"pyproject\.toml"):
        create_release_manifest(dist, project, "0.4.1", _SOURCE_SHA)
