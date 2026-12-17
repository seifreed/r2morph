"""Create and verify hashes for the artifacts built from one release commit."""

from __future__ import annotations

import argparse
import email
import hashlib
import json
import re
import tarfile
import tomllib
import zipfile
from pathlib import Path
from typing import Any

from packaging.version import Version

_PACKAGE_NAME = "r2morph"
_MANIFEST_NAME = "release-manifest.json"
_CHECKSUMS_NAME = "SHA256SUMS"
_SBOM_NAME = "sbom.cdx.json"
_SDIST_ROOT_METADATA_DEPTH = 2


def create_release_manifest(dist: Path, project_file: Path, version: str, source_sha: str) -> dict[str, Any]:
    artifacts = _artifact_hashes(dist, project_file, version, source_sha)
    manifest = {
        "schema_version": 1,
        "package": _PACKAGE_NAME,
        "version": version,
        "source_sha": source_sha,
        "artifacts": artifacts,
    }
    (dist / _MANIFEST_NAME).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (dist / _CHECKSUMS_NAME).write_text(_checksums(artifacts), encoding="utf-8")
    return manifest


def verify_release_manifest(dist: Path, project_file: Path, version: str, source_sha: str) -> None:
    expected = {
        "schema_version": 1,
        "package": _PACKAGE_NAME,
        "version": version,
        "source_sha": source_sha,
        "artifacts": _artifact_hashes(dist, project_file, version, source_sha),
    }
    actual = json.loads((dist / _MANIFEST_NAME).read_text(encoding="utf-8"))
    if actual != expected:
        raise ValueError("release manifest does not match the candidate version, source commit, or artifact hashes")
    if (dist / _CHECKSUMS_NAME).read_text(encoding="utf-8") != _checksums(expected["artifacts"]):
        raise ValueError("release checksum file does not match the candidate artifacts")


def _artifact_hashes(dist: Path, project_file: Path, version: str, source_sha: str) -> dict[str, str]:
    if re.fullmatch(r"[0-9a-f]{40}", source_sha) is None:
        raise ValueError("release source SHA must be a full lowercase Git SHA")
    project = tomllib.loads(project_file.read_text(encoding="utf-8"))
    metadata = project.get("project", {})
    if metadata.get("name", "").lower() != _PACKAGE_NAME or Version(metadata.get("version", "")) != Version(version):
        raise ValueError("release package name or version does not match pyproject.toml")

    wheels = sorted(dist.glob(f"{_PACKAGE_NAME}-*.whl"))
    sdists = sorted(dist.glob(f"{_PACKAGE_NAME}-*.tar.gz"))
    sbom = dist / _SBOM_NAME
    if len(wheels) != 1 or len(sdists) != 1 or not sbom.is_file():
        raise ValueError("release dist must contain one wheel, one source archive, and one SBOM")
    for package in (*wheels, *sdists):
        package_metadata = _package_metadata(package)
        if package_metadata.get("Name", "").lower() != _PACKAGE_NAME or Version(
            package_metadata.get("Version", "")
        ) != Version(version):
            raise ValueError(f"release package metadata does not match candidate version: {package.name}")
    return {path.name: _sha256(path) for path in sorted((*wheels, *sdists, sbom))}


def _package_metadata(path: Path) -> email.message.Message:
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as archive:
            metadata_files = [name for name in archive.namelist() if name.endswith(".dist-info/METADATA")]
            if len(metadata_files) != 1:
                raise ValueError(f"wheel must contain one dist-info/METADATA: {path.name}")
            return email.message_from_bytes(archive.read(metadata_files[0]))
    with tarfile.open(path, "r:gz") as archive:
        metadata_files = [
            member
            for member in archive.getmembers()
            if (
                member.isfile()
                and len(member.name.rstrip("/").split("/")) == _SDIST_ROOT_METADATA_DEPTH
                and member.name.endswith("/PKG-INFO")
            )
        ]
        if len(metadata_files) != 1:
            raise ValueError(f"source archive must contain one PKG-INFO: {path.name}")
        stream = archive.extractfile(metadata_files[0])
        if stream is None:
            raise ValueError(f"source archive metadata is unreadable: {path.name}")
        return email.message_from_bytes(stream.read())


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _checksums(artifacts: dict[str, str]) -> str:
    return "".join(f"{digest}  {name}\n" for name, digest in sorted(artifacts.items()))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("create", "verify"))
    parser.add_argument("--dist", type=Path, default=Path("dist"))
    parser.add_argument("--project", type=Path, default=Path("pyproject.toml"))
    parser.add_argument("--version", required=True)
    parser.add_argument("--source-sha", required=True)
    args = parser.parse_args()
    try:
        if args.command == "create":
            create_release_manifest(args.dist, args.project, args.version, args.source_sha)
        else:
            verify_release_manifest(args.dist, args.project, args.version, args.source_sha)
    except (OSError, ValueError, json.JSONDecodeError, tarfile.TarError, zipfile.BadZipFile) as error:
        parser.error(str(error))
    result = "created" if args.command == "create" else "verified"
    print(f"release manifest {result}: {args.version} {args.source_sha}")


if __name__ == "__main__":
    main()
