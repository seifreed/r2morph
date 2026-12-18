#!/usr/bin/env python3
"""Build the pinned upstream programs used by the Linux scale campaign."""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

if __package__:
    from scripts.scale_benchmark import (
        SIZE_THRESHOLD_BYTES,
        _elf_has_static_symbols,
        load_manifest,
        sha256,
    )
else:
    from scale_benchmark import (
        SIZE_THRESHOLD_BYTES,
        _elf_has_static_symbols,
        load_manifest,
        sha256,
    )

_EXPECTED_PROFILE_COUNT = 16

_SOURCES = (
    {
        "project": "SQLite",
        "language": "C",
        "revision": "8ed5e7365e6f12f427910188bbf6b254daad2ef6",
        "source_url": "https://github.com/sqlite/sqlite",
        "license": "blessing",
        "size": "small",
        "runtime_args": ["--version"],
    },
    {
        "project": "FFmpeg",
        "language": "C",
        "revision": "db69d06eeeab4f46da15030a80d539efb4503ca8",
        "source_url": "https://github.com/FFmpeg/FFmpeg",
        "license": "GPL-2.0-or-later",
        "size": "large",
        "runtime_args": ["-version"],
    },
    {
        "project": "7-Zip",
        "language": "C++",
        "revision": "d3296e39e1f1f92c7b41c0c3848e65640428d42d",
        "source_url": "https://github.com/ip7z/7zip",
        "license": "LGPL-2.1-or-later-with-unRAR-restriction",
        "size": "small",
        "runtime_args": ["i"],
    },
    {
        "project": "Godot",
        "language": "C++",
        "revision": "f62fdbde15035c5576dad93e586201f4d41ef0cb",
        "source_url": "https://github.com/godotengine/godot",
        "license": "MIT",
        "size": "large",
        "runtime_args": ["--version"],
    },
    {
        "project": "ripgrep",
        "language": "Rust",
        "revision": "669cb4c755db20b26c3af3d923c042ae224c7496",
        "source_url": "https://github.com/BurntSushi/ripgrep",
        "license": "MIT-or-Unlicense",
        "size": "small",
        "runtime_args": ["--version"],
    },
    {
        "project": "Deno",
        "language": "Rust",
        "revision": "1ba09320aa4ef7362ec33ec332e6e6d38c75d2b5",
        "source_url": "https://github.com/denoland/deno",
        "license": "MIT",
        "size": "large",
        "runtime_args": ["--version"],
    },
    {
        "project": "gofumpt",
        "language": "Go",
        "revision": "718975501de6321ddf0a5fd17b4f959d33fa203e",
        "source_url": "https://github.com/mvdan/gofumpt",
        "license": "BSD-3-Clause",
        "size": "small",
        "runtime_args": ["-h"],
    },
    {
        "project": "Prometheus",
        "language": "Go",
        "revision": "ed753444ffec98097399d0cfa9073c70a840b812",
        "source_url": "https://github.com/prometheus/prometheus",
        "license": "Apache-2.0",
        "size": "large",
        "runtime_args": ["--version"],
    },
)


def _run(*command: str, cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    subprocess.run(command, cwd=cwd, env=env, check=True)  # noqa: S603 - fixed, pinned build commands.


def _tool_version(*command: str) -> str:
    result = subprocess.run(command, capture_output=True, check=True, text=True)  # noqa: S603 - fixed tool query.
    return " | ".join(line.strip() for line in (result.stdout + result.stderr).splitlines() if line.strip())


def _static_x265_pkgconfig_env(pkgconfig_dir: Path) -> dict[str, str]:
    result = subprocess.run(
        ("pkg-config", "--variable=pcfiledir", "x265"),
        capture_output=True,
        check=True,
        text=True,
    )
    source = Path(result.stdout.strip()) / "x265.pc"
    metadata = source.read_text(encoding="utf-8")
    if "-lgcc_s" not in metadata:
        raise ValueError(f"unexpected x265 pkg-config metadata: {source}")
    pkgconfig_dir.mkdir(parents=True, exist_ok=True)
    (pkgconfig_dir / "x265.pc").write_text(metadata.replace("-lgcc_s", ""), encoding="utf-8")
    env = os.environ.copy()
    env["PKG_CONFIG_PATH"] = os.pathsep.join(
        value for value in (str(pkgconfig_dir), env.get("PKG_CONFIG_PATH", "")) if value
    )
    return env


def _checkout(source: dict[str, Any], work_dir: Path) -> Path:
    checkout = work_dir / source["project"].lower().replace("-", "_")
    checkout.mkdir(parents=True)
    _run("git", "init", str(checkout))
    _run("git", "-C", str(checkout), "remote", "add", "origin", source["source_url"] + ".git")
    _run("git", "-C", str(checkout), "fetch", "--depth", "1", "origin", source["revision"])
    _run("git", "-C", str(checkout), "checkout", "--detach", "FETCH_HEAD")
    return checkout


def _build(source: dict[str, Any], checkout: Path, binary_dir: Path) -> Path:
    project = source["project"]
    if project == "SQLite":
        _run("./configure", "CFLAGS=-O2 -g", cwd=checkout)
        _run("make", "-j2", "sqlite3", cwd=checkout)
        built = checkout / "sqlite3"
    elif project == "FFmpeg":
        env = _static_x265_pkgconfig_env(checkout.parent / "pkgconfig")
        _run(
            "./configure",
            "--disable-doc",
            "--disable-ffplay",
            "--disable-ffprobe",
            "--enable-gpl",
            "--enable-libx264",
            "--enable-libx265",
            "--enable-libvpx",
            "--enable-libaom",
            "--enable-libopenjpeg",
            "--enable-libwebp",
            "--enable-static",
            "--disable-shared",
            "--pkg-config-flags=--static",
            "--extra-cflags=-g -O1",
            "--extra-ldflags=-static",
            cwd=checkout,
            env=env,
        )
        _run("make", "-j2", "ffmpeg", cwd=checkout)
        built = checkout / "ffmpeg_g"
    elif project == "7-Zip":
        bundled = checkout / "CPP" / "7zip" / "Bundles" / "Alone2"
        _run("make", "-j2", "-f", "makefile.gcc", "LFLAGS_STRIP=", cwd=bundled)
        built = bundled / "_o" / "7zz"
    elif project == "Godot":
        _run(
            "scons",
            "-j2",
            "platform=linuxbsd",
            "target=editor",
            "dev_build=no",
            "debug_symbols=yes",
            cwd=checkout,
        )
        built = checkout / "bin" / "godot.linuxbsd.editor.x86_64"
    elif project == "ripgrep":
        _run("cargo", "build", "--release", "--locked", "--jobs", "2", cwd=checkout)
        built = checkout / "target" / "release" / "rg"
    elif project == "Deno":
        _run("cargo", "build", "--release", "--locked", "--jobs", "2", cwd=checkout)
        built = checkout / "target" / "release" / "deno"
    elif project == "gofumpt":
        built = binary_dir / "gofumpt-build"
        _run("go", "build", "-trimpath", "-o", str(built), ".", cwd=checkout)
    elif project == "Prometheus":
        built = binary_dir / "prometheus-build"
        _run("go", "build", "-trimpath", "-o", str(built), "./cmd/prometheus", cwd=checkout)
    else:  # pragma: no cover - source inventory is deliberately closed.
        raise ValueError(f"unknown scale corpus project: {project}")
    if not built.is_file():
        raise FileNotFoundError(f"{project} build did not produce expected binary: {built}")
    return built


def _build_symbol_variants(built: Path, symbol_path: Path, stripped_path: Path) -> None:
    shutil.copy2(built, symbol_path)
    shutil.copy2(built, stripped_path)
    _run("strip", "--strip-debug", str(symbol_path))
    _run("strip", "--strip-all", str(stripped_path))


def build_corpus(output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    work_dir = output_dir / "build"
    binary_dir = output_dir / "binaries"
    work_dir.mkdir()
    binary_dir.mkdir()
    entries: list[dict[str, Any]] = []

    for source in _SOURCES:
        checkout = _checkout(source, work_dir)
        built = _build(source, checkout, binary_dir)
        symbol_path = binary_dir / f"{source['project'].lower().replace('-', '_')}-{source['size']}-symbols"
        stripped_path = binary_dir / f"{source['project'].lower().replace('-', '_')}-{source['size']}-stripped"
        _build_symbol_variants(built, symbol_path, stripped_path)
        if not _elf_has_static_symbols(symbol_path) or _elf_has_static_symbols(stripped_path):
            raise ValueError(f"{source['project']} symbol variants do not match their declared form")

        for path, has_symbols in ((symbol_path, True), (stripped_path, False)):
            state = "symbols" if has_symbols else "stripped"
            identifier = f"{source['project'].lower().replace('-', '_')}-{source['size']}-{state}"
            entries.append(
                {
                    "id": identifier,
                    "project": source["project"],
                    "revision": source["revision"],
                    "source_url": source["source_url"],
                    "license": source["license"],
                    "language": source["language"],
                    "symbols": has_symbols,
                    "target": "linux-elf-x86_64",
                    "path": f"binaries/{path.name}",
                    "sha256": sha256(path),
                    "runtime_args": source["runtime_args"],
                }
            )

    manifest_path = output_dir / "manifest.json"
    build_environment = {
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "cc": _tool_version("cc", "--version"),
        "cxx": _tool_version("c++", "--version"),
        "go": _tool_version("go", "version"),
        "rustc": _tool_version("rustc", "--version"),
        "cargo": _tool_version("cargo", "--version"),
        "scons": _tool_version("scons", "--version"),
        "strip": _tool_version("strip", "--version"),
    }
    manifest_path.write_text(
        json.dumps({"schema_version": 1, "build_environment": build_environment, "binaries": entries}, indent=2) + "\n"
    )
    loaded_entries = load_manifest(manifest_path)
    expected_profiles = {
        (language, symbols, size_class)
        for language in ("C", "C++", "Rust", "Go")
        for symbols in (True, False)
        for size_class in ("below-50-MiB", "at-or-above-50-MiB")
    }
    actual_profiles = {(entry["language"], entry["symbols"], entry["size_class"]) for entry in loaded_entries}
    if actual_profiles != expected_profiles or len(loaded_entries) != _EXPECTED_PROFILE_COUNT:
        observed = sorted((entry["id"], entry["size_bytes"], entry["size_class"]) for entry in loaded_entries)
        raise ValueError(f"built sources do not cover the required 16 profiles: {observed}")
    if any(
        entry["size_bytes"] < SIZE_THRESHOLD_BYTES for entry in loaded_entries if entry["size_class"] != "below-50-MiB"
    ):
        raise ValueError("a large corpus binary is below the 50 MiB threshold")
    return manifest_path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path)
    args = parser.parse_args()
    manifest = build_corpus(args.output_dir.resolve())
    print(manifest)


if __name__ == "__main__":
    main()
