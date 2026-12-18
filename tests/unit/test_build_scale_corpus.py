from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import build_scale_corpus
from tests.utils.assertions import expect

_EXPECTED_SOURCE_COUNT = 8


def test_scale_corpus_sources_cover_each_language_and_size_with_pinned_provenance() -> None:
    sources = build_scale_corpus._SOURCES
    expect(len(sources) == _EXPECTED_SOURCE_COUNT)
    expect(
        {(source["language"], source["size"]) for source in sources}
        == {(language, size) for language in ("C", "C++", "Rust", "Go") for size in ("small", "large")}
    )
    expect(len({source["project"] for source in sources}) == len(sources))
    expect(all(re.fullmatch(r"[0-9a-f]{40}", source["revision"]) for source in sources))
    expect(all(source["source_url"].startswith("https://github.com/") for source in sources))
    expect(all(source["license"].strip() and source["runtime_args"] for source in sources))


def test_ffmpeg_scale_build_uses_the_unstripped_linker_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    checkout = tmp_path / "ffmpeg"
    checkout.mkdir()
    binary_dir = tmp_path / "binaries"
    binary_dir.mkdir()
    debug_binary = checkout / "ffmpeg_g"
    debug_binary.write_bytes(b"not parsed by this build-command contract test")
    source = next(source for source in build_scale_corpus._SOURCES if source["project"] == "FFmpeg")
    commands = []
    pkgconfig_source = tmp_path / "system-pkgconfig"
    pkgconfig_source.mkdir()
    (pkgconfig_source / "x265.pc").write_text("Libs.private: -lgcc_s -lgcc -lnuma\n", encoding="utf-8")

    def record_command(*args, **kwargs):
        commands.append((args, kwargs))

    monkeypatch.setattr(
        build_scale_corpus.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(stdout=str(pkgconfig_source)),
    )
    monkeypatch.setenv("PKG_CONFIG_PATH", "existing-pkgconfig")

    monkeypatch.setattr(build_scale_corpus, "_run", record_command)

    built = build_scale_corpus._build(source, checkout, binary_dir)

    expect(built == debug_binary)
    configure, options = commands[0]
    expect(
        "--enable-gpl" in configure
        and {
            "--enable-libx264",
            "--enable-libx265",
            "--enable-libvpx",
            "--enable-libaom",
            "--enable-libopenjpeg",
            "--enable-libwebp",
        }.issubset(configure)
        and "--enable-libdav1d" not in configure
    )
    expect("--extra-cflags=-g -O1" in configure)
    expect("--disable-debug" not in configure)
    overlay = checkout.parent / "pkgconfig" / "x265.pc"
    expect("-lgcc_s" not in overlay.read_text(encoding="utf-8"))
    expect(str(overlay.parent) in options["env"]["PKG_CONFIG_PATH"])
    expect("existing-pkgconfig" in options["env"]["PKG_CONFIG_PATH"])


def test_7zip_scale_build_overrides_upstream_stripping(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    checkout = tmp_path / "7zip"
    bundled = checkout / "CPP" / "7zip" / "Bundles" / "Alone2"
    bundled.mkdir(parents=True)
    binary_dir = tmp_path / "binaries"
    binary_dir.mkdir()
    built = bundled / "_o" / "7zz"
    built.parent.mkdir(parents=True)
    built.write_bytes(b"not parsed by this build-command contract test")
    source = next(source for source in build_scale_corpus._SOURCES if source["project"] == "7-Zip")
    commands = []

    def record_command(*args, **kwargs):
        commands.append(args)

    monkeypatch.setattr(build_scale_corpus, "_run", record_command)

    result = build_scale_corpus._build(source, checkout, binary_dir)

    expect(result == built and "LFLAGS_STRIP=" in commands[0])


def test_godot_scale_build_keeps_symbols_without_dev_build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    checkout = tmp_path / "godot"
    binary_dir = tmp_path / "binaries"
    built = checkout / "bin" / "godot.linuxbsd.editor.x86_64"
    built.parent.mkdir(parents=True)
    binary_dir.mkdir()
    built.write_bytes(b"not parsed by this build-command contract test")
    source = next(source for source in build_scale_corpus._SOURCES if source["project"] == "Godot")
    commands = []

    def record_command(*args, **kwargs):
        commands.append(args)

    monkeypatch.setattr(build_scale_corpus, "_run", record_command)

    result = build_scale_corpus._build(source, checkout, binary_dir)

    expect(result == built)
    expect("dev_build=no" in commands[0] and "debug_symbols=yes" in commands[0])


@pytest.mark.parametrize(
    ("project", "binary_name"),
    (("ripgrep", "rg"), ("Deno", "deno")),
)
def test_rust_scale_build_caps_cargo_jobs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    project: str,
    binary_name: str,
) -> None:
    checkout = tmp_path / project.lower()
    built = checkout / "target" / "release" / binary_name
    built.parent.mkdir(parents=True)
    built.write_bytes(b"not parsed by this build-command contract test")
    binary_dir = tmp_path / "binaries"
    binary_dir.mkdir()
    source = next(source for source in build_scale_corpus._SOURCES if source["project"] == project)
    commands = []

    monkeypatch.setattr(build_scale_corpus, "_run", lambda *args, **_kwargs: commands.append(args))

    result = build_scale_corpus._build(source, checkout, binary_dir)

    expect(result == built)
    expect(commands == [("cargo", "build", "--release", "--locked", "--jobs", "2")])


def test_symbol_variants_keep_static_symbols_without_dwarf(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    built = tmp_path / "built"
    symbols = tmp_path / "symbols"
    stripped = tmp_path / "stripped"
    built.write_bytes(b"ELF fixture")
    commands = []

    def record_command(*args, **kwargs):
        commands.append(args)

    monkeypatch.setattr(build_scale_corpus, "_run", record_command)

    build_scale_corpus._build_symbol_variants(built, symbols, stripped)

    expect(symbols.read_bytes() == built.read_bytes())
    expect(stripped.read_bytes() == built.read_bytes())
    expect(commands == [("strip", "--strip-debug", str(symbols)), ("strip", "--strip-all", str(stripped))])
