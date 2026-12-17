from __future__ import annotations

import re

from scripts.build_scale_corpus import _SOURCES
from tests.utils.assertions import expect

_EXPECTED_SOURCE_COUNT = 8


def test_scale_corpus_sources_cover_each_language_and_size_with_pinned_provenance() -> None:
    expect(len(_SOURCES) == _EXPECTED_SOURCE_COUNT)
    expect(
        {(source["language"], source["size"]) for source in _SOURCES}
        == {(language, size) for language in ("C", "C++", "Rust", "Go") for size in ("small", "large")}
    )
    expect(len({source["project"] for source in _SOURCES}) == len(_SOURCES))
    expect(all(re.fullmatch(r"[0-9a-f]{40}", source["revision"]) for source in _SOURCES))
    expect(all(source["source_url"].startswith("https://github.com/") for source in _SOURCES))
    expect(all(source["license"].strip() and source["runtime_args"] for source in _SOURCES))
