"""Probability selection semantics shared by mutation passes."""

from __future__ import annotations

import pytest

from r2morph.core import randomness
from tests.utils.assertions import expect


def test_chance_uses_half_open_probability_interval(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(randomness, "random", lambda: 0.0)
    expect(not randomness.chance(0.0), "zero probability must not select at a zero draw")
    expect(randomness.chance(0.1), "a zero draw must select any positive probability")

    monkeypatch.setattr(randomness, "random", lambda: 0.5)
    expect(not randomness.chance(0.5), "a draw equal to the threshold must not be selected")
    expect(randomness.chance(0.500001), "a draw below the threshold must be selected")

    monkeypatch.setattr(randomness, "random", lambda: 0.999999)
    expect(randomness.chance(1.0), "probability one must select every valid random draw")
