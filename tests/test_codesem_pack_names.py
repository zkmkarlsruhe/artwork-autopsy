"""The grammar pack is asked for its own download name: ``c_sharp`` fails on a cold grammar cache
(the pack only resolves it as an alias of an already-downloaded ``csharp``)."""

from __future__ import annotations

import sys
import types

import pytest

from autopsy.readers.codesem import parse as P


def test_c_sharp_loads_under_the_pack_download_name(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []

    def get_language(name: str) -> object:
        asked.append(name)
        if name != "csharp":
            raise RuntimeError(f"Language {name!r} not available for download")
        return object()

    monkeypatch.setitem(
        sys.modules, "tree_sitter_language_pack", types.SimpleNamespace(get_language=get_language)
    )
    P._load_language.cache_clear()
    try:
        assert P.availability("c_sharp")[0] and asked == ["csharp"]
    finally:
        P._load_language.cache_clear()
