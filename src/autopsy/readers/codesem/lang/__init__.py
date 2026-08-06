"""Per-language analyzer modules for codesem.

Each ``<lang>.py`` module exposes ``ANALYZERS: dict[str, list[Analyzer]]`` (language id → analyzer
functions) and is AUTO-DISCOVERED by ``codesem.analyzers._discover_lang_analyzers`` — dropping a
file here registers a language, no edit to the core registry. Analyzers LOCATE via tree-sitter
queries in ``codesem/queries/<lang>/*.scm`` (run through ``codesem.queryrun``); only dataflow /
resolution stays in Python.
"""
