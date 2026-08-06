"""Lingo grammar for tree-sitter — Adobe/Macromedia Director scripting language.

Exposes ``language()`` returning the tree-sitter ``TSLanguage`` pointer (as a PyCapsule), so
``tree_sitter.Language(tree_sitter_lingo.language())`` builds a usable Language. artwork-autopsy's
``reason/codesem/parse.py`` loads it exactly like the other per-language wheels (``_LEGACY_WHEEL``).
"""

from ._binding import language

__all__ = ["language"]
