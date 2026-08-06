"""codesem — the code-semantics probe (tree-sitter, one engine; no regex fallback).

Public surface:
  * :func:`analyze_source` (façade) turns one ORIGINAL source member's bytes into autopsy ``Finding``
    objects — the per-language BEHAVIOUR analyzers (dispatcher / sinks / RFI / deadness / behaviour).
    The ``SourceCodeDeepReader`` (``autopsy.readers.source_code``) wires it into the deep-read router.
  * :func:`analyze_text` is the IN-MEMORY, explicit-language BEHAVIOUR entry (source is a string, the
    language cannot come from the path).
  * :func:`causal_source` is the UNIFIED post-decompile pass the pipeline's ``_causal_phase`` runs
    centrally over original + decompiled trees: the generic causal ENDPOINT pass (+ the per-language
    BEHAVIOURS for a decompiled tree), stamped with provenance and re-anchored to the owning artifact.
"""

from __future__ import annotations

from autopsy.readers.codesem.facade import analyze_source, analyze_text, causal_source

__all__ = ["analyze_source", "analyze_text", "causal_source"]
