"""M10 — the ``SourceCodeDeepReader``: the deep-read port for imperative source members.

Runs the code-semantics façade (``codesem.analyze_source``) over a ``.php``/``.sh``/``.js``/``.py``
member and returns its Findings (dispatcher, exec sinks, RFI, fetch mechanism, runtime-version
ceiling, behaviours). It is the seam into the deep-read router: registered under the runtime id
``"server_script"`` and reached for source extensions the other decompilers do not own.

``available`` is always True (pure-Python orchestration; it degrades INTERNALLY from tree-sitter to
the regex tier). Lives in ``reason/``; imports no ``pydantic_ai``.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

from autopsy.domain.model import Finding, IntakeReport
from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.facade import analyze_source

_log = logging.getLogger(__name__)
_MAX_READ = 4 * 1024 * 1024


class SourceCodeDeepReader:
    """Deep-read an imperative-source member via the code-semantics AST pass."""

    @property
    def available(self) -> bool:
        return True  # pure-python; internal degrade to regex when a grammar wheel is absent

    @property
    def availability(self) -> tuple[bool, str]:
        ts_php, _ = P.availability("php")
        tier = "tree-sitter" if ts_php else "regex fallback"
        return True, f"code-semantics ({tier})"

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        name = Path(target).name
        truncated = False
        size: int | None = None
        try:
            size = os.path.getsize(target)
            with open(target, "rb") as fh:
                if size <= _MAX_READ:
                    data = fh.read(_MAX_READ)
                else:
                    # Over budget: read the HEAD and the TAIL rather than a bare prefix, so code pushed
                    # past the cap by prepended OR appended padding is still seen (a prefix-only read
                    # let a dispatcher/RFI/sink hide behind a big comment). Concatenate them so the
                    # file's language preamble (e.g. php's ``<?php``) still governs the tail — read as
                    # separate buffers, a tail with no opener parses as inert HTML and its code is
                    # missed. But ALIGN the splice to line boundaries: a mid-TOKEN cut (slicing a
                    # comment/string) forges a broken-token ERROR region that sends tree-sitter recovery
                    # + a query C-call SUPERLINEAR on a multi-MiB buffer (measured on a 5 MiB source:
                    # minutes, and uninterruptible — the C call holds the GIL). A clean line-boundary
                    # join keeps the buffer well-formed and the pass linear. Elided middle → coverage-gap.
                    half = _MAX_READ // 2
                    head_bytes = fh.read(half)
                    fh.seek(size - half)
                    tail_bytes = fh.read(half)
                    head_bytes = head_bytes[: head_bytes.rfind(b"\n") + 1] or head_bytes
                    nl = tail_bytes.find(b"\n")
                    tail_bytes = tail_bytes[nl + 1 :] if nl != -1 else tail_bytes
                    data = head_bytes + tail_bytes
                    truncated = True
        except OSError as exc:
            _log.debug("source-code deep-read could not read %s: %s", name, exc)
            return []
        try:
            findings = analyze_source(
                target, data, truncated=truncated, original_size=size if truncated else None
            )
        except Exception as exc:  # charter guard — never crash the deep-read phase
            _log.debug("source-code deep-read failed on %s: %s", name, exc)
            return []
        _log.info("source-code deep-read %s → %d code-semantics finding(s)", name, len(findings))
        return findings


def build_source_code_deep_reader() -> SourceCodeDeepReader:
    """Build the source-code deep reader (no configuration — always available)."""
    return SourceCodeDeepReader()


__all__ = ["SourceCodeDeepReader", "build_source_code_deep_reader"]
