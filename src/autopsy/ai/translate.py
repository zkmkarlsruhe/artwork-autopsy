"""LLM translation of the artist's-hand notes into plain English (a hinted, ADDITIVE pass).

A work's authored layer is often in the artist's own language — a Japanese-Director piece documents
its behaviours in Japanese (``getBehaviorDescription`` return strings), a French net.art carries
French comments. The verbatim original is the archival record and is NEVER replaced; this pass ADDS a
plain-English translation to each non-English ``artist-note`` so an English-reading conservator can
read it, clearly HINTED as a machine translation (``translation_via = "llm"``) so no one mistakes it
for the artist's literal words.

Reason-layer (uses the LLM gateway via ``llm_judge``); never touches ``domain/``. Never raises —
degrades to a no-op when the LLM is off/unreachable, leaving the notes in their original language.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from autopsy.config import Settings
    from autopsy.domain.model import IntakeReport

_log = logging.getLogger(__name__)

_TASK = (
    "Translate the text below into plain, natural English. It is a comment, description or member "
    "name the ARTIST wrote inside their artwork's source code. Preserve the meaning; do not explain "
    "or add anything. Output ONLY the English translation — no preamble, no quotes, no notes."
)
#: Bound the pass — a work with hundreds of notes must not fan out into hundreds of LLM calls.
_CAP = 60
_MAX_TOKENS = 400


def translate_artist_notes(kb: IntakeReport, settings: Settings) -> int:
    """Add a plain-English `translation` (+ `translation_via="llm"`) to every non-English
    `artist-note`. Verbatim `text` is untouched. Returns how many were translated. Never raises."""
    try:
        from autopsy.ai.judge import judge
        from autopsy.ai.tiers import Capability
    except Exception:  # reason-framework import guard
        return 0
    done = 0
    for f in kb.findings:
        if done >= _CAP:
            break
        if f.kind != "artist-note" or f.detail.get("translation"):
            continue
        text = str(f.detail.get("text", "")).strip()
        # ASCII text is already English (an email, an English comment) — nothing to translate.
        if not text or text.isascii():
            continue
        try:
            en = judge(
                _TASK, text, settings, capability=Capability.CLASSIFY, max_tokens=_MAX_TOKENS
            )
        except Exception as exc:  # judge is never-raise, but belt-and-braces
            _log.debug("translate: judge failed on a note: %s", exc)
            en = None
        if isinstance(en, str) and en.strip():
            f.detail["translation"] = en.strip()
            f.detail["translation_via"] = "llm"
            done += 1
    return done


__all__ = ["translate_artist_notes"]
