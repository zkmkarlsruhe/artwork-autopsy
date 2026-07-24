"""Standalone, reusable LLM-judgment primitive.

Give it a TASK + structured EVIDENCE; it asks the LLM for a grounded judgment and returns it. That's
the whole contract. It has NO domain coupling and NO knowledge of what it's judging — so any reader,
tool, or pipeline step that has extracted some evidence and needs an interpretation the deterministic
layer must NOT hardcode (network endpoints, art-vs-runtime, is-this-an-installer, what-does-this-
handler-do, …) can call it. New uses we discover over time just call ``judge`` with a new task/schema.

Design rules (mirror the rest of ``reason``):
  * grounded: the default system prompt forbids inventing anything not present in the evidence, and
    asks the model to say so when the evidence is insufficient — the caller can then trust or discard.
  * degrade, never crash: any failure (no gateway, library missing, transport error, unparseable
    output) returns ``None``. Callers keep their deterministic result.
  * alias-only model routing (charter): the tier comes from a ``Capability``; no model ids here.
  * uses the OpenAI-compatible gateway from ``Settings.llm`` directly (like ``graph_nav``) — a plain
    request/response, no framework, so it's cheap to call from anywhere.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any

from autopsy.config import Settings
from autopsy.reason.tiers import Capability, alias_for

_log = logging.getLogger(__name__)

_MAX_EVIDENCE_CHARS = 14000
_DEFAULT_MAX_TOKENS = 1200
_MAX_ATTEMPTS = 3  # retry a transient gateway hiccup before degrading (temperature 0 → safe)

_DEFAULT_SYSTEM = (
    "You are a forensic analyst for born-digital-art conservation. Answer ONLY from the supplied "
    "EVIDENCE. Never invent a version, endpoint, path, class, or fact that is not present in it. "
    "Distinguish what the artwork itself does from what its runtime/libraries/installer do. When the "
    "evidence is insufficient to decide, say so plainly rather than guessing."
)


def _evidence_text(evidence: Any) -> str:
    """Render evidence to a bounded string (JSON for structures, as-is for text)."""
    if isinstance(evidence, str):
        text = evidence
    else:
        try:
            text = json.dumps(evidence, default=str, ensure_ascii=False, indent=2)
        except (TypeError, ValueError):
            text = str(evidence)
    return text[:_MAX_EVIDENCE_CHARS]


def _extract_json(text: str) -> dict | None:
    """Pull the first JSON object out of a model reply (tolerant of prose/code-fence wrapping)."""
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        return None
    try:
        obj = json.loads(m.group())
    except json.JSONDecodeError:
        return None
    return obj if isinstance(obj, dict) else None


def judge(
    task: str,
    evidence: Any,
    settings: Settings,
    *,
    schema: dict | None = None,
    system: str | None = None,
    capability: Capability = Capability.CLASSIFY,
    model: str | None = None,
    max_tokens: int = _DEFAULT_MAX_TOKENS,
    client: Any = None,
) -> dict | str | None:
    """Ask the LLM to judge ``evidence`` for ``task``; return the judgment or ``None`` on any failure.

    ``schema`` — when given (a JSON-Schema-ish dict shown to the model), the reply is parsed and
    returned as a ``dict`` (``None`` if it won't parse); otherwise the raw text is returned.
    ``capability`` picks the tier (default CLASSIFY → fast). ``client`` lets a caller/test inject an
    OpenAI-compatible client; otherwise one is built from ``Settings.llm``. Never raises.
    """
    if not task:
        return None
    if client is None:
        try:
            from openai import OpenAI  # reason-layer framework import (lazy)
        except ImportError:
            return None
        try:
            client = OpenAI(base_url=settings.llm.base_url, api_key=settings.llm.api_key)
        except Exception as exc:  # pragma: no cover - construction is trivial
            _log.warning("llm_judge: client init failed (%s)", exc)
            return None
    mdl = model or alias_for(capability, settings.llm)
    prompt = f"TASK:\n{task}\n\nEVIDENCE:\n{_evidence_text(evidence)}"
    if schema is not None:
        prompt += (
            "\n\nRespond with ONE JSON object and nothing else, matching this shape:\n"
            + json.dumps(schema, ensure_ascii=False)
        )
    messages = [
        {"role": "system", "content": system or _DEFAULT_SYSTEM},
        {"role": "user", "content": prompt},
    ]
    # Retry a transient gateway/transport failure a couple of times — a single fast-tier hiccup
    # mid-pipeline must not silently drop the whole judgment (observed on a long run). Deterministic
    # (temperature 0), so a retry is safe; still degrades to None if all attempts fail.
    text = ""
    for attempt in range(_MAX_ATTEMPTS):
        try:
            resp = client.chat.completions.create(
                model=mdl, messages=messages, temperature=0, max_tokens=max_tokens
            )
            text = (resp.choices[0].message.content or "").strip()
            break
        except Exception as exc:  # gateway/transport/model failure → retry, then degrade
            _log.warning(
                "llm_judge: request failed (attempt %d/%d: %s)", attempt + 1, _MAX_ATTEMPTS, exc
            )
    if not text:
        return None
    return _extract_json(text) if schema is not None else text


async def ajudge(
    task: str,
    evidence: Any,
    settings: Settings,
    **kwargs: Any,
) -> dict | str | None:
    """Async wrapper — runs the blocking :func:`judge` in a worker thread (keeps the event loop free)."""
    return await asyncio.to_thread(lambda: judge(task, evidence, settings, **kwargs))


__all__ = ["ajudge", "judge"]
