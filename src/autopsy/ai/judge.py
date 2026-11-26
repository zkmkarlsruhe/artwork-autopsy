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
import threading
from typing import Any

from autopsy.ai.throttle import (
    LEDGER,
    SYNC_LIMITER,
    EmptyModelOutput,
    close,
    is_permanent_client_error,
    is_transient_provider_error,
    live_chain,
    trip,
)
from autopsy.ai.tiers import Capability, alias_for, fallbacks_for
from autopsy.config import Settings
from autopsy.domain.model import blank_text
from autopsy.textutil import mask_personal_contacts

_log = logging.getLogger(__name__)

_SHARED_CLIENTS: dict[tuple[str, str], Any] = {}
_SHARED_CLIENTS_LOCK = threading.Lock()


def shared_sync_client(settings: Settings) -> Any | None:
    """The ONE pooled sync OpenAI client for the non-framework LLM paths (judge, graph_nav).

    Judge is the highest-volume LLM path in the tree (~30 caller modules) and used to build a
    FRESH client per call outside the brake — exactly the uncounted traffic behind the 429
    storms. One memoized client PER (base_url, key) — memoizing on first-Settings-wins would
    silently ignore a caller with a different gateway (tests, multi-config). Lock: judge runs
    from many worker threads (ajudge via to_thread); check-then-set without it builds duplicate
    pooled clients. Its httpx response hook feeds the gateway's live ``x-ratelimit-*`` counters
    into :data:`SYNC_LIMITER`. ``None`` when the openai package is absent (callers degrade)."""
    key = (settings.llm.base_url, settings.llm.api_key)
    with _SHARED_CLIENTS_LOCK:
        client = _SHARED_CLIENTS.get(key)
        if client is not None:
            return client
        try:
            import httpx2  # the openai SDK's own transport fork — not the banned seam lib
            from openai import OpenAI  # reason-layer framework import (lazy)
        except ImportError:
            return None
        try:
            client = OpenAI(
                base_url=settings.llm.base_url,
                api_key=settings.llm.api_key,
                http_client=httpx2.Client(
                    event_hooks={"response": [lambda r: SYNC_LIMITER.note_headers(r.headers)]}
                ),
            )
        except Exception as exc:  # pragma: no cover - construction is trivial
            _log.warning("llm_judge: client init failed (%s)", exc)
            return None
        _SHARED_CLIENTS[key] = client
        return client


_MAX_EVIDENCE_CHARS = 14000
_DEFAULT_MAX_TOKENS = 1200
_MAX_ATTEMPTS = 3  # retry a transient gateway hiccup before degrading (temperature 0 → safe)
#: ``max_tokens`` is meant as the ANSWER budget, but a thinking model spends it on
#: ``reasoning_content`` first. Measured on the gateway (qwen3.5-397b behind the finalize alias, a
#: 3.4k-token grading prompt): at 3000 it stops with ``finish_reason=length`` and empty content;
#: uncapped it finishes by itself at ~4.5-8k tokens (~100 s). So a blank reply cut off by the cap is
#: re-asked with this budget, and the alias remembered as thinking so later calls start with it
#: instead of paying the truncated call first. The thinking stays ON: with ``reasoning_effort="none"``
#: the same model answered in seconds but graded 21 of 22 sound contracts of one net-art work "wrong"
#: (thinking: 9, and 2 once the grade prompt was fixed; no-think with that fix: 10); "low" spent as
#: many tokens as the default.
_THINKING_MAX_TOKENS = 16000
_THINKING_ALIASES: set[str] = set()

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
    # judged evidence is work content (a bundled source): personal contact data goes in masked
    return mask_personal_contacts(text[:_MAX_EVIDENCE_CHARS])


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
        client = shared_sync_client(settings)
        if client is None:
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
    #
    # But only the TRANSIENT case. This request is byte-identical on every attempt, so a gateway
    # that has already rejected it as malformed (400) or refused the key/alias (401/403/404) will
    # reject it again — three times over, each costing a round-trip and a slot on a key other work
    # is queueing for. Those stop after the first answer; the caller degrades to the same None
    # either way, just sooner and with the status named in the log instead of three identical lines.
    #
    # When the alias keeps failing TRANSIENTLY, the tier's configured fallback aliases get the same
    # request (an explicit ``model`` is the caller's choice and gets none); never after a permanent
    # rejection. Every fallback and the answering alias land in the ledger.
    full, chain = live_chain(mdl, () if model else fallbacks_for(capability, settings.llm))
    text = ""
    for i, alias in enumerate(chain):
        last: Exception | None = None
        budget = _THINKING_MAX_TOKENS if alias in _THINKING_ALIASES else max_tokens
        for attempt in range(_MAX_ATTEMPTS):
            try:
                with SYNC_LIMITER.slot():
                    resp = client.chat.completions.create(
                        model=alias,
                        messages=messages,
                        temperature=0,
                        max_tokens=budget,
                    )
                choice = resp.choices[0]
                content = choice.message.content
                # null content (a thinking model's answer left in reasoning_content, which is
                # NOT promoted), "" or a spelled-out "None": a failed call, not an answer
                if blank_text(content):
                    if getattr(choice, "finish_reason", None) == "length" and budget < (
                        _THINKING_MAX_TOKENS
                    ):
                        # the cap ran out before the answer began: same request, room to think
                        _log.warning(
                            "llm_judge: %s spent max_tokens=%d before answering — re-asking "
                            "with max_tokens=%d",
                            alias,
                            budget,
                            _THINKING_MAX_TOKENS,
                        )
                        budget = _THINKING_MAX_TOKENS
                        _THINKING_ALIASES.add(alias)
                        # if this was the last attempt, the empty reply is what fails over —
                        # not an earlier transport error left in ``last``
                        last = EmptyModelOutput(alias)
                        continue
                    raise EmptyModelOutput(alias)
                text = str(content).strip()
                close(alias)
                LEDGER.served(alias, getattr(resp, "model", None))
                last = None
                break
            except Exception as exc:  # gateway/transport/model failure → retry, then degrade
                SYNC_LIMITER.note(exc)
                last = exc
                if is_permanent_client_error(exc):
                    _log.warning("llm_judge: request rejected, not retrying (%s)", exc)
                    break
                _log.warning(
                    "llm_judge: request failed (attempt %d/%d: %s)", attempt + 1, _MAX_ATTEMPTS, exc
                )
        if last is None or not is_transient_provider_error(last):
            break
        if i + 1 < len(chain):
            LEDGER.event(f"llm: {alias} unavailable — falling back to {chain[i + 1]} (judge)")
        if len(full) > 1:
            trip(alias)  # shared breaker: later calls skip it too, not only this one
        if i + 1 == len(chain):
            break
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
