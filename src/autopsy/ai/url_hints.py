"""Cheap per-URL identity HINTS — an advisory PRIOR for the analyst, never a verdict.

A very cheap CLASSIFY-tier model already knows most legacy / well-known URIs: XML+RDF namespace URIs
(``ns.adobe.com/xap``, ``w3.org/1999/02/22-rdf-syntax-ns``), library/CDN hosts (jQuery's Sizzle,
``ajax.googleapis.com``), auto-update / telemetry endpoints, and spec/doc references dropped in a
comment. Labelling each mined endpoint with a one-line "what is this" guess BEFORE the expensive
analyst judges it lets the big model spend its tool budget on the genuine backends instead of
re-deriving the obvious — a SIGNAL that gives the bigger model a hint (marc's framing).

Strictly advisory. The hint never sets ``NetworkEndpoint.origin``, never discounts an endpoint from
the network-scope gate, never subtracts anything from the work. Deterministic extraction found WHERE
the endpoints are; the analyst (and, past the gate, the human) still decide WHAT they mean. This only
annotates the likely identity so those decisions start from a warm prior instead of a cold URL list.

Mirrors the rest of ``reason``: grounded, alias-only tier routing (CLASSIFY → fast), and it DEGRADES
— any failure yields no hint and the pipeline keeps its deterministic endpoint list untouched.
"""

from __future__ import annotations

import logging
from typing import Any

from autopsy.ai.judge import judge
from autopsy.ai.tiers import Capability
from autopsy.config import Settings

_log = logging.getLogger(__name__)

#: The controlled vocabulary the hint model must pick from — a coarse identity class, not a verdict.
#: Kept small and generic (no artwork/vendor names): the model maps a URL to the closest class and
#: adds a short free-text note. The analyst reads both; it is free to disagree.
_CATEGORIES: tuple[str, ...] = (
    "namespace/spec",  # an XML/RDF namespace or spec URI — an identifier, not a live network call
    "doc/reference",  # a documentation / release-note page referenced in a comment
    "cdn/library",  # a third-party library or CDN host (jQuery/Sizzle, googleapis, unpkg …)
    "update/telemetry",  # an auto-update, ping, analytics, or crash-report endpoint
    "platform/service",  # a general third-party platform (dropbox, github, a social network, a map API)
    "artwork-backend",  # plausibly the work's OWN backend / content the piece depends on to run
    "host/institution",  # an exhibition host, institution, or the artist's own domain
    "unknown",  # cannot be placed from the URL alone
)

#: Bounds so the prior can never become a cost sink: hint at most this many URLs, this many per call.
_MAX_URLS = 120
_CHUNK = 30
_MAX_TOKENS = 2500

_SYSTEM = (
    "You identify what a URL most likely IS, for a born-digital-art conservator triaging which "
    "backends a dead artwork reaches. You know the legacy web: XML/RDF namespace URIs, library and "
    "CDN hosts, auto-update and telemetry endpoints, and documentation links. For each URL give the "
    "single closest category from the supplied list and a short (<=120 char) note on what it is and "
    "whether it is a real runtime network call or merely an identifier/reference. This is an ADVISORY "
    "hint, not a decision — if a URL is genuinely unfamiliar, say 'unknown' rather than guessing a "
    "specific product. Answer ONLY about the URLs given."
)

_HINT_SCHEMA: dict[str, Any] = {
    "hints": [
        {
            "url": "<the URL verbatim, exactly as given>",
            "category": "<one of: " + " | ".join(_CATEGORIES) + ">",
            "note": "<<=120 chars: what it likely is; whether it is a live call or an identifier>",
        }
    ]
}


def _format_hint(category: str, note: str) -> str:
    """The single advisory string stamped on the endpoint (what the analyst reads)."""
    category = (category or "unknown").strip()
    note = (note or "").strip()
    return f"{category} — {note}" if note else category


def _hints_from_reply(reply: Any) -> dict[str, str]:
    """Pull ``{url: 'category — note'}`` out of one judge() reply, tolerantly (degrade to {})."""
    out: dict[str, str] = {}
    if not isinstance(reply, dict):
        return out
    rows = reply.get("hints")
    if not isinstance(rows, list):
        return out
    for row in rows:
        if not isinstance(row, dict):
            continue
        url = row.get("url")
        if not isinstance(url, str) or not url:
            continue
        category = str(row.get("category") or "unknown")
        if category not in _CATEGORIES:
            category = "unknown"
        note = str(row.get("note") or "")[:120]
        out[url] = _format_hint(category, note)
    return out


def classify_endpoint_urls(
    urls: list[str],
    settings: Settings,
    *,
    client: Any = None,
    on_activity: Any = None,
) -> dict[str, str]:
    """Map each mined endpoint URL to a cheap one-line identity hint. Advisory; degrades to ``{}``.

    ONE CLASSIFY-tier (cheap/fast) batched call per ``_CHUNK`` URLs, bounded to ``_MAX_URLS`` total so
    the prior can never dominate cost. De-dupes and preserves order. Never raises: any chunk that fails
    or won't parse simply contributes no hints, and the caller keeps its plain endpoint list."""
    seen: list[str] = []
    seen_set: set[str] = set()
    for u in urls:
        if u and u not in seen_set:
            seen_set.add(u)
            seen.append(u)
    if not seen:
        return {}
    capped = seen[:_MAX_URLS]
    dropped = len(seen) - len(capped)
    if dropped and on_activity is not None:
        on_activity(
            f"url-hints: {dropped} endpoint(s) beyond the {_MAX_URLS} hint cap left unhinted"
        )

    hints: dict[str, str] = {}
    for start in range(0, len(capped), _CHUNK):
        batch = capped[start : start + _CHUNK]
        reply = judge(
            task=(
                "Classify each of these URLs a dead artwork reaches. For every URL return its closest "
                "category and a short note. Return one entry per URL, echoing the URL verbatim."
            ),
            evidence={"urls": batch},
            settings=settings,
            schema=_HINT_SCHEMA,
            system=_SYSTEM,
            capability=Capability.CLASSIFY,
            max_tokens=_MAX_TOKENS,
            client=client,
        )
        hints.update(_hints_from_reply(reply))
    _log.info("url-hints: %d/%d endpoint(s) annotated", len(hints), len(capped))
    return hints
