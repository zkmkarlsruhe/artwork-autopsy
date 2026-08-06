"""Advisory URL-identity hints — a cheap CLASSIFY-tier PRIOR for the analyst, never a verdict.

The unit tests inject a fake OpenAI-compatible client so nothing touches the network; the phase test
uses a stub reasoner. The load-bearing assertion throughout: the hint is ADVISORY — it annotates
``NetworkEndpoint.hint`` and nothing else (origin untouched, scope-gate count unchanged, no subtraction).
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

from autopsy.ai import url_hints
from autopsy.config import Settings
from autopsy.domain import pipeline
from autopsy.domain.model import IntakeReport, NetworkEndpoint, SourceInfo


class _FakeClient:
    """OpenAI-compatible stand-in: echoes a canned hints reply for every chunk (or raises)."""

    def __init__(self, hints: list[dict] | None = None, *, raises: bool = False) -> None:
        self._reply = json.dumps({"hints": hints or []})
        self._raises = raises
        self.calls = 0
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **_kwargs):
        self.calls += 1
        if self._raises:
            raise RuntimeError("gateway down")
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=self._reply))]
        )


def _kb_with(urls: list[str]) -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.layers.network.endpoints = [NetworkEndpoint(url=u) for u in urls]
    return kb


# --- url_hints.classify_endpoint_urls -------------------------------------------------------------


def test_classify_maps_urls_to_category_and_note() -> None:
    client = _FakeClient(
        [
            {
                "url": "http://ns.adobe.com/xap/1.0/",
                "category": "namespace/spec",
                "note": "XMP namespace",
            },
            {
                "url": "http://sizzlejs.com/",
                "category": "cdn/library",
                "note": "jQuery Sizzle engine",
            },
        ]
    )
    out = url_hints.classify_endpoint_urls(
        ["http://ns.adobe.com/xap/1.0/", "http://sizzlejs.com/"], Settings(), client=client
    )
    assert out["http://ns.adobe.com/xap/1.0/"] == "namespace/spec — XMP namespace"
    assert out["http://sizzlejs.com/"] == "cdn/library — jQuery Sizzle engine"


def test_classify_coerces_unknown_category() -> None:
    client = _FakeClient([{"url": "http://x/", "category": "not-a-real-class", "note": "?"}])
    out = url_hints.classify_endpoint_urls(["http://x/"], Settings(), client=client)
    assert out["http://x/"].startswith("unknown — ")


def test_classify_degrades_on_gateway_failure() -> None:
    out = url_hints.classify_endpoint_urls(
        ["http://x/"], Settings(), client=_FakeClient(raises=True)
    )
    assert out == {}


def test_classify_empty_urls_makes_no_call() -> None:
    client = _FakeClient([])
    assert url_hints.classify_endpoint_urls([], Settings(), client=client) == {}
    assert client.calls == 0


def test_classify_dedupes_and_preserves_order() -> None:
    client = _FakeClient([{"url": "http://a/", "category": "unknown", "note": "n"}])
    out = url_hints.classify_endpoint_urls(
        ["http://a/", "http://a/", "http://a/"], Settings(), client=client
    )
    assert client.calls == 1  # one chunk, deduped
    assert set(out) == {"http://a/"}


def test_classify_chunks_large_lists() -> None:
    urls = [f"http://h{i}/" for i in range(url_hints._CHUNK + 5)]
    rows = [{"url": u, "category": "unknown", "note": "n"} for u in urls]
    client = _FakeClient(rows)
    url_hints.classify_endpoint_urls(urls, Settings(), client=client)
    assert client.calls == 2  # (_CHUNK + 5) URLs → two batched calls


# --- pipeline._url_hint_phase (advisory stamping) -------------------------------------------------


class _StubReasoner:
    """A reasoner that only implements the hint seam — returns a canned map for the given URLs."""

    def __init__(self, mapping: dict[str, str]) -> None:
        self._mapping = mapping
        self.seen: list[str] | None = None

    async def hint_endpoints(self, urls: list[str]) -> dict[str, str]:
        self.seen = urls
        return {u: self._mapping[u] for u in urls if u in self._mapping}


class _HintlessReasoner:
    """An older reasoner without the seam — the phase must degrade, not crash."""


def test_phase_stamps_hint_without_touching_origin() -> None:
    kb = _kb_with(["http://ns.adobe.com/xap/1.0/", "http://backend.example/api"])
    kb.layers.network.endpoints[1].origin = "artwork"  # a pre-existing verdict must be preserved
    reasoner = _StubReasoner(
        {
            "http://ns.adobe.com/xap/1.0/": "namespace/spec — XMP namespace, not a live call",
            "http://backend.example/api": "artwork-backend — likely the work's own API",
        }
    )
    stamped = asyncio.run(pipeline._url_hint_phase(kb, reasoner=reasoner))
    assert stamped == 2
    eps = {e.url: e for e in kb.layers.network.endpoints}
    assert eps["http://ns.adobe.com/xap/1.0/"].hint.startswith("namespace/spec")
    # ADVISORY: origin is untouched by the hint pass.
    assert eps["http://backend.example/api"].origin == "artwork"


def test_phase_does_not_change_endpoint_count() -> None:
    kb = _kb_with(["http://a/", "http://b/", "http://c/"])
    before = len(kb.layers.network.endpoints)
    asyncio.run(pipeline._url_hint_phase(kb, reasoner=_StubReasoner({"http://a/": "unknown — n"})))
    # No subtraction: the hint never removes an endpoint, hinted or not.
    assert len(kb.layers.network.endpoints) == before


def test_phase_degrades_on_reasoner_without_seam() -> None:
    kb = _kb_with(["http://a/"])
    stamped = asyncio.run(pipeline._url_hint_phase(kb, reasoner=_HintlessReasoner()))
    assert stamped == 0
    assert kb.layers.network.endpoints[0].hint == ""


def test_phase_noop_on_no_endpoints() -> None:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    assert asyncio.run(pipeline._url_hint_phase(kb, reasoner=_StubReasoner({}))) == 0


def test_scope_summary_shows_hint() -> None:
    kb = _kb_with(["http://ns.adobe.com/xap/1.0/"])
    kb.layers.network.endpoints[0].hint = "namespace/spec — XMP namespace"
    summary = pipeline._network_scope_summary(kb.layers.network.endpoints)
    assert "[namespace/spec — XMP namespace]" in summary["text"]
