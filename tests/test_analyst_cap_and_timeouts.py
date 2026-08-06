"""Regression coverage for the 2026-07-25 debug-pass fixes in the analyst/MCP paths.

Two bugs are pinned here:

1. The analyst session's ``_merge_findings`` folded unpack/deep_read output into the KB with NO
   cap — only the pipeline's ``_add_findings`` enforced the 8000 backstop, so a vendored-decompile
   tree (the real 21,674-finding case) could bloat the KB through the agent tools. Both fold paths
   now share ``finding_key`` + ``DEFAULT_MAX_FINDINGS`` from ``domain.model``.

2. ``autopsy.mcp.call_tool`` had no timeout and swallowed every failure to ``None`` silently, so a
   wedged side-car (a hung wayback CDX host) hung the analyst loop with zero signal. It now wraps
   the whole round-trip in ``asyncio.wait_for`` and logs the degraded call.
"""

from __future__ import annotations

import sys
import types

import pytest

from autopsy.ai.investigate import _merge_findings
from autopsy.domain import pipeline
from autopsy.domain.model import (
    DEFAULT_MAX_FINDINGS,
    Finding,
    IntakeReport,
    Layer,
    SourceInfo,
    finding_key,
)


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _f(summary: str, target: str = "x.exe") -> Finding:
    return Finding(
        kind="k",
        layer=Layer.GUEST,
        summary=summary,
        evidence="e",
        source_tool="t",
        target_path=target,
    )


# --- 1. shared key + cap on the analyst fold path ---------------------------------------------


def test_pipeline_and_analyst_share_one_dedup_key() -> None:
    # If these drift, one fold path can accrete a "duplicate" the other would drop — the exact
    # silent-dedup bug the shared key prevents.
    assert pipeline._finding_key is finding_key
    assert pipeline._DEFAULT_MAX_FINDINGS == DEFAULT_MAX_FINDINGS == 8000


def test_merge_findings_dedups_like_the_pipeline() -> None:
    kb = _kb()
    assert _merge_findings(kb, [_f("a"), _f("b")]) == 2
    assert _merge_findings(kb, [_f("a"), _f("b")]) == 0  # re-emitted facts must not re-accrete
    assert len(kb.findings) == 2


def test_merge_findings_enforces_the_backstop_and_flags_it() -> None:
    kb = _kb()
    # fill to two below the cap, then try to overflow through the analyst path
    _merge_findings(kb, [_f(f"s{i}") for i in range(DEFAULT_MAX_FINDINGS - 2)])
    added = _merge_findings(kb, [_f(f"o{i}") for i in range(10)])
    assert len(kb.findings) == DEFAULT_MAX_FINDINGS  # cap held — NOT the 21,674-case blowup
    assert added == 2  # only the two slots below the cap were taken
    # no silent truncation — the shed count is flagged once (coverage doctrine)
    assert any(t.startswith("findings: capped at") for t in kb.phase_trace)


# --- 2. call_tool bounds a wedged side-car and logs instead of swallowing ----------------------


class _HangingSession:
    """A ClientSession stand-in whose call_tool never returns — the wedged-sidecar case."""

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def initialize(self):
        return None

    async def call_tool(self, *_a, **_k):
        import asyncio

        await asyncio.Event().wait()  # hang forever


def _fake_mcp_modules(monkeypatch):
    """Inject fake ``mcp`` / ``mcp.client.streamable_http`` so call_tool's lazy imports resolve to a
    transport whose session hangs — no real side-car needed."""

    class _FakeCtx:
        async def __aenter__(self):
            return (None, None, None)

        async def __aexit__(self, *a):
            return False

    mcp_mod = types.ModuleType("mcp")
    mcp_mod.ClientSession = lambda *_a, **_k: _HangingSession()
    client_mod = types.ModuleType("mcp.client")
    sh_mod = types.ModuleType("mcp.client.streamable_http")
    sh_mod.streamablehttp_client = lambda *_a, **_k: _FakeCtx()
    monkeypatch.setitem(sys.modules, "mcp", mcp_mod)
    monkeypatch.setitem(sys.modules, "mcp.client", client_mod)
    monkeypatch.setitem(sys.modules, "mcp.client.streamable_http", sh_mod)


@pytest.mark.asyncio
async def test_call_tool_times_out_instead_of_hanging(monkeypatch, caplog) -> None:
    import autopsy.mcp as mcp

    _fake_mcp_modules(monkeypatch)
    monkeypatch.setattr(mcp, "_CALL_TIMEOUT_S", 0.2)  # keep the test fast

    import time

    t0 = time.monotonic()
    with caplog.at_level("WARNING", logger="autopsy.mcp"):
        result = await mcp.call_tool("http://sidecar.local", "wayback_prognosis", {"urls": []})
    elapsed = time.monotonic() - t0

    assert result is None  # degrades, does not hang
    assert elapsed < 3.0  # bounded by the (patched) timeout, not the forever-hang
    assert any("call_tool" in r.message for r in caplog.records)  # logged, not swallowed silently
