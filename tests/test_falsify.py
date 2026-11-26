"""Tier-B1 falsification against the archive oracle (reason.falsify): the analyst's claimed
serve-from-archive recovery, independently tested against a (faked) wayback prognosis backend."""

from __future__ import annotations

import pytest

from autopsy.ai.falsify import falsify_recorded_contracts
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo


def _kb(*findings: Finding) -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.dcr"))
    kb.findings = list(findings)
    return kb


def _contract(
    url: str, *, archived: bool, origin: str = "artwork", target_date: str = ""
) -> Finding:
    """An analyst-recorded revival contract (a dead-link from investigate carrying an archive claim)."""
    return Finding(
        kind="dead-link",
        layer=Layer.NETWORK,
        summary=f"{origin} endpoint: {url}",
        detail={
            "url": url,
            "origin": origin,
            "archived": archived,
            "target_date": target_date,
            "handling": "proxy/serve-from-archive",
        },
        evidence="agentic investigation",
        source_tool="investigate/scripted",
        confidence=Confidence.HIGH,
        target_path="movie.dcr",
    )


def _prognose(mapping: dict[str, str]):
    """A fake wayback prognosis backend: url -> likelihood string. Returns the {"results": [...]} shape."""

    async def prognose(urls: list[str], era: str = "") -> dict:
        return {
            "results": [
                {"url": u, "likelihood": mapping.get(u, ""), "best_timestamp": "20040101"}
                for u in urls
            ]
        }

    return prognose


@pytest.mark.asyncio
async def test_refuted_claimed_archive_that_does_not_exist() -> None:
    """The over-trust catch: analyst claims serve-from-archive, but the archive never captured it."""
    kb = _kb(_contract("http://art.example/api", archived=True))
    out = await falsify_recorded_contracts(
        kb, prognose=_prognose({"http://art.example/api": "none"})
    )
    assert len(out) == 1
    f = out[0]
    assert f.kind == "falsification"
    assert f.detail["verdict"] == "refuted"
    assert f.detail["escalate"] == "needs-runtime-capture"
    assert f.confidence is Confidence.HIGH


@pytest.mark.asyncio
async def test_confirmed_claimed_archive_that_exists() -> None:
    kb = _kb(_contract("http://art.example/api", archived=True))
    out = await falsify_recorded_contracts(
        kb, prognose=_prognose({"http://art.example/api": "high"})
    )
    assert out[0].detail["verdict"] == "confirmed"
    assert out[0].detail["escalate"] == "none"


@pytest.mark.asyncio
async def test_revised_capture_the_analyst_dismissed() -> None:
    """Analyst said not-archived, but a capture DOES exist → recovery is actually possible."""
    kb = _kb(_contract("http://art.example/api", archived=False))
    out = await falsify_recorded_contracts(
        kb, prognose=_prognose({"http://art.example/api": "medium"})
    )
    assert out[0].detail["verdict"] == "revised"
    assert out[0].detail["escalate"] == "use-archive"


@pytest.mark.asyncio
async def test_confirmed_needs_runtime_when_both_agree_no_archive() -> None:
    kb = _kb(_contract("http://art.example/api", archived=False))
    out = await falsify_recorded_contracts(
        kb, prognose=_prognose({"http://art.example/api": "none"})
    )
    assert out[0].detail["verdict"] == "confirmed-needs-runtime"
    assert out[0].detail["escalate"] == "needs-runtime"


@pytest.mark.asyncio
async def test_uncertain_on_weak_likelihood() -> None:
    kb = _kb(_contract("http://art.example/api", archived=True))
    out = await falsify_recorded_contracts(
        kb, prognose=_prognose({"http://art.example/api": "low"})
    )
    assert out[0].detail["verdict"] == "uncertain"
    assert out[0].confidence is Confidence.LOW


@pytest.mark.asyncio
async def test_no_backend_returns_nothing() -> None:
    """No archive oracle → the claim stays needs-runtime (honest), no finding fabricated."""
    kb = _kb(_contract("http://art.example/api", archived=True))
    assert await falsify_recorded_contracts(kb, prognose=None) == []


@pytest.mark.asyncio
async def test_runtime_origin_and_missing_record_are_skipped() -> None:
    """Runtime-provisioning endpoints are not actionable art; a URL with no prognosis record is skipped."""
    kb = _kb(
        _contract("http://runtime.example/xtra", archived=True, origin="runtime"),
        _contract("http://art.example/known", archived=True),
        _contract("http://art.example/unknown", archived=True),
    )
    # backend only knows the 'known' url; 'runtime' origin filtered before the call, 'unknown' has no record
    out = await falsify_recorded_contracts(
        kb, prognose=_prognose({"http://art.example/known": "high"})
    )
    assert [f.detail["endpoint"] for f in out] == ["http://art.example/known"]


@pytest.mark.asyncio
async def test_backend_error_on_one_url_does_not_crash() -> None:
    async def prognose(urls, era=""):
        raise RuntimeError("wayback down")

    kb = _kb(_contract("http://art.example/api", archived=True))
    assert await falsify_recorded_contracts(kb, prognose=prognose) == []  # skipped, never raised


@pytest.mark.asyncio
async def test_accepts_keyed_and_archivable_bool_shapes() -> None:
    """Tolerates the {url: {...}} shape and an 'archivable' bool instead of a likelihood."""

    async def prognose(urls, era=""):
        return {urls[0]: {"archivable": False}}

    kb = _kb(_contract("http://art.example/api", archived=True))
    out = await falsify_recorded_contracts(kb, prognose=prognose)
    assert out[0].detail["verdict"] == "refuted"


@pytest.mark.asyncio
async def test_one_prognosis_per_host_top_claims_first_and_time_boxed(monkeypatch) -> None:
    """Hundreds of observed-unjudged links on one host cost one oracle sweep, the work's own claims
    are tested first, at most _MAX_CLAIMS are tested, a time box stops the pass, and the pipeline
    keeps the synthesis reserve before the job deadline (regression: 347 claims, 76 min, the run hit
    its cap before synthesis)."""
    import time

    from autopsy.ai import falsify as falsify_mod
    from autopsy.domain.orchestration.context import time_boxed
    from autopsy.domain.pipeline import _SYNTHESIS_RESERVE_S, _phase_box

    noise = [
        _contract(f"http://news.example/item?{i}", archived=False, origin="observed-unjudged")
        for i in range(300)
    ]
    own = _contract("http://art.example/feed.xml", archived=True)
    kb = _kb(*noise, own)
    calls: list[list[str]] = []
    inner = _prognose({"http://art.example/feed.xml": "none"})

    async def prognose(urls: list[str], era: str = "") -> dict:
        calls.append(list(urls))
        return await inner(urls, era)

    out = await falsify_recorded_contracts(kb, prognose=prognose)
    assert calls[0] == ["http://art.example/feed.xml"]  # the work's own claim first
    assert len(calls) == 2 and len(calls[1]) == falsify_mod._MAX_CLAIMS - 1
    assert (
        next(f for f in out if f.detail["endpoint"].startswith("http://art")).detail["verdict"]
        == "refuted"
    )

    calls.clear()
    with time_boxed(0):
        assert await falsify_recorded_contracts(kb, prognose=prognose) == []
    assert calls == []

    monkeypatch.setenv("AUTOPSY_JOB_DEADLINE", str(time.time() + _SYNTHESIS_RESERVE_S - 5))
    assert (box := _phase_box(kb, "falsify", 600)) is not None and box <= 0
    assert "reserved for synthesis" in kb.phase_trace[-1]
    monkeypatch.setenv("AUTOPSY_JOB_DEADLINE", str(time.time() + _SYNTHESIS_RESERVE_S + 3600))
    assert _phase_box(kb, "falsify", 600) == 600
