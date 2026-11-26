"""research_identity: open-catalogue lookups of an identity clue, mocked HTTP only."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

from autopsy.ai.investigate.deps import InvestigationDeps
from autopsy.ai.investigate.tools import identity
from autopsy.domain.model import Authority, IntakeReport, SourceInfo

_RESPONSES = {
    "archive.org/advancedsearch": {
        "response": {
            "docs": [
                {
                    "identifier": "example-cdrom-1995",
                    "title": "Example Work",
                    "creator": ["Ada Example"],
                    "date": "1995-01-01T00:00:00Z",
                    "mediatype": "software",
                }
            ]
        }
    },
    "wikidata.org/w/api.php": {
        "search": [
            {
                "id": "Q1",
                "label": "Example Work",
                "description": "CD-ROM by Ada Example",
                "concepturi": "http://www.wikidata.org/entity/Q1",
            }
        ]
    },
    "openlibrary.org/search.json": {"docs": []},
    "openlibrary.org/isbn/1234567890.json": {
        "key": "/books/OL1M",
        "title": "Example Work",
        "publishers": ["Sample Press"],
        "publish_date": "2002",
    },
    "archive.org/wayback/available": {
        "archived_snapshots": {
            "closest": {
                "available": True,
                "status": "200",
                "timestamp": "19981203112106",
                "url": "http://web.archive.org/web/19981203112106/http://example.org:80/",
            }
        }
    },
}


@pytest.fixture
def fetched(monkeypatch) -> list[str]:
    calls: list[str] = []

    def fake(url: str):
        calls.append(url)
        for key, body in _RESPONSES.items():
            if key in url:
                return body
        raise OSError("unreachable")

    monkeypatch.setattr(identity, "_fetch_json", fake)
    monkeypatch.setattr(identity, "_MIN_INTERVAL", 0.0)
    return calls


def _ctx(tmp_path: Path) -> SimpleNamespace:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="disc.zip"))
    return SimpleNamespace(deps=InvestigationDeps(kb=kb, roots=[("bundle", tmp_path)]))


def _run(ctx: SimpleNamespace, *args, **kw) -> dict:
    return asyncio.run(identity.research_identity(ctx, *args, **kw))  # type: ignore[arg-type]


def test_text_query_searches_catalogues_and_records_llm_findings(tmp_path, fetched) -> None:
    ctx = _ctx(tmp_path)
    out = _run(ctx, "Example Work Ada Example")
    assert {r["source"] for r in out["results"]} == {"archive.org", "wikidata"}
    assert out["failed"] == {}
    assert len(fetched) == 3  # archive.org, wikidata, openlibrary (no hits)
    found = [f for f in ctx.deps.kb.findings if f.kind == "identity-research"]
    assert len(found) == 2
    for f in found:
        assert f.authority is Authority.LLM_FALLBACK  # never HUMAN / PUBLISHER
        assert f.detail["query"] == "Example Work Ada Example"
        assert f.detail["url"].startswith(("https://archive.org/details/", "http://www.wikidata"))
        assert f.detail["retrieved"]
    assert any("example-cdrom-1995" in str(n["citation"]) for n in ctx.deps.notes)


def test_repeat_query_is_answered_from_the_kb_per_source(tmp_path, fetched) -> None:
    ctx = _ctx(tmp_path)
    _run(ctx, "Example Work")
    n = len(fetched)
    out = _run(ctx, "  example   work ")
    assert out["cached"] == ["archive.org", "wikidata"] and len(out["results"]) == 2
    # only the source that found nothing is asked again
    assert len(fetched) == n + 1 and "openlibrary.org/search.json" in fetched[-1]
    out = _run(ctx, "example work", sources=["archive.org"])
    assert len(fetched) == n + 1 and out["cached"] == ["archive.org"]


def test_wayback_cache_is_per_era(tmp_path, fetched) -> None:
    ctx = _ctx(tmp_path)
    _run(ctx, "example.org", sources=["wayback"], era="1998")
    _run(ctx, "example.org", sources=["wayback"], era="1998")
    _run(ctx, "example.org", sources=["wayback"], era="2004")
    assert len(fetched) == 2


def test_distinct_records_with_one_title_both_survive(tmp_path, fetched) -> None:
    ctx = _ctx(tmp_path)
    twin = dict(_RESPONSES["archive.org/advancedsearch"]["response"]["docs"][0])
    twin["identifier"] = "example-cdrom-1995-copy"
    docs = _RESPONSES["archive.org/advancedsearch"]["response"]["docs"]
    docs.append(twin)
    try:
        _run(ctx, "Example Work", sources=["archive.org"])
        _run(ctx, "Ada Example", sources=["archive.org"])
    finally:
        docs.pop()
    urls = [(f.detail["url"], f.detail["query"]) for f in ctx.deps.kb.findings]
    assert len(urls) == 4 and len(set(urls)) == 4


def test_unrelated_full_text_hits_and_placeholder_creators_are_dropped(tmp_path, fetched) -> None:
    """A clue "<NAME> 1998" pulls catalogue records that share only the year or a description word;
    they never reach the KB, the prompt or the researcher's identity table."""
    from autopsy.domain.phases.synthesis import identity_facts
    from autopsy.report.researcher import _identity_rows

    docs = _RESPONSES["archive.org/advancedsearch"]["response"]["docs"]
    noise = [
        {"identifier": "tape", "title": "Opening Tape 1998 VHS", "creator": "Studio"},
        {
            "identifier": "demo",
            "title": "Some Game Demo",
            "creator": ["Game House"],
            "date": "1998",
        },
        *(
            {"identifier": f"zork-{i}", "title": f"Zorkwave Anthology {i}", "creator": "None"}
            for i in range(3)
        ),
    ]
    noise.insert(3, {"identifier": "zork-x", "title": "Zorkwave Extra", "creator": ["null"]})
    saved = list(docs)
    docs[:] = noise
    try:
        out = _run(ctx := _ctx(tmp_path), "ZORKWAVE 1998", sources=["archive.org"])
    finally:
        docs[:] = saved
    titles = [r["title"] for r in out["results"]]
    assert titles == ["Zorkwave Anthology 0", "Zorkwave Extra", "Zorkwave Anthology 1"]  # cap 3
    kb = ctx.deps.kb
    assert all(f.detail["creator"] == "" for f in kb.findings if f.kind == "identity-research")
    # a record harvested before the gate is filtered on read as well
    kb.findings.append(
        kb.findings[0].model_copy(
            update={
                "detail": {
                    **kb.findings[0].detail,
                    "title": "Opening Tape 1998 VHS",
                    "creator": "Studio",
                    "url": "https://archive.org/details/t",
                }
            }
        )
    )
    assert not any("Opening Tape" in line for line in identity_facts(kb))
    from autopsy.domain.phases.synthesis import catalogue_hit_relevant

    # a short / numeric clue has no distinctive word: only an identical title passes
    assert catalogue_hit_relevant("1984", "1984", "") and not catalogue_hit_relevant(
        "1984", "x", ""
    )
    rows = _identity_rows(kb)
    shown = " ".join(v for vals in rows.values() for v, _src, _c in vals)
    assert "Zorkwave Anthology" in shown and "Opening Tape" not in shown and "None" not in shown


def test_isbn_and_domain_route_to_the_fitting_sources(tmp_path, fetched) -> None:
    ctx = _ctx(tmp_path)
    out = _run(ctx, "ISBN 1-234567-89-0")
    book = [r for r in out["results"] if r["source"] == "openlibrary"]
    assert book and book[0]["url"] == "https://openlibrary.org/books/OL1M"
    assert "Sample Press" in book[0]["snippet"]
    out = _run(ctx, "OWNER@EXAMPLE.ORG", era=1998)
    assert any("url=EXAMPLE.ORG" in u and "timestamp=1998" in u for u in fetched)
    snap = [r for r in out["results"] if r["source"] == "wayback"]
    assert snap and snap[0]["url"].startswith("http://web.archive.org/web/19981203")


def test_wayback_uses_the_configured_side_car(tmp_path, fetched) -> None:
    ctx = _ctx(tmp_path)
    seen: list[tuple[list[str], str]] = []

    async def prognose(urls: list[str], era: str) -> dict:
        seen.append((urls, era))
        return {
            "results": [{"url": urls[0], "best_timestamp": "19990101000000", "likelihood": "high"}]
        }

    ctx.deps.prognose_archives = prognose
    out = _run(ctx, "example.org", sources=["wayback"], era="1999")
    assert seen == [(["example.org"], "1999")]
    assert out["results"][0]["url"] == "https://web.archive.org/web/19990101000000/example.org"
    assert not fetched


def test_a_failing_source_is_isolated(tmp_path, fetched) -> None:
    ctx = _ctx(tmp_path)
    _RESPONSES_BACKUP = dict(_RESPONSES)
    try:
        del _RESPONSES["wikidata.org/w/api.php"]
        out = _run(ctx, "Example Work")
    finally:
        _RESPONSES.clear()
        _RESPONSES.update(_RESPONSES_BACKUP)
    assert "wikidata" in out["failed"]
    assert [r["source"] for r in out["results"]] == ["archive.org"]


def test_lookups_are_bounded_per_session(tmp_path, fetched) -> None:
    ctx = _ctx(tmp_path)
    for i in range(identity._MAX_CALLS):
        _run(ctx, f"query {i}", sources=["wikidata"])
    out = _run(ctx, "one more", sources=["wikidata"])
    assert out["results"] == [] and "budget" in out["note"]
    assert len(fetched) == identity._MAX_CALLS
    assert _run(ctx, "")["error"] == "empty query"


def test_tool_is_registered_on_the_analyst() -> None:
    from autopsy.ai.investigate.tools import _TOOLS

    assert identity.research_identity in _TOOLS


def test_contacted_hosts_are_recorded_on_the_kb(tmp_path, fetched) -> None:
    ctx = _ctx(tmp_path)
    _run(ctx, "Example Work")
    _run(ctx, "ISBN 1-234567-89-0")
    assert ctx.deps.kb.identity_research.hosts == [
        "archive.org",
        "www.wikidata.org",
        "openlibrary.org",
    ]


def test_disabled_research_sends_nothing(tmp_path, fetched) -> None:
    ctx = _ctx(tmp_path)
    ctx.deps.kb.identity_research.enabled = False
    assert "disabled" in _run(ctx, "Example Work")["error"]
    assert not fetched and not ctx.deps.kb.identity_research.hosts


def test_disabled_research_is_neither_registered_nor_prompted() -> None:
    from autopsy.ai.investigate.prompts import _system_prompt
    from autopsy.ai.investigate.tools import register

    class _Agent:
        def __init__(self) -> None:
            self.names: list[str] = []

        def tool(self, fn) -> None:
            self.names.append(fn.__name__)

    on, off = _Agent(), _Agent()
    register(on)
    register(off, identity_research=False)
    assert "research_identity" in on.names and "research_identity" not in off.names
    assert len(off.names) == len(on.names) - 1
    for name in ("investigate", "investigate-verify", "investigate-trace"):
        with_tool = _system_prompt(name)
        without = _system_prompt(name, identity_research=False)
        assert "research_identity" in with_tool and "research_identity" not in without
        assert "IDENTITY CLUES" in without  # the deterministic clues stay
        assert "<!--" not in with_tool and "<!--" not in without


def test_prompt_sections_and_synthesis_prompt() -> None:
    from autopsy.ai.pydanticai import _load_prompt, prompt_sections

    text = "a\n<!-- if:x -->\nON\n<!-- end -->\n<!-- if:no-x -->\nOFF\n<!-- end -->\nb\n"
    assert prompt_sections(text, x=True) == "a\nON\nb\n"
    assert prompt_sections(text, x=False) == "a\nOFF\nb\n"
    synth = _load_prompt("synthesize")
    assert "external catalogue" in prompt_sections(synth, identity_research=True)
    assert "external catalogue" not in prompt_sections(synth, identity_research=False)


def test_research_record_says_what_disabled_it() -> None:
    from autopsy.domain.model import Job, SourceInfo
    from autopsy.domain.pipeline import identity_research_record
    from autopsy.domain.ports import Limits

    job = Job(job_id="j", source=SourceInfo(key="local", filename="x.zip"), workspace="w")
    assert identity_research_record(job, Limits()).enabled is True
    off_job = job.model_copy(update={"offline_identity": True})
    assert identity_research_record(off_job, Limits()).disabled_by == "job"
    rec = identity_research_record(job, Limits(identity_research=False))
    assert (rec.enabled, rec.disabled_by) == (False, "config")


def test_config_switch_reaches_the_limits(monkeypatch) -> None:
    from autopsy.composition import compose_pipeline
    from autopsy.config import Settings

    monkeypatch.setenv("AUTOPSY_IDENTITY_RESEARCH__ENABLED", "false")
    settings = Settings()
    assert settings.identity_research.enabled is False
    assert compose_pipeline(settings, no_llm=True).limits.identity_research is False


def test_config_switch_binds_the_investigation_boundary(monkeypatch) -> None:
    """An entry path that builds its own KB (enrich) still honours the global switch."""
    from autopsy.ai.investigate.loop import run_investigation
    from autopsy.config import Settings
    from autopsy.domain.model import Workspace

    monkeypatch.setenv("AUTOPSY_IDENTITY_RESEARCH__ENABLED", "false")
    kb = IntakeReport(job_id="e", source=SourceInfo(key="local", filename="x.zip"))
    asyncio.run(run_investigation(kb, Workspace(roots=[]), Settings(), model=None))
    assert (kb.identity_research.enabled, kb.identity_research.disabled_by) == (False, "config")


def test_catalogue_hits_need_two_clue_words_and_a_plausible_year() -> None:
    """One shared word let a 1954 periodical through for a two-word clue, and a 2020 news bulletin
    for a clue with "News" in it; a radio show sharing only the work's title word named itself the
    maker. A hit now shares two distinctive clue words (all, for a one-word clue) or IS the clue,
    and its year lies within a few years of the copy's file dates."""
    from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
    from autopsy.domain.phases.synthesis import catalogue_hit_relevant, work_years

    rel = catalogue_hit_relevant
    assert not rel("Alpha Cose", "Il Ponte : cose di politica", "Rossi, Bianchi", "archive.org")
    assert not rel("News-Jockey Ann Example", "Radio News 2020-06-21", "A Radio Institute")
    assert not rel("Ann Example Selfsurf 2012", "Spark 180: Selfsurf, Open Data", "A Broadcaster")
    assert rel("Ann Example Selfsurf 2012", "Selfsurf by Ann Example", "")
    assert rel("Zorkwave 1998", "Zorkwave Anthology", "")  # a one-word clue: that word
    assert rel("Own Work", "own   work", "")  # the title IS the clue
    span = (2008, 2012)
    assert not rel("Alpha Beta", "Alpha Beta Review", "", "archive.org", "1954", span)
    assert rel("Alpha Beta", "Alpha Beta Review", "", "archive.org", "2016", span)
    assert rel("Alpha Beta", "Alpha Beta", "", "archive.org", "1954", span)  # exact title: kept
    assert rel(
        "Alpha Beta", "Alpha Beta Review", "", "archive.org", "", span
    )  # no year: words only
    kb = IntakeReport(job_id="y", source=SourceInfo(key="local", filename="w.zip"))
    assert work_years(kb) is None
    kb.findings.append(
        Finding(
            kind="identity-clues",
            layer=Layer.GUEST,
            summary="c",
            evidence="t",
            source_tool="t",
            detail={"file_dates": {"basis": "zip", "years": {"2008": 3, "2012": 9}}},
        )
    )
    assert work_years(kb) == span
