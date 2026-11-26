"""Round-3 report faults, one synthetic test each: makers credited on the work's own pages reach the
identity table; versions and pairings in written answers trace to the evidence; the analyst's
workspace reads the paths its tools report and folds identical repeats; a report still being
written answers 202; an empty synthesis pass takes a spare model instead of counting."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from autopsy.ai.investigate.deps import InvestigationDeps, _resolve_jailed
from autopsy.ai.investigate.tools import extraction, repeat_guard
from autopsy.domain import pipeline as _pipeline
from autopsy.domain.model import (
    AnswerStatus,
    Contradiction,
    Finding,
    IntakeReport,
    Layer,
    SourceInfo,
    SynthesisAnswer,
    SynthesisDoc,
)
from autopsy.domain.network_profile import classify_network_use
from autopsy.domain.phases.synthesis import (
    PAIRING_MARK,
    VERSION_MARK,
    answer_faults,
    mark_unsupported_claims,
)
from autopsy.report.researcher import _identity_rows
from autopsy.static.tools import identity_clues as ic
from tests.test_synthesis import _Ctx, _Host
from tests.test_synthesis import _kb as _synth_kb


def _kb(*findings: Finding) -> IntakeReport:
    kb = IntakeReport(job_id="job-0a1b2c3d4e5f", source=SourceInfo(key="local", filename="w.zip"))
    kb.findings.extend(findings)
    return kb


_PAGE = b"""<HTML><HEAD><TITLE>Sample Garden</TITLE>
<!-- designed by Ada Example & Bo Sample for example-collective -- http://example.org -->
</HEAD><BODY><FONT SIZE=4>
This is a project made by
  <A HREF="http://example.org">Example Collective!</A>
and commissioned by
  <A HREF="http://museum.example">Sample Museum</A>
for their show in January 2001*<BR></FONT></BODY></HTML>"""


def test_makers_credited_on_the_works_own_pages_reach_the_identity_table(tmp_path: Path) -> None:
    root = tmp_path / "w.zip.unpacked"
    (root / "site").mkdir(parents=True)
    (root / "site" / "index.html").write_bytes(_PAGE)
    title = Finding(
        kind="metadata",
        layer=Layer.GUEST,
        summary="metadata",
        detail={"tags": {"HTML:Title": "Sample Garden 1.0 by Example Collective!"}},
        evidence="t",
        source_tool="t",
        target_path=str(root / "site" / "old.html"),
    )
    clues = ic.identity_clues(_kb(title), root)
    assert clues is not None
    credits = {c["value"]: c for c in clues.detail["credits"]}
    assert credits["Example Collective!"]["role"] == "made by"
    assert credits["Sample Museum"]["role"] == "commissioned by"
    assert credits["Ada Example & Bo Sample"]["source"] == "page source comment"
    assert "2001" in clues.detail["years"]

    rows = _identity_rows(_kb(clues))
    makers = {v: (src, conf) for v, src, conf in rows["maker"]}
    assert makers["Example Collective! (made by)"] == (
        "text on a page of the work (index.html)",
        "medium",
    )
    assert makers["Ada Example & Bo Sample (designed by)"][1] == "low"
    assert rows["publisher"][0][0] == "Sample Museum"  # a commission names the publisher
    assert rows["year"][0][:2] == ("2001", "named in a credits line")


_EVIDENCE = (
    "runtime: period web browser (netscape 4.x / ie 5.x), macromedia flash player 5-6\n"
    "text: script is sunny, meta is gloomy. var is a parrot, function is a pigeon, if is an "
    "eagle. every li (list item) as a flamingo."
)


def test_versions_in_an_answer_must_trace_to_the_evidence() -> None:
    text = (
        "Java\u202f1.4 for the applet; Flash\u202f5\u20116; Netscape\u202f4.x or Internet "
        "Explorer 5.x; Perl interpreter \u2013 Version 5.x; 15 external hosts; the Pulse 3D "
        "plugin; shown in January 2001."
    )
    out, marked = mark_unsupported_claims(text, _EVIDENCE)
    assert marked == ["Java 1.4", "Perl 5.x"]
    assert f"Java\u202f1.4{VERSION_MARK}" in out and f"Version 5.x{VERSION_MARK}" in out
    assert f"5\u20116{VERSION_MARK}" not in out and f"4.x{VERSION_MARK}" not in out
    assert mark_unsupported_claims(out, _EVIDENCE)[0] == out  # idempotent
    assert mark_unsupported_claims("Netscape 5.x", _EVIDENCE)[1] == ["Netscape 5.x"]  # IE's 5
    doc = SynthesisDoc(job_id="j", answers=[SynthesisAnswer(question="q3", answer=text)])
    kb = _kb()
    faults = answer_faults(doc, kb, classify_network_use(kb), _EVIDENCE)
    assert any("Java 1.4" in f for f in faults)


def test_an_era_phrase_is_no_version_claim() -> None:
    """ "a period-era web browser (IE 5…)" dates a kind of browser; it claims no version."""
    era = "It runs in a period-era web browser (IE 5 or Netscape 4)."
    assert mark_unsupported_claims(era, "")[1] == []
    assert mark_unsupported_claims("It needs IE 7 to run.", "")[1] == ["IE 7"]
    assert mark_unsupported_claims("This vintage work requires Java 8.", "")[1] == ["Java 8"]


def test_pairings_keep_the_works_words_and_never_invent_tags() -> None:
    text = "the mapping (`<script>` = parrot, `<function>` = pigeon, `<if>` = eagle, LI=flamingo)"
    out, marked = mark_unsupported_claims(text, _EVIDENCE)
    assert marked == ["script = parrot"]
    assert "`function` = pigeon" in out and "`if` = eagle" in out and "LI=flamingo" in out
    assert f"`script` = parrot{PAIRING_MARK}" in out and "<" not in out
    swapped = mark_unsupported_claims("var = eagle, function = parrot", _EVIDENCE)[1]
    assert swapped == ["var = eagle", "function = parrot"]  # one sentence, other clauses
    assert not mark_unsupported_claims("while = eagle", "`while` is an eagle.")[1]


@dataclass
class _Ctx4:
    deps: InvestigationDeps


def test_analyst_reads_the_paths_its_tools_report_and_repeats_fold(tmp_path: Path) -> None:
    unpacked, analysis = tmp_path / "w.zip.unpacked", tmp_path / "analysis"
    script = analysis / "flash" / "movie.swf-1" / "export" / "scripts" / "frame_1" / "DoAction.as"
    script.parent.mkdir(parents=True)
    script.write_text("stop();")
    (unpacked / "site").mkdir(parents=True)
    movie = unpacked / "site" / "movie.swf"
    movie.write_bytes(b"FWS\x04" + bytes(60))
    deps = InvestigationDeps(
        kb=_kb(), roots=[("unpacked", unpacked.resolve()), ("analysis", analysis.resolve())]
    )
    rel = "flash/movie.swf-1/export/scripts/frame_1/DoAction.as"
    assert _resolve_jailed(deps, f"analysis/{rel}") == script.resolve()
    assert _resolve_jailed(deps, str(script)) == script.resolve()  # the host path a finding holds
    assert _resolve_jailed(deps, "/etc/passwd") is None
    assert _resolve_jailed(deps, str(tmp_path / "outside.txt")) is None

    ctx = _Ctx4(deps)
    deps.kb.findings.append(
        Finding(
            kind="decompile",
            layer=Layer.GUEST,
            summary="movie.swf: 1 script",
            detail={"outdir": str(script.parents[2])},
            evidence="t",
            source_tool="t",
            target_path=str(movie.resolve()),
        )
    )
    first = asyncio.run(extraction.unpack(ctx, "site/movie.swf"))  # type: ignore[arg-type]
    assert first["status"] == "nothing-unpacked"
    assert first["deep_read_output"] == ["analysis:flash/movie.swf-1/export"]

    guarded = repeat_guard(extraction.unpack)
    a = asyncio.run(guarded(ctx, "site/movie.swf"))
    b = asyncio.run(guarded(ctx, "site/movie.swf"))
    assert a["status"] == "nothing-unpacked" and b["status"] == "repeat"


class _ProvisionalStore:
    def __init__(self, result: dict[str, Any]) -> None:
        self.result = result
        self.extra: dict[str, Any] = {}

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        return {"status": "done", "result": self.result, **self.extra}


def test_report_still_being_written_is_202_not_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fastapi.testclient import TestClient

    from autopsy import api as api_module
    from autopsy.api import create_app
    from autopsy.config import Settings, StorageSettings
    from autopsy.storage import build_storage

    settings = Settings(storage=StorageSettings(root=str(tmp_path / "state")))
    Path(build_storage(settings).reports_path("job-x")).mkdir(parents=True, exist_ok=True)
    store = _ProvisionalStore({"artifacts": "provisional"})
    monkeypatch.setattr(api_module, "_build_jobstore", lambda _settings: store)
    client = TestClient(create_app(settings))
    resp = client.get("/jobs/job-x/researcher-report.pdf")
    assert resp.status_code == 202 and resp.headers["retry-after"] == "30"
    store.result = {"artifacts": "provisional", "artifacts_error": "LLM narration: boom"}
    assert client.get("/jobs/job-x/researcher-report.pdf").status_code == 404
    # killed during the narration: nothing recorded, but the writer's timeout has long passed
    store.result = {"artifacts": "provisional"}
    store.extra = {"claimed_at": datetime(2026, 1, 1, tzinfo=UTC), "timeout_s": 3600}
    assert client.get("/jobs/job-x/researcher-report.pdf").status_code == 404
    store.extra["timeout_s"] = 0  # never timed out by the runner: the writer may still run
    assert client.get("/jobs/job-x/researcher-report.pdf").status_code == 202


@dataclass
class _PanelWithSpare:
    seen: list[str | None] = field(default_factory=list)
    calls: int = 0

    def synthesis_panel(self) -> list[str]:
        return ["zkm/a", "zkm/b", "zkm/c"]

    def synthesis_fallbacks(self) -> list[str]:
        return ["zkm/b", "zkm/spare"]  # a panel member is never a spare

    async def synthesize(
        self, kb, fact_table, questions, *, prior=None, alias=None, on_activity=None
    ):
        self.calls += 1
        self.seen.append(alias)
        blank = alias == "zkm/b"  # a timed-out pass comes back all OPEN and blank
        return SynthesisDoc(
            job_id=kb.job_id,
            contradictions=[Contradiction(topic="seen-by-b", claim_a="x", claim_b="y")]
            if blank
            else [],
            answers=[
                SynthesisAnswer(
                    question=q,
                    status=AnswerStatus.OPEN if blank else AnswerStatus.EVIDENCED,
                    answer="" if blank else f"{alias} says so",
                )
                for q in questions
            ],
        )


def test_an_empty_synthesis_pass_takes_a_spare_model_and_is_not_counted() -> None:
    kb, reasoner = _synth_kb(), _PanelWithSpare()
    asyncio.run(_pipeline._synthesis(_Ctx(kb, reasoner, _Host(answers=[]))))  # type: ignore[arg-type]
    # the panel runs at once; the spare re-run for the empty pass follows it
    assert reasoner.seen == ["zkm/a", "zkm/b", "zkm/c", "zkm/spare"]
    (line,) = [t for t in kb.phase_trace if "pass(es)" in t]
    assert "3/3 pass(es) answered" in line and "zkm/b (empty) -> zkm/spare 4E/0A" in line
    assert [c.topic for c in kb.synthesis.contradictions] == ["seen-by-b"]  # kept, not swapped


@dataclass
class _PanelWithEmptySpare(_PanelWithSpare):
    blank: tuple[str, ...] = ("zkm/b", "zkm/spare")

    def synthesis_fallbacks(self) -> list[str]:
        return ["zkm/b", "zkm/spare", "zkm/spare-2"]

    async def synthesize(
        self, kb, fact_table, questions, *, prior=None, alias=None, on_activity=None
    ):
        self.calls += 1
        self.seen.append(alias)
        blank = alias in self.blank
        return SynthesisDoc(
            job_id=kb.job_id,
            answers=[
                SynthesisAnswer(
                    question=q,
                    status=AnswerStatus.OPEN if blank else AnswerStatus.EVIDENCED,
                    answer="" if blank else f"{alias} says so",
                )
                for q in questions
            ],
        )


def test_an_empty_pass_walks_the_spares_until_one_answers() -> None:
    kb, reasoner = _synth_kb(), _PanelWithEmptySpare()
    asyncio.run(_pipeline._synthesis(_Ctx(kb, reasoner, _Host(answers=[]))))  # type: ignore[arg-type]
    assert reasoner.seen == ["zkm/a", "zkm/b", "zkm/c", "zkm/spare", "zkm/spare-2"]
    (line,) = [t for t in kb.phase_trace if "pass(es)" in t]
    assert "3/3 pass(es) answered" in line
    assert "zkm/b (empty) -> zkm/spare (empty) -> zkm/spare-2 4E/0A" in line


def test_every_model_empty_leaves_a_blank_doc_and_tries_each_spare_once() -> None:
    kb = _synth_kb()
    reasoner = _PanelWithEmptySpare(blank=("zkm/a", "zkm/b", "zkm/c", "zkm/spare", "zkm/spare-2"))
    asyncio.run(_pipeline._synthesis(_Ctx(kb, reasoner, _Host(answers=[]))))  # type: ignore[arg-type]
    assert sorted(reasoner.seen) == sorted(["zkm/a", "zkm/b", "zkm/c", "zkm/spare", "zkm/spare-2"])
    (line,) = [t for t in kb.phase_trace if "pass(es)" in t]
    assert "0/3 pass(es) answered" in line
    assert kb.synthesis is not None
    assert not any(a.answer.strip() for a in kb.synthesis.answers)
