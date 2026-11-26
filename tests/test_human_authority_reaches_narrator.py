"""The conservator's record must survive the trip into a prompt.

Regression for a real run (a 1994 Max installation, job-2e988548acfc): the intake recorded "no IP
network — MIDI over the serial port", and the report still asserted internet traffic and an
endpoint computed at runtime. Neither the narrator nor the analyst was lying — the statement
never reached either of them. Two independent breaks:

* ``Finding`` had no ``authority`` field, so ``domain.context`` wrote it into ``detail`` where
  nothing read it;
* ``_bounded_digest`` head-sliced the KB dump, and on that bundle (2.4 M chars) the cut landed at
  1%, inside ``layers`` — zero of 1,948 findings reached the model.

Each test below fails if one of those returns.
"""

from __future__ import annotations

import json

from autopsy.ai.pydanticai import _bounded_digest
from autopsy.ai.understand import _context_blocks
from autopsy.domain.context import context_findings, seed_context
from autopsy.domain.model import (
    Authority,
    Confidence,
    Finding,
    IntakeReport,
    JobContext,
    Layer,
    SourceInfo,
)


def _report(job_id: str) -> IntakeReport:
    return IntakeReport(job_id=job_id, source=SourceInfo(key="local", filename="a.zip"))


_CTX = JobContext(
    host_os="mac-system-7 + amiga-workbench",
    year="1994",
    network_notes="no IP network — MIDI over the serial port links the Mac to the Amiga side",
    intended_behaviour="camera scans the room, picks a head, tracks and locks on, fires",
)


def _bulky_kb(n_findings: int = 4000) -> IntakeReport:
    """A KB whose deterministic bulk dwarfs the digest cap, as a real bundle's does."""
    kb = _report("job-test")
    seed_context(kb, _CTX)
    kb.findings.extend(
        Finding(
            kind="content-type",
            layer=Layer.GUEST,
            summary=f"member-{i:05d}: some format, padded to look like a real detection line",
            evidence=f"magic bytes at offset {i}",
            source_tool="test",
            confidence=Confidence.HIGH,
        )
        for i in range(n_findings)
    )
    return kb


def test_intake_findings_carry_human_authority() -> None:
    """The field, not a dict key — a dict key is what nothing read."""
    findings = context_findings(_CTX)
    assert findings, "intake context produced no findings"
    assert all(f.authority is Authority.HUMAN for f in findings)


def test_authority_recovered_from_legacy_manifest() -> None:
    """Manifests written before the field exists still re-narrate with their authority intact."""
    legacy = json.loads(
        Finding(
            kind="network-note",
            layer=Layer.NETWORK,
            summary="no IP network",
            evidence="conservator-supplied intake context",
            source_tool="intake-context (conservator)",
        ).model_dump_json()
    )
    legacy.pop("authority")
    legacy["detail"] = {"authority": "human"}
    assert Finding.model_validate(legacy).authority is Authority.HUMAN


def test_narrator_is_given_the_conservator_record() -> None:
    """The narrator's own context blocks must carry the year and the negative network fact."""
    blocks = _context_blocks(_bulky_kb())
    assert "CONSERVATOR_RECORD" in blocks
    assert "no IP network" in blocks
    assert "1994" in blocks


def test_digest_keeps_human_findings_when_over_budget() -> None:
    """An over-budget digest still starts its finding list with the conservator, not with nothing."""
    kb = _bulky_kb()
    digest = _bounded_digest(kb, max_chars=6_000)

    assert len(digest) <= 6_000
    assert "FINDINGS (" in digest, "the head ate the whole budget — the old head-slice bug"
    assert "no IP network" in digest, "human findings dropped from an over-budget digest"

    human_count = sum(1 for f in kb.findings if f.authority is Authority.HUMAN)
    listed = digest[digest.index("FINDINGS (") :].splitlines()[1:]
    shown = [line for line in listed if line.startswith("{")]
    assert len(shown) >= human_count
    for line in shown[:human_count]:
        assert '"authority": "human"' in line, "human findings are not first in the digest"


def test_human_findings_precede_shipped_documentation_in_digest() -> None:
    """Publisher docs are first-tier kinds; they must still queue BEHIND every human finding."""
    kb = _bulky_kb(200)
    kb.findings.extend(
        Finding(
            kind="authored-documentation",
            layer=Layer.GUEST,
            summary=f"Read Me {i:02d}: " + "shipped manual text " * 20,
            evidence="file on volume",
            source_tool="authored-docs",
            authority=Authority.PUBLISHER,
        )
        for i in range(16)
    )
    digest = _bounded_digest(kb, max_chars=8_000)
    assert "no IP network" in digest, "a stack of shipped docs pushed the conservator out"
    assert "camera scans the room" in digest
    shown = [ln for ln in digest[digest.index("FINDINGS (") :].splitlines() if ln.startswith("{")]
    auth = [json.loads(ln)["authority"] for ln in shown]
    assert "human" in auth and "publisher" in auth
    assert max(i for i, a in enumerate(auth) if a == "human") < auth.index("publisher")


def test_digest_says_how_many_it_dropped() -> None:
    """A model told what is missing can ask for it; a silent stump cannot."""
    digest = _bounded_digest(_bulky_kb(), max_chars=6_000)
    assert "further finding(s) omitted" in digest


def test_small_kb_digest_is_untouched() -> None:
    """Under budget, nothing changes — the full dump still goes through verbatim."""
    kb = _report("job-small")
    seed_context(kb, _CTX)
    digest = _bounded_digest(kb)
    assert "FINDINGS (" not in digest
    assert json.loads(digest)["job_id"] == "job-small"


# ---------------------------------------------------------------------------
# The researcher's own answers — the second place the promise had no backing
# ---------------------------------------------------------------------------


def test_researcher_answer_becomes_a_human_finding() -> None:
    """``ask_researcher`` tells the model to "treat their answer as high-authority". Until the
    answer is a Finding carrying that authority, the sentence is a claim with nothing behind it:
    a note enters no precedence comparison and reaches neither narrator nor report."""
    import asyncio
    from types import SimpleNamespace

    from autopsy.ai.investigate.deps import InvestigationDeps
    from autopsy.ai.investigate.tools.hitl import ask_researcher

    kb = _report("job-ask")
    deps = InvestigationDeps(kb=kb, roots=[], ask=lambda _q: "the NY variant is the installed one")
    asyncio.run(ask_researcher(SimpleNamespace(deps=deps), "which variant actually ran?"))

    answers = [f for f in kb.findings if f.kind == "researcher-answer"]
    assert len(answers) == 1
    assert answers[0].authority is Authority.HUMAN
    assert "NY variant" in answers[0].summary


def test_researcher_answer_survives_a_full_finding_cap() -> None:
    """A KB at the cap must still take the answer. The cap guards against bulk decompile output;
    a human answer is the least replaceable input there is, and on a big work (14,240 findings
    measured) the cap is long reached before the analyst asks."""
    import asyncio
    from types import SimpleNamespace

    from autopsy.ai.investigate.deps import InvestigationDeps
    from autopsy.ai.investigate.tools.hitl import ask_researcher
    from autopsy.domain.model import DEFAULT_MAX_FINDINGS

    kb = _report("job-full")
    kb.findings.extend(
        Finding(
            kind="content-type",
            layer=Layer.GUEST,
            summary=f"bulk-{i}",
            evidence="e",
            source_tool="t",
        )
        for i in range(DEFAULT_MAX_FINDINGS + 10)
    )
    deps = InvestigationDeps(kb=kb, roots=[], ask=lambda _q: "no IP network, MIDI over serial")
    asyncio.run(ask_researcher(SimpleNamespace(deps=deps), "is this work networked?"))

    assert [f for f in kb.findings if f.kind == "researcher-answer"], (
        "the human answer was evicted by a cap aimed at bulk tool output"
    )
