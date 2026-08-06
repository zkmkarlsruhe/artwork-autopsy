"""M2 — the façade: run the registered analyzers over a member and emit autopsy ``Finding`` objects.

This is the single boundary between the code-semantics layer and the rest of autopsy. It:
  1. resolves the member's language (``codesem.parse.lang_for_path``);
  2. parses with tree-sitter — the ONE engine (the language-pack ships every grammar as a hard dep;
     if a grammar is somehow unavailable the pass degrades to nothing, never a regex tier);
  3. runs every analyzer registered for that language;
  4. converts each ``CodeFact`` to a finished ``Finding`` (the domain boundary — our own facts, not
     LLM output, so charter rule #4 holds).

A ``control-flow`` (dispatcher) fact also emits a companion ``file-reference`` Finding so the EXISTING
``graph._add_file_reference_edges`` fold wires the handler routes into ``reads`` edges — no graph
change needed. Never raises into the pipeline (charter guard).
"""

from __future__ import annotations

import logging
from pathlib import Path

from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.analyzers import ANALYZERS, causal
from autopsy.readers.codesem.facts import CodeFact

_log = logging.getLogger(__name__)
_SRC = "code-semantics (tree-sitter)"

_MAX_READ = 4 * 1024 * 1024  # a source member over 4 MiB is not hand-written art code


def _to_layer(name: str):
    from autopsy.domain.model import Layer

    return {"guest": Layer.GUEST, "network": Layer.NETWORK, "host": Layer.HOST}.get(
        name, Layer.GUEST
    )


def _to_conf(name: str):
    from autopsy.domain.model import Confidence

    return {
        "high": Confidence.HIGH,
        "medium": Confidence.MEDIUM,
        "low": Confidence.LOW,
    }.get(name, Confidence.MEDIUM)


def _fact_to_findings(member: str, fact: CodeFact, source_tool: str) -> list:
    from autopsy.domain.model import Finding

    detail = dict(fact.detail)
    detail.setdefault("via", "code-semantics")
    # control-flow / behaviour / rfi facts are leads the analyst should JUDGE next
    if fact.kind in ("control-flow", "exec-sink", "remote-include", "fetch-mechanism", "behavior"):
        detail["needs_llm_opinion"] = True
    out = [
        Finding(
            kind=fact.kind,
            layer=_to_layer(fact.layer),
            summary=fact.summary[:400],
            detail=detail,
            evidence=fact.evidence[:400] or "code-semantics AST pass",
            source_tool=source_tool,
            confidence=_to_conf(fact.confidence),
            target_path=member,
        )
    ]
    # a dispatcher's per-case handlers become reads edges via the existing file-reference fold
    if fact.kind == "control-flow" and fact.references:
        out.append(
            Finding(
                kind="file-reference",
                layer=_to_layer("guest"),
                summary=f"{Path(member).name} dispatches to {len(fact.references)} handler(s)",
                detail={
                    "from": member,
                    "references": list(fact.references),
                    "via": "dispatcher",
                },
                evidence="front-controller include routing",
                source_tool=source_tool,
                confidence=_to_conf("high"),
                target_path=member,
            )
        )
    return out


def _analyzer_facts(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Run the registered per-language analyzers over an already-parsed member — the BEHAVIOUR pass
    (net-navigation / external-call / interaction / score / media / …). The generic seam-first CAUSAL
    pass (the URL ENDPOINT nodes) is NOT run here: it runs ONCE centrally in the pipeline's
    ``_causal_phase`` via :func:`causal_source` over the original + decompiled trees, so causal never
    double-fires (inline behaviour extraction + central endpoint extraction). Shared by
    :func:`analyze_source` (path-derived lang) and :func:`analyze_text` (explicit lang, for decompiled
    source). Never raises (charter guard)."""
    facts: list[CodeFact] = []
    for analyzer in ANALYZERS.get(parsed.lang, []):
        try:
            facts.extend(analyzer(parsed, member))
        except Exception as exc:  # one analyzer failing must not sink the rest
            _log.debug("codesem: analyzer %s failed on %s: %s", analyzer.__name__, member, exc)
    return facts


def analyze_text(text: str, lang: str, member: str) -> list:
    """Per-language BEHAVIOUR extraction over IN-MEMORY source with an EXPLICIT language.

    For the decompiler callers (Flash->ActionScript, Java bytecode->Java, .NET->C#, Director->Lingo)
    whose source is a string in memory and whose ``member`` name carries the ORIGINAL artifact name
    (so a behaviour anchors to the artifact, not the export file), and whose language cannot be derived
    from the path. Skips ``lang_for_path`` and forces ``lang``. Runs the per-language analyzers ONLY —
    the causal ENDPOINT pass over the SAME decompiled tree runs centrally in ``_causal_phase`` (off the
    persisted ``outdir``), so endpoints are not double-counted. Returns ``[]`` when the grammar is
    unavailable (no regex fallback for decompiled text) or nothing fires. Never raises.
    """
    if not text:
        return []
    data = text.encode("utf-8", "replace")
    original_size = len(data)
    truncated = original_size > _MAX_READ
    if truncated:
        data = data[:_MAX_READ]
    parsed = P.parse(data, lang)
    if parsed is None:
        return []
    findings: list = []
    for fact in _analyzer_facts(parsed, member):
        try:
            findings.extend(_fact_to_findings(member, fact, _SRC))
        except Exception as exc:
            _log.debug("codesem: fact->finding failed on %s: %s", member, exc)
    if truncated:
        # doctrine: never truncate SILENTLY — a clipped tail can hide a reach. Surface it.
        from autopsy.domain.model import Confidence, Finding, Layer

        findings.append(
            Finding(
                kind="coverage-gap",
                layer=Layer.GUEST,
                summary=(
                    f"{Path(member).name}: code-semantics TRUNCATED — decompiled source "
                    f"{original_size} B exceeds the {_MAX_READ} B read budget; tail NOT analyzed"
                ),
                detail={
                    "truncated": True,
                    "scanned_bytes": _MAX_READ,
                    "original_bytes": original_size,
                    "via": "code-semantics",
                    "needs_llm_opinion": True,
                },
                evidence="decompiled source exceeds the code-semantics read budget",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=member,
            )
        )
    return findings


def analyze_source(
    member: str,
    data: bytes,
    *,
    truncated: bool = False,
    original_size: int | None = None,
) -> list:
    """Run the code-semantics pass over one source member → a list of ``Finding``.

    Returns ``[]`` for a non-source member, when the grammar is unavailable, or when nothing fires.
    Tree-sitter is the ONE engine (the language-pack ships every grammar as a hard dep — there is no
    regex fallback tier). Never raises.

    ``data`` is analyzed WHOLE (up to the read budget). When the member exceeded the budget the
    caller passes ``truncated=True`` (and ``original_size``) — typically already assembled as
    head+tail so appended/prepended padding can't push a dispatcher/RFI/sink out of view — and an
    explicit ``coverage-gap`` Finding is emitted so the analyst knows the middle was NOT scanned
    (a silent 4-MiB prefix cut was the evasion vector). If the raw ``data`` is itself over budget
    (a defensive backstop for any caller), it is clipped and marked truncated here too.
    """
    lang = P.lang_for_path(member)
    if lang is None:
        return []
    if isinstance(data, bytes | bytearray):
        if len(data) > _MAX_READ:
            data = bytes(data[:_MAX_READ])
            truncated = True
        else:
            data = bytes(data)

    parsed = P.parse(data, lang)
    facts: list[CodeFact] = _analyzer_facts(parsed, member) if parsed is not None else []

    findings: list = []
    for fact in facts:
        try:
            findings.extend(_fact_to_findings(member, fact, _SRC))
        except Exception as exc:  # charter guard — a bad fact never crashes the pipeline
            _log.debug("codesem: fact->finding failed on %s: %s", member, exc)

    if truncated:
        from autopsy.domain.model import Confidence, Finding, Layer

        scope = f"{_MAX_READ} B" + (f" of {original_size} B" if original_size else "")
        findings.append(
            Finding(
                kind="coverage-gap",
                layer=Layer.GUEST,
                summary=(
                    f"{Path(member).name}: code-semantics TRUNCATED — partial coverage "
                    f"(scanned head+tail within {scope}; middle region NOT analyzed)"
                ),
                detail={
                    "truncated": True,
                    "coverage": "head+tail",
                    "scanned_bytes": _MAX_READ,
                    "original_bytes": original_size,
                    "via": "code-semantics",
                    "needs_llm_opinion": True,
                },
                evidence="source exceeds the code-semantics read budget; padding can hide code",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=member,
            )
        )
    return findings


def causal_source(
    member: str,
    data: bytes,
    *,
    source_kind: str = "original",
    decompiled_from: str = "",
    decompiled_runtime: str = "",
    decompiled_tool: str = "",
) -> list:
    """Full code-semantics over ONE source — the ONE post-decompile pass the pipeline runs centrally.

    Runs the generic seam-first ``causal()`` (URL ENDPOINT nodes) + the HTML->JS ``injections()`` over
    any parsed language. For a DECOMPILED item it ALSO runs the per-language BEHAVIOUR analyzers
    (net-navigation / external-call / interaction / …) — because a decompiled tree has no OTHER analyzer
    pass (``source_code.py`` runs the behaviour analyzers only over ORIGINAL members), so this is where
    EVERY decompiler's output is read uniformly (Lingo / ActionScript / Java / C# / …, incl. Unity and
    any future tool), not just the few that once had an inline ``analyze_text`` call. For an ORIGINAL
    member only ``causal`` runs here (its behaviours already came from ``analyze_source``), so nothing
    double-fires.

    Stamps PROVENANCE on every finding: ``source_kind`` (original | decompiled) and, for decompiled
    source, the original artifact + runtime + tool. For a decompiled item the finding's ``target_path``
    is RE-ANCHORED to the original artifact (so ``behavior._lift_code_semantics`` resolves the owning
    run-graph node and the report graph collapses all call-sites onto that one node); the export file
    path rides in ``detail['source_file']``. Tree-sitter primary; if the grammar is absent nothing fires
    (no regex tier for causality). Never raises (charter guard)."""
    lang = P.lang_for_path(member)
    if lang is None:
        return []
    original_size = len(data) if isinstance(data, bytes | bytearray) else 0
    truncated = False
    if isinstance(data, bytes | bytearray):
        if len(data) > _MAX_READ:
            data = bytes(data[:_MAX_READ])
            truncated = True  # never clip SILENTLY — a coverage-gap is emitted below
        else:
            data = bytes(data)
    parsed = P.parse(data, lang)
    if parsed is None:
        return []
    decompiled = source_kind == "decompiled"
    facts: list[CodeFact] = []
    try:
        facts.extend(causal(parsed, member))
        for inj in P.injections(parsed):
            sub = P.parse(inj.code, inj.lang)
            if sub is not None:
                facts.extend(causal(sub, member, trigger_hint=inj.trigger))
        if (
            decompiled
        ):  # decompiled trees get their BEHAVIOUR pass here (no inline call, no other pass)
            facts.extend(_analyzer_facts(parsed, member))
    except Exception as exc:  # charter guard — never sink the pipeline
        _log.debug("codesem: causal pass failed on %s: %s", member, exc)
        return []

    prov: dict[str, object] = {"source_kind": source_kind}
    if decompiled:
        prov.update(
            source_file=member,
            **({"decompiled_from": decompiled_from} if decompiled_from else {}),
            **({"decompiled_runtime": decompiled_runtime} if decompiled_runtime else {}),
            **({"decompiled_tool": decompiled_tool} if decompiled_tool else {}),
        )
    owner = decompiled_from if (decompiled and decompiled_from) else member
    out: list = []
    for fact in facts:
        fact.detail.update(prov)  # provenance rides the existing detail plumbing
        for f in _fact_to_findings(owner, fact, _SRC):
            if isinstance(f.detail, dict):
                f.detail.update(prov)
            out.append(f)
    if truncated:
        # doctrine: never truncate SILENTLY — a clipped tail can hide a reach (a recovered .java/.cs
        # over the read budget). Surface it, anchored to the owning artifact with the same provenance.
        from autopsy.domain.model import Confidence, Finding, Layer

        gap_detail: dict[str, object] = {
            "truncated": True,
            "scanned_bytes": _MAX_READ,
            "original_bytes": original_size,
            "via": "code-semantics",
            "needs_llm_opinion": True,
        }
        gap_detail.update(prov)
        out.append(
            Finding(
                kind="coverage-gap",
                layer=Layer.GUEST,
                summary=(
                    f"{Path(member).name}: code-semantics TRUNCATED — source {original_size} B "
                    f"exceeds the {_MAX_READ} B read budget; tail NOT analyzed"
                ),
                detail=gap_detail,
                evidence="source exceeds the code-semantics read budget; tail can hide a reach",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=owner,
            )
        )
    return out


__all__ = ["analyze_source", "analyze_text", "causal_source"]
