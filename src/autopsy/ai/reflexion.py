"""The independent reflexion grader — the EVAL half of the actionable-unknown loop.

After the analyst characterises an actionable unknown (a form/backend/plugin/external target) and
records a REVIVAL CONTRACT, this grades that characterisation INDEPENDENTLY against the evidence.
It is the Software Reflexion Model (Murphy, Notkin, Sullivan, FSE 1995) made an explicit output:

  * convergences — claims the source/evidence backs,
  * divergences  — claims the source does NOT support (or contradicts) → hallucination/over-reach,
  * absences     — what the source shows that the characterisation never accounts for.

Independent = a fresh grounded ``judge`` call over JUST the contract + its source, never the analyst's
own reasoning (it does not mark its own homework — the re-eval judge is kept separate by design). On a
weak grade it recommends the CHEAPEST escalation (re-read the source → re-reason → needs-runtime →
needs-human), the escalate-through-the-three-layers step of the loop.

Degrade, never crash: any gateway/parse failure yields ``None`` and the caller keeps the unverified
characterisation (marked ``eval="ungraded"``), exactly like every other ``reason`` primitive.
"""

from __future__ import annotations

import contextvars
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from autopsy.ai.judge import judge
from autopsy.ai.throttle import SYNC_LIMITER
from autopsy.ai.tiers import Capability
from autopsy.config import Settings
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, Workspace
from autopsy.domain.orchestration.context import cancel_requested
from autopsy.domain.own_records import is_own_record

#: verdict → the finding's confidence (a sound grade is a confirmed fact; a wrong one is a weak one).
_CONF: dict[str, Confidence] = {
    "sound": Confidence.HIGH,
    "uncertain": Confidence.MEDIUM,
    "wrong": Confidence.LOW,
    "ungraded": Confidence.LOW,
}

_SRC_MAX = (
    9000  # bytes of a bundled source handed to the grader (the contract is the rest of the signal)
)
_RGLOB_BUDGET = 20000  # cap the basename search so a giant tree can't stall the eval

#: The grade shape the judge must return. The reconciliation lists come BEFORE the verdict: the model
#: writes in key order, and a verdict-first shape has it commit to a verdict and then justify it.
_GRADE_SCHEMA: dict[str, Any] = {
    "convergences": ["a claim the source/evidence backs"],
    "divergences": ["a claim the source does NOT support or contradicts"],
    "absences": ["something the source shows that the characterisation missed"],
    "reason": "one sentence on the verdict",
    "verdict": "sound | uncertain | wrong",
    "escalate": "none | re-read | re-reason | needs-runtime | needs-human",
}

_SYSTEM = (
    "You are an INDEPENDENT reviewer for born-digital-art conservation. You did NOT write the "
    "characterisation you are grading. Judge it ONLY against the supplied EVIDENCE (its own source, "
    "when present, and the call-site). Reward claims the evidence backs (convergences); flag claims "
    "the evidence does not support or contradicts (divergences); note what the evidence shows that "
    "the characterisation missed (absences). Do NOT invent facts. The LOAD-BEARING claims are what "
    "is requested, how the response is used, and what a revival must serve. Verdict 'wrong' if a "
    "load-bearing claim diverges; 'uncertain' if the evidence is too thin to confirm one; 'sound' when "
    "they converge. Loose wording of the trigger or purpose, or a detail the evidence does not show, "
    "goes in the lists and does not make the characterisation wrong."
)

_ESCALATE = ("none", "re-read", "re-reason", "needs-runtime", "needs-human")

#: the escalations the loop can act on cheaply (the analyst re-does the work); the rest are terminal
#: (only a runtime observation or a conservator can resolve them — flag, don't loop).
_CHEAP_ESCALATE = ("re-read", "re-reason")
_MAX_ESCALATE_ROUNDS = 2  # hard stop: two cheap re-tries, then the grade stands / bumps to a human

#: the revival-contract fields the analyst re-emits on a re-characterisation.
_RECHAR_SCHEMA: dict[str, Any] = {
    "purpose": "what the thing does",
    "trigger": "startup | user action | timer | event",
    "method": "GET | POST | navigate | socket | stream",
    "request": "how the request/URL is built (+ payload)",
    "response_use": "how the code consumes the result",
    "expected_response": "what the artwork wants back — format + shape",
    "revival": "concrete plan to serve a stand-in",
}

_RECHAR_SYSTEM = (
    "You are the conservation analyst RE-CHARACTERISING an actionable unknown after an independent "
    "review found your first revival contract WRONG. Read the SOURCE again. KEEP what the review "
    "confirmed, FIX what it flagged as divergent, and ADD what it flagged as absent. Ground every "
    "field in the source — never invent. Return the full corrected revival contract."
)


def grade_characterization(
    contract: dict[str, Any],
    source: str,
    settings: Settings,
    *,
    client: Any = None,
) -> dict[str, Any] | None:
    """Independently grade one revival characterisation against its source. ``None`` on any failure.

    ``contract`` is the recorded revival contract (purpose/method/request/response_use/expected_response/
    revival …); ``source`` is the target's own source when it is a bundle member (the gettext.pl gift),
    else the call-site + surrounding, else "". Returns the grade dict (see :data:`_GRADE_SCHEMA`) with a
    validated ``escalate``."""
    target = str(
        contract.get("url") or contract.get("id") or contract.get("target") or "the target"
    )
    task = (
        f"An analyst characterised the actionable unknown '{target}' and wrote a revival contract "
        "(below, in EVIDENCE.characterization). Grade it against EVIDENCE.source (the target's own "
        "code/text, when present) and any call-site. Is what it claims the thing DOES supported by the "
        "source? Is the LOAD-BEARING judgement (whether its output/behaviour IS the artwork) right? Is "
        "the revival plan plausible for what the source actually does? If not sound, pick the CHEAPEST "
        "escalation that could resolve it: re-read (more of the source), re-reason (re-judge with the "
        "context), needs-runtime (only visible when run), needs-human (a conservator's call)."
    )
    # only the revival contract is graded. The recorded finding also carries the pipeline's own
    # bookkeeping (origin class, liveness status, archive hits, target date, handling …) that no
    # source can confirm; shown to the grader it was graded as claims ("origin 'unknown' contradicts
    # the credited artists", "status 'likely-dead' cannot be verified") and sank sound contracts.
    claims = {k: contract[k] for k in ("url", *_RECHAR_SCHEMA) if str(contract.get(k, "")).strip()}
    evidence = {"characterization": claims, "source": (source or "(no bundled source)")[:9000]}
    out = judge(
        task,
        evidence,
        settings,
        schema=_GRADE_SCHEMA,
        system=_SYSTEM,
        capability=Capability.FINALIZE,
        # a thinking-tier model reasons first: measured 4.5-8k tokens per grade on one net-art work, so
        # 3000 always ended finish_reason=length and paid a wasted call before the judge's re-ask.
        max_tokens=16000,
        client=client,
    )
    if not isinstance(out, dict):
        return None
    if str(out.get("escalate", "")).strip().lower() not in _ESCALATE:
        out["escalate"] = "needs-human"  # an unrecognised escalation defaults to the human
    return out


def grade_recorded(
    contracts: list[dict[str, Any]],
    settings: Settings,
    source_for: Callable[[str], str],
    *,
    client: Any = None,
) -> list[dict[str, Any]]:
    """Grade every recorded revival contract. Returns one record per contract:
    ``{target, grade}`` where ``grade`` is the independent verdict (or ``{"verdict": "ungraded"}`` when
    the judge degraded). ``source_for(target)`` supplies the target's bundled source (or "").

    The caller records each ``grade`` onto the endpoint/manifest and, when ``grade.escalate`` is not
    ``none``, drives the cheapest-first escalation loop (re-read → re-reason → runtime → human)."""
    out: list[dict[str, Any]] = []
    for contract in contracts:
        target = str(contract.get("url") or contract.get("id") or contract.get("target") or "")
        try:
            source = source_for(target) if target else ""
        except Exception:  # a bad reader must not sink the whole eval
            source = ""
        grade = grade_characterization(contract, source, settings, client=client)
        out.append({"target": target, "grade": grade or {"verdict": "ungraded"}})
    return out


def _read_bundle_source(workspace: Workspace, target: str) -> str:
    """The target's OWN bundled source, when it is a member (the backend-script gift), else "".

    Tries the target as a bundle-relative path first (``eden-src/gettext.pl``), then a bounded search
    for its basename across every jail root (a URL-valued endpoint whose script IS bundled, e.g.
    ``http://host/gettext.pl`` → ``gettext.pl`` somewhere in the tree). Path-jailed, texty-only,
    byte-bounded — a binary or an unresolvable external URL yields "" (the grader judges the contract
    alone, the correct outcome for a link with no local ground truth)."""
    if not target:
        return ""
    stem = target.split("?", 1)[0].rstrip("/")
    rel = stem.split("://", 1)[-1]  # drop a scheme+host if present; keep the path
    if "/" in rel and "://" in stem:
        rel = rel.split("/", 1)[1] if "/" in rel else rel  # host/… → …
    base = stem.rsplit("/", 1)[-1]
    for wr in workspace.roots:
        root = Path(wr.path).resolve()
        # 1. the relative path as-is (finds a nested member when the value carries the bundle path)
        for name in (rel.lstrip("/"), base):
            if not name:
                continue
            cand = (root / name).resolve()
            text = _read_texty(cand, root)
            if text is not None:
                return text
        # 2. bounded basename walk (the script is bundled but the value is a URL)
        if base:
            for seen, cand in enumerate(root.rglob(base)):
                if seen >= _RGLOB_BUDGET:
                    break
                text = _read_texty(cand.resolve(), root)
                if text is not None:
                    return text
    # 3. no source of its OWN (a URL endpoint) → find the CALL-SITE: the member that actually
    #    contains the endpoint, so the grader can verify how the request is built/triggered.
    return _find_call_site(workspace, target)


def _read_texty(cand: Path, root: Path) -> str | None:
    """Read ``cand`` as bounded UTF-8 text when it is a real, jailed, non-binary file; else ``None``."""
    try:
        if not (cand.is_file() and cand.is_relative_to(root)) or is_own_record(cand):
            return None
        with cand.open("rb") as fh:
            data = fh.read(_SRC_MAX * 2)
    except (OSError, ValueError):
        return None
    if b"\x00" in data[:2048]:  # a NUL in the head → binary, not source to grade against
        return None
    return data.decode("utf-8", "replace")[:_SRC_MAX]


#: distinctive tokens of an endpoint to locate its call-site in the bundle (a byte-substring search).
_MIN_TOKEN = 5
_STRINGS_RE = re.compile(rb"[\x20-\x7e]{5,}")
_CALLSITE_SCAN_CAP = 4000  # members scanned per endpoint (a runaway backstop, not a real bound)


def _callsite_tokens(target: str) -> list[bytes]:
    """Static, distinctive parts of ``target`` that survive into the calling source even when the URL
    is CONSTRUCTED at runtime: the host and the request script/path filename (``listall.asp``)."""
    stem = target.split("://", 1)[-1].split("?", 1)[0].rstrip("/")
    host = stem.split("/", 1)[0]
    pathfile = stem.rsplit("/", 1)[-1]
    toks = {t for t in (host, pathfile) if len(t) >= _MIN_TOKEN and "." in t}
    return [t.encode("utf-8", "replace") for t in toks]


def _member_text(data: bytes) -> str:
    """``data`` as text when it is texty, else its printable strings joined (a compiled ``.class``/binary
    call-site yields its constant-pool strings — the URL template + surrounding identifiers)."""
    if b"\x00" not in data[:2048]:
        return data.decode("utf-8", "replace")[:_SRC_MAX]
    strings = b"\n".join(_STRINGS_RE.findall(data))
    return strings.decode("latin-1")[:_SRC_MAX]


def _find_call_site(workspace: Workspace, target: str) -> str:
    """The bundle member that CONTAINS ``target`` (its host/path token) — the call-site where the
    request is built. Fast byte-substring scan across jailed members; the first match is read (text or
    extracted strings) and labelled so the grader knows it is the call-site, not the target's own code.
    "" when nothing in the bundle references the endpoint (a genuinely external link → grade on the
    contract alone)."""
    tokens = _callsite_tokens(target)
    if not tokens:
        return ""
    # the whole host/path wins over a lone host: a host token alone also hits every page that merely
    # credits that site (an author comment), which handed the grader a member without the endpoint.
    full = target.split("://", 1)[-1].split("?", 1)[0].rstrip("/").encode("utf-8", "replace")
    hit: tuple[str, bytes] | None = None
    for wr in workspace.roots:
        root = Path(wr.path).resolve()
        for seen, cand in enumerate(root.rglob("*")):
            if seen >= _CALLSITE_SCAN_CAP:
                break
            try:
                if not cand.is_file() or is_own_record(cand):
                    continue
                # bounded read: the scan walks every media file in the bundle
                with cand.open("rb") as fh:
                    data = fh.read(_SRC_MAX * 2)
            except (OSError, ValueError):
                continue
            if full in data or (hit is None and any(tok in data for tok in tokens)):
                hit = (cand.resolve().relative_to(root).as_posix(), data)
                if full in data:
                    break
        if hit is not None and full in hit[1]:
            break
    if hit is None:
        return ""
    label, data = hit
    return f"CALL-SITE (member {label}, where the request is built):\n{_member_text(data)}"


def recharacterize(
    contract: dict[str, Any],
    grade: dict[str, Any],
    source: str,
    settings: Settings,
    *,
    client: Any = None,
) -> dict[str, Any] | None:
    """Re-do a WRONG characterisation on the analyst tier, told exactly what the review flagged.

    The re-read/re-reason step of the escalation: hand the analyst its own contract + the independent
    review's confirmed/divergent/absent points + the source, and get a corrected contract back. Returns
    the corrected contract fields (or ``None`` if there is no source to re-read or the call degrades)."""
    if not source.strip():
        return (
            None  # re-read needs something more to read; an external URL with no local source can't
        )
    review = {
        "your_previous_contract": {k: contract.get(k, "") for k in _RECHAR_SCHEMA},
        "confirmed": grade.get("convergences", []),
        "wrong": grade.get("divergences", []),
        "missing": grade.get("absences", []),
    }
    target = str(contract.get("url") or contract.get("target") or "the target")
    task = (
        f"Your revival contract for '{target}' was graded WRONG by an independent review (below). "
        "Re-read EVIDENCE.source and return a CORRECTED contract that fixes exactly the 'wrong' and "
        "'missing' points while keeping the 'confirmed' ones."
    )
    out = judge(
        task,
        {"review": review, "source": source[:9000]},
        settings,
        schema=_RECHAR_SCHEMA,
        system=_RECHAR_SYSTEM,
        capability=Capability.INVESTIGATE,  # the analyst tier re-does the work (grade stays FINALIZE)
        max_tokens=3000,
        client=client,
    )
    return out if isinstance(out, dict) else None


def escalate(
    contract: dict[str, Any],
    source: str,
    settings: Settings,
    *,
    client: Any = None,
    max_rounds: int = _MAX_ESCALATE_ROUNDS,
) -> dict[str, Any]:
    """Grade a characterisation, then run the CHEAPEST-first escalation loop until it holds or stops.

    Grade → if WRONG with a cheap escalation (re-read / re-reason), the analyst re-characterises and the
    independent grader re-checks; repeat up to ``max_rounds`` (hard stop). ``needs-runtime`` /
    ``needs-human`` are terminal — flagged, never looped (only a runtime or a conservator resolves them).
    Returns ``{contract, grade, rounds, corrected, history}``: the (possibly corrected) contract, the
    FINAL grade, how many re-tries ran, whether a fix was applied, and the verdict trail."""
    grade = grade_characterization(contract, source, settings, client=client) or {
        "verdict": "ungraded"
    }
    history: list[str] = [str(grade.get("verdict", "ungraded"))]
    cur = dict(contract)
    rounds = 0
    corrected = False
    while (
        rounds < max_rounds
        and grade.get("verdict") == "wrong"
        and str(grade.get("escalate", "")).strip().lower() in _CHEAP_ESCALATE
    ):
        if cancel_requested():
            break
        fix = recharacterize(cur, grade, source, settings, client=client)
        if not fix:
            break  # nothing to re-read → the cheap path is exhausted; the grade stands
        cur = {**cur, **{k: v for k, v in fix.items() if str(v).strip()}}
        corrected = True
        grade = grade_characterization(cur, source, settings, client=client) or {
            "verdict": "ungraded"
        }
        rounds += 1
        history.append(str(grade.get("verdict", "ungraded")))
    # cheap options spent but still wrong → hand it up to the conservator (never silently drop it).
    if (
        grade.get("verdict") == "wrong"
        and str(grade.get("escalate", "")).lower() in _CHEAP_ESCALATE
    ):
        grade = {**grade, "escalate": "needs-human"}
    return {
        "contract": cur,
        "grade": grade,
        "rounds": rounds,
        "corrected": corrected,
        "history": history,
    }


#: contract detail keys that mark a finding as an ANALYST CHARACTERISATION worth grading (a bare
#: dead-link with only a URL carries none of these — nothing to reconcile against a source).
_CONTRACT_KEYS = ("purpose", "response_use", "expected_response", "revival", "request")


def _is_contract_finding(f: Finding) -> bool:
    """True when ``f`` is an analyst-produced endpoint characterisation carrying a revival contract.

    The analyst's endpoint judgments merge into ``kb.findings`` as ``dead-link`` findings whose
    ``source_tool`` starts with ``investigate/`` and whose ``detail`` holds the contract (purpose /
    method / request / response_use / expected_response / revival). A deterministic dead-link (a raw
    extracted URL with an empty contract) is skipped — there is nothing to grade."""
    if not str(getattr(f, "source_tool", "")).startswith("investigate"):
        return False
    d = f.detail
    return isinstance(d, dict) and any(str(d.get(k, "")).strip() for k in _CONTRACT_KEYS)


def eval_recorded_contracts(
    kb: IntakeReport,
    workspace: Workspace,
    settings: Settings,
    *,
    on_activity: Callable[[str], None] | None = None,
    client: Any = None,
) -> list[Finding]:
    """Independently grade every recorded revival contract and return the grades as findings.

    The EVAL pass of the actionable-unknown loop: the analyst's endpoint characterisations land in
    ``kb.findings`` as ``dead-link`` findings carrying a revival contract in ``detail``. Grade each one
    against its own bundled source — convergence/divergence/absence + a cheapest-first escalation. One
    ``characterization_eval`` finding per contract (confidence tracks the verdict; ``detail`` carries
    the reconciliation + escalation). Never raises: a degraded judge yields an ``ungraded`` finding."""
    contracts: list[dict[str, Any]] = []
    for f in getattr(kb, "findings", None) or []:
        if not _is_contract_finding(f):
            continue
        d = dict(f.detail)
        origin = str(d.get("origin", "")).strip().lower()
        # runtime = the runtime provisioning its own components (Xtras/CAB auto-download); placeholder =
        # a documentation example / field-default. Neither is an ACTIONABLE unknown to revive — the
        # eval focuses on artwork/library/constructed/unknown endpoints (mirrors the network-scope gate).
        if origin in ("runtime", "placeholder"):
            continue
        d.setdefault("url", d.get("url") or getattr(f, "target_path", "") or d.get("value", ""))
        contracts.append(d)
    if not contracts:
        return []
    if on_activity is not None:
        on_activity(f"eval: grading {len(contracts)} characterisation(s) against source")

    def one(contract: dict[str, Any]) -> Finding | None:
        # each grade is several model calls — a stop must not wait out the rest: a worker that
        # picks up a contract after the stop skips it; grades already finished are kept.
        if cancel_requested():
            return None
        return _grade_one(contract, workspace, settings, on_activity=on_activity, client=client)

    # Contracts are independent: each grade + its own re-read loop runs sequentially inside one
    # worker, the workers overlap. The in-flight model calls are bounded process-wide by the judge's
    # SYNC_LIMITER; the pool never exceeds its allowance either, so no worker sits admitted (past the
    # cancel check) behind the brake and fires a call after a stop. The shared breaker lets every
    # worker skip a dead alias. Collection by index keeps the output in contract order.
    workers = max(1, min(settings.llm.eval_workers, SYNC_LIMITER.allowance, len(contracts)))
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="eval") as pool:
        # a worker thread does not inherit context vars — the cancel probe rides in a copy per task
        futs = [pool.submit(contextvars.copy_context().run, one, c) for c in contracts]
        for i, _ in enumerate(as_completed(futs), 1):
            if on_activity is not None and workers > 1:
                on_activity(f"eval: graded {i}/{len(futs)}")
    return [f for f in (fut.result() for fut in futs) if f is not None]


def _grade_one(
    contract: dict[str, Any],
    workspace: Workspace,
    settings: Settings,
    *,
    on_activity: Callable[[str], None] | None,
    client: Any,
) -> Finding:
    """Grade one contract (grade → cheap escalation loop) into its ``characterization_eval``."""
    target = str(contract.get("url") or "")
    try:
        source = _read_bundle_source(workspace, target)
    except Exception:  # a bad reader must not sink the eval
        source = ""
    rec = escalate(contract, source, settings, client=client)
    grade = rec["grade"]
    verdict = str(grade.get("verdict", "ungraded"))
    escalate_kind = str(grade.get("escalate", "")).strip().lower()
    original = str((rec["history"] or ["ungraded"])[0])
    if rec["corrected"] and on_activity is not None:
        on_activity(f"eval: '{target}' {original} → re-read x{rec['rounds']} → {verdict}")
    tail = f" → escalate:{escalate_kind}" if escalate_kind and escalate_kind != "none" else ""
    if rec["corrected"]:
        tail = f" (was {original}, corrected x{rec['rounds']}){tail}"
    detail: dict[str, object] = {
        "verdict": verdict,
        "original_verdict": original,
        "rounds": rec["rounds"],
        "corrected": rec["corrected"],
        "verdict_trail": rec["history"],
    }
    for k in ("convergences", "divergences", "absences", "escalate", "reason"):
        if k in grade:
            detail[k] = grade[k]
    if rec["corrected"]:
        # the corrected revival contract — the loop's payoff, so the report carries the fixed one.
        detail["corrected_contract"] = {k: rec["contract"].get(k, "") for k in _RECHAR_SCHEMA}
    return Finding(
        kind="characterization_eval",
        layer=Layer.NETWORK,
        summary=f"eval: '{target or 'target'}' characterisation graded {verdict}{tail}",
        detail=detail,
        evidence="independent reflexion grade over the revival contract + its bundled source",
        source_tool="reflexion-eval",
        confidence=_CONF.get(verdict, Confidence.LOW),
        target_path=(target or None),
    )


__all__ = [
    "escalate",
    "eval_recorded_contracts",
    "grade_characterization",
    "grade_recorded",
    "recharacterize",
]
