"""Falsification against the oracle (Tier B1) — make a revival claim REFUTABLE, so an only-visible-
when-run assumption stops being a terminal label the analyst asserts on faith.

``reason.reflexion`` grades a revival contract against its own BUNDLED SOURCE (static evidence). This
pass grades it against an EXTERNAL ORACLE — ground truth the source cannot provide:

  * ARCHIVE-REPLAY (implemented). The analyst's contract records a CLAIMED archive belief
    (``archived`` + snapshot/mimetype) and a ``serve-from-archive`` recovery. The Internet Archive is
    ground truth for that claim. Independently prognose the endpoint; a recovery that ASSUMES a capture
    the archive never took is REFUTED — the over-trust failure, where the analyst asserted an archive
    it could not have seen. A live capture the analyst dismissed is a REVISION (recovery IS possible).
  * RUNTIME VM (seam only). Boot the work under rvmc and observe the claimed behaviour. This is the
    unique oracle autopsy owns but does not yet reach; the autopsy->rvmc experiment channel is a
    separate build. The seam is this module + the reasoner port — a sibling ``falsify_via_runtime``
    lands behind it without touching callers.

Deterministic: the archive prognosis is a CDX sweep and the refute/confirm logic is rules — no LLM, no
marking-own-homework. Never raises: a degraded/absent oracle yields no finding for that contract (the
claim simply stays un-falsified, i.e. still needs-runtime).
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.orchestration.context import cancel_requested

_log = logging.getLogger(__name__)

#: Oracle label carried on every falsification finding's ``detail`` (which ground truth was consulted).
_ARCHIVE_ORACLE = "archive-replay"

#: verdict → confidence in the FALSIFICATION result (mirrors reflexion: a sound verdict is a firm fact).
_CONF: dict[str, Confidence] = {
    "refuted": Confidence.HIGH,  # a confirmed refutation — the recovery plan is broken; act on it
    "confirmed": Confidence.HIGH,  # the archive backs the serve-from-archive plan
    "revised": Confidence.MEDIUM,  # a capture the analyst missed — recovery is actually possible
    "confirmed-needs-runtime": Confidence.MEDIUM,  # agree: not archivable → genuinely a runtime job
    "uncertain": Confidence.LOW,
}

#: the action each verdict escalates to (kept generic — the runbook/handoff consumes it).
_ESCALATE: dict[str, str] = {
    "refuted": "needs-runtime-capture",  # no archive → capture it live or fabricate a stub
    "confirmed": "none",
    "revised": "use-archive",
    "confirmed-needs-runtime": "needs-runtime",
    "uncertain": "needs-runtime",
}


def _is_network_contract(f: Finding) -> bool:
    """True when ``f`` is an analyst-recorded endpoint revival contract (a ``dead-link`` from
    ``investigate`` carrying a URL). A deterministic raw URL (no ``investigate`` provenance) is skipped
    — there is no recovery claim to falsify."""
    if not str(getattr(f, "source_tool", "")).startswith("investigate"):
        return False
    d = f.detail
    return isinstance(d, dict) and bool(str(d.get("url", "")).strip())


def _entry_for(
    prognosis: dict[str, Any], url: str, *, single: bool = True
) -> dict[str, Any] | None:
    """Pull the per-URL prognosis record out, tolerant of backend shape: ``{"results": [{url,...}]}``,
    ``{url: {...}}``, or — when only this URL was asked (``single``) — a single unlabelled result.
    Returns None when the URL has no record."""
    results = prognosis.get("results")
    if isinstance(results, list):
        for e in results:
            if isinstance(e, dict) and str(e.get("url", "")).strip() == url:
                return e
        if single and len(results) == 1 and isinstance(results[0], dict):
            return results[0]
    inner = prognosis.get(url)
    return inner if isinstance(inner, dict) else None


def _oracle_state(entry: dict[str, Any]) -> str:
    """Normalise a prognosis record → ``yes`` | ``weak`` | ``no`` | ``unknown`` (does a usable archive
    capture exist?). Prefers an explicit ``likelihood``; falls back to an ``archivable`` bool."""
    lk = str(entry.get("likelihood", "")).strip().lower()
    if lk in ("high", "medium"):
        return "yes"
    if lk == "low":
        return "weak"
    if lk == "none":
        return "no"
    if "archivable" in entry:
        return "yes" if entry.get("archivable") else "no"
    return "unknown"


def _verdict(claimed_archived: bool, oracle: str) -> str | None:
    """Reconcile the analyst's CLAIMED archive recovery against the oracle state → a verdict, or None
    when the oracle gave no usable signal (nothing to record)."""
    if oracle == "unknown":
        return None
    if claimed_archived:
        return {"yes": "confirmed", "no": "refuted", "weak": "uncertain"}[oracle]
    # the analyst did NOT claim an archive: a real capture is a revision; otherwise we simply agree it
    # is not archivable, which confirms the endpoint genuinely needs a runtime capture.
    return "revised" if oracle == "yes" else "confirmed-needs-runtime"


PrognoseFn = Callable[[list[str], str], Awaitable[dict[str, Any]]]


async def falsify_recorded_contracts(
    kb: IntakeReport,
    *,
    prognose: PrognoseFn | None = None,
    on_activity: Callable[[str], None] | None = None,
) -> list[Finding]:
    """Independently falsify every network revival contract against the ARCHIVE oracle and return the
    verdicts as ``falsification`` findings. One finding per contract the oracle could speak to; a
    contract the oracle cannot reach (no backend / no record) yields nothing (still un-falsified).

    Deterministic and never-raising: a transport failure on one endpoint is logged and skipped, the
    rest proceed. When ``prognose`` is None (no archive backend) this returns ``[]`` immediately — the
    claims stay needs-runtime, which is the honest state without an oracle."""
    if prognose is None:
        return []
    contracts = [
        f
        for f in (getattr(kb, "findings", None) or [])
        if _is_network_contract(f)
        and str(f.detail.get("origin", "")).strip().lower() not in ("runtime", "placeholder")
    ]
    if not contracts:
        return []
    if on_activity is not None:
        on_activity(
            f"falsify: testing {len(contracts)} recovery claim(s) against the archive oracle"
        )

    # The most important claims first, at most _MAX_CLAIMS of them: a claimed archive recovery (the
    # refutable claim) before a dismissed one, the work's own endpoints before observed-unjudged
    # ones. Then ONE prognosis per (host, era): the oracle sweeps a host once for any number of its
    # URLs, and asking it per URL repeated the same sweep 547 times for one host (76 min).
    contracts.sort(key=_importance)
    skipped = len(contracts) - _MAX_CLAIMS
    contracts = contracts[:_MAX_CLAIMS]
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in contracts:
        url = str(f.detail.get("url", "")).strip()
        groups.setdefault((_host(url), str(f.detail.get("target_date") or "")), []).append(f)
    if skipped > 0:
        _log.info("falsify: %d lower-ranked claim(s) beyond %d not tested", skipped, _MAX_CLAIMS)

    findings: list[Finding] = []
    for (_host_key, era), group in groups.items():
        if cancel_requested():
            break
        urls = list(dict.fromkeys(str(f.detail.get("url", "")).strip() for f in group))
        try:
            prognosis = await prognose(urls, era)
        except Exception as exc:  # a dead backend on one host must not sink the pass
            _log.debug("falsify: prognosis failed for %s (%s)", urls[:3], exc)
            continue
        findings += [
            r for f in group if (r := _falsification(f, prognosis, len(urls), on_activity))
        ]
    return findings


#: Claims tested per job, most important first (see ``_importance``).
_MAX_CLAIMS = 100
#: Endpoint origins in order of importance: the work's own first, runtime noise last.
_ORIGIN_RANK = {"artwork": 0, "constructed": 1, "unknown": 2, "library": 3}


def _importance(f: Finding) -> tuple[int, int]:
    d = f.detail
    origin = str(d.get("origin", "")).strip().lower()
    return (0 if d.get("archived") else 1, _ORIGIN_RANK.get(origin, 4))


def _host(url: str) -> str:
    from urllib.parse import urlsplit

    try:
        return (urlsplit(url if "://" in url else f"http://{url}").hostname or "").lower()
    except ValueError:
        return ""


def _falsification(
    f: Finding,
    prognosis: Any,
    batch: int,
    on_activity: Callable[[str], None] | None,
) -> Finding | None:
    """The verdict on ONE recorded contract from its host's prognosis, or ``None`` when the oracle
    has no usable record for it."""
    d = f.detail
    url = str(d.get("url", "")).strip()
    claimed = bool(d.get("archived"))
    era = str(d.get("target_date") or "")
    entry = _entry_for(prognosis, url, single=batch == 1) if isinstance(prognosis, dict) else None
    if entry is None:
        return None
    oracle = _oracle_state(entry)
    verdict = _verdict(claimed, oracle)
    if verdict is None:
        return None
    likelihood = str(entry.get("likelihood", "") or ("archivable" if oracle == "yes" else "none"))
    best = str(entry.get("best_timestamp", "") or entry.get("best_variant", "") or "")
    escalate = _ESCALATE.get(verdict, "needs-runtime")
    if on_activity is not None and verdict in ("refuted", "revised"):
        on_activity(f"falsify: '{url}' recovery {verdict} (archive likelihood={likelihood})")
    return Finding(
        kind="falsification",
        layer=Layer.NETWORK,
        summary=(
            f"falsify: '{url}' serve-from-archive {verdict} "
            f"(claimed_archived={claimed}, archive likelihood={likelihood})"
        )[:400],
        detail={
            "verdict": verdict,
            "oracle": _ARCHIVE_ORACLE,
            "endpoint": url,
            "claimed_archived": claimed,
            "archive_likelihood": likelihood,
            "archive_best": best,
            "escalate": escalate,
            "experiment": f"wayback prognosis over {url}" + (f" near {era}" if era else ""),
        },
        evidence=f"independent archive-oracle prognosis over the recorded revival contract ({url})",
        source_tool="falsify-archive",
        confidence=_CONF.get(verdict, Confidence.LOW),
        target_path=(url or None),
    )


__all__ = ["falsify_recorded_contracts"]
