"""Shared vocabulary enums — the coarse bands every claim carries.

PURE stdlib (``StrEnum``). NO pydantic, NO framework imports (charter: ``domain/`` stays
framework-free). Kept in a leaf module so it can be imported WITHOUT triggering the rest of the
model package's cross-module wiring (the ``behavior_map`` cycle reuses these enums).

Grounded in DESIGN.md §1B (the host/guest/network conservation model) and §3 / §9.1 (authority).
"""

from __future__ import annotations

from enum import StrEnum


class Layer(StrEnum):
    """The 3-layer host/guest/network conservation model (DESIGN §1B).

    Every finding, dependency, and runbook step is tagged with its layer; the runbook is
    ordered host -> guest -> network, the same order rvmc intervenes downstream.
    """

    HOST = "host"  # what does it run *on*?     base OS/arch, hardware, display (CRT vs LCD)
    GUEST = "guest"  # what *is* the work + launch? runtime, deps, the entry point
    NETWORK = "network"  # what does it reach out to?   backends/URLs (likely dead), protocols


class Confidence(StrEnum):
    """Coarse confidence band carried on every claim (DESIGN §1A: flag every guess)."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Authority(StrEnum):
    """Who owns a fact (DESIGN §3 + §9.1 human Variable-Media intent capture).

    Precedence DETERMINISTIC > HUMAN > LLM_FALLBACK:
      * DETERMINISTIC (parsed from bytes — a header/manifest) owns byte-derivable ground truth and
        HARD-OVERRIDES everything (a PE header beats a conservator's hint about the entry point);
      * HUMAN (a conservator's intake context) owns what bytes CAN'T reveal — artist intent,
        hardware/CRT/peripherals, a dead-server address — and is a STRONG PRIOR elsewhere, beaten
        only by a contradicting deterministic fact;
      * LLM_FALLBACK (an LLM hypothesis) is lowest — used only when nothing better exists.
    """

    DETERMINISTIC = "deterministic"  # parsed from bytes (header/manifest) — owns ground truth
    HUMAN = "human"  # a conservator's intake context — owns what bytes can't reveal (DESIGN §9.1)
    LLM_FALLBACK = "llm-fallback"  # an LLM hypothesis — only when deterministic/human found nothing


#: Authority precedence (higher wins). DETERMINISTIC > HUMAN > LLM_FALLBACK (DESIGN §3 / §9.1).
_AUTHORITY_RANK: dict[Authority, int] = {
    Authority.DETERMINISTIC: 2,
    Authority.HUMAN: 1,
    Authority.LLM_FALLBACK: 0,
}


def authority_rank(authority: Authority) -> int:
    """Precedence of an authority (higher wins) — the single ordering used across the pipeline."""
    return _AUTHORITY_RANK.get(authority, 0)


class JobStatus(StrEnum):
    """Lifecycle of an analysis job."""

    QUEUED = "queued"
    RUNNING = "running"
    #: STEP 1.5 preflight PAUSE — the upload looks like it bundles a runtime installer and the
    #: analysis is holding for the researcher's confirm/cancel (domain/preflight.py). Non-terminal,
    #: non-claimable: the job rests here until POST /jobs/{id}/confirm requeues it (or cancel ends it).
    AWAITING_CONFIRMATION = "awaiting-confirmation"
    DONE = "done"
    DONE_PARTIAL = (
        "done-partial"  # budget/time/no-progress exhaustion — graceful partial (DESIGN §3.3)
    )
    FAILED = "failed"


class CopyRole(StrEnum):
    """Access-copy vs preservation-master is ALWAYS stated (DESIGN §6 field rule)."""

    ACCESS_COPY = "access-copy"
    PRESERVATION_MASTER = "preservation-master"
