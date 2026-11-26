"""Internet-Archive tools: cheap CDX triage (``check_archive``) and the expensive WAYBACK SPECIALIST
spawn (``resolve_archive``) — bounded so a dead-endpoint cluster can't eat the whole wall-clock.

Split out of the former monolithic ``investigate.py`` (module-split P1). ``RunContext`` is bound at
registration time (see :mod:`autopsy.ai.investigate.tools`)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from autopsy.ai.investigate.deps import _MAX_NOTES, InvestigationDeps
from autopsy.ai.investigate.tools.accumulator import _attach_guidance, _checkpoint, _untrusted

if TYPE_CHECKING:  # bound at registration time; only the annotations need it
    from pydantic_ai import RunContext  # noqa: TID251

#: Per-session cap on WAYBACK SPECIALIST spawns. Each ``resolve_archive`` is a ~180s sub-agent; a
#: work with a cluster of dead academic endpoints (5 host.example.ac.uk endpoints) would otherwise let the
#: analyst chain them until the job wall-clock is exhausted and it hard-fails. Past this, the tool
#: fast-returns and the analyst infers remaining endpoints from code.
_MAX_RESOLVE_ARCHIVE = 5


# ``era`` is ``str | int``: the model often emits a bare year (``2001``), and strict-validating
# providers (Groq) 400 a number against a ``str``-only schema before our ``str(era)`` coercion can
# run — killing the session. Accepting both lets the schema pass whichever type the model emits;
# the body normalizes to ``str`` regardless. Lenient providers (GWDG) never exposed this.
async def check_archive(
    ctx: RunContext[InvestigationDeps], urls: list[str], era: str | int = ""
) -> dict:
    """CHEAP triage — which of these dead endpoints did the Internet Archive actually capture, and
    roughly how well? ONE fast CDX sweep over the whole cluster, NOT the expensive per-URL resolve.

    Call this ONCE with a batch of artwork endpoints (ideally all on the same host) BEFORE
    ``resolve_archive``. Returns per-url ``{archivable, likelihood: high|medium|low|none,
    best_timestamp, best_variant, why}``. Then call ``resolve_archive`` ONLY on the ``high``/
    ``medium`` ones; ``none`` was never archived (skip it — infer the response from the code).
    It is cheap (~1s) — prefer it over guessing which URLs are worth resolving."""
    eps = [str(u).strip() for u in (urls or []) if str(u).strip()]
    _checkpoint(ctx.deps, f"check_archive: {', '.join(eps[:3])[:120]}")
    if not eps:
        return {"ok": False, "error": "no urls given"}
    if ctx.deps.prognose_archives is None:
        return {
            "ok": False,
            "note": "no archive backend — infer expected responses from the code",
        }
    out = await ctx.deps.prognose_archives(eps, str(era))
    return _untrusted(_attach_guidance(ctx.deps, out if isinstance(out, dict) else {"ok": False}))


async def resolve_archive(
    ctx: RunContext[InvestigationDeps],
    endpoint: str,
    era: str | int = "",
    response_use: str = "",
) -> dict:
    """Ask the WAYBACK SPECIALIST what a dead ARTWORK endpoint originally served — the ground
    truth for revival. Call this for each artwork-essential endpoint once you know the era and
    how the work consumes the response (``response_use``). The specialist queries the Internet
    Archive (snapshots → closest → fetch the raw bytes) and returns whether it was archived, the
    content-type, a fetchable snapshot, and what a stand-in must serve. Returns
    {"archived": false, ...} if never archived / no backend — then rely on your code inference.
    Use SPARINGLY (once per real endpoint); it is a spawned sub-agent, not a cheap lookup."""
    ep = str(endpoint).strip()
    if not ep:
        return {"error": "empty endpoint"}
    _checkpoint(ctx.deps, f"resolve_archive: {ep[:70]}")
    if ctx.deps.kb.network_scope_required and not ctx.deps.kb.network_scoped:
        # Too many endpoints to auto-judge — the researcher must scope first (not an automated call).
        return {
            "archived": False,
            "note": (
                "network scope requires the researcher to select artwork-essential endpoints — "
                "this run does not auto-resolve them (they are recorded in the network layer)"
            ),
        }
    if ctx.deps.spawn_wayback is None:
        return {
            "archived": False,
            "note": "no archive backend — infer the expected response from how the code consumes it",
        }
    if ctx.deps.resolve_archive_calls >= _MAX_RESOLVE_ARCHIVE:
        # Budget spent — a URL cluster must not let the specialist eat the whole wall-clock.
        return {
            "archived": False,
            "note": (
                f"resolve budget spent ({_MAX_RESOLVE_ARCHIVE} archive spawns) — "
                "infer the remaining endpoints' responses from how the code consumes them"
            ),
        }
    ctx.deps.resolve_archive_calls += 1
    verdict = await ctx.deps.spawn_wayback(ep, str(era), str(response_use))
    # record the ground truth so a cancel/death keeps it (a resolved response = revival-critical)
    if isinstance(verdict, dict) and len(ctx.deps.notes) < _MAX_NOTES:
        ctx.deps.notes.append(
            {
                "kind": "note",
                "summary": f"archive[{ep[:80]}]: archived={verdict.get('archived')} "
                f"mime={verdict.get('mimetype', '')} — {str(verdict.get('revival', ''))[:200]}",
                "citation": str(verdict.get("snapshot_url", "") or "wayback"),
            }
        )
    return _untrusted(
        _attach_guidance(
            ctx.deps, dict(verdict) if isinstance(verdict, dict) else {"archived": False}
        )
    )
