"""Identity research: look a carrier's identity clue up in open catalogues (``research_identity``).

The ``identity-clues`` finding holds what the disc says about itself — a volume name, a © line, a
credits text, an owner stamp. Whether that names a known published work, who else catalogued it and
when, is outside the bytes. This tool asks a small set of open, keyless catalogues that offer an API
for exactly this (the Internet Archive item search and Wayback availability, Wikidata entity search,
Open Library search / ISBN), and records each hit as an ``identity-research`` finding at LLM
authority: an external lead with its URL, retrieval date and the clue that matched — never a fact
about this copy, never HUMAN or PUBLISHER.

Sites that refuse automated agents (robots.txt AI-agent bans, bot challenges) are deliberately not
queried. Bounded: calls per session, results per source, a timeout per request, a minimum interval
per host. A query already researched in this job (its findings are in the KB) is answered from the
KB, not re-fetched — the per-job cache that survives session restarts.
"""

from __future__ import annotations

import asyncio
import contextvars
import json
import re
import time
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from autopsy.ai.investigate.deps import _MAX_NOTES, InvestigationDeps
from autopsy.ai.investigate.tools.accumulator import (
    _attach_guidance,
    _checkpoint,
    _merge_findings,
    _untrusted,
)
from autopsy.domain.model import Authority, Confidence, Finding, Layer
from autopsy.domain.phases.synthesis import (
    MAX_HITS_PER_CLUE,
    catalogue_hit_relevant,
    clean_creator,
    work_years,
)

if TYPE_CHECKING:  # bound at registration time; only the annotations need it
    from pydantic_ai import RunContext  # noqa: TID251

_TOOL = "research_identity (open catalogues)"
#: Per-session lookups (each is up to one request per source), results kept per source, request
#: timeout, minimum seconds between two requests to one host, response bytes read.
_MAX_CALLS = 10
_MAX_RESULTS = 5
_TIMEOUT = 15.0
_MIN_INTERVAL = 1.0
_MAX_BODY = 2 * 1024 * 1024
_UA = "artwork-autopsy/identity-research (born-digital art conservation; +https://vmctl.org)"

_SOURCES = ("archive.org", "wikidata", "openlibrary", "wayback")
_ISBN = re.compile(r"^(?:isbn[\s:-]*)?((?:97[89][\s-]?)?\d[\d\s-]{8,15}[\dXx])$", re.I)
_DOMAIN = re.compile(r"(?:https?://)?(?:[\w.+-]+@)?((?:[a-z0-9-]+\.)+[a-z]{2,})(/\S*)?$", re.I)

#: host -> monotonic time of the last request (the per-host rate limit).
# ponytail: process-global, not locked — two concurrent tool calls may both pass the interval check
# once; add an asyncio.Lock per host if that is ever observed to matter.
_last_request: dict[str, float] = {}
#: The current lookup's record of contacted hosts (``kb.identity_research.hosts``), set per call.
_contacted: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar(
    "identity_research_hosts", default=None
)


def _fetch_json(url: str) -> Any:
    """GET ``url`` → parsed JSON (blocking; called in a worker thread). Raises on any failure."""
    req = urllib.request.Request(url, headers={"User-Agent": _UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
        return json.loads(resp.read(_MAX_BODY).decode("utf-8", "replace"))


def _record_host(host: str) -> None:
    hosts = _contacted.get()
    if hosts is not None and host not in hosts:
        hosts.append(host)


async def _get(url: str) -> Any:
    host = urllib.parse.urlsplit(url).netloc
    _record_host(host)  # recorded before the request: an attempt that fails still left the machine
    wait = _last_request.get(host, 0.0) + _MIN_INTERVAL - time.monotonic()
    if wait > 0:
        await asyncio.sleep(wait)
    _last_request[host] = time.monotonic()
    return await asyncio.to_thread(_fetch_json, url)


def _q(params: dict[str, object]) -> str:
    return urllib.parse.urlencode(params, doseq=True)


def _ia_query(query: str) -> str:
    """Every word required (the search ORs bare words, and a ``-`` inside a word reads as NOT):
    Lucene operators become spaces, one-letter fragments go, the rest are ANDed."""
    words = [w for w in re.sub(r'[+\-&|!(){}\[\]^"~*?:\\/]', " ", query).split() if len(w) > 1]
    return " AND ".join(words) or query


async def _archive_org(query: str) -> list[dict[str, str]]:
    url = "https://archive.org/advancedsearch.php?" + _q(
        {
            "q": _ia_query(query),
            "fl[]": ["identifier", "title", "creator", "date", "mediatype", "description"],
            "rows": _MAX_RESULTS,
            "output": "json",
        }
    )
    docs = ((await _get(url)) or {}).get("response", {}).get("docs") or []
    out = []
    for d in docs[:_MAX_RESULTS]:
        ident = str(d.get("identifier") or "")
        if not ident:
            continue
        creator = d.get("creator")
        desc = d.get("description")
        out.append(
            {
                "title": str(d.get("title") or ident),
                "url": f"https://archive.org/details/{ident}",
                # the record's own maker and date, for the report's identity table
                "creator": clean_creator(creator),
                "year": y if (y := str(d.get("date") or "")[:4]).isdigit() else "",
                "snippet": "; ".join(
                    s
                    for s in (
                        clean_creator(creator),
                        str(d.get("date") or "")[:10],
                        str(d.get("mediatype") or ""),
                        " ".join(
                            (
                                desc[0] if isinstance(desc, list) and desc else str(desc or "")
                            ).split()
                        )[:200],
                    )
                    if s
                ),
            }
        )
    return out


async def _wikidata(query: str) -> list[dict[str, str]]:
    url = "https://www.wikidata.org/w/api.php?" + _q(
        {
            "action": "wbsearchentities",
            "search": query[:250],
            "language": "en",
            "uselang": "en",
            "format": "json",
            "limit": _MAX_RESULTS,
        }
    )
    hits = ((await _get(url)) or {}).get("search") or []
    return [
        {
            "title": str(h.get("label") or h.get("id")),
            "url": str(h.get("concepturi") or f"https://www.wikidata.org/wiki/{h.get('id')}"),
            "snippet": str(h.get("description") or ""),
        }
        for h in hits[:_MAX_RESULTS]
        if h.get("id")
    ]


async def _openlibrary(query: str) -> list[dict[str, str]]:
    if isbn := _ISBN.match(query.strip()):
        digits = re.sub(r"[\s-]", "", isbn.group(1))
        book = await _get(f"https://openlibrary.org/isbn/{digits}.json")
        if not isinstance(book, dict) or not book.get("key"):
            return []
        return [
            {
                "title": str(book.get("title") or digits),
                "url": f"https://openlibrary.org{book['key']}",
                "snippet": "; ".join(
                    s
                    for s in (
                        ", ".join(map(str, book.get("publishers") or [])),
                        str(book.get("publish_date") or ""),
                        f"ISBN {digits}",
                    )
                    if s
                ),
            }
        ]
    url = "https://openlibrary.org/search.json?" + _q(
        {
            "q": query,
            "limit": _MAX_RESULTS,
            "fields": "key,title,author_name,first_publish_year,publisher",
        }
    )
    docs = ((await _get(url)) or {}).get("docs") or []
    return [
        {
            "title": str(d.get("title") or d.get("key")),
            "url": f"https://openlibrary.org{d['key']}",
            "creator": ", ".join(map(str, d.get("author_name") or [])),
            "year": str(d.get("first_publish_year") or ""),
            "snippet": "; ".join(
                s
                for s in (
                    ", ".join(map(str, d.get("author_name") or [])),
                    str(d.get("first_publish_year") or ""),
                    ", ".join(map(str, (d.get("publisher") or [])[:3])),
                )
                if s
            ),
        }
        for d in docs[:_MAX_RESULTS]
        if d.get("key")
    ]


async def _wayback(deps: InvestigationDeps, query: str, era: str) -> list[dict[str, str]]:
    m = _DOMAIN.match(query.strip())
    if not m:
        return []
    target = m.group(1) + (m.group(2) or "")
    if deps.prognose_archives is not None:  # the wayback-mcp side-car's CDX triage, when configured
        _record_host("wayback-mcp side-car (queries web.archive.org)")
        verdict = await deps.prognose_archives([target], era)
        rows = verdict.get("results") if isinstance(verdict, dict) else None
        out = []
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and row.get("best_timestamp"):
                ts = str(row["best_timestamp"])
                out.append(
                    {
                        "title": f"{target} captured {ts[:8]}",
                        "url": f"https://web.archive.org/web/{ts}/{row.get('best_variant') or target}",
                        "snippet": f"likelihood {row.get('likelihood')}: {row.get('why') or ''}"[
                            :200
                        ],
                    }
                )
        return out
    url = "https://archive.org/wayback/available?" + _q({"url": target, "timestamp": era or ""})
    snap = ((await _get(url)) or {}).get("archived_snapshots", {}).get("closest") or {}
    if not snap.get("available"):
        return []
    return [
        {
            "title": f"{target} captured {str(snap.get('timestamp'))[:8]}",
            "url": str(snap.get("url")),
            "snippet": f"closest Wayback capture to {era or 'now'} (HTTP {snap.get('status')})",
        }
    ]


def _cached(deps: InvestigationDeps, query: str, source: str, era: str) -> list[Finding]:
    key = query.casefold()
    return [
        f
        for f in deps.kb.findings
        if f.kind == "identity-research"
        and str(f.detail.get("query", "")).casefold() == key
        and f.detail.get("source") == source
        and (source != "wayback" or str(f.detail.get("era", "")) == era)
    ]


async def research_identity(
    ctx: RunContext[InvestigationDeps],
    query: str,
    sources: list[str] | None = None,
    era: str | int = "",
) -> dict:
    """Look ONE identity clue up in open catalogues — what is this work, who made / published it,
    when? Pass the clue itself, short: a title candidate ("<volume name>"), a maker or publisher
    name, "<title> <maker>", an ISBN, or a domain / e-mail / URL from the carrier. ``sources``
    picks from archive.org (Internet Archive items), wikidata (entities), openlibrary (books /
    ISBN), wayback (captures of a domain or URL; ``era`` = the year to look near); default: all
    that fit the query. Returns ``{results: [{source, title, url, snippet}], failed}``.

    Every result is an EXTERNAL lead, not a fact about this copy: cite its URL as an external
    source, say which clue matched and how confident you are (a same-title match by a different
    maker is not this work). Prefer the identity clues the carrier itself holds; research what they
    leave open. A query already researched in this job is answered from the KB."""
    q = " ".join(str(query or "").split())[:300]
    if not q:
        return {"error": "empty query"}
    if not ctx.deps.kb.identity_research.enabled:  # never registered then; a guard, not a path
        return {"error": "external identity research is disabled for this job"}
    _contacted.set(ctx.deps.kb.identity_research.hosts)
    _checkpoint(ctx.deps, f"researching identity: {q[:70]}")
    is_isbn = bool(_ISBN.match(q))
    is_domain = bool(_DOMAIN.match(q)) and " " not in q
    wanted = [s for s in (sources or _SOURCES) if s in _SOURCES]
    if sources is None:  # the defaults that fit the query's shape
        wanted = (
            ["wayback", "archive.org"]
            if is_domain
            else ["openlibrary", "archive.org"]
            if is_isbn
            else ["archive.org", "wikidata", "openlibrary"]
        )
    era_s = str(era or "")
    # per (query, source, era): a source already answered in this job is served from the KB, the
    # rest are fetched (a source that failed or found nothing is asked again)
    cached = {src: got for src in wanted if (got := _cached(ctx.deps, q, src, era_s))}
    todo = [src for src in wanted if src not in cached]
    if todo and ctx.deps.identity_research_calls >= _MAX_CALLS:
        todo = []
        budget_note = (
            f"research budget spent ({_MAX_CALLS} lookups this session) — use what you have"
        )
    else:
        budget_note = ""
    if todo:
        ctx.deps.identity_research_calls += 1
    calls = {
        "archive.org": lambda: _archive_org(q),
        "wikidata": lambda: _wikidata(q),
        "openlibrary": lambda: _openlibrary(q),
        "wayback": lambda: _wayback(ctx.deps, q, era_s),
    }
    retrieved = datetime.now(UTC).date().isoformat()
    results: list[dict[str, str]] = []
    failed: dict[str, str] = {}
    span = work_years(ctx.deps.kb)
    for source in todo:
        try:
            hits = await calls[source]()
        except Exception as exc:  # network / HTTP / JSON: a failed source never fails the lookup
            failed[source] = f"{type(exc).__name__}: {str(exc)[:160]}"
            continue
        results += [
            {"source": source, **h, "retrieved": retrieved}
            for h in hits
            if catalogue_hit_relevant(
                q, h.get("title", ""), h.get("creator", ""), source, h.get("year", ""), span
            )
        ]
    # full-text search ranks unrelated records in (a year, a description word): only hits whose
    # title or creator share a distinctive word with the clue are kept, the best few
    results = results[:MAX_HITS_PER_CLUE]
    findings = [
        Finding(
            kind="identity-research",
            layer=Layer.GUEST,
            # URL and clue in the summary: it is the dedup key, and two records with one title (or
            # one record matched by two clues) are distinct evidence
            summary=f"{r['source']}: {r['title']}"
            + (f" — {r['snippet']}" if r.get("snippet") else "")
            + f" <{r['url']}> [clue {q!r}]",
            detail={**r, "query": q, "era": era_s},
            evidence=f"external catalogue search ({r['source']}) for the identity clue {q!r}",
            source_tool=_TOOL,
            confidence=Confidence.LOW,
            authority=Authority.LLM_FALLBACK,
        )
        for r in results
    ]
    if findings:
        _merge_findings(ctx.deps.kb, findings)
    if len(ctx.deps.notes) < _MAX_NOTES:
        ctx.deps.notes.append(
            {
                "kind": "note",
                "summary": f"identity research {q[:80]!r}: {len(results)} external hit(s)"
                + (f" — first: {results[0]['title'][:80]} {results[0]['url']}" if results else ""),
                "citation": results[0]["url"] if results else "research_identity",
            }
        )
    results += [
        {k: str(f.detail.get(k, "")) for k in ("source", "title", "url", "snippet", "retrieved")}
        for got in cached.values()
        for f in got
    ]
    return _untrusted(
        _attach_guidance(
            ctx.deps,
            {
                "query": q,
                "results": results,
                "failed": failed,
                "cached": sorted(cached),
                "note": budget_note
                or "external sources (LLM-gathered, not the work's own words): cite the URL and "
                "your confidence; a matching title alone is not proof this copy is that work",
            },
        )
    )
