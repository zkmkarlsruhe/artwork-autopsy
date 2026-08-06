"""Build ``analysis/network-config.json`` — the autopsy→rvmc network handoff (schema 1).

The dead-backend retrospective: the transport (a Director ``getNetText`` raw-socket fetch that ignores
the WinInet proxy) was fully present in the decompiled Lingo, but autopsy never carried a transport
VERDICT through to the VM layer, so a human re-derived it with tcpdump. This module folds the
transport contract the analyst judged (per-endpoint, in ``reason/investigate.py``) plus the
run-mode-driven deterministic hints into ONE machine-readable profile rvmc consumes directly.

Schema 1 (shared with vmctl-core — keys align with rvmc's plugin ``wbc:`` map, NO adapter):

    { "schema": 1,
      "transport": {"mode": "transparent|wininet_proxy|mixed", "ports": [80],
                    "reconstruct_host_header": true, "reason": "...", "evidence": "label:path:line"},
      "wbc": {"target_date": "20010115", "target_date_source": "archive|human|authoring-era",
              "https": false, "follow_redirects": true, "clean_content": true, "live_fallback": false},
      "dns": {"wildcard": true, "seed_hosts": [...]},
      "endpoints": [ /* per-endpoint revival contracts */ ],
      "confidence": "low|medium|high" }

Pure domain + stdlib. Reads the projected manifest (``kb.layers.network.endpoints`` + the ``dead-link``
findings that carry the full contract); never re-runs a tool. The run mode that decides
raw_socket-vs-proxy_aware is reused from ``runtime-dispatch``/``director_cast`` output via
``net_probe.run_mode_from_runtime`` — NEVER re-derived from a file extension (the guard).
"""

from __future__ import annotations

from typing import Any

from autopsy.domain.model import Confidence, IntakeReport, Layer
from autopsy.domain.url_hygiene import safe_urlsplit

SCHEMA = 1

#: Transport verdict -> the rvmc intercept mode. ``raw_socket`` (own DNS + socket, ignores the system
#: proxy) needs a TRANSPARENT iptables intercept; ``proxy_aware`` (WinInet / host browser) just needs
#: a WinInet proxy. Both present across a work's endpoints -> ``mixed``.
_MODE_OF_TRANSPORT: dict[str, str] = {
    "raw_socket": "transparent",
    "proxy_aware": "wininet_proxy",
}

#: target_date_source priority — an archive capture date beats a year found in the work beats the
#: authoring-era guess (the analyst's provenance ranking; we pick the highest-priority one present).
_DATE_SOURCE_RANK: dict[str, int] = {"archive": 3, "human": 2, "authoring-era": 1}


def _host_of(url: str) -> str:
    """Best-effort host for a URL/endpoint string (scheme optional)."""
    u = (url or "").strip()
    if not u:
        return ""
    parts = safe_urlsplit(u if "://" in u else "//" + u)
    if parts is None:
        return ""
    return (parts.hostname or "").strip().lower()


def _endpoint_findings(kb: IntakeReport) -> list[dict[str, Any]]:
    """The analyst's per-endpoint revival contracts (``dead-link`` NETWORK findings), full detail."""
    return [
        f.detail
        for f in kb.findings
        if f.layer is Layer.NETWORK and f.kind == "dead-link" and f.detail.get("url")
    ]


def _work_run_mode(kb: IntakeReport) -> str:
    """The work-level RUN MODE, reused from the detectors (``runtime-dispatch``/``director_cast``), never
    the extension. Returns a :data:`NET_TRANSPORT` key (``projector``/``plugin``/…) or ``"unknown"``.

    A hosted mode (plugin/browser/applet) wins if present at all — a browser-mediated engine proxies
    every fetch regardless of any sibling projector.
    """
    # net_probe is the framework-free SHARED probe (stdlib only); import lazily so this domain module
    # keeps a clean module-load surface (it owns the run-mode→transport vocabulary, reused not copied).
    from autopsy.readers.net_probe import run_mode_from_runtime

    modes: set[str] = set()
    for f in kb.findings:
        if f.detail.get("kind") == "projector":
            modes.add("projector")
        rm = f.detail.get("run_mode")
        if isinstance(rm, str) and rm not in ("", "unknown"):
            modes.add(rm)
        for key in ("suggested_engine", "runtime", "identified"):
            v = f.detail.get(key)
            if isinstance(v, str):
                m = run_mode_from_runtime(v)
                if m != "unknown":
                    modes.add(m)
    for hosted in ("browser", "plugin", "applet", "extension", "hosted"):
        if hosted in modes:
            return hosted
    for standalone in ("projector", "standalone", "player", "application"):
        if standalone in modes:
            return standalone
    return "unknown"


#: Origins that are COMMODITY (runtime/library/installer/placeholder) — their endpoints are
#: boilerplate, NOT the artwork's own network behaviour, so they must NOT drive the work-level
#: transport verdict (autopsy's commodity-vs-authored doctrine: deterministic EXTRACTS, analyst
#: JUDGES artwork vs runtime). ``artwork`` / ``unknown`` / ``constructed`` DO drive the verdict.
_COMMODITY_ORIGINS = ("runtime", "library", "installer", "placeholder")


def _drives_verdict(origin: str) -> bool:
    """True if an endpoint's judged origin should drive the work-level transport verdict — i.e. it is
    the ARTWORK's own traffic, not commodity runtime/library/installer/placeholder boilerplate."""
    o = (origin or "").strip().lower()
    return not any(o.startswith(c) for c in _COMMODITY_ORIGINS)


def _verdict_transports(eps: list[dict[str, Any]]) -> set[str]:
    """Transports that drive the WORK verdict: the analyst-classified NON-commodity endpoints only.

    Deliberately NOT a blind union across every finding's ``net_call_blocks`` — a proxy_aware runtime
    updater helper block must not flip an otherwise raw_socket artwork to ``mixed`` (the doctrine: the
    analyst judges artwork-vs-runtime; deterministic block hints only guide, they never decide). The
    per-block transport hints stay in the findings for the analyst; they do not enter the verdict here.
    """
    artwork = [d for d in eps if _drives_verdict(str(d.get("origin", "")))]
    return {
        str(d.get("transport"))
        for d in artwork
        if str(d.get("transport")) in ("raw_socket", "proxy_aware")
    }


def _mode_from_transports(transports: set[str], run_mode: str) -> str:
    """Reduce the observed endpoint transports (+ the run-mode default) to a single intercept mode."""
    from autopsy.readers.net_probe import NET_TRANSPORT

    modes = {_MODE_OF_TRANSPORT[t] for t in transports if t in _MODE_OF_TRANSPORT}
    if not modes:
        # No per-endpoint/blocks verdict — fall back to the run-mode default (the guard's axis).
        default = NET_TRANSPORT.get(run_mode)
        if default in _MODE_OF_TRANSPORT:
            return _MODE_OF_TRANSPORT[default]
        return "transparent"  # period art overwhelmingly reaches the net via raw sockets
    if len(modes) > 1:
        return "mixed"
    return next(iter(modes))


def _ports(mode: str, https: bool) -> list[int]:
    """The intercept ports for a mode. ``transparent`` + ``mixed`` ALWAYS keep 80 (the raw-socket
    side needs the :80 transparent DNAT); 443 is ADDED only when an https endpoint exists — never
    dropping 80 in mixed. Pure ``wininet_proxy`` (no raw side) uses 443 when https, else 80."""
    if mode == "wininet_proxy":
        return [443] if https else [80]
    ports = [80]
    if https:
        ports.append(443)
    return ports


def _pick_target_date(eps: list[dict[str, Any]]) -> tuple[str, str]:
    """Highest-priority (date, source) across endpoints: archive-date > human year > authoring era."""
    best: tuple[int, str, str] = (0, "", "")
    for d in eps:
        date = str(d.get("target_date") or "").strip()
        if not date:
            continue
        src = str(d.get("target_date_source") or "").strip().lower()
        rank = _DATE_SOURCE_RANK.get(src, 0)
        if rank > best[0]:
            best = (rank, date, src)
    return best[1], best[2]


def build_network_profile(kb: IntakeReport) -> dict[str, Any]:
    """Assemble the schema-1 ``network-config.json`` dict from the projected manifest. Never raises."""
    eps = _endpoint_findings(kb)
    run_mode = _work_run_mode(kb)

    # Work-level transport = the ARTWORK's own (analyst-classified, non-commodity) endpoints, NOT a
    # blind union across every finding — a runtime helper's proxy_aware block must not flip the verdict.
    transports = _verdict_transports(eps)
    mode = _mode_from_transports(transports, run_mode)
    reconstruct = mode in ("transparent", "mixed")

    # Evidence + reason: prefer an artwork endpoint's citation; fall back to the run mode.
    artwork = [d for d in eps if str(d.get("origin", "")).lower().startswith("artwork")] or eps
    evidence = ""
    for d in artwork:
        member = str(d.get("member") or "")
        if member:
            evidence = member
            break
    reason = (
        f"run mode = {run_mode}; endpoint transports = "
        f"{sorted(transports) or ['(none observed)']} -> {mode}"
    )

    target_date, target_date_source = _pick_target_date(eps)
    https = any(
        _host_of(str(d.get("url", ""))) and str(d.get("url", "")).lower().startswith("https")
        for d in eps
    )
    clean_content = any(bool(d.get("clean_content")) for d in eps)
    wildcard = any(bool(d.get("wildcard_dns")) for d in eps)

    # Seed DNS with the AUTHORED (non-commodity) hosts only — the commodity-vs-authored verdict, not the
    # ``artwork`` evidence-preference list (which falls back to ALL endpoints and would seed a runtime/
    # library/installer host). No authored endpoint -> no seed (never seed commodity boilerplate).
    authored = [d for d in eps if _drives_verdict(str(d.get("origin", "")))]
    seed_hosts = sorted({h for d in authored if (h := _host_of(str(d.get("url", ""))))})

    endpoints_out: list[dict[str, Any]] = []
    for d in eps:
        endpoints_out.append(
            {
                "url": str(d.get("url", "")),
                "origin": str(d.get("origin", "")),
                "transport": str(d.get("transport", "")),
                "constructed": bool(d.get("constructed")),
                "trigger": str(d.get("trigger", "")),
                "method": str(d.get("method", "")),
                "request": str(d.get("request", "")),
                "expected_response": str(d.get("expected_response", "")),
                "revival": str(d.get("revival", "")),
                "target_date": str(d.get("target_date", "")),
                "target_date_source": str(d.get("target_date_source", "")),
                "wildcard_dns": bool(d.get("wildcard_dns")),
                "clean_content": bool(d.get("clean_content")),
                "archived": bool(d.get("archived")),
                "archive_snapshot": str(d.get("archive_snapshot", "")),
                "member": str(d.get("member", "")),
            }
        )

    conf = kb.confidence.value if isinstance(kb.confidence, Confidence) else str(kb.confidence)

    return {
        "schema": SCHEMA,
        "transport": {
            "mode": mode,
            "ports": _ports(mode, https),
            "reconstruct_host_header": reconstruct,
            "reason": reason,
            "evidence": evidence,
        },
        "wbc": {
            "target_date": target_date,
            "target_date_source": target_date_source,
            "https": https,
            "follow_redirects": True,
            "clean_content": clean_content,
            "live_fallback": False,
        },
        "dns": {
            "wildcard": wildcard,
            "seed_hosts": seed_hosts,
        },
        "endpoints": endpoints_out,
        "confidence": conf,
    }


__all__ = ["SCHEMA", "build_network_profile"]
