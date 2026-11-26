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

import re
from typing import Any, Literal

from autopsy.domain.model import Authority, Confidence, Finding, IntakeReport, Layer, NetworkUse
from autopsy.domain.runtime_graph import EdgeRelation
from autopsy.domain.url_hygiene import (
    DISPLAY_SINK,
    REFERENCE_RANK,
    endpoint_host,
    is_doc_url,
    is_endpoint_address,
    is_local_address,
    is_pattern_host,
    is_template_host,
    mechanism_opens,
    member_file_ref,
    names_doc,
    names_namespace,
    safe_urlsplit,
)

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
        if f.layer is Layer.NETWORK
        and f.kind == "dead-link"
        and is_endpoint_address(str(f.detail.get("url") or ""))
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


#: Findings that name a host the work's CODE reaches: a network API / URL loader resolved by the
#: code-semantics layer (``getNetText``/``gotoNetPage``/``URLLoader``/``fopen(http…)``…).
_FETCH_KINDS = frozenset({"fetch-mechanism", "remote-include"})
#: Judged origins that are not the work's traffic at all (``runtime`` is in the discount predicate).
_NOT_THE_WORK = ("runtime", "library", "installer")
#: What an analyst writes in ``method`` when there is no request ("n/a — static text").
_NO_METHOD = ("n/a", "na ", "none", "no ", "not ", "-", "unknown")


#: A mechanism that only loads a network LIBRARY (``require("socket")``, ``use LWP::Simple``).
_MODULE_IMPORT = re.compile(
    r"^\s*(?:package\s+require|require|use|import|include|from)\b", re.IGNORECASE
)


def _prose_seam(seam: str, mechanism: str) -> bool:
    """A seam-causal address that is part of a MESSAGE, not a value the code requests: the literal
    runs on as prose after the address (``"https://h/x for more information."``) or a display /
    logging call holds it."""
    s = seam.strip()
    return bool(DISPLAY_SINK.match(mechanism.strip())) or (
        bool(s) and (any(c.isspace() for c in s) or s.endswith((".", ",", ";")))
    )


def _analyst_fetches(d: dict[str, Any]) -> bool:
    """The analyst judged the endpoint the ARTWORK's and named the request it makes."""
    method = str(d.get("method") or "").strip().lower()
    origin = str(d.get("origin") or "").strip().lower()
    return origin.startswith("artwork") and bool(method) and not method.startswith(_NO_METHOD)


def _components(kb: IntakeReport) -> list[str]:
    """Bundled player/runtime components: opaque subtrees + what the analyst excluded as the
    bundled runtime (``HyperPlayer.app — bundled player runtime`` → ``HyperPlayer.app``)."""
    out = [r.root.rstrip("/") for r in kb.opaque_subtrees if r.root and r.opaque]
    for f in kb.findings:
        if f.kind == "identification":
            raw = str(f.detail.get("bundled_runtime_excluded") or "")
            name = raw.split(" — ")[0].split(" (")[0].strip().strip("/")
            if name and len(name) <= 200:
                out.append(name)
    return out


def _component_of(path: str, components: list[str]) -> str:
    """The bundled component ``path`` lies inside (a path prefix or a path segment), else ``""``."""
    # a citation frame (``label:rel/path:line``) and an absolute path both reduce to segments
    p = "/" + path.replace("\\", "/").replace(":", "/").strip("/") + "/"
    for c in components:
        if f"/{c.replace(':', '/')}/" in p:
            return c.rsplit("/", 1)[-1]
    return ""


def _documentation_members(kb: IntakeReport) -> list[str]:
    """Paths of the shipped Read Me / manual documents (``authored-documentation``)."""
    return [
        str(f.detail.get("path") or f.target_path or "")
        for f in kb.findings
        if f.kind == "authored-documentation" and (f.detail.get("path") or f.target_path)
    ]


def _same_member(a: str, b: str) -> bool:
    """Two spellings of one member (relative node id vs absolute / citation-framed path)."""
    # drop a citation's ``:line[-line]`` locator, then compare by path segments (``label:`` → dir)
    a, b = (re.sub(r":\d+(?:-\d+)?$", "", x).replace(":", "/").rstrip("/") for x in (a, b))
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def classify_network_use(kb: IntakeReport) -> NetworkUse:
    """Decide whether the WORK uses the internet (see :class:`NetworkUse`). Deterministic.

    Only an address the work's code fetches or opens makes ``fetches``; an address that is merely
    written somewhere (a Read Me credit, a PDF's XMP namespace, a plist DTD, a player's About box)
    is ``mentioned``; commodity/namespace/runtime-provisioning hosts and hosts found only inside a
    bundled player or runtime count for nothing — the latter are attributed to that component."""
    from autopsy.domain.behavior import _member_for_target, classify_commodity_members
    from autopsy.domain.commodity_endpoints import classify as commodity
    from autopsy.domain.graph.edges import is_boilerplate_url
    from autopsy.domain.phases.gates import endpoint_discount_reason, runtime_provisioning_hosts
    from autopsy.domain.phases.synthesis import copy_members

    rt_hosts = runtime_provisioning_hosts(kb)
    components = _components(kb)
    members = copy_members(kb)
    # Members a MEMBER-specific commodity signal identifies as a vendored library (a prevalence
    # hash, a version-named library artifact): a URL their (decompiled)
    # code holds is the library's, never the work's fetch — the commodity discount the endpoint
    # table already applies, carried to the member the fetch was read from. Their own code findings
    # do not exempt them (a decompiled library yields code findings too). A bundled RUNTIME subtree
    # is the judged ``opaque_subtrees`` (``_components``), not the structural subtree guess, which
    # can cover the whole copy, the artist's own assembly included; a minified file may be the
    # artist's own bundle (``app.min.js``), so "generated" is no library signal here.
    graph = kb.run_graph
    libraries = (
        {
            m
            for m, sig in classify_commodity_members(kb, code_is_authored=False).items()
            if sig.confidence == "confident"
            and sig.signal in ("prevalence-hash", "library-artifact")
        }
        if graph is not None
        else set()
    )

    # Namespace identifiers: a URL a namespace-named holder keeps (``JsonNamespaceUri = …``) is the
    # same identifier wherever else that SAME source copies it (``elementPrefix = …``), as is a name
    # under a namespace base with a path (``…/2004/07/`` + ``System.Xml``); never a host root.
    # ponytail: prefix match per fetch over its member's namespaces; index by host if a member ever
    # carries thousands of namespace seams.
    def _source(f: Any) -> str:
        d = f.detail if isinstance(f.detail, dict) else {}
        return str(d.get("source_file") or d.get("decompiled_from") or f.target_path or "")

    def _under(seam: str, ns: str) -> bool:
        base = ns.split("://", 1)[-1]
        return seam == ns or ("/" in base.rstrip("/") and ns.endswith("/") and seam.startswith(ns))

    ns_seams = {
        (_source(f), str(f.detail.get("seam")))
        for f in kb.findings
        if isinstance(f.detail, dict)
        and f.detail.get("seam")
        and (
            f.detail.get("behavior_kind") == "namespace-identifier"
            or (f.kind in _FETCH_KINDS and names_namespace(str(f.detail.get("mechanism") or "")))
        )
    }
    # Documentation links: a help/manual URL a library keeps for an editor or an error message
    # (``kDocUrl = "https://docs.…"``), and a base the same source builds such pages from
    # (``BaseURL = "https://docs.…/pkg@2.9/"`` beside ``…/pkg@2.9/manual/X.html``). Mentions.
    doc_seams = {
        (_source(f), str(f.detail.get("seam")))
        for f in kb.findings
        if f.kind in _FETCH_KINDS
        and isinstance(f.detail, dict)
        and is_doc_url(str(f.detail.get("seam") or ""))
    }

    def _doc_link(seam: str, mech: str, src: str, held: object) -> bool:
        # a HELD value only: a call handed a doc-shaped URL (``fetch(".../docs/data.json")``) fetches
        # (the reader's own ``held_literal``; a record from before it falls back to the holder)
        if not (held if isinstance(held, bool) else mech.rstrip().endswith("=")):
            return False
        if is_doc_url(seam) or names_doc(mech):
            return True
        base = seam.rstrip("/") + "/"
        return any(s == src and d.startswith(base) for s, d in doc_seams)

    fetched: dict[str, str] = {}
    opened: dict[str, str] = {}
    installed: dict[str, str] = {}
    mentioned: dict[str, str] = {}
    # the machine itself (a bind address ``0.0.0.0``, ``localhost``, loopback): a local server or
    # a loopback channel, never the internet
    local: dict[str, str] = {}
    computed: dict[str, bool] = {}  # "<operation> in <member>" -> it only navigates (opens)
    owned: dict[str, dict[str, str]] = {}
    # addresses every text sighting of which names a plug-in's install source (``pluginspage=``,
    # an installer package, the browser's install API): a code mechanism holding one installs
    # the plug-in, it does not fetch the work's content
    refs_by_url: dict[str, set[str]] = {}
    for f in kb.findings:
        d = f.detail if isinstance(f.detail, dict) else {}
        if f.kind == "dead-link" and "reference" in d and d.get("url"):
            refs_by_url.setdefault(str(d["url"]), set()).add(str(d.get("reference") or ""))
    install_only = {u for u, refs in refs_by_url.items() if refs == {"install"}}
    # Hosts a text reader read IN CONTEXT (``reference`` = load/link/install/""): how that text uses
    # them decides their class; an analyst's endpoint record never moves them (2026-10-07: a page's
    # plain mention became "fetched" through the analyst's dead-link record).
    text_read = {u.rstrip("/") for u in refs_by_url}
    for f in kb.findings:
        d = f.detail if isinstance(f.detail, dict) else {}
        # a link / window.open / getURL hands the address to the user: the work opens it, never
        # fetches it (classed like a text sighting, ``reference_kind`` → ``link``)
        opens = mechanism_opens(str(d.get("mechanism") or ""))
        if f.kind in _FETCH_KINDS and d.get("via") != "strings":
            # (a URL string in a binary is a literal, not a call — "needs judgment"; it counts
            # only through the analyst's verdict on it, below)
            seam, src = str(d.get("seam") or ""), _source(f)
            if seam and any(s == src and _under(seam, n) for s, n in ns_seams):
                continue  # the identifier itself, or a name in its base namespace (``…/2004/07/X``)
            url = str(d.get("url") or d.get("host") or "")
            if seam and _doc_link(seam, str(d.get("mechanism") or ""), src, d.get("held_literal")):
                host = endpoint_host(seam)
                if is_endpoint_address(host):
                    mentioned.setdefault(host, f"{host}: a documentation link, not fetched")
                continue
        elif f.kind == "dead-link" and _analyst_fetches(d):
            url = str(d.get("url") or "")
            if url.rstrip("/") in text_read:
                continue
        else:
            continue
        host = endpoint_host(url)
        where = str(d.get("decompiled_from") or f.target_path or d.get("member") or "")
        mech = str(d.get("mechanism") or "")
        if is_pattern_host(host):
            # a match pattern (``http://*/*``, ``*.example.com``) filters the pages the browser
            # loads; a pattern with a domain names that domain, a bare ``*`` names nothing
            if host.strip("*."):
                mentioned.setdefault(host, f"{host}: a match pattern, not a fetched address")
            continue
        if f.kind in _FETCH_KINDS and _prose_seam(str(d.get("seam") or ""), mech):
            if not is_template_host(host):
                mentioned.setdefault(host, f"{host}: written in a message ({mech}); not fetched")
            continue
        if is_template_host(host):
            # ``http://$host/x``: the code assembles the address at run time — no fixed address
            if f.kind in _FETCH_KINDS and not _component_of(where, components):
                what = mech or "network operation"
                computed[f"{what} in {where.rsplit('/', 1)[-1] or 'the work'}"[:160]] = opens
            continue
        # the value as written (a seam keeps its path: ``http://count.pl/feed`` is a host's resource)
        if (
            not is_endpoint_address(host)
            or member_file_ref(str(d.get("seam") or url), members)
            or host in rt_hosts
        ):
            continue
        full = url if "://" in url else f"http://{url}"
        if commodity(full) or is_boilerplate_url(full):
            continue  # commodity infrastructure, or a DTD / namespace / schema identifier
        if is_local_address(host):
            local.setdefault(host, f"{host}: the machine itself (local server / loopback)")
            continue
        comp = _component_of(where, components)
        if not comp and where and graph is not None:
            lib = _member_for_target(graph, where)
            comp = lib.rsplit("/", 1)[-1] if lib in libraries else ""
        if str(d.get("seam") or url) in install_only:
            installed.setdefault(host, f"{host}: plug-in install source — {f.summary}"[:240])
        elif comp:  # the bundled player's own traffic, not the work's
            owned.setdefault(comp, {}).setdefault(host, f"{host}: fetched by {comp}")
        elif opens:
            opened.setdefault(host, f"{host}: opened, not fetched — {f.summary}"[:240])
        else:
            fetched.setdefault(host, f"{host}: {f.kind} — {f.summary}"[:240])

    docs = _documentation_members(kb)
    # how a reader tool saw each address used in a member that is the work's (not a Read Me, not a
    # bundled player): the graph keeps it only for the nodes it did not cap away
    finding_ref: dict[str, str] = {}
    member_refs: dict[str, dict[str, str]] = {}  # url -> member -> how that member uses it
    for f in kb.findings:
        d = f.detail if isinstance(f.detail, dict) else {}
        ref = str(d.get("reference") or "")
        where = str(d.get("member") or f.target_path or "")
        if f.kind != "dead-link" or not ref or not where:
            continue
        if any(_same_member(where, doc) for doc in docs) or _component_of(where, components):
            continue
        url = str(d.get("url") or "")
        if REFERENCE_RANK.get(ref, 0) > REFERENCE_RANK.get(finding_ref.get(url, ""), 0):
            finding_ref[url] = ref
        mine = member_refs.setdefault(url, {})
        if REFERENCE_RANK.get(ref, 0) > REFERENCE_RANK.get(mine.get(where, ""), 0):
            mine[where] = ref

    referrers: dict[str, list[str]] = {}
    for e in kb.run_graph.edges if kb.run_graph is not None else []:
        if e.relation is EdgeRelation.CONNECTS:
            referrers.setdefault(e.dst, []).append(e.src)
    for f in kb.findings:
        if f.kind == "dead-link" and isinstance(f.detail, dict):
            where = str(f.detail.get("member") or f.target_path or "")
            if where:
                referrers.setdefault(str(f.detail.get("url") or ""), []).append(where)

    for ep in kb.layers.network.endpoints:
        host = endpoint_host(ep.url)
        if (
            not is_endpoint_address(ep.url, members)
            or is_template_host(host)
            or is_pattern_host(host)
            or is_boilerplate_url(ep.url)
            or endpoint_discount_reason(ep, runtime_hosts=rt_hosts)
            or str(ep.origin).strip().lower().startswith(_NOT_THE_WORK)
        ):
            continue
        refs = referrers.get(ep.url, [])
        comps = {_component_of(r, components) for r in refs}
        names = ", ".join(sorted({r.rsplit("/", 1)[-1] for r in refs})[:3]) or "the bundle"
        node = kb.run_graph.get(ep.url) if kb.run_graph is not None else None
        if refs and len(comps) == 1 and "" not in comps:
            comp = comps.pop()
            owned.setdefault(comp, {}).setdefault(host, f"{host}: only inside {comp}")
            continue
        detail = node.detail if node is not None else {}
        # a Read Me's link to the artist's site is documentation, not the work reaching out: only
        # the members that are the work's own lend the address their load/link use
        per_member = detail.get("references")
        ref = max(
            (
                str(k)
                for m, k in (per_member.items() if isinstance(per_member, dict) else ())
                if not any(_same_member(str(m), d) for d in docs)
                and not _component_of(str(m), components)
            ),
            key=lambda k: REFERENCE_RANK.get(k, 0),
            default="",
        )
        if REFERENCE_RANK.get(finding_ref.get(ep.url, ""), 0) > REFERENCE_RANK.get(ref, 0):
            ref = finding_ref[ep.url]
        # a source member of the work whose CODE holds the address as a literal value (outside
        # comments, licence headers, imports, namespaces and prose — ``reference_kind`` ``code``);
        # another page's <a href> to the same address does not undo it
        uses = {
            **(per_member if isinstance(per_member, dict) else {}),
            **member_refs.get(ep.url, {}),
        }
        code_literal = any(uses.get(r) == "code" and not _component_of(r, components) for r in refs)
        if is_local_address(host):
            # the machine itself — only where the work's code or pages use it (a Read Me's
            # "open http://localhost:8080" is documentation)
            if code_literal or ref in ("load", "link"):
                local.setdefault(host, f"{host}: the machine itself (local server / loopback)")
            continue
        if ref == "install":
            installed.setdefault(
                host, f"{host}: plug-in install source (pluginspage / installer) ({names})"
            )
        elif ref == "load":  # an embedded resource the page/runtime loads by itself
            fetched.setdefault(host, f"{host}: loaded by the page/runtime ({names})")
        elif code_literal:
            fetched.setdefault(host, f"{host}: address literal in source code ({names})")
        elif ref == "link":
            # an <a href> (also in a <noframes> fallback) or a source file's own window.open: the
            # visitor opens it, nothing fetches it
            opened.setdefault(host, f"{host}: hyperlink the work opens on click ({names})")
        else:
            mentioned.setdefault(
                host, f"{host}: named in {names}; no code was found that fetches it"
            )
    for h in fetched:
        opened.pop(h, None)
    for h in (*fetched, *opened):
        installed.pop(h, None)
    for h in (*fetched, *opened, *installed):
        mentioned.pop(h, None)
    for comp_hosts in owned.values():  # a host the work itself also names or fetches is the work's
        for h in list(comp_hosts):
            if h in mentioned or h in fetched or h in opened or h in installed:
                del comp_hosts[h]
    owned = {c: hs for c, hs in owned.items() if hs}
    # Network operations of the work's OWN code with no literal address: the address is computed at
    # run time (user input, a base URL + a path, a preference). The work networks all the same.
    # Only operations the code-semantics readers parsed out of source count; a capability reader's
    # string scan (an ``.exe``'s / a cast's word list) names primitives that may be dead text.
    for f in kb.findings:
        d = f.detail if isinstance(f.detail, dict) else {}
        # the reader says so: a net CALL whose target it saw is computed (not a relative file, not
        # a status query, not a module import). ponytail: readers phrase this differently; JVM /
        # .NET primitives without the phrase are not counted until those readers mark it too.
        if not (
            f.kind == "behavior"
            and d.get("behavior_kind") in ("net-navigation", "network-call")
            and str(d.get("via") or "").startswith("code-semantics")
            and ("computed at runtime" in f.summary or "(dynamic)" in f.summary)
            and not (d.get("host") or d.get("url"))
            and not _MODULE_IMPORT.match(str(d.get("mechanism") or ""))
        ):
            continue
        where = str(d.get("decompiled_from") or f.target_path or d.get("from") or "")
        if _component_of(where, components) or (
            where and graph is not None and _member_for_target(graph, where) in libraries
        ):
            continue
        what = str(d.get("mechanism") or "network operation")
        label = f"{what} in {where.rsplit('/', 1)[-1] or 'the work'}"[:160]
        computed[label] = mechanism_opens(what)
    computed_fetch = any(not nav for nav in computed.values())
    verdict: Literal["none", "mentions-only", "opens", "fetches"] = (
        "fetches"
        if fetched or computed_fetch
        else "opens"
        if opened or computed
        else "mentions-only"
        if mentioned
        else "none"
    )
    return NetworkUse(
        verdict=verdict,
        fetched=list(fetched),
        opened=list(opened),
        mentioned=list(mentioned),
        installed=list(installed),
        local=list(local),
        components={c: list(hs) for c, hs in owned.items()},
        runtime_computed=sorted(computed)[:12],
        evidence=[
            *fetched.values(),
            *opened.values(),
            *installed.values(),
            *mentioned.values(),
            *local.values(),
            *(v for hs in owned.values() for v in hs.values()),
            *(f"address computed at run time: {c}" for c in sorted(computed)[:5]),
        ][:40],
    )


def computed_clause(use: NetworkUse) -> str:
    """ "reaches an address it computes at run time (getNetText in Script 2, …)" — the clause for a
    work whose network operations carry no literal address, ``""`` when there are none."""
    if not use.runtime_computed:
        return ""
    ops = ", ".join(use.runtime_computed[:3]) + (" …" if len(use.runtime_computed) > 3 else "")
    verb = "fetches from" if use.verdict == "fetches" else "opens"
    return f"{verb} an address it computes at run time ({ops})"


#: A word that puts a sentence about networking (the internet, a server, an address).
_NET_WORD = re.compile(
    r"\b(?:internet|network|online|offline|external|remote|web|servers?|hosts?|address(?:es)?"
    r"|endpoints?|urls?)\b",
    re.IGNORECASE,
)
#: A blanket denial of network USE: "no internet", "does not rely on external …", "the count … is
#: 0", "works offline". "No additional external services", "no external installers" deny EXTRA
#: things to set up, not internet use ("no external services are contacted" still denies it). Whether a fetched host must be RECONSTRUCTED is the model's judgement, so a
#: sentence about reconstruction is not checked (``_RECONSTRUCTION``), nor a negated "offline".
_DENIES = re.compile(
    r"\bno\s+(?:(?!(?:additional|extra|further|other|separate|more)\b)\w+\s+){0,4}?"
    r"(?:internet|network|online|external|remote|web|servers?|hosts?|address(?:es)?|endpoints?"
    r"|connections?)(?![\w-])(?!\s+(?:installers?|downloads?|plug-?ins?|software)\b)"
    r"|\b(?:not|n't|never)\s+(?:\w+\s+){0,3}?(?:need|use|require|rely|depend|contact|access|reach"
    r"|fetch|load|connect|call)\w*"
    r"|\b(?:count|number)\b[^.]{0,80}?\b(?:is|are|of|:)\s*(?:0|zero|none)\b"
    r"|(?<!not )(?<!n't )(?<!cannot )\b(?:runs?|works?|functions?|is|entirely|fully)\s+offline\b",
    re.IGNORECASE,
)
_RECONSTRUCTION = re.compile(r"\b(?:reconstruct|restor|rebuil|re-?creat|revive|revival)", re.I)
#: Words that say what KIND of content is fetched: pages a visitor chooses / sample pages, not fixed
#: content. "The fetched pages are not fixed dependencies; they are pages the user enters" is the
#: kind, not a denial of internet use.
FETCH_KIND_WORDS = re.compile(
    r"\b(?:chos[ea]n|chooses?|users?|visitors?|viewers?|samples?|any (?:web )?page"
    r"|whatever|whichever|arbitrary|typed|enter(?:s|ed)?|offered)\b|\bnot\s+(?:a\s+)?fixed\b",
    re.IGNORECASE,
)
#: ... unless the sentence is about the internet as such ("does not use the internet when the
#: visitor …", "runs offline"), not about the fetched content.
_BLANKET_DENIAL = re.compile(r"\b(?:internet|network|online|offline|connection)\b", re.I)
#: A claim that the work reaches out by itself (checked only where the record says it does not).
_AFFIRMS = re.compile(
    r"\b(?:fetch|load|download|contact|connect|request|stream|pull)\w*\b"
    r"|\bmust be (?:reconstructed|served|proxied|restored)\b",
    re.IGNORECASE,
)
_NEGATION = re.compile(
    r"\b(?:no|not|n't|never|none|nothing|without|zero)\b"
    r"|\b0\s+(?:hosts?|address(?:es)?|endpoints?|urls?|connections?)\b",
    re.IGNORECASE,
)
#: A sentence about the hosts the work only NAMES or LINKS ("hosts only mentioned in the
#: documentation are not required", "the linked-out hosts … are mentioned"): its denial is about
#: those, not the work's own fetches. Measured: the one guard that still failed after the retries,
#: in every synthesis pass that ran out of them in a 13-work replay.
_ABOUT_NAMED = re.compile(
    r"\b(?:hosts?|address(?:es)?|urls?|endpoints?|links?|sites?|domains?)\b[^.;]{0,60}?"
    r"\b(?:mention(?:ed|s)?|linked(?:-out)?|link-only|listed|named|opened)\b"
    r"|\b(?:linked-out|link-only)\b|\bonly\s+(?:mentioned|named|listed|linked|opened)\b",
    re.IGNORECASE,
)
_SENTENCES = re.compile(r"(?<=[.!?])\s+|\n+")


def human_network_denial(findings: list[Finding]) -> str:
    """The conservator's sentence that denies network use ("no IP network", "works offline"), or "".

    Read from the HUMAN-authority intake findings (network note, free-text note). It outranks a
    CAPABILITY guessed from strings (a TCP library linked into a player application), never a literal
    address the work's own code fetches."""
    for f in findings:
        if f.authority is not Authority.HUMAN:
            continue
        if f.kind not in ("network-note", "intake-note"):
            continue
        text = str(f.detail.get("network_notes") or f.detail.get("text") or "")
        for sentence in _SENTENCES.split(text):
            if _NET_WORD.search(sentence) and _DENIES.search(sentence):
                return sentence.strip()
    return ""


def network_answer_conflict(text: str, use: NetworkUse) -> str:
    """Why ``text`` (a written answer to "does it need the internet?") contradicts ``use``, or ``""``.

    The classification is read from the work's code and binds the written answer: a model may
    phrase it and judge which fetched hosts matter, never deny it. Checked per sentence: on
    ``fetches`` a blanket denial (a sentence that names no fetched host) conflicts; on ``none`` /
    ``mentions-only`` a sentence claiming the work fetches by itself conflicts. ``opens`` is not
    checked (a link the visitor follows is neither a fetch nor nothing)."""
    # ponytail: wording heuristics per sentence, not a parser; a structured verdict field on the
    # answer is the upgrade if a model phrases around them.
    for sentence in _SENTENCES.split(text or ""):
        low = sentence.lower()
        if not sentence.strip() or not _NET_WORD.search(sentence):
            continue
        if use.verdict == "fetches":
            if (
                _DENIES.search(sentence)
                and not _RECONSTRUCTION.search(sentence)
                and not _ABOUT_NAMED.search(sentence)
                and not any(h.lower() in low for h in use.fetched)
                and (not FETCH_KIND_WORDS.search(sentence) or _BLANKET_DENIAL.search(sentence))
            ):
                return (
                    f"says the work needs no internet ({sentence.strip()[:160]!r}) while its code "
                    + (
                        f"fetches from {len(use.fetched)} host(s): {', '.join(use.fetched[:6])}"
                        if use.fetched
                        else computed_clause(use)
                    )
                )
        elif (
            use.verdict in ("none", "mentions-only")
            and _AFFIRMS.search(sentence)
            and not _NEGATION.search(sentence)
        ):
            return (
                f"says the work reaches the internet ({sentence.strip()[:160]!r}) while no code "
                f"of the work fetches or opens any address (network use: {use.verdict})"
            )
    return ""


def strip_mentioned_hosts(text: str, use: NetworkUse) -> str:
    """``text`` without the hosts ``use`` classes as only MENTIONED (named in a document or a bundled
    module's text, never fetched or opened): a risk or evidence line must not list such a host as a
    dependency. List separators around a dropped host are dropped with it."""
    keep = {h.lower() for h in (*use.fetched, *use.opened)}
    for host in use.mentioned:
        if host.lower() in keep:
            continue
        h = rf"(?<![\w.-]){re.escape(host)}(?:/(?:[^\s,;)]*[^\s,;).])?)?(?![\w-]|\.[\w-])"
        for rx in (rf",\s*{h}", rf"{h}\s*,\s*", rf"\s*\band\s+{h}", h):
            text, n = re.subn(rx, "", text, flags=re.IGNORECASE)
            if n:
                break
    return text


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


__all__ = [
    "FETCH_KIND_WORDS",
    "SCHEMA",
    "build_network_profile",
    "classify_network_use",
    "network_answer_conflict",
    "strip_mentioned_hosts",
]
