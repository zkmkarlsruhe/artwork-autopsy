"""SYNTHESIS — the four questions the finished report has to answer, checked against itself.

Every earlier phase writes its own slice and nothing reads the assembled whole. That is how one
real report came to assert "uncontrolled network calls" on page one while its own network layer
said "No outbound endpoints detected" — both sentences were correctly produced, and nothing in the
pipeline was ever in a position to notice they cannot both be true.

This module supplies the DETERMINISTIC half: it puts statements that never otherwise meet side by
side, as a fact table. The judging is the agent's (house rule: tools extract generic signals, the
agent judges) and the deciding is the researcher's. Nothing here classifies an artwork, and nothing
here is keyed to a kind of work — it only reports what the KB already holds, paired up.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from typing import Any

from autopsy.domain.enums import AnswerStatus
from autopsy.domain.graph.projection import is_default_base_vm, specific_runtime_label
from autopsy.domain.model import (
    SYNTHESIS_QUESTIONS,
    Authority,
    Contradiction,
    Finding,
    IntakeReport,
    NetworkUse,
    Runbook,
    SynthesisAnswer,
    SynthesisDoc,
)
from autopsy.domain.network_profile import (
    FETCH_KIND_WORDS,
    classify_network_use,
    network_answer_conflict,
)
from autopsy.domain.phases.findings import dropped_kinds_text
from autopsy.domain.phases.gates import entry_resolved, scope_answer_decides
from autopsy.domain.url_hygiene import endpoint_host, registered_domain


def _network_facts(kb: IntakeReport) -> list[str]:
    """Everything the report says about networking, gathered from its separate homes.

    Three different things get conflated today: a network CAPABILITY in a binary, a RESOLVED
    endpoint, and a service that must be reconstructed for the work to run. Stage 1 reported as
    stage 3 is what produced the internet claim on an offline 1994 work; on a work with thousands
    of endpoints the same blur hides the handful that actually matter. Pairing the counts with the
    human record lets the judge separate them.

    The AUTHORITATIVE line is ``classify_network_use`` — the same classification the gate and the
    report use. It used to be a count of behaviour-map nodes, but synthesis runs before the
    pipeline lifts the behaviour map onto the KB, so that count was 0 on every run, and a panel
    told "AUTHORITATIVE: 0" wrote "needs no internet" for a work whose code fetches from 16 hosts."""
    use = classify_network_use(kb)

    def hosts(xs: list[str]) -> str:
        return f"{len(xs)}" + (
            f" ({', '.join(xs[:12])}{' …' if len(xs) > 12 else ''})" if xs else ""
        )

    capability = [
        f
        for f in kb.findings
        if f.layer.value == "network" and "net-operation" in (f.summary or "").lower()
    ]
    human_net = [
        f
        for f in kb.findings
        if f.authority is Authority.HUMAN and "network" in (f.summary or "").lower()
    ]
    # Stated once and labelled as such. The verdict sentence also carries an endpoint number,
    # generated earlier in the run, and on four of six works the panel dutifully reported "verdict
    # says 300, map says 406" as a contradiction — two counts of one quantity taken at different
    # times, crowding out real findings.
    out = [
        f"network use (AUTHORITATIVE, classified from the work's code — question 4 must agree "
        f"with it): {use.verdict}",
        f"  hosts the work fetches from by itself: {hosts(use.fetched)}",
        f"  network operations whose address the work computes at run time (no literal host — "
        f"the work still uses the internet): {hosts(use.runtime_computed)}",
        f"  hosts it only links out to (opened when the visitor clicks): {hosts(use.opened)}",
        f"  hosts only NAMED in text or documents (never fetched — not a dependency): "
        f"{hosts(use.mentioned)}",
        f"  hosts a plug-in is installed from (pluginspage / installer package — an install "
        f"source, never content the work fetches): {hosts(use.installed)}",
        f"  addresses of the machine itself (a local server / loopback — not the internet): "
        f"{hosts(use.local)}",
        f"addresses in the network layer (fetched, linked and named, before discounting): "
        f"{len(kb.layers.network.endpoints)}",
        "  note: any endpoint number inside the verdict sentence above is an earlier snapshot — "
        "a difference is staleness, not a contradiction",
        f"findings reporting only a network CAPABILITY (primitives present, no endpoint): "
        f"{len(capability)}",
    ]
    if kb.network_scope_required:
        out.append(
            "too many fetched addresses to judge one by one: which of them the work needs is "
            + (
                "scoped by the researcher"
                if scope_decided(kb)
                else "OPEN (the researcher did not decide; judge from the files)"
            )
        )
    members = copy_members(kb)
    servers = server_scripts(kb, members)
    out += _fetch_routes(kb, use.fetched, members, servers)
    out += _bundled_lines(members)
    out += [f"conservator record: {f.summary}" for f in human_net]
    return out


def scope_decided(kb: IntakeReport) -> bool:
    """Whether the researcher's network-scope reply is a DECISION (``network_scoped`` only says
    the gate got a reply — "unknown, answer from the contents" is a reply, not a decision)."""
    for f in kb.findings:
        d = f.detail if isinstance(f.detail, dict) else {}
        if d.get("signal") == "network-scope":
            if "researcher_scope_decided" in d:
                return bool(d["researcher_scope_decided"])
            reply = str(d.get("researcher_scope") or "")
            return bool(reply) and scope_answer_decides(reply, [])
    return kb.network_scoped


def _member_key(path: str) -> str:
    """A member's path inside the copy, whatever form a tool wrote it in ("" for the archive)."""
    p = str(path or "").replace("\\", "/")
    if ".unpacked/" in p:
        return p.split(".unpacked/", 1)[1]
    return "" if p.startswith("/") else p


def _ext(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    return "." + name.rsplit(".", 1)[1].lower() if "." in name.strip(".") else ""


def copy_members(kb: IntakeReport) -> set[str]:
    """Every file of the copy a content identifier saw (relative paths)."""
    return {
        k
        for f in kb.findings
        if f.kind in ("format", "content-type") and (k := _member_key(f.target_path or ""))
    }


#: Script languages a web server runs (CGI); a browser never executes a file in one of these.
_SERVER_LANG = {
    ".pl": "Perl",
    ".cgi": "CGI",
    ".php": "PHP",
    ".php3": "PHP",
    ".asp": "ASP",
    ".aspx": "ASP.NET",
    ".jsp": "JSP",
    ".py": "Python",
    ".rb": "Ruby",
}
#: ... of which these exist ONLY server-side (a .pl / .py can also be a desktop program).
_SERVER_ONLY = (".cgi", ".php", ".php3", ".asp", ".aspx", ".jsp")


def server_scripts(kb: IntakeReport, members: set[str]) -> dict[str, dict[str, Any]]:
    """Scripts of the copy that run on a WEB SERVER, with the evidence: ``{name: {lang,
    requested_by: [(page, mechanism)], client: mechanism}}``.

    A script counts when a page of the work sends a request to it (a ``location.href`` / form
    action / fetch whose target is the script) or when its language only exists server-side. A
    Perl/Python script nothing requests is left out: it may be a desktop program."""
    names = {m.rsplit("/", 1)[-1]: m for m in members if _ext(m) in _SERVER_LANG}
    out: dict[str, dict[str, Any]] = {}
    for name, m in names.items():
        if _ext(m) in _SERVER_ONLY:
            out[name] = {"lang": _SERVER_LANG[_ext(m)], "requested_by": [], "client": ""}
    tops = {m.split("/", 1)[0].lower() for m in members if "/" in m}
    for f in kb.findings:
        d = f.detail if isinstance(f.detail, dict) else {}
        # a REQUEST only: a code mechanism (href / form action / fetch) or a loading attribute —
        # a text mention of a same-named file elsewhere is none
        if not d.get("mechanism") and d.get("reference") != "load":
            continue
        seam = str(d.get("seam") or d.get("url") or "")
        if "://" in seam and endpoint_host(seam) not in tops:
            continue  # a script on some other server, not this copy's member
        target = seam.split("?", 1)[0].split("#", 1)[0].rstrip("/").rsplit("/", 1)[-1]
        page = _member_key(f.target_path or "").rsplit("/", 1)[-1]
        if target in names and page and page != target:
            s = out.setdefault(
                target,
                {"lang": _SERVER_LANG[_ext(names[target])], "requested_by": [], "client": ""},
            )
            hit = (page, str(d.get("mechanism") or "a request"))
            if hit not in s["requested_by"]:
                s["requested_by"].append(hit)
    for f in kb.findings:
        d = f.detail if isinstance(f.detail, dict) else {}
        name = _member_key(f.target_path or "").rsplit("/", 1)[-1]
        if name in out and d.get("behavior_kind") == "network-call" and d.get("mechanism"):
            out[name]["client"] = out[name]["client"] or str(d["mechanism"])
    return out


def _host_routes(
    kb: IntakeReport, fetched: list[str], members: set[str], servers: dict[str, dict[str, Any]]
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Per fetched host: up to three ``file: mechanism`` hops, and — for a host named ONLY in
    pages that hand addresses to a server-side script, only as data there (never a tag attribute
    or a loader call), and not the work's own site — the scripts it is handed to: the content
    fetched there is whichever page is passed, not a fixed file."""
    want = {h.lower() for h in fetched}
    own = own_site_hosts(kb, fetched, members)
    relays: dict[str, set[str]] = defaultdict(set)  # page -> the server scripts it sends to
    for name, sv in servers.items():
        for page, _mech in sv["requested_by"]:
            relays[page].add(name)
    routes: dict[str, list[str]] = defaultdict(list)
    pages: dict[str, set[str]] = defaultdict(set)
    loaded: set[str] = set()  # hosts some page loads by itself (a tag attribute, a loader call)
    for f in kb.findings:
        d = f.detail if isinstance(f.detail, dict) else {}
        url = str(d.get("url") or d.get("seam") or d.get("host") or "")
        host = endpoint_host(url) if url else ""
        page = _member_key(f.target_path or "").rsplit("/", 1)[-1]
        if host not in want or not page:
            continue
        pages[host].add(page)
        # address-level evidence: held as DATA (a bare address, an ``x[i] =`` assignment) on a
        # page that hands addresses on, vs loaded by the browser (``<script src>``, a loader call)
        ctx, held = str(d.get("html_context") or ""), str(d.get("mechanism") or "").rstrip()
        if (ctx and ctx != "bare url") or (held and not _DATA_MECHANISM.search(held)):
            loaded.add(host)
        mech = str(d.get("mechanism") or "") or (
            "address the page loads" if d.get("reference") == "load" else "address in the file"
        )
        hop = f"{page}: {mech}"
        if relays.get(page):
            hop += f" [this page sends addresses to {', '.join(sorted(relays[page]))}, server-side]"
        if hop not in routes[host] and len(routes[host]) < 3:
            routes[host].append(hop)
    relayed = {
        h: sorted(set().union(*(relays[p] for p in ps)))
        for h, ps in pages.items()
        if h not in own and h not in loaded and all(relays.get(p) for p in ps)
    }
    return routes, relayed


#: A mechanism that only HOLDS an address as data: an assignment (``x[i] =``) or a collection
#: constructor (``Array``, ``new Array``) — not a browser load.
_DATA_MECHANISM = re.compile(r"=$|^(?:new\s+)?(?:Array|Object|Map|Set|List|dict|list|tuple)$")


def own_site_hosts(kb: IntakeReport, fetched: list[str], members: set[str]) -> set[str]:
    """Fetched hosts (lowercase) that are the work's OWN site: a top-level folder of the copy, or
    an address beside one (the same registered domain, e.g. an earlier version's address) whose
    every fetched path is a file the copy holds at that path under its site folder."""
    tops = {m.split("/", 1)[0].lower() for m in members if "/" in m}
    paths = {m.split("/", 1)[1].lower() for m in members if "/" in m}
    domains = {registered_domain(t) for t in tops if "." in t}
    files: dict[str, set[str]] = defaultdict(set)
    for f in kb.findings:
        d = f.detail if isinstance(f.detail, dict) else {}
        url = str(d.get("url") or d.get("seam") or "")
        path = url.split("://", 1)[1].partition("/")[2] if "://" in url else ""
        path = path.split("?", 1)[0].split("#", 1)[0].rstrip("/").lower()
        if path:
            files[endpoint_host(url)].add(path)
    own = set()
    for h in (x.lower() for x in fetched):
        sibling = registered_domain(h) in domains
        if h in tops or (sibling and files.get(h) and files[h] <= paths):
            own.add(h)
    return own


def fetch_split(
    kb: IntakeReport, fetched: list[str]
) -> tuple[list[str], list[str], list[str], list[str]]:
    """The fetched hosts by kind, each in ``fetched`` order: fixed addresses outside the copy,
    page addresses handed to a server-side script (visitor-chosen / sample pages), and the work's
    own site (its files are in the copy). Plus the scripts the pages are handed to."""
    members = copy_members(kb)
    own = own_site_hosts(kb, fetched, members)
    relayed = _host_routes(kb, fetched, members, server_scripts(kb, members))[1]
    chosen = [h for h in fetched if h.lower() in relayed]
    fixed = [h for h in fetched if h.lower() not in own and h.lower() not in relayed]
    scripts = sorted(set().union(*map(set, relayed.values()))) if relayed else []
    return fixed, chosen, [h for h in fetched if h.lower() in own], scripts


def fetch_clause(kb: IntakeReport, fetched: list[str], cap: int = 3) -> str:
    """What the work fetches, by kind, fixed dependencies first: "fetches fixed addresses from …;
    it fetches N pages on other sites through <script> … (pages the visitor chooses or sample
    pages, rather than fixed content); it loads <host> — the work's own site (in the copy)"."""
    fixed, chosen, own, scripts = fetch_split(kb, fetched)

    def listed(xs: list[str]) -> str:
        return ", ".join(xs[:cap]) + (f" and {len(xs) - cap} more" if len(xs) > cap else "")

    parts = []
    if fixed:
        parts.append(f"fetches fixed addresses from {listed(fixed)}")
    if chosen:
        n = len(chosen)
        parts.append(
            f"fetches {n} page{'s' if n > 1 else ''} on other sites through "
            f"{', '.join(scripts)}, a script on the web server that fetches whichever page it is "
            "given (pages the visitor chooses or sample pages, rather than fixed content)"
        )
    if own:
        parts.append(f"loads {listed(own)} — the work's own site (in the copy)")
    return "; it ".join(parts)


def relayed_hosts(kb: IntakeReport, fetched: list[str]) -> dict[str, list[str]]:
    """Fetched hosts that are page addresses handed to a server-side script → those scripts."""
    members = copy_members(kb)
    return _host_routes(kb, fetched, members, server_scripts(kb, members))[1]


def _fetch_routes(
    kb: IntakeReport, fetched: list[str], members: set[str], servers: dict[str, dict[str, Any]]
) -> list[str]:
    """Per fetched host: WHICH file of the work names it and HOW (the mechanism), whether that file
    hands addresses to a server-side script, whether the host is the work's own site (a top-level
    folder of the copy), and WHAT KIND of content is fetched — so "fetches from 15 hosts" is never
    read as "downloads its scripts and media from 15 hosts", nor sample pages as dependencies."""
    if not fetched:
        return []
    own = own_site_hosts(kb, fetched, members)
    routes, relayed = _host_routes(kb, fetched, members, servers)
    out = ["how each fetched host is reached (file: mechanism, from the code):"]
    for host in fetched[:20]:
        hops = routes.get(host.lower()) or ["(no file recorded)"]
        bits = "; ".join(hops)
        if host.lower() in own:
            bits += " — this is the work's own site: the files fetched there are in this copy"
        elif host.lower() in relayed:
            bits += (
                " — kind: a page address handed to the server-side script, not a fixed dependency"
            )
        else:
            bits += " — kind: a fixed address in the work's own code"
        out.append(f"  {host} <- {bits}")
    if relayed:
        scripts = ", ".join(sorted(set().union(*map(set, relayed.values()))))
        out.append(
            f"kind of content fetched: {len(relayed)} of {len(fetched)} fetched host(s) are page "
            f"addresses the work's pages hand to {scripts} (server-side), which fetches whichever "
            "page it is given — chosen by the visitor or offered as sample pages, NOT a fixed "
            "dependency the work needs; the internet answer must say this kind"
        )
    return out


#: A sentence that makes fetched content a NEED of the work ...
_NEEDS = re.compile(
    r"\b(?:must be (?:accessible|available|reachable|reconstructed|restored|served)|necessary"
    r"|needs?|requires?|relies on|depends? on|essential)\b",
    re.IGNORECASE,
)
#: ... about the fetched hosts as a group ("these hosts", "external sources").
_HOSTS_WORD = re.compile(
    r"\b(?:these|those|the|external|remote)\s+(?:external\s+|remote\s+)?"
    r"(?:hosts|sources|sites|servers|websites)\b",
    re.IGNORECASE,
)


def fetch_kind_check(kb: IntakeReport, fetched: list[str], answer: str) -> tuple[str, list[str]]:
    """When some fetched hosts are page addresses handed to a server-side script: the sentence
    the internet answer lacks, and the answer's sentences that make those pages a need of the work
    ("these hosts must be accessible …" without saying they are pages a visitor chooses).
    ``("", [])`` when the answer says the kind and overstates nothing, or there is no such host."""
    relayed = relayed_hosts(kb, fetched)
    if not relayed:
        return "", []
    fixed = [h.lower() for h in fetched if h.lower() not in relayed]
    over = [
        x
        for x in _SENTENCE_SPLIT.split(answer or "")
        if _NEEDS.search(x)
        and not _NEGATED.search(x)
        and not FETCH_KIND_WORDS.search(x)
        and (_HOSTS_WORD.search(x) or any(h in x.lower() for h in relayed))
        and not any(h in x.lower() for h in fixed)  # a claim about a fixed address stands
    ]
    if not over and FETCH_KIND_WORDS.search(answer or ""):
        return "", []
    scripts = ", ".join(sorted(set().union(*map(set, relayed.values()))))
    return (
        f"{len(relayed)} of the fetched hosts are page addresses the work hands to {scripts}, a "
        # worded without a negated need: the network-use guard reads "not … depends" as a denial
        "script on the web server that fetches whichever page it is given: pages the visitor "
        "chooses or sample pages, rather than fixed content the work is built from."
    ), over


def bind_fetch_kind(kb: IntakeReport, fetched: list[str], answer: str) -> str:
    """``answer`` with the kind sentence in place of the first sentence that makes chosen/sample
    pages a need of the work (the others dropped), or at the end of its first paragraph — where
    the brief reads it; unchanged when :func:`fetch_kind_check` finds nothing."""
    kind, over = fetch_kind_check(kb, fetched, answer)
    if not kind:
        return answer
    if over:
        answer = answer.replace(over[0], kind, 1)
        for x in over[1:]:
            answer = answer.replace(x, "")
        return re.sub(r"[ \t]{2,}", " ", answer).strip()
    head, sep, rest = answer.strip().partition("\n\n")
    return f"{head.rstrip()} {kind}{sep}{rest}"


def _bundled_lines(members: set[str]) -> list[str]:
    """What the copy itself holds, so no answer has the work download its own scripts and media."""
    by_ext = Counter(_ext(m) or "(no extension)" for m in members)
    if not by_ext:
        return []
    kinds = ", ".join(f"{n} {e}" for e, n in by_ext.most_common(12))
    return [
        f"files bundled in this copy ({len(members)}; LOCAL — loaded from the copy, never fetched "
        f"from a host): {kinds}"
    ]


def _execution_lines(kb: IntakeReport) -> list[str]:
    """Where each part runs: a web server (CGI scripts, with the page that requests each) or the
    visitor's browser — so a server script is never placed in the browser."""
    servers = server_scripts(kb, copy_members(kb))
    out = []
    for name, s in sorted(servers.items()):
        req = ", ".join(f"{p} via {m}" for p, m in s["requested_by"][:3]) or "no page requests it"
        net = f"; it fetches with {s['client']}" if s["client"] else ""
        out.append(
            f"runs on the WEB SERVER, not in the browser: {name} ({s['lang']} CGI; requested by "
            f"{req}{net})"
        )
    if out:
        out.append(
            "every other page, script and plugin file of the work runs in the visitor's browser"
        )
    return out


def _frame_lines(kb: IntakeReport, cap: int = 8) -> list[str]:
    """The src each page's <frame>/<iframe> declares: what a frameset loads FIRST (a placeholder
    page, say), before any script or form puts another page into the frame."""
    frames: defaultdict[str, list[str]] = defaultdict(list)
    for e in kb.run_graph.edges:
        if " frame src -> " in (e.evidence or ""):
            frames[e.src].append(e.dst)
    return [
        f"{page} declares its frames' initial src: {', '.join(sorted(set(dsts)))}"
        for page, dsts in sorted(frames.items())[:cap]
    ]


def _analyst_map(kb: IntakeReport) -> list[str]:
    """The analyst's map of the work's parts — a derived reading, below the files' own evidence."""
    inv = kb.investigation
    if inv is None:
        return []
    out = [f"runtime: {inv.runtime}"] if inv.runtime else []
    out += [f"{c.name} [{c.role}]: {c.summary}" for c in inv.components[:12]]
    return out


def _runtime_facts(kb: IntakeReport, runbook: Runbook | None) -> list[str]:
    """What the work is said to need, from the layers and from the repair plan.

    These come from different places and are never compared: a runbook step is folded from a
    catalog template keyed on the runtime FAMILY, so it can name an era the detected version
    contradicts (a Max 5 / macOS 10.6 instruction for a Max 3 / System 7 work)."""
    named = [specific_runtime_label(kb, r) for r in kb.layers.guest.runtime]
    out = [f"guest runtime (from the graph): {named or 'unknown'}", *_execution_lines(kb)]
    host = kb.layers.host
    if host.base_os and is_default_base_vm(host.base_vm_rationale):
        out.append(
            f"base system the rebuild would start from: {host.base_os} — a default for the "
            "runtimes above, NOT an operating system the work names or requires"
        )
    elif host.base_os:
        out.append(f"host OS (from the graph / intake): {host.base_os}")
    if runbook is not None:
        guest_steps = [st for st in runbook.steps if st.layer.value == "guest"]
        # Marked as TEMPLATE text, not findings. These steps are folded from catalog recipes keyed
        # on the runtime family, so they carry generic illustrations ("e.g. sadam, CNMAT-OSC,
        # cv.jit") that are NOT facts about this work. Measured: given the same table, a strong
        # model treated them as examples and a weaker one turned them into required externals for
        # a 1994 piece. Saying which lines are boilerplate costs one prefix.
        out += [
            f"runbook guest step [CATALOG TEMPLATE, not a finding]: {st.text}"
            for st in guest_steps[:6]
        ]
    return out


def _era_facts(kb: IntakeReport) -> list[str]:
    """The work's year next to the technologies the report names.

    No era table and no rules: the judge is given the year and the claims, and decides whether a
    named technology could have existed. A rule table would be set-fitting and wrong on the next
    unfamiliar work."""
    out = []
    for f in kb.findings:
        if f.authority is Authority.HUMAN and "year" in (f.summary or "").lower():
            out.append(f"conservator record: {f.summary}")
    named = {
        f.detail.get("module_id")
        for f in kb.findings
        if isinstance(f.detail, dict) and f.detail.get("module_id")
    }
    if named:
        out.append(f"runtime modules the report invokes: {', '.join(sorted(map(str, named)))}")
    return out


def _coverage_facts(kb: IntakeReport) -> list[str]:
    """What the run did NOT look at — the honest counterweight to everything above.

    A budget cut is stated as what it is: facts produced and not kept, by kind, next to what the
    deep reads DID cover. A bare "~5,633 items not examined" made a synthesis panel ask for a
    re-run to read a Director cast and score that 466 decompiles had already read."""
    out: list[str] = []
    decompiled: dict[str, set[str]] = {}
    for f in kb.findings:
        if f.kind == "decompile":
            decompiled.setdefault(f.source_tool, set()).add(f.target_path or f.summary)
    if decompiled:
        tools = ", ".join(f"{len(t)} by {tool}" for tool, t in sorted(decompiled.items()))
        derived = sum(1 for f in kb.findings if f.kind in ("behavior", "file-reference"))
        out.append(
            f"read in depth (these WERE examined): member(s) decompiled — {tools}; "
            f"{derived} behaviour / file-reference finding(s) extracted in all"
        )
    truncated = [f for f in kb.findings if f.kind == "path-truncated"]
    for f in truncated:
        state = f.detail.get("resumed") or "still open"
        out.append(
            f"budget cut in '{f.detail.get('phase')}': {f.detail.get('dropped')} finding(s) "
            f"produced and NOT kept ({dropped_kinds_text(f.detail.get('dropped_by_kind'))}) — "
            f"the members were scanned; only these facts are missing ({state})"
        )
    gaps = [f.summary for f in kb.findings if f.kind == "analysis-gap"]
    if gaps:
        out.append(f"files whose behaviour could not be extracted: {len(gaps)}")
        out += [f"  unknown: {g}" for g in gaps[:5]]
    if kb.opaque_subtrees:
        out.append(f"subtrees collapsed as opaque dependencies: {len(kb.opaque_subtrees)}")
    return out


def _human_record(kb: IntakeReport) -> list[str]:
    """Every HUMAN-authority statement, verbatim.

    Highest precedence in the model and the scarcest input in the run. A derived claim that
    contradicts one of these lines is the contradiction most worth catching, because the bytes
    cannot settle it either way."""
    return [f.summary for f in kb.findings if f.authority is Authority.HUMAN]


def shipped_documentation(kb: IntakeReport, excerpt_chars: int = 1500) -> list[str]:
    """The documentation shipped with the work (``authored-documentation``), as prompt lines.

    The publisher's own words on how the work starts, what it needs and who made it: every
    extracted hint with its source sentence, then the text itself, bounded per document. Quoted,
    not interpreted — whether a hint applies to this copy is the judge's call.

    When no document's text was read, the ``documentation-search`` finding says so: NONE found
    (with what was searched and the text-like files the name filter passed over), or documents
    PRESENT but unreadable — an absence the analyst reports instead of asking about."""
    out: list[str] = []
    for f in kb.findings:
        if f.kind == "documentation-search":
            out += _documentation_search_lines(f)
            continue
        if f.kind != "authored-documentation":
            continue
        d = f.detail
        out.append(f"document {d.get('path')} ({d.get('format')}, {d.get('language') or '?'})")
        for key in ("launch", "requirements", "credits"):
            hints = d.get(key)
            for hint in hints if isinstance(hints, list) else []:
                if not isinstance(hint, dict):
                    continue
                members = hint.get("members")
                where = f"  -> member(s) {', '.join(map(str, members))}" if members else ""
                out.append(f"  {key}: {hint.get('sentence')}{where}")
        text = str(d.get("excerpt") or "")
        if text:
            cut = "…" if len(text) > excerpt_chars or d.get("excerpt_truncated") else ""
            out.append("  text: " + " ".join(text[:excerpt_chars].split()) + cut)
        elif d.get("note"):
            out.append(f"  ({d['note']})")
    return out


def _documentation_search_lines(f: Finding) -> list[str]:
    d: dict[str, Any] = f.detail
    passed: dict[str, Any] = d.get("not_classified") or {}
    named = d.get("named_not_documents") or []
    if d.get("status") == "present-unreadable":
        return [
            f"{f.summary}. The work DID ship documentation; its text is missing from this run — "
            "report it as unread, never as absent."
        ]
    if d.get("status") == "incomplete":
        unread = d.get("candidates_not_read") or []
        what = (
            f"Unread candidates: {', '.join(map(str, unread))}"
            if unread
            else f"Unexpanded: {', '.join(map(str, d.get('unexpanded_containers') or []))}"
        )
        return [
            f"{f.summary}. {what} — whether documentation shipped is OPEN, never report it as absent."
        ]
    searched: dict[str, Any] = d.get("searched") or {}
    out = [
        f"NO shipped documentation found ({searched.get('files', 0)} file(s) searched; readme-class "
        f"names in several languages, Finder types {', '.join(searched.get('finder_types') or [])}; "
        f"not searched: {searched.get('not_searched', '?')}). That no Read Me / manual shipped is "
        "the finding — state it, do not ask the researcher whether one exists."
    ]
    if passed.get("count"):
        kinds = ", ".join(f"{n} {k}" for k, n in (passed.get("by_kind") or {}).items())
        out.append(
            f"  text-like files NOT classified as documentation ({passed['count']}: {kinds}) — "
            f"overrule if one is a manual: {', '.join(map(str, passed.get('paths') or []))}"
        )
    if named:
        out.append(f"  readme-class names that are no document: {', '.join(map(str, named))}")
    return out


def as_dict(x: object) -> dict[str, Any]:
    """A detail sub-object, or ``{}`` (the manifest is re-read from disk — never trust its shape)."""
    return x if isinstance(x, dict) else {}


def _pct(x: object) -> str:
    return f"{round(100 * x)}%" if isinstance(x, (int, float)) else "?"


def _finder_window_line(d: dict[str, Any]) -> str:
    """One notable Finder window (or the desktop) as a fact line, from its ``finder-layout`` detail."""
    scope = d.get("scope")
    where = {"desktop": "desktop", "root": "root window"}.get(str(scope), "window")
    canvas = "screen" if scope == "desktop" else "window"
    bits = [f"{where} {str(d.get('path') or '(volume root)')!r}: {d.get('placed')} placed icon(s)"]
    if d.get("view"):
        bits.append(f"stored view word {d['view']}")
    if isinstance(lat := d.get("lattice"), dict):
        ov = max(lat.get("overlap_px") or [0])
        bits.append(
            f"lattice {lat.get('cols')} cols x {lat.get('rows')} rows at "
            f"{lat.get('pitch_h')}x{lat.get('pitch_v')} px pitch, fill {_pct(lat.get('fill'))}"
            + (f", icons overlap by up to {ov} px" if ov else "")
        )
    for key, word in (("vertical_bands", "vertical"), ("horizontal_bands", "horizontal")):
        if isinstance(b := d.get(key), dict):
            bits.append(
                f"{b.get('count')} continuous {word} band(s)"
                + (
                    f", {b['spanning_canvas']} spanning the {canvas}"
                    if b.get("spanning_canvas")
                    else ""
                )
            )
    if isinstance(st := d.get("stacked"), dict):
        bits.append(f"{st.get('items')} items stacked on {st.get('positions')} position(s)")
    if "coverage" in d:
        bits.append(f"icons cover {_pct(d['coverage'])} of the {canvas}")
    if d.get("outside_canvas"):
        bits.append(f"{d['outside_canvas']} item(s) outside the {canvas}")
    if isinstance(des := d.get("custom_icon_designs"), dict) and des:
        bits.append("icon designs " + ", ".join(f"{k} x{v}" for k, v in list(des.items())[:4]))
    return "; ".join(bits)


def _finder_volume_lines(d: dict[str, Any]) -> list[str]:
    """The volume-wide Finder facts: items, custom-icon designs, data forks, screen, mount."""
    ci = as_dict(d.get("custom_icons"))
    out = [
        f"volume {d.get('volume')!r}: {d.get('visible_items')} visible item(s), "
        f"{d.get('folders')} folder(s); {ci.get('items')} with a custom icon "
        f"({_pct(ci.get('share'))}) in {ci.get('designs')} distinct design(s)"
        + (" — custom icons dominate" if ci.get("dominate") else "")
    ]
    designs = [x for x in ci.get("by_design") or [] if isinstance(x, dict)]
    if designs:
        out.append(
            "  icon designs: "
            + ", ".join(
                f"{x.get('design')} x{x.get('items')} ({'/'.join(map(str, x.get('types') or []))})"
                for x in designs[:4]
            )
        )
    if df := as_dict(d.get("data_forks")):
        out.append(
            f"  data forks: {df.get('files')} file(s), {df.get('under_1k')} under 1 KB, "
            f"{df.get('empty')} empty; {df.get('resource_fork_is_only_icon')} whose resource fork "
            "holds only the icon"
        )
    scr = as_dict(d.get("screen"))
    ext = scr.get("extent")
    if scr.get("smallest_standard_fit") and isinstance(ext, list) and len(ext) == 2:
        out.append(
            f"  screen: layout extent {ext[1]}x{ext[0]} px (desktop icons + window rects); "
            f"smallest standard screen showing it whole: {scr['smallest_standard_fit']}"
        )
    om = as_dict(d.get("open_on_mount"))
    ofl = om.get("open_folder_list")
    out.append(
        "  open on mount: "
        + (
            f"desktop folder {om['desktop_folder']!r} (its items are drawn on the desktop); "
            if om.get("desktop_folder")
            else "no desktop folder; "
        )
        + f"open-on-mount folder: {om.get('volume_open_folder') or 'none recorded'}; "
        + (
            f"open-folder list {ofl.get('path')!r} ({ofl.get('rsrc_size')}-byte resource fork)"
            if isinstance(ofl, dict)
            else "no open-folder list"
        )
    )
    out.append(
        f"  windows with placed items: {d.get('windows_with_placed_items')}; empty folders with a "
        f"stored window: {d.get('empty_folders_with_window')}"
    )
    return out


def finder_on_disc(kb: IntakeReport) -> bool:
    """Whether the Finder layer was read from a volume's own catalog (the copy IS a disc / volume).
    A zip made on a Mac carries AppleDouble sidecars with the same Finder data, and their layout
    says nothing about a disc; records from before the carrier tag count as catalog reads."""
    return any(
        f.kind == "finder-layout"
        and isinstance(f.detail, dict)
        and f.detail.get("carrier", "hfs-catalog") == "hfs-catalog"
        for f in kb.findings
    )


def finder_source(kb: IntakeReport) -> str:
    """Where the Finder layer was read from, in words — every renderer of it says this, never a
    fixed "the disc's catalog"."""
    if finder_on_disc(kb):
        return "the disc's catalog"
    return "Mac Finder metadata files (AppleDouble) that came with the copied files"


def finder_layer_facts(kb: IntakeReport, max_windows: int = 8) -> list[str]:
    """The classic-Mac Finder layer (``finder-layout`` findings) as compact fact lines.

    What the Finder data records (:func:`finder_source`), not what it means: per volume the item and custom-icon counts,
    the screen the layout needs, what is recorded about opening on mount; per notable window its
    lattice, bands, stacking and coverage. Bounded to ``max_windows`` window lines in total."""
    out: list[str] = []
    windows = 0
    for f in kb.findings:
        if f.kind != "finder-layout" or not isinstance(f.detail, dict):
            continue
        if f.detail.get("scope") == "volume":
            out += _finder_volume_lines(f.detail)
            fit = as_dict(f.detail.get("screen")).get("smallest_standard_fit")
            res = next((r for r in kb.layers.host.requirements if r.property == "resolution"), None)
            if fit and res is not None and res.value != fit:
                out.append(
                    f"  the work's display requirement is {res.value} ({res.source.split(';')[0]}); "
                    f"the Finder extent ({fit}) is a layout hint, not the display the work needs"
                )
        elif windows < max_windows:
            windows += 1
            out.append("  " + _finder_window_line(f.detail))
    return out


#: Clue kinds in the order a reader needs them, with the label each renders under.
_CLUE_KINDS = (
    ("titles", "title candidate"),
    ("credits", "credit"),
    ("copyrights", "copyright line"),
    ("publishers", "publisher"),
    ("names", "name (metadata)"),
    ("owners", "owner / registration string (not by itself the maker or publisher)"),
    (
        "tool_licensees",
        "authoring-software licensee (who licensed the tool — NOT the maker/publisher)",
    ),
    ("identifiers", "identifier"),
    ("contacts", "contact / URL"),
    ("authoring_paths", "authoring folder"),
)


#: Words that never make a catalogue hit THIS work's: articles, carrier and web boilerplate.
_CLUE_STOP = frozenset(
    [
        "the",
        "and",
        "for",
        "with",
        "from",
        "von",
        "und",
        "der",
        "die",
        "das",
        "les",
        "des",
        "une",
        "cd",
        "rom",
        "cdrom",
        "disc",
        "disk",
        "www",
        "http",
        "https",
        "com",
        "org",
        "net",
        "html",
        "edition",
        "version",
        "demo",
    ]
)
#: Creator values a catalogue fills in when it has none.
_NO_CREATOR = frozenset({"", "none", "null", "unknown", "n/a", "na", "-", "anonymous", "various"})
#: Catalogue hits kept per identity clue (the best-ranked first, as the catalogue returned them).
MAX_HITS_PER_CLUE = 3


def clue_tokens(text: str) -> set[str]:
    """The distinctive words of ``text``: >= 3 chars, not a number (a year matches anything)."""
    return {
        w
        for w in re.findall(r"[^\W_]+", str(text).casefold())
        if len(w) >= 3 and not w.isdigit() and w not in _CLUE_STOP
    }


def clean_creator(value: object) -> str:
    """A catalogue's creator field without the placeholders (``None``, ``unknown``) it fills in."""
    parts = value if isinstance(value, list) else str(value or "").split(", ")
    return ", ".join(p for x in parts if (p := str(x).strip()).casefold() not in _NO_CREATOR)


#: How far a catalogue record's year may lie outside the span of the copy's file dates.
_YEAR_SLACK = 5


def work_years(kb: IntakeReport) -> tuple[int, int] | None:
    """``(first, last)`` year of the copy's file dates (``identity-clues`` ``file_dates``), or
    ``None`` when the files carry none."""
    years = [
        int(y)
        for f in kb.findings
        if f.kind == "identity-clues" and isinstance(f.detail, dict)
        for y in as_dict(as_dict(f.detail.get("file_dates")).get("years"))
        if str(y).isdigit()
    ]
    return (min(years), max(years)) if years else None


def catalogue_hit_relevant(
    query: str,
    title: str,
    creator: str,
    source: str = "",
    year: object = "",
    years: tuple[int, int] | None = None,
) -> bool:
    """A full-text catalogue hit is about the clue only when its TITLE or CREATOR shares at least
    two distinctive words with the clue (all of them when the clue has fewer), or the title IS the
    clue, and its year (when it has one) lies within a few years of the copy's file dates. One
    shared word let through an Italian 1954 periodical for a two-word clue and a 2020 radio bulletin
    for "<name> News-…"; a year alone (``1998``) or a description word matched anything. A Wayback
    capture of the queried address and an ISBN lookup are exact by construction."""
    if source == "wayback" or re.fullmatch(r"(?i)(?:isbn[\s:-]*)?[\d\s-]{9,17}[\dx]", query):
        return True
    if " ".join(title.casefold().split()) == " ".join(query.casefold().split()):
        return True  # the title IS the clue: a repackaged copy's file dates do not veto it
    words = clue_tokens(query)  # none for a short / numeric clue ("AI", "1984"): exact only
    shared = words & clue_tokens(f"{title} {clean_creator(creator)}")
    if not words or len(shared) < min(2, len(words)):
        return False
    y = str(year or "")[:4]
    if years and y.isdigit():
        return years[0] - _YEAR_SLACK <= int(y) <= years[1] + _YEAR_SLACK
    return True


def relevant_identity_research(kb: IntakeReport) -> list[Finding]:
    """The ``identity-research`` findings that pass :func:`catalogue_hit_relevant`, at most
    :data:`MAX_HITS_PER_CLUE` per clue — what a prompt or the researcher's table may show."""
    kept: list[Finding] = []
    per_clue: dict[str, int] = {}
    span = work_years(kb)
    for f in kb.findings:
        d = f.detail if isinstance(f.detail, dict) else {}
        if f.kind != "identity-research":
            continue
        q = str(d.get("query") or "")
        if not catalogue_hit_relevant(
            q,
            str(d.get("title") or ""),
            str(d.get("creator") or ""),
            str(d.get("source") or ""),
            d.get("year") or "",
            span,
        ):
            continue
        n = per_clue.get(q.casefold(), 0)
        if n < MAX_HITS_PER_CLUE:
            per_clue[q.casefold()] = n + 1
            kept.append(f)
    return kept


def identity_facts(kb: IntakeReport, per_kind: int = 10) -> list[str]:
    """What the carrier says about who made the work, what it is called and when (``identity-clues``),
    then what external catalogues returned for those clues (``identity-research``), as prompt lines.

    Clues are quoted with their source member — a bundled player's own © line sits beside the
    work's, and telling them apart is the judge's call. Research results are LLM-gathered external
    sources: each carries its URL, retrieval date and the clue that matched; a match is a lead to
    weigh, never a fact about this copy."""
    out: list[str] = []
    for f in kb.findings:
        if f.kind != "identity-clues" or not isinstance(f.detail, dict):
            continue
        d: dict[str, Any] = f.detail
        for key, label in _CLUE_KINDS:
            items = [c for c in d.get(key) or [] if isinstance(c, dict)]
            for c in items[:per_kind]:
                role = f" [{c['role']}]" if c.get("role") else ""
                quote = f' — "{c["quote"]}"' if c.get("quote") else ""
                more = f" (+{c['also_in']} more)" if c.get("also_in") else ""
                out.append(
                    f"{label}{role}: {c.get('value')} ({c.get('source')}, {c.get('member')}){quote}{more}"
                )
            if len(items) > per_kind:
                out.append(
                    f"  … {len(items) - per_kind} more {label}(s) in the identity-clues finding"
                )
        years = as_dict(d.get("years"))
        if years:
            out.append(
                "years named: "
                + "; ".join(
                    f"{y} ({', '.join(as_dict(src))})" for y, src in list(years.items())[:12]
                )
            )
        dates = as_dict(d.get("file_dates"))
        if dates.get("years"):
            out.append(
                f"file dates ({dates.get('basis')}): "
                + ", ".join(f"{y} x{n}" for y, n in as_dict(dates["years"]).items())
            )
        if dates.get("creators"):
            out.append(
                "Finder creator codes: "
                + ", ".join(f"{c} x{n}" for c, n in as_dict(dates["creators"]).items())
            )
    for f in relevant_identity_research(kb):
        if isinstance(f.detail, dict):
            d = f.detail
            out.append(
                f"external source [{d.get('source')}, retrieved {d.get('retrieved')}, matched clue "
                f"{d.get('query')!r}]: {f.summary} — {d.get('url')}"
            )
    return out


def report_fact_table(kb: IntakeReport, runbook: Runbook | None = None) -> str:
    """The assembled report's claims, paired up so a judge can see what disagrees.

    Deterministic and generic: it counts and quotes, it does not interpret. An artwork with no
    network simply shows zeroes; one with thousands of endpoints shows the count next to the
    conservator's record, and the judge decides which stage each belongs to."""
    sections: list[tuple[str, list[str]]] = [
        ("CONSERVATOR RECORD (human authority — outranks anything derived)", _human_record(kb)),
        (
            "SHIPPED DOCUMENTATION (publisher authority — the work's own Read Me / manual; a "
            "question it answers is answered from it, citing it, not asked of the researcher; "
            "or the search that found none)",
            shipped_documentation(kb),
        ),
        (
            "IDENTITY (strings on the carrier naming titles, makers, publishers and years, with "
            "their source"
            + (
                "; then external catalogue matches the analyst found for them — LLM-gathered, "
                "cite the URL, weigh as a lead below the shipped documentation)"
                if kb.identity_research.enabled
                else ")"
            ),
            identity_facts(kb),
        ),
        (
            f"FINDER LAYER (read from {finder_source(kb)} — evidence, not interpretation; "
            "whether a live Finder shows it so is open)",
            finder_layer_facts(kb),
        ),
        ("NETWORK", _network_facts(kb)),
        ("RUNTIME AND REPAIR PLAN", _runtime_facts(kb, runbook)),
        ("PAGE FRAMES (read from the pages' own <frame>/<iframe> tags)", _frame_lines(kb)),
        (
            "ANALYST'S MAP (an earlier agent's reading of the parts — derived; the files' own "
            "evidence above outranks it)",
            _analyst_map(kb),
        ),
        ("ERA", _era_facts(kb)),
        ("WHAT WAS NOT EXAMINED", _coverage_facts(kb)),
    ]
    parts = [f"verdict: {kb.verdict or 'none'}", f"work kind: {kb.work_kind or 'unknown'}"]
    if kb.entry_point is not None:
        state = "resolved" if entry_resolved(kb.entry_point) else "UNRESOLVED — a guess"
        parts.append(
            f"entry point: {kb.entry_point.path} ({kb.entry_point.authority.value}, {state})"
        )
    out = [
        "(the section names and labels of this table — NETWORK USE, AUTHORITATIVE, SHIPPED "
        "DOCUMENTATION, ANALYST'S MAP, FACT TABLE, … — are internal: the reader never sees them, "
        "so an answer never names them; cite the work's own files and documents instead)",
        "\n".join(parts),
    ]
    for title, lines in sections:
        if lines:
            out.append(f"--- {title}\n" + "\n".join(f"  {line}" for line in lines))
    return "\n\n".join(out)


_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+")
_LIST_ITEM = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+")
#: The work's own scripts / media called something it gets from the network ("fetches external
#: assets from fifteen hosts", "retrieve its external scripts").
_EXTERNAL_ASSET = re.compile(
    r"\b(?:external|remote|online|web-hosted)\s+(?:[\w-]+\s+){0,2}?(?:assets?|scripts?|files?"
    r"|media|code|programs?|movies?|animations?|images?|sounds?)\b",
    re.IGNORECASE,
)
_FROM_NET = re.compile(r"\b(?:hosts?|internet|servers?|online|network|remote|web)\b", re.I)
_NEGATED = re.compile(r"\b(?:no|not|n't|never|none|nothing|without|rather than)\b", re.I)


def local_fetch_claim(text: str, fetched: Iterable[str] = ()) -> str:
    """The first sentence of ``text`` claiming the work gets its own scripts / media from the
    network, or ``""``. Run only where the copy holds those files (``copy_members``): a work whose
    files are bundled loads them from the copy; what it fetches are the addresses the NETWORK
    section lists."""
    # ponytail: wording heuristic per sentence; a structured "fetched what" field is the upgrade.
    hosts = [h.lower() for h in fetched if h]
    for sentence in _SENTENCE_SPLIT.split(text or ""):
        if any(h in sentence.lower() for h in hosts):
            continue  # names a host the code fetches from: a specific claim, not "its own files"
        if (
            _EXTERNAL_ASSET.search(sentence)
            and _FROM_NET.search(sentence)
            and not _NEGATED.search(sentence)
        ):
            return sentence.strip()
    return ""


def drop_local_fetch_claims(text: str, fetched: Iterable[str] = ()) -> str:
    """``text`` without the lines (paragraphs / list items) that make a :func:`local_fetch_claim`
    — a whole line goes, so "These assets include …" never dangles after its claim."""
    return "\n".join(ln for ln in (text or "").split("\n") if not local_fetch_claim(ln, fetched))


def bind_local_files(doc: SynthesisDoc, kb: IntakeReport) -> str:
    """Last guard after the model's retries: drop the lines that have the work fetch its bundled
    files from the network; returns what was dropped, or ``""``."""
    if not copy_members(kb):
        return ""
    fetched = classify_network_use(kb).fetched
    dropped = []
    for a in doc.answers:
        kept = drop_local_fetch_claims(a.answer, fetched)
        if kept != a.answer:
            dropped.append(local_fetch_claim(a.answer, fetched))
            a.answer = kept
    return "; ".join(d[:120] for d in dropped)


_SP = r"[\s\u00a0\u202f]"
#: A software name with a version number in a written answer ("Java 1.4", "Flash 5-6", "Perl 5.x",
#: "IE 5.x"): a capitalised name, an optional "version"/"v", a version-shaped number or range. A
#: number glued to letters ("3D") is no version; a bare four-digit number is a year, not checked here.
_VERSION_CLAIM = re.compile(
    rf"(?:\b(?P<pre>[A-Z][\w+#-]*){_SP}+)?"
    rf"\b(?P<name>[A-Z][\w+#-]*[A-Za-z+#]){_SP}+(?:version{_SP}+|v\.?{_SP}*)?"
    rf"(?P<ver>(?!\d{{4}}\b)\d{{1,3}}(?:\.(?:\d+|x))*(?:{_SP}*[-\u2010-\u2015]{_SP}*\d{{1,3}}"
    r"(?:\.(?:\d+|x))*)?)(?![\w])"
)
#: The software a bare "Version 5.x" belongs to: the last capitalised word shortly before it
#: ("Perl interpreter - Version 5.x").
_LAST_NAME = re.compile(r"\b([A-Z][\w+#-]*[A-Za-z+#])\b[^A-Z\n]{0,30}$")
#: Capitalised words that open a count or a reference, not a software name.
_NOT_SOFTWARE = frozenset(
    "a an the step steps section port ports version figure table appendix chapter part question "  # noqa: SIM905
    "answer frame frames page pages line lines item items total about over only phase round level "
    "january february march april may june july august september october november december "
    "jan feb mar apr jun jul aug sep sept oct nov dec".split()
)
VERSION_MARK = " (version not in the files)"
#: An era phrase right before a version ("a period-era web browser (IE 5", "a browser of the time,
#: e.g. Netscape 4"): it dates a kind of software, it claims no version of the work's.
_ERA_FRAME = re.compile(
    r"\b(?:period|era|of (?:the|its) (?:time|day)|contemporary|vintage)\b[-\s]*(?:[\w-]+\s+){0,3}?"
    r"(?:browsers?|software|players?|plug-?ins?|systems?|computers?|machines?)"
    r"\s*(?:\(|,?\s*(?:e\.g\.|such as|like)\s)[^().!?\n]{0,40}$",
    re.IGNORECASE,
)


def claim_evidence(kb: IntakeReport, table: str) -> str:
    """What a version number in an answer may trace to: the fact table (runbook values included)
    and every finding's summary — never the synthesis' own record."""
    return "\n".join(
        [table, *(f.summary for f in kb.findings if f.source_tool != "synthesis")]
    ).lower()


_NUMS = re.compile(r"\d+(?:\.\d+)*")


def _version_traced(names: list[str], version: str, evidence: str) -> bool:
    """Whether ``evidence`` gives one of ``names`` one of the version's numbers: the first version
    after the name (a few words between, no other number), a range by either end — "Flash Player
    5-6" carries "Flash 5"; "Netscape 4.x / IE 5.x" carries no "Netscape 5". "5" matches "5.0"."""
    claimed = _NUMS.findall(version)
    for name in names:
        rx = (
            rf"\b{re.escape(name.lower())}\b[^\d\n]{{0,25}}?"
            r"(\d+(?:\.(?:\d+|x))*(?:\s*[-\u2010-\u2015]\s*\d+(?:\.(?:\d+|x))*)?)"
        )
        for m in re.finditer(rx, evidence):
            given = _NUMS.findall(m.group(1))
            if any(g == c or g.startswith(c + ".") for g in given for c in claimed):
                return True
    return False


def mark_unsupported_versions(text: str, evidence: str) -> tuple[str, list[str]]:
    """``text`` with every software version the evidence does not carry marked "(version not in
    the files)", and the claims marked. Idempotent."""
    marked: list[str] = []

    def mark(m: re.Match[str]) -> str:
        name, ver, pre = m.group("name"), m.group("ver"), m.group("pre") or ""
        if name.lower() == "version" and not pre:
            before = _LAST_NAME.search(m.string, 0, m.start("name"))
            name = before.group(1) if before else name
        names = [name]
        if pre and pre.lower() not in _NOT_SOFTWARE:  # "Internet Explorer" is also "IE"
            names += [f"{pre} {name}", pre[0] + name[0]]
        if (
            name.lower() in _NOT_SOFTWARE
            or m.string.startswith(VERSION_MARK, m.end())
            or _ERA_FRAME.search(m.string, max(0, m.start() - 60), m.start())
            or _version_traced(names, ver, evidence)
        ):
            return m.group(0)
        marked.append(f"{name} {ver}")
        return m.group(0) + VERSION_MARK

    return _VERSION_CLAIM.sub(mark, text or ""), marked


#: A pairing an answer states in equals notation — "`<if>` = eagle", "LI=flamingo": a name
#: (optionally written as a tag) and what the work makes of it. Arrows are left alone: answers use
#: them for sequences ("index.html → world.html"), not pairings.
_PAIRING = re.compile(
    r"`?(?P<a><?/?[A-Za-z!][\w.!-]*>?)`?[ \t]*=[ \t]*(?:(?:an?|the)[ \t]+)?"
    r"`?(?P<b>[A-Za-z][\w.-]*)`?"
)
PAIRING_MARK = " (pairing not in the files)"


#: Where one clause of the evidence ends: a sentence stop or a list bullet before a space, a line
#: break, a comma, "and" / "while" ("window.open" or "4.x" end none). A list of pairings
#: ("var is a parrot, function is a pigeon, and if is an eagle") is one pairing per clause.
_CONJUNCTIONS = ("and", "while", "whereas")
_CLAUSE_END = re.compile(rf"[.!?;\u2022](?=\s|$)|\n|,|\b(?:{'|'.join(_CONJUNCTIONS)})\b")
_SENTENCE_END = re.compile(r"[.!?;\u2022](?=\s|$)|\n")


def _near(a: str, b: str, evidence: str) -> bool:
    """Whether one clause of the evidence names both ``a`` and ``b`` ("var is a parrot" pairs var
    with parrot; neither "SCRIPT is sunny. … var is a parrot" nor "var is a parrot, if is an
    eagle" pairs script or var with eagle). A pairing whose own word is a conjunction ("while is
    an eagle") is checked per sentence: splitting on it would cut it out."""
    x = re.compile(rf"(?<!\w){re.escape(a.lower())}(?!\w)")
    y = re.compile(rf"(?<!\w){re.escape(b.lower())}(?!\w)")
    own = {a.lower(), b.lower()} & set(_CONJUNCTIONS)
    split = _SENTENCE_END if own else _CLAUSE_END
    return any(x.search(st) and y.search(st) for st in split.split(evidence))


def mark_unsupported_pairings(text: str, evidence: str) -> tuple[str, list[str]]:
    """``text`` with each stated pairing checked against the evidence: angle brackets the evidence
    never writes around that name are the answer's, not the work's (dropped — "var is a parrot" is
    a keyword, no ``<var>`` tag), and a pairing no line of the evidence makes is marked "(pairing
    not in the files)". Returns the text and the pairings marked. Idempotent."""
    marked: list[str] = []

    def fix(m: re.Match[str]) -> str:
        a, b = m.group("a"), m.group("b")
        bare = a.strip("<>/")
        out = m.group(0)
        if a != bare and f"<{bare.lower()}" not in evidence:
            out = out.replace(a, bare, 1)
        if m.string.startswith(PAIRING_MARK, m.end()) or _near(bare, b, evidence):
            return out
        marked.append(f"{bare} = {b}")
        return out + PAIRING_MARK

    return _PAIRING.sub(fix, text or ""), marked


def mark_unsupported_claims(text: str, evidence: str) -> tuple[str, list[str]]:
    """Both claim guards over one answer: versions, then pairings."""
    text, versions = mark_unsupported_versions(text, evidence)
    text, pairings = mark_unsupported_pairings(text, evidence)
    return text, versions + pairings


def bind_claims(doc: SynthesisDoc, kb: IntakeReport, table: str) -> str:
    """Last guard after the model: a software version or a pairing an answer states must trace to
    the evidence (fact table, runbook values, findings); one that does not is marked as not in the
    files. Returns the marked claims, or ``""``."""
    evidence = claim_evidence(kb, table)
    marked: list[str] = []
    for a in doc.answers:
        a.answer, got = mark_unsupported_claims(a.answer, evidence)
        marked += got
    return ", ".join(dict.fromkeys(marked))


#: A sentence that only says how an answer was arrived at ("The sequence is inferred from …").
_METHOD = re.compile(
    r"^\s*(?:all\s+)?(?:the\s+|this\s+|these\s+|above\s+)?(?:sequence|answer|order|account"
    r"|description|reading|timeline|summary|list|items?|steps?|information|above)\b[^.]{0,40}?"
    r"\b(?:is|are|was|were|has been|have been)\s+(?:\w+\s+)?(?:inferred|derived|drawn|taken"
    r"|based|reconstructed|compiled|deduced|gathered)\s+(?:from|on)\b",
    re.IGNORECASE,
)


def lead_paragraph(text: str) -> str:
    """The first paragraph of an answer that is not a list item ("" when it is all list)."""
    return next(
        (ln.strip() for ln in (text or "").split("\n") if ln.strip() and not _LIST_ITEM.match(ln)),
        "",
    )


def methods_only(text: str) -> bool:
    """Whether ``text`` only describes how it was inferred, stating nothing about the work."""
    sentences = [s for s in _SENTENCE_SPLIT.split(text or "") if s.strip()]
    return bool(sentences) and all(_METHOD.search(s) for s in sentences)


#: A file name ("index.html", "Start.exe"); a two-letter stem at least, so "e.g." is none.
_FILE_NAME = re.compile(r"(?<![\w/.-])[\w-]{2,}(?:\.[\w-]+)*\.[A-Za-z][A-Za-z0-9]{0,4}(?!\w)")
#: A verb of the run or a transition: what a start sentence says happens.
_START_ACTION = re.compile(
    r"\b(?:open|load|launch|start|begin|run|play|show|display|present|appear|click|press|select"
    r"|choose|enter|type|submit|navigate|lead|call|execute|boot|insert|redirect|go|take|bring"
    r"|then|next|after(?:wards)?|followed|when|once)(?:s|es|ed|d|ing|ning|ped)?\b",
    re.IGNORECASE,
)


def states_start(text: str, kb: IntakeReport) -> bool:
    """Whether ``text`` states how the work starts: it names an entry file (any file name, or the
    record's entry) AND an action or a transition. A paragraph that only names sources or file roles
    ("These steps are documented by the file roles (index.html, …)") states no start. Without a
    recorded entry no start file can be asked for: the action alone counts."""
    ep = kb.entry_point
    entry = str(ep.path).rstrip("/").rsplit("/", 1)[-1].lower() if ep is not None else ""
    names = not entry or bool(_FILE_NAME.search(text or "")) or entry in (text or "").lower()
    # the verb is looked for outside the names: "Start.exe" or "run.bat" is no action
    bare = _FILE_NAME.sub(" ", text or "")
    if entry:
        bare = re.sub(re.escape(entry), " ", bare, flags=re.IGNORECASE)
    return names and bool(_START_ACTION.search(bare)) and not methods_only(text)


#: The fact table's own section names and line labels — the model's input, never the reader's —
#: and the network-use verdict quoted as a label ("classified as 'mentions-only'").
_INTERNAL_LABEL = re.compile(
    r"\b(?:AUTHORITATIVE|NETWORK USE|NETWORK section|CONSERVATOR RECORD|SHIPPED DOCUMENTATION"
    r"|FINDER LAYER|RUNTIME AND REPAIR PLAN|ANALYST.S MAP|WHAT WAS NOT EXAMINED|ENTRY POINT line"
    r"|IDENTITY section)\b|\b(?i:fact table|network use line)\b"
    r"|(?i:\bnetwork(?:\s+use)?\b[^.\n]{0,40}?\bclassif(?:ied|ies|y)\s+(?:\w+\s+){0,3}as\b"
    r"|\bclassified\s+as\s+[\"'\u2018\u201c]?(?:none|mentions-only|opens|fetches)\b"
    r"|\bmentions-only\b)"
)
_NUMBER_WORDS = [
    "zero",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
    "twenty",
]
#: "16 hosts", "sixteen external hosts" — a whole number (never the tail of "twenty-one" or
#: "1,200", never followed by "hundred")
_HOST_COUNT = re.compile(
    rf"(?<![\w,.-])(\d+|{'|'.join(_NUMBER_WORDS)})(?![\w,.-])\s+"
    r"(?:(?!hundred|thousand|million)[a-z-]+\s+){0,2}?(?:hosts?|sites?|servers?|domains?)\b",
    re.IGNORECASE,
)
#: A sentence that says what the work fetches or contacts (the claim a count must match); a
#: count elsewhere ("two hosts supply images") may be any subset.
_FETCH_CLAIM = re.compile(
    r"\b(?:fetch\w*|contact\w*|download\w*|retriev\w*|request\w*|reach\w*|load\w*)\b", re.I
)


#: Hyphens, dashes and spaces a model writes in Unicode (``mentions\u2011only``, a no-break space):
#: the guards compare ASCII, so these are folded first.
_UNICODE_FOLD = str.maketrans(
    {
        **dict.fromkeys(map(ord, "\u2010\u2011\u2012\u2013\u2212\u00ad\ufe63\uff0d"), "-"),
        **dict.fromkeys(map(ord, "\u00a0\u2007\u202f\u2009\u200a\u2002\u2003\u3000"), " "),
    }
)


def fold_unicode(text: str) -> str:
    """``text`` with Unicode hyphens folded to ``-`` and Unicode spaces to `` `` (length kept)."""
    return (text or "").translate(_UNICODE_FOLD)


def internal_label(text: str) -> str:
    """The first fact-table label ``text`` quotes to the reader ("the NETWORK USE line"), or ``""``."""
    m = _INTERNAL_LABEL.search(fold_unicode(text))
    return m.group(0) if m else ""


def host_count_fault(text: str, kb: IntakeReport, use: NetworkUse) -> str:
    """A host count in the internet answer that no count of the record carries ("sixteen hosts"
    beside 1 fixed + 13 chosen + 2 own-site), or ``""``."""
    fixed, chosen, own, _ = fetch_split(kb, use.fetched)
    record = {
        len(use.fetched),
        len(fixed),
        len(chosen),
        len(own),
        len(fixed) + len(chosen),
        len(use.opened),
        len(use.mentioned),
        len(use.installed),
    }
    claims = (x for x in _SENTENCE_OR_LINE.split(text or "") if _FETCH_CLAIM.search(x))
    for m in (m for x in claims for m in _HOST_COUNT.finditer(x)):
        word = m.group(1).lower()
        n = int(word) if word.isdigit() else _NUMBER_WORDS.index(word)
        if n not in record:
            return (
                f"counts {m.group(0)!r}, but the record has {len(fixed)} fixed address(es), "
                f"{len(chosen)} page address(es) handed to a server-side script and {len(own)} "
                f"own-site host(s) fetched, {len(use.opened)} host(s) only linked"
            )
    return ""


#: A sentence or a list line.
_SENTENCE_OR_LINE = re.compile(r"(?<=[.!?])[ \t]+|\n+")


def drop_label_sentences(text: str) -> str:
    """``text`` without its sentences that quote a fact-table label ("All these details are cited
    from the ENTRY POINT line …"): they are about the table, not the work."""
    out = text or ""
    if not internal_label(out):
        return out
    for x in _SENTENCE_OR_LINE.split(out):
        if internal_label(x):
            out = out.replace(x, "", 1)
    return re.sub(r"(?<=\S)[ \t]{2,}", " ", re.sub(r"\n{3,}", "\n\n", out)).strip()


def bind_internal_labels(doc: SynthesisDoc) -> int:
    """Drop the label-quoting sentences from every answer but the internet one (that one falls back
    whole, :func:`bind_network_answer`). Returns how many answers changed."""
    net = network_answer(doc)
    changed = 0
    for a in doc.answers:
        if a is not net and (bound := drop_label_sentences(a.answer)) != a.answer:
            a.answer, changed = bound, changed + 1
    return changed


_QUESTION_NUMBER = re.compile(r"^\s*(?:q(?:uestion)?\s*)?([1-9])\s*[.):]?\s*", re.I)


def _question_index(question: str, questions: tuple[str, ...]) -> int | None:
    """Which of ``questions`` an answer's ``question`` field names: its number ("1", "Q2.",
    "3. What ...") or its wording; ``None`` when neither."""
    if (m := _QUESTION_NUMBER.match(question)) and int(m.group(1)) <= len(questions):
        return int(m.group(1)) - 1
    low = " ".join(question.split()).casefold().rstrip("?")
    for i, q in enumerate(questions):
        ql = q.casefold().rstrip("?")
        if low and (low == ql or low in ql or ql in low):
            return i
    return None


def align_answers(
    doc: SynthesisDoc, questions: tuple[str, ...] = SYNTHESIS_QUESTIONS
) -> SynthesisDoc:
    """``doc`` with exactly one answer per question, in the questions' order — the report shows
    them by position. A model that wrote each question as its own entry and the answer as a second
    one titled "1", "2", ... (2026-10-13: eight entries for four questions) put the launch sequence
    under "Does it need the internet?" and left "What the work does" blank. Per question the entry
    that says something wins (the first one); an entry that names no question takes the next free
    slot in its own position; a question nobody answered stays open."""
    slots: list[SynthesisAnswer | None] = [None] * len(questions)
    loose: list[SynthesisAnswer] = []
    for a in doc.answers:
        i = _question_index(a.question, questions)
        if i is None:
            loose.append(a)
            continue
        cur = slots[i]
        if cur is None or (not _says(cur) and _says(a)):
            slots[i] = a
    for a in loose:
        free = next((i for i, x in enumerate(slots) if x is None or not _says(x)), None)
        if free is not None and (slots[free] is None or _says(a)):
            slots[free] = a
    answers = [
        (a or SynthesisAnswer(question=q, status=AnswerStatus.OPEN)).model_copy(
            update={"question": q}
        )
        for q, a in zip(questions, slots, strict=True)
    ]
    if [(a.question, a.answer) for a in answers] == [(a.question, a.answer) for a in doc.answers]:
        return doc
    return doc.model_copy(update={"answers": answers})


def _says(a: SynthesisAnswer) -> bool:
    return bool(a.answer.strip() or a.researcher_question.strip())


#: Words an answer to "does it need the internet?" uses when it is about that at all.
_NET_TOPIC = re.compile(
    r"\b(?:internet|network|online|offline|servers?|hosts?|endpoints?|urls?|web|fetch\w*|"
    r"download\w*|connect\w*|self-contained|stand-?alone|local(?:ly)?)\b|https?://|\bwww\.",
    re.I,
)


def network_wording_fault(text: str, kb: IntakeReport, use: NetworkUse) -> str:
    """Why the internet answer cannot go to the reader as written: it is about something else
    (no word of network use at all), quotes an internal label of the fact table, or counts hosts
    the record does not. ``""`` when none."""
    if text.strip() and not _NET_TOPIC.search(text):
        return "does not say whether or how the work uses the network"
    if label := internal_label(text):
        return f"quotes the internal label {label!r} to the reader"
    return host_count_fault(text, kb, use)


def answer_faults(
    doc: SynthesisDoc, kb: IntakeReport, use: NetworkUse, evidence: str = ""
) -> list[str]:
    """What the output validator sends back: the internet answer against the classification, a
    bundled file said to be fetched, a run-sequence answer that does not open with the start, and
    (given the ``claim_evidence``) a version or a pairing no line of the facts carries. Every guard
    reads the answers with Unicode hyphens and spaces folded (:func:`fold_unicode`): a model's
    ``mentions\u2011only`` passed the ASCII guards untouched."""
    out: list[str] = []
    if len(doc.answers) > len(SYNTHESIS_QUESTIONS) or any(
        _question_index(a.question, SYNTHESIS_QUESTIONS) is None for a in doc.answers
    ):
        out.append(
            f"Give exactly {len(SYNTHESIS_QUESTIONS)} answers, one per question in the order "
            "asked: each entry's `question` is the question verbatim and its `answer` holds the "
            "answer — never a separate entry for the question and another for the answer."
        )
    doc = align_answers(doc)
    if doc.answers and not any(_says(a) for a in doc.answers):
        out.append(
            "Every `answer` is empty: write each answer into its entry's `answer` field (or, for "
            "a question the facts cannot settle, the `researcher_question` that would)."
        )
    doc = doc.model_copy(
        update={
            "answers": [
                a.model_copy(update={"answer": fold_unicode(a.answer)}) for a in doc.answers
            ]
        }
    )
    if evidence:
        for x in doc.answers:
            if claims := mark_unsupported_claims(x.answer, evidence)[1]:
                out.append(
                    f"Your answer to '{x.question}' states {', '.join(claims[:6])}, but no line of "
                    "the FACT TABLE carries it. Quote the work's own words and numbers (its "
                    "documentation's pairings as written — a keyword it names is no tag); say a "
                    "version is unknown rather than supplying one."
                )
    for x in doc.answers:
        if label := internal_label(x.answer):
            out.append(
                f"Your answer to '{x.question}' names {label!r} — a label of the FACT TABLE, which "
                "the reader never sees. Write for the reader: cite the work's own files and "
                "documents, never a section or line of the table."
            )
    a = network_answer(doc)
    if a is not None and a.answer.strip() and not _NET_TOPIC.search(a.answer):
        out.append(
            f"Your answer to '{a.question}' is not about network use. Say whether the work "
            "reaches the internet and, if so, which hosts and for what, as the NETWORK USE line has it."
        )
    if a is not None and (why := host_count_fault(a.answer, kb, use)):
        out.append(f"Your answer to '{a.question}' {why}. Use the record's counts, by kind.")
    if a is not None and (why := network_answer_conflict(a.answer, use)):
        out.append(
            f"Your answer to '{a.question}' {why}. The NETWORK USE line is authoritative: rewrite "
            "that answer so it agrees with it — you may judge which of the hosts must be "
            "reconstructed, never deny that the work uses them."
        )
    if a is not None and (kind := fetch_kind_check(kb, use.fetched, a.answer))[0]:
        said = f" and calls them needed ({kind[1][0][:160]!r})" if kind[1] else ""
        out.append(
            f"Your answer to '{a.question}' does not say what kind of content is fetched{said}. The "
            "FACT TABLE ('kind of content fetched') lists hosts that are page addresses handed to "
            "a server-side script, which fetches whichever page it is given: say that these are "
            "pages the visitor chooses or sample pages, not a fixed dependency, and judge only the "
            "fixed addresses as content the work needs."
        )
    if copy_members(kb):
        for x in doc.answers:
            if claim := local_fetch_claim(x.answer, use.fetched):
                out.append(
                    f"Your answer to '{x.question}' says the work gets its own files from the "
                    f"network ({claim[:160]!r}), but those files are bundled in the copy (see "
                    "'files bundled in this copy'). Say what each fetched host is reached for, by "
                    "which file, as 'how each fetched host is reached' lists it."
                )
    if len(doc.answers) > 1 and doc.answers[1].answer.strip():
        lead = lead_paragraph(doc.answers[1].answer)
        if not lead or not states_start(lead, kb):
            out.append(
                f"Your answer to '{doc.answers[1].question}' must OPEN with one or two plain "
                "sentences stating how the work starts and what happens next (the start file, "
                "what opens it, the first thing a visitor sees); how you inferred it goes after, "
                "if at all."
            )
    return out


def network_answer(doc: SynthesisDoc) -> SynthesisAnswer | None:
    """The answer to the internet question (matched by its wording, the fourth by position)."""
    by_word = next((a for a in doc.answers if "internet" in a.question.lower()), None)
    return by_word or (doc.answers[3] if len(doc.answers) > 3 else None)


#: How :func:`bind_network_answer` records that it replaced the internet answer.
NET_REPLACED = (
    "the classification from the work's code holds; the written answer was replaced by it"
)


def bind_network_answer(doc: SynthesisDoc, kb: IntakeReport) -> str:
    """Hold the internet answer to ``classify_network_use``; returns why it was replaced, or ``""``.

    The last guard after the model's own retry: an answer that still contradicts the
    classification read from the work's code is replaced by the plain sentence the report derives
    from that classification, and the conflict is recorded as a contradiction (claim and
    classification, quoted) so the replaced wording stays checkable."""
    from autopsy.domain.summary import network_line  # summary -> runbook -> this module

    a = network_answer(doc)
    if a is None or not a.answer.strip():
        return ""
    use = classify_network_use(kb)
    why = network_answer_conflict(a.answer, use)
    if not why and (wording := network_wording_fault(a.answer, kb, use)):
        # not a contradiction of the classification: the reader gets the plain sentence instead
        a.answer = network_line(kb)
        a.status = AnswerStatus.EVIDENCED
        a.assumption = a.researcher_question = ""
        a.evidence = use.evidence[:6]
        return f"the written answer {wording}; replaced by the classification's sentence"
    if not why:
        if (bound := bind_fetch_kind(kb, use.fetched, a.answer)) != a.answer:
            a.answer = bound
            return "the answer did not say what kind of content is fetched; the kind was added"
        return ""
    doc.contradictions.append(
        Contradiction(
            topic="network",
            claim_a=a.answer[:400],
            claim_b=f"network use (classified from the work's code): {use.verdict} — "
            f"{network_line(kb)}",
            believed=NET_REPLACED,
        )
    )
    a.answer = network_line(kb)
    a.status = AnswerStatus.EVIDENCED
    a.assumption = a.researcher_question = ""
    a.evidence = use.evidence[:6]
    return why


def open_truncations(kb: IntakeReport) -> list[Finding]:
    """Truncated paths still awaiting a decision — synthesis reports them as coverage limits."""
    return [f for f in kb.findings if f.kind == "path-truncated" and not f.detail.get("resumed")]
