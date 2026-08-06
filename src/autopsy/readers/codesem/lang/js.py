"""JavaScript + HTML behaviour analyzers — the QUERY-FIRST exemplar for a web-scripting language.

This is the reference every other ``codesem/lang/<lang>.py`` module copies. It reads what an HTML/JS
work actually DOES and lifts the SPECIFIC mechanics ``domain.behavior._lift_code_semantics`` turns
into behaviour-map nodes:

  * ``network-call`` — the calls it makes (fetch / XHR / WebSocket / sendBeacon / jQuery-ajax /
    image-beacon) with the HTTP method and a gloss of how the response is handled + whether there is
    a failure fallback (a dead-backend work is DEFINED by "what happens when the fetch fails");
  * ``interaction`` — the events it wires (``addEventListener`` + ``on*=`` handlers);
  * ``renders-content`` — the human-visible words (``<title>`` + ``<h1>``-``<h3>`` headings).

Doctrine (the pattern to copy):
  * LOCATION lives in ``codesem/queries/{javascript,html}/*.scm`` — tree-sitter queries with
    STRUCTURAL predicates only (``#eq?`` / ``#any-of?``); ``#match?`` (regex) is BANNED.
  * DATAFLOW / resolution stays here in Python — pairing a call with its method/URL argument, reading
    an element's inner text, deciding whether a first arg is an HTTP verb. Any host/URL work uses
    ``urllib.parse`` (native), NEVER a regex.
  * DIVISION OF LABOUR WITH ``causal`` (get this right — the next languages copy it): the generic
    ``causal`` pass owns the network ENDPOINT — a hosted URL-literal seam becomes a NETWORK_ENDPOINT
    node. This language analyzer owns the network-call BEHAVIOUR — the HTTP method + response gloss,
    for EVERY call (hosted or relative), which causal cannot characterise. The two produce DIFFERENT
    node kinds (endpoint vs behaviour), so a hosted call is NOT a duplicate: emit the behaviour with
    its method+gloss AND let causal emit the endpoint (this is exactly what the old scanner did). The
    ONLY de-dup is EXACT identity within this analyzer — the same (mechanism, method, url, host)
    matched twice — never "drop because causal has the host" (that silently deletes the enrichment).

Auto-discovered by ``codesem.analyzers._discover_lang_analyzers`` via :data:`ANALYZERS`. Never raises
into the pipeline (the façade guards each analyzer; helpers degrade to empty on any failure).
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlparse

from autopsy.readers.codesem import authored_common as AC
from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem import queryrun as Q
from autopsy.readers.codesem.facts import CodeFact

_log = logging.getLogger(__name__)

#: HTTP methods that mark an ``x.open(METHOD, url)`` as an XMLHttpRequest (not ``window.open``).
_HTTP_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
#: DOM events an ``on<event>=`` / ``x.on<event>=`` handler may name (mirrors the scanner replaced).
_ONHANDLER_EVENTS = {
    "click",
    "load",
    "keydown",
    "keyup",
    "mousemove",
    "mousedown",
    "submit",
    "message",
    "touchstart",
}
#: JS string node types whose inner value we read (dataflow, not location).
_STRING_NODES = {"string", "template_string"}
#: DOM-write sink property names a response can LAND in — the full set the scanner recognised, so a
#: work writing to ``.textContent`` / ``setAttribute`` / ``document.body`` is glossed, not silently
#: narrowed. ``title``/``body``/``href`` are qualified by their object (``document.title``) in the gloss.
_SINK_PROPS = {
    "title",
    "body",
    "innerHTML",
    "outerHTML",
    "textContent",
    "href",
    "src",
    "style",
    "dataset",
}
#: Objects whose sink property reads better qualified (``document.title``, ``location.href``).
_QUALIFIED_SINK_OBJECTS = {"document", "location", "window"}


# ── small resolution helpers (operate ON the located captures — never LOCATE) ─────────────────────
def _str_value(parsed: P.ParsedSource, node: Any | None) -> str:
    """The literal value of a JS string node (quotes stripped), or ``""`` for a non-literal."""
    if node is None:
        return ""
    if node.type in _STRING_NODES:
        frags = [parsed.text(c) for c in P.descendants(node, {"string_fragment", "template_chars"})]
        if frags:
            return "".join(frags)
        return parsed.text(node).strip().strip("\"'`")
    return ""


def _arg_nodes(call: Any) -> list[Any]:
    """The named argument nodes of a call (``arguments`` named children)."""
    args = next((c for c in call.children if c.type == "arguments"), None)
    return P.named_children(args) if args is not None else []


def _arg(call: Any, i: int) -> Any | None:
    args = _arg_nodes(call)
    return args[i] if i < len(args) else None


def _object_prop(parsed: P.ParsedSource, call: Any, keys: set[str]) -> str:
    """The string value of the first ``{key: "…"}`` pair (key in ``keys``) in any object argument."""
    for arg in _arg_nodes(call):
        if arg.type != "object":
            continue
        for pair in P.descendants(arg, {"pair"}):
            key = pair.child_by_field_name("key")
            val = pair.child_by_field_name("value")
            kname = parsed.text(key).strip().strip("\"'") if key is not None else ""
            if kname in keys and val is not None:
                return _str_value(parsed, val)
    return ""


def _host(url: str) -> str:
    """The netloc of ``url`` if it carries a scheme+host, else ``""`` (urllib.parse, never regex)."""
    if "://" not in url:
        return ""
    try:
        return urlparse(url).netloc
    except ValueError:
        return ""


def _has_http_scheme(url: str) -> bool:
    try:
        return urlparse(url).scheme in ("http", "https")
    except ValueError:
        return False


# ── response gloss (how the call's result is handled) ─────────────────────────────────────────────
#: Container nodes that bound a statement — the gloss is scoped to the TOP-LEVEL statement holding the
#: call (its ``.then().catch()`` chain), never leaking into a sibling statement's handling.
_STMT_CONTAINERS = {"statement_block", "program", "class_body", "module"}


def _enclosing_statement(node: Any) -> Any:
    """The top-level statement containing ``node`` — the child of the nearest block/program. Works for
    an ``expression_statement`` (a fetch chain) AND a ``variable_declaration`` (``var ws = new WS()``),
    so a WebSocket/XHR bound to a var does not borrow a neighbouring fetch's response gloss."""
    stmt = node
    while stmt.parent is not None and stmt.parent.type not in _STMT_CONTAINERS:
        stmt = stmt.parent
    return stmt


def _called_props(parsed: P.ParsedSource, stmt: Any) -> tuple[set[str], Any | None]:
    """Property names invoked as ``x.<prop>()`` inside ``stmt`` + the ``.catch(…)`` call node if any."""
    props: set[str] = set()
    catch_node: Any | None = None
    for c in P.descendants(stmt, {"call_expression"}):
        fn = c.child_by_field_name("function")
        if fn is not None and fn.type == "member_expression":
            pn = fn.child_by_field_name("property")
            name = parsed.text(pn).strip() if pn is not None else ""
            if name:
                props.add(name)
            if name == "catch":
                catch_node = c
    return props, catch_node


def _sink_name(parsed: P.ParsedSource, stmt: Any, called: set[str]) -> str:
    """The DOM sink a response lands in — a ``setAttribute`` call or an assignment to a sink member."""
    if "setAttribute" in called:
        return "setAttribute"
    for a in P.descendants(stmt, {"assignment_expression"}):
        left = a.child_by_field_name("left")
        if left is None or left.type != "member_expression":
            continue
        pn = left.child_by_field_name("property")
        prop = parsed.text(pn).strip() if pn is not None else ""
        if prop not in _SINK_PROPS:
            continue
        on = left.child_by_field_name("object")
        obj = parsed.text(on).strip() if on is not None else ""
        if obj in _QUALIFIED_SINK_OBJECTS:
            return f"{obj}.{prop}"
        return prop
    return ""


def _fallback_detail(parsed: P.ParsedSource, catch_node: Any | None) -> str:
    """The fallback action inside a ``.catch(…)`` handler — an assignment to a string, else a string."""
    if catch_node is None:
        return ""
    for a in P.descendants(catch_node, {"assignment_expression"}):
        right = a.child_by_field_name("right")
        if right is not None and right.type in _STRING_NODES:
            left = a.child_by_field_name("left")
            lhs = parsed.text(left).strip() if left is not None else ""
            return f"{lhs}={_str_value(parsed, right)}" if lhs else _str_value(parsed, right)
    strs = P.descendants(catch_node, _STRING_NODES)
    return _str_value(parsed, strs[0]) if strs else ""


def _gloss(parsed: P.ParsedSource, call: Any) -> str:
    """Best-effort read of how a call's response is handled — the enclosing statement's ``.json()`` /
    ``.text()`` parse, the DOM sink it lands in, and the failure fallback (``.catch`` / ``onerror``)
    with its concrete action. A tree read over the LOCATED call (resolution), not a source regex."""
    stmt = _enclosing_statement(call)
    called, catch_node = _called_props(parsed, stmt)
    bits: list[str] = []
    if "json" in called:
        bits.append("parses JSON")
    elif "text" in called:
        bits.append("reads text")
    sink = _sink_name(parsed, stmt, called)
    if sink:
        bits.append(f"writes it to {sink}")
    onerror = any(
        parsed.text(n).strip() == "onerror" for n in P.descendants(stmt, {"property_identifier"})
    )
    if catch_node is not None or onerror:
        detail = _fallback_detail(parsed, catch_node)
        bits.append("has a failure fallback" + (f" ({detail})" if detail else ""))
    return "; ".join(bits)


def _jq_method(parsed: P.ParsedSource, prop: str, call: Any) -> str:
    """The HTTP method of a jQuery ajax call: ``$.get``→GET, ``$.post``→POST, ``$.ajax``→the ``type``/
    ``method`` option (default GET). NEVER the literal "AJAX" the old scanner mis-recorded."""
    if prop in ("get", "post"):
        return prop.upper()
    opt = _object_prop(parsed, call, {"type", "method"})
    return opt.upper() if opt else "GET"


# ── network behaviour ─────────────────────────────────────────────────────────────────────────────
def _network_facts(parsed: P.ParsedSource, member: str, line_base: int = 0) -> list[CodeFact]:
    """Locate net-call sites (query) → resolve mechanism/method/URL/host (Python) → ``network-call``
    CodeFacts for EVERY call, with method + response gloss (causal owns the host ENDPOINT; this owns
    the call BEHAVIOUR). The only de-dup is EXACT identity — the same call matched twice. ``line_base``
    offsets lines for an injected region."""
    records: list[tuple[int, str, str, str, Any]] = []  # (start_byte, mechanism, method, url, call)
    for _, caps in Q.matches(parsed, "network"):
        if "fetch_call" in caps:
            call = caps["fetch_call"][0]
            records.append(
                (call.start_byte, "fetch", "GET", _str_value(parsed, _arg(call, 0)), call)
            )
        elif "open_call" in caps:
            call = caps["open_call"][0]
            verb = _str_value(parsed, _arg(call, 0)).upper()
            if verb not in _HTTP_VERBS:  # window.open / db.open / … — not an XHR
                continue
            records.append(
                (call.start_byte, "XMLHttpRequest", verb, _str_value(parsed, _arg(call, 1)), call)
            )
        elif "beacon_call" in caps:
            call = caps["beacon_call"][0]
            records.append(
                (call.start_byte, "sendBeacon", "POST", _str_value(parsed, _arg(call, 0)), call)
            )
        elif "jq_call" in caps:
            call = caps["jq_call"][0]
            prop = parsed.text(caps["jq_prop"][0]).strip()
            url = _str_value(parsed, _arg(call, 0)) or _object_prop(parsed, call, {"url"})
            records.append(
                (call.start_byte, "jQuery.ajax", _jq_method(parsed, prop, call), url, call)
            )
        elif "ws_call" in caps:
            call = caps["ws_call"][0]
            records.append(
                (call.start_byte, "WebSocket", "WS", _str_value(parsed, _arg(call, 0)), call)
            )
        elif "src_call" in caps:
            call = caps["src_call"][0]
            url = _str_value(parsed, caps["src_str"][0])
            if not _has_http_scheme(url):  # a bare relative .src is not a beacon
                continue
            records.append((call.start_byte, "image-beacon", "GET", url, call))

    facts: list[CodeFact] = []
    seen: set[tuple[str, str, str, str]] = set()  # EXACT identity: (mechanism, method, url, host)
    for _byte, mech, method, url, call in sorted(records, key=lambda r: r[0]):
        host = _host(url)
        key = (mech, method, url, host)
        if key in seen:
            continue
        seen.add(key)
        gloss = _gloss(parsed, call)
        target = url or "(dynamic)"
        facts.append(
            CodeFact(
                kind="behavior",
                summary=f"{mech}: {method} {target}" + (f" — {gloss}" if gloss else ""),
                detail={
                    "behavior_kind": "network-call",
                    "mechanism": mech,
                    "method": method,
                    "url": url,
                    "host": host,
                    **({"gloss": gloss} if gloss else {}),
                    "via": "code-semantics-web",
                },
                evidence=f"{mech} call site in {member}",
                line=(line_base + parsed.line(call) - 1) if line_base else parsed.line(call),
                layer="network" if host else "guest",
                confidence="high",
            )
        )
    return facts


# ── interaction wiring ────────────────────────────────────────────────────────────────────────────
def _interaction_events(parsed: P.ParsedSource) -> list[tuple[int, str]]:
    """``(start_byte, event)`` pairs from ``addEventListener`` + ``x.on<event>=`` in a JS tree."""
    events: list[tuple[int, str]] = []
    for _, caps in Q.matches(parsed, "events"):
        if "ael_call" in caps:
            ev = _str_value(parsed, caps["ael_ev"][0])
            if ev:
                events.append((caps["ael_call"][0].start_byte, ev))
        elif "on_assign" in caps:
            ev = parsed.text(caps["on_prop"][0]).strip()[2:]  # "onclick" -> "click"
            if ev in _ONHANDLER_EVENTS:
                events.append((caps["on_assign"][0].start_byte, ev))
    return events


def _interaction_fact(member: str, records: list[tuple[int, int, str]]) -> list[CodeFact]:
    """One ``interaction`` CodeFact from ``(host_line, local_byte, event)`` records (source order)."""
    seen: set[str] = set()
    events: list[str] = []
    for _, _, ev in sorted(records):
        if ev not in seen:
            seen.add(ev)
            events.append(ev)
    if not events:
        return []
    return [
        CodeFact(
            kind="behavior",
            summary="Responds to user/browser events: " + ", ".join(events[:8]),
            detail={"behavior_kind": "interaction", "events": events, "via": "code-semantics-web"},
            evidence=f"handlers in {member}",
            line=1,
            layer="guest",
            confidence="medium",
        )
    ]


# ── rendered content (HTML only) ───────────────────────────────────────────────────────────────────
def _element_text(parsed: P.ParsedSource, el: Any) -> str:
    """The element's inner visible text — descendant ``text`` nodes joined, whitespace collapsed."""
    words = " ".join(parsed.text(t) for t in P.descendants(el, {"text"}))
    return " ".join(words.split())


# ── the analyzers (parsed, member) -> list[CodeFact] ──────────────────────────────────────────────
def javascript_web(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """A standalone ``.js`` member: network calls + interactions."""
    facts = _network_facts(parsed, member)
    facts.extend(_interaction_fact(member, [(0, b, ev) for b, ev in _interaction_events(parsed)]))
    return facts


def html_web(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """An ``.html`` member: rendered content + interactions (on* attrs + injected-script listeners) +
    network calls inside inline ``<script>`` / ``on*`` handlers (re-parsed as JS injections)."""
    facts: list[CodeFact] = []

    # 1) rendered content — <title> + h1-h3
    title = ""
    headings: list[str] = []
    title_line = 1
    for _, caps in Q.matches(parsed, "content"):
        el = caps["el"][0]
        tag = parsed.text(caps["tag"][0]).strip().lower()
        text = _element_text(parsed, el)
        if tag == "title":
            if not title and text:
                title, title_line = text, parsed.line(el)
        elif text:
            headings.append(text)
    headings = headings[:6]
    if title or headings:
        shown: list[str] = []
        if title:
            shown.append(f"title “{title}”")
        if headings:
            shown.append("headings: " + " · ".join(f"“{h}”" for h in headings))
        facts.append(
            CodeFact(
                kind="behavior",
                summary="Presents to the viewer — " + "; ".join(shown),
                detail={
                    "behavior_kind": "renders-content",
                    "title": title,
                    "headings": headings,
                    "via": "code-semantics-web",
                },
                evidence=f"visible text in {member}",
                line=title_line,
                layer="guest",
                confidence="medium",
            )
        )

    # 2) interactions + 3) network — on* attributes are named here; the injected JS (inline <script>
    #    bodies + on* handler bodies) is re-parsed and run through the SAME JS extraction as a .js
    #    file, keyed on the injection's host line so events sort into document order.
    ev_records: list[tuple[int, int, str]] = []
    for _, caps in Q.matches(parsed, "handlers"):
        attr = caps["attribute"][0]
        ev = parsed.text(caps["attr"][0]).strip().lower()[2:]
        if ev in _ONHANDLER_EVENTS:
            ev_records.append((parsed.line(attr), attr.start_byte, ev))
    for inj in P.injections(parsed):
        sub = P.parse(inj.code, inj.lang)
        if sub is None:
            continue
        for local_byte, ev in _interaction_events(sub):
            ev_records.append((inj.line, local_byte, ev))
        facts.extend(_network_facts(sub, member, line_base=inj.line))

    facts.extend(_interaction_fact(member, ev_records))
    return facts


#: Auto-discovered registry: language id -> analyzers. The exemplar every next language copies.
def authored(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Source comments -> the artist's own words (``artist-note``). The structural query locates each
    comment; :mod:`authored_common` strips the lead + classifies the note_kind (author / copyright /
    contact / description / comment) by substring — no regex."""
    return AC.comment_notes(parsed, member)


ANALYZERS: dict[str, list[Any]] = {
    "javascript": [javascript_web, authored],
    "html": [html_web],
}

__all__ = ["ANALYZERS", "html_web", "javascript_web"]
