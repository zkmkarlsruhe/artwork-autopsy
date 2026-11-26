"""The language analyzers — small, single-purpose passes over a :class:`ParsedSource`.

QUERY-FIRST (the doctrine, the reference pattern every future language follows): pattern LOCATION
lives in ``codesem/queries/<lang>/*.scm`` tree-sitter query files (run via :mod:`codesem.queryrun`),
NEVER in hand-written ``.children``/``node.type`` tree-walkers. The queries use structural predicates
only (``#any-of?``/``#eq?``); ``#match?`` (regex) is banned. This module is the thin Python layer
that operates ON the captures — the part a query genuinely cannot do: dataflow/resolution (resolve a
``$var`` to its assigned string), the dispatcher switch→case→include routing assembly, and the
generic seam-first :func:`causal` walk-up.

Each analyzer is ``(parsed, member) -> list[CodeFact]`` and is registered per language in
:data:`ANALYZERS`. They are the RIPS/semgrep model ported to tree-sitter: locate sensitive sinks +
control-flow shapes (via ``.scm``), trace arguments a shallow (single-file, same-name) hop back to
their source (via the resolution helpers). The façade converts the facts to Findings. Adding a
language = drop its ``.scm`` queries + register its analyzers here; the interface never changes.

Coverage today (the PHP+Flash news-work target set):
  * dispatch_php   — front-controller: ``$_GET['m']`` → ``switch($m)`` → per-case ``include`` handler
  * sinks_php      — ``exec``/``shell_exec``/``system``/… command sinks (+ the ``.sh`` they run)
  * includes_php   — ``include``/``require`` of a URL / constructed arg (RFI) + what it ships
  * deadness_php   — removed/deprecated features (``ereg``/``split``/``mysql_*``) → PHP version ceiling
  * behavior_php   — curation/override (a ``*filter*`` fn reading operator sidecar files), auth
  * fetch_bash     — ``lynx``/``wget``/``curl`` screen-scrape fetch mechanism (+ the host scraped)
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any

from autopsy.domain.url_hygiene import names_namespace
from autopsy.readers.codesem import nethost as NH
from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem import queryrun as Q
from autopsy.readers.codesem.facts import CodeFact

_log = logging.getLogger(__name__)

Analyzer = Callable[[P.ParsedSource, str], list[CodeFact]]

# ── GENERIC invocation-causality: SEAM-FIRST (all languages, no mechanism allowlist) ─────────────
# We do NOT enumerate mechanisms (that list is always incomplete). We enumerate the SEAMS — the
# boundaries the work crosses: a URL/host, or a bundle file reference. A URL is a URL in every
# language, so this is complete. Then we static-tree-walk UP from each seam literal: the nearest
# call/assignment IS the mechanism (read off the AST — ``getUrl``/``window.open``/``readfile``/an
# obscure API alike), the nearest function is the invoker, its binding is the trigger. Markup seams
# (an ``<a href>`` / ``<meta refresh>`` / ``<embed src>``) get their mechanism+trigger from the tag.
# Seam validity + host extraction are NATIVE (:mod:`autopsy.readers.codesem.nethost` — urllib.parse /
# ipaddress / tldextract / pathlib), never a hand-rolled URL/host/path regex.
_STRING_TYPES = {
    "string",
    "string_literal",
    "raw_string_literal",
    "encapsed_string",
    "string_content",
    "template_string",
    "string_fragment",
    "chars",
    "interpreted_string_literal",
    "quoted_attribute_value",
    "attribute_value",
    "double_quoted_string",
    "single_quoted_string",
}
_CALL_TYPES = {
    "call_expression",
    "function_call_expression",
    "member_call_expression",
    "scoped_call_expression",
    "call",
    "method_invocation",
    "function_call",
    "command",
    "new_expression",
    # Lingo keyword-verb statements: `go [to] frame X`, `play movie Y`, `put X into Y`, `open W`.
    # Their VERB is the node type itself (no callee field), mapped by _VERB_BY_NODE in _callee.
    "go_statement",
    "play_statement",
    "put_statement",
    "open_statement",
}
_ASSIGN_TYPES = {
    "assignment_expression",
    "assignment",
    "augmented_assignment",
    # Lingo `set X to Y` / `set X = Y` (the `X = Y` form is the shared `assignment` node).
    "set_statement",
}
#: Lingo keyword-verb statement node -> the verb, so _callee reads a mechanism off a node that has no
#: callee field. Language vocabulary (not artwork-specific); keeps the seam-first pass mechanism-free.
_VERB_BY_NODE = {
    "go_statement": "go",
    "play_statement": "play",
    "put_statement": "put",
    "open_statement": "open",
}
#: a declaration that HOLDS a seam — ``var imgs = ["http://…"]`` — is also a mechanism (the URL is a
#: reachability fact even when it sits in a data structure rather than a direct call).
_DECL_TYPES = {
    "variable_declarator",
    "lexical_declaration",
    "variable_declaration",
    "property_assignment",
}
#: internal markup navigation (a local ``<a href>``/``<form>``) is site STRUCTURE — already the run
#: graph's ``navigates``/``links`` edges — so it's dropped from the causal graph to keep the inner
#: workings (auto-loads + code mechanisms + EXTERNAL reaches) legible. Kept for an external target.
_STRUCTURAL_MARKUP = {"link", "form-submit"}
_FUNC_TYPES = {
    "function_declaration",
    "function_definition",
    "function",
    "function_expression",
    "arrow_function",
    "method_definition",
    "method_declaration",
    "function_item",
    "lambda",
    # Lingo: an `on <event> … end` handler IS the invoker; its name is also the trigger (see
    # _trigger_of) — an event->action binding, so the seam-first walk stops here as the enclosing fn.
    "handler",
}
#: markup tag (+ the attribute the seam sits in) → (mechanism, trigger). The HTML control transfers.
_MARKUP: dict[tuple[str, str], tuple[str, str]] = {
    ("a", "href"): ("link", "click"),
    ("area", "href"): ("link", "click"),
    ("form", "action"): ("form-submit", "submit"),
    ("meta", "content"): ("meta-refresh", "page-load"),
    ("iframe", "src"): ("iframe", "page-load"),
    ("frame", "src"): ("frame", "page-load"),
    ("embed", "src"): ("embed", "page-load"),
    ("object", "data"): ("object", "page-load"),
    ("param", "value"): ("plugin-param", "page-load"),
    ("script", "src"): ("script-load", "page-load"),
    ("img", "src"): ("image", "page-load"),
}
_ON_ASSIGN = re.compile(r"\.on(?P<ev>\w+)$")


def _seam_value(parsed: P.ParsedSource, node: Any) -> str:
    return parsed.text(node).strip().strip("\"'`").strip()


def _valid_seam(val: str) -> bool:
    """A real crossing, not a bare scheme or a comparison literal. URL needs a host; ref needs a name."""
    v = val.strip()
    if "://" in v:
        return bool(NH.host_of(v))  # a real URL needs a parseable host (urllib.parse)
    return NH.looks_like_ref(v)  # a bundle file-ref (…\.html/.swf/.php…) — no scheme needed


def _markup_context(parsed: P.ParsedSource, seam: Any) -> tuple[str, str] | None:
    """For a seam sitting in an HTML attribute value → (mechanism, trigger) from the tag+attribute."""
    attr = seam.parent
    while attr is not None and attr.type != "attribute":
        attr = attr.parent
    if attr is None:
        return None
    name_node = next((c for c in P.named_children(attr) if c.type == "attribute_name"), None)
    aname = parsed.text(name_node).strip().lower() if name_node is not None else ""
    el = attr
    while el is not None and el.type not in (
        "element",
        "self_closing_tag",
        "start_tag",
        "script_element",
    ):
        el = el.parent
    tag = ""
    if el is not None:
        st = (
            el
            if el.type in ("start_tag", "self_closing_tag")
            else next((c for c in el.children if c.type in ("start_tag", "self_closing_tag")), None)
        )
        if st is not None:
            tn = next((c for c in P.named_children(st) if c.type == "tag_name"), None)
            tag = parsed.text(tn).strip().lower() if tn is not None else ""
    return _MARKUP.get((tag, aname))


def _callee(parsed: P.ParsedSource, node: Any) -> str:
    """The mechanism NAME read off a call/assignment/declaration node — whatever it is (no list)."""
    verb = _VERB_BY_NODE.get(node.type)
    if verb is not None:  # Lingo keyword-verb statement (go/play/put/open) — the verb IS the node
        return verb
    if node.type in _ASSIGN_TYPES:
        nc = P.named_children(node)
        return (parsed.text(nc[0]).strip()[:40] + " =") if nc else "="
    if node.type in _DECL_TYPES:
        nm = node.child_by_field_name("name")
        if nm is None:
            dcl = next((c for c in P.descendants(node, {"variable_declarator"})), None)
            nm = dcl.child_by_field_name("name") if dcl is not None else None
        return (parsed.text(nm).strip()[:40] + " =") if nm is not None else "data"
    fn = (
        node.child_by_field_name("function")
        or node.child_by_field_name("name")
        or node.child_by_field_name("constructor")
    )
    if fn is None:
        nc = P.named_children(node)
        fn = nc[0] if nc else None
    return parsed.text(fn).strip()[:40] if fn is not None else node.type


def _trigger_of(parsed: P.ParsedSource, func: Any) -> str:
    """How the enclosing function is fired — from its USE (addEventListener arg / .on* handler)."""
    # Lingo: the `on <event>` handler binding IS the trigger — the event name is the handler name.
    # `on mouseUp` fires on click, `on exitFrame`/`on startMovie` on the frame/movie lifecycle, etc.
    if func.type == "handler":
        nm = func.child_by_field_name("name")
        return parsed.text(nm).strip() if nm is not None else ""
    cur = func.parent
    while cur is not None:
        if cur.type in _CALL_TYPES and _callee(parsed, cur).endswith("addEventListener"):
            args = next((c for c in cur.children if c.type == "arguments"), None)
            first = next((c for c in P.named_children(args)), None) if args is not None else None
            return (_seam_value(parsed, first) + " event") if first is not None else "event"
        if cur.type in _ASSIGN_TYPES:
            nc = P.named_children(cur)
            m = _ON_ASSIGN.search(parsed.text(nc[0]).strip()) if nc else None
            if m:
                return m.group("ev")
        cur = cur.parent
    return ""


def _path_trigger(member: str) -> str:
    """Flash/JPEXS decompile: the binding site is the PATH (frame_N / on(release).as)."""
    base = member.rsplit("/", 1)[-1]
    if base.startswith(("on(", "onClipEvent(")):
        return base[:-3]
    m = re.search(r"frame_(\d+)", member)
    return f"enterFrame({m.group(1)})" if m else ""


def _declarator_name(func: Any) -> Any | None:
    """The identifier of a C-family ``function_definition``, which has no ``name`` field.

    The C/C++ grammars nest the name under ``declarator`` (through pointer/array declarators), so
    without this every function in a Ghidra pseudo-C decompilate is an anonymous invoker and the
    causal graph loses the one thing it can name in recovered native code. Returns ``None`` for any
    grammar that does not use declarators (those already answer via the ``name`` field).
    """
    node = func.child_by_field_name("declarator")
    for _ in range(4):  # bounded descent: declarators nest a couple of levels at most
        if node is None or node.type == "identifier":
            return node
        node = node.child_by_field_name("declarator")
    return None


#: The text before a literal that makes it the operand of a comparison or a ``case`` label.
_COMPARED = re.compile(
    r"(?:[=!]==?|\.(?:Equals|StartsWith|EndsWith|equals|startsWith)\()\s*$|\bcase\s+$"
)
#: ``<modifiers> <type> Name = `` right before a literal on its line: the holder.
_LINE_HOLDER = re.compile(r"(?:^|[\s(,{;])([A-Za-z_]\w*)\s*=\s*$")


def _line_prefix(parsed: P.ParsedSource, node: Any) -> str:
    """The source text from the start of ``node``'s line up to ``node``, without the literal's own
    opening quote / ``@`` / ``$`` (a grammar may hand over the inner fragment of a string)."""
    start = int(node.start_byte)
    head = parsed.src[parsed.src.rfind(b"\n", 0, start) + 1 : start]
    return head.decode("utf-8", "replace").rstrip("\"'`@$")


def causal(parsed: P.ParsedSource, member: str, trigger_hint: str = "") -> list[CodeFact]:
    """Seam-first invocation causality: for every URL/file-ref seam literal, the static path UP to it —
    trigger (why) → invoker (by-what) → mechanism (how) → seam. Generic across all grammars; the
    mechanism is read off the AST, never matched to a list. ``trigger_hint`` seeds the trigger for an
    injected region (an ``on*`` handler's event). Emits one ``behavior``/``fetch-mechanism`` CodeFact
    per distinct seam-path."""
    facts: list[CodeFact] = []
    seen: set[tuple[str, str, str]] = set()
    for s in P.descendants(parsed.root, _STRING_TYPES):
        val = _seam_value(parsed, s)
        if not val or not _valid_seam(val):
            continue
        markup = _markup_context(parsed, s)
        host = NH.host_of(val) if "://" in val else ""
        # internal markup navigation (a local <a href>/<form>) is site STRUCTURE (the run graph) —
        # drop it; keep an EXTERNAL link/form and every auto-load (meta/embed/object/script).
        if markup is not None and markup[0] in _STRUCTURAL_MARKUP and not host:
            continue
        mech = inv = ""
        trig = trigger_hint or _path_trigger(member)
        prefix = _line_prefix(parsed, s)
        if _COMPARED.search(prefix):
            continue  # ``x == "http://…"`` / ``case "http://…":`` compares an identifier, reaches nothing
        broken = False  # an ERROR node below the holder: the tree's holder is a guess
        cur = s.parent
        while cur is not None:
            if not mech and cur.type == "ERROR":
                broken = True
            if not mech and cur.type in (_CALL_TYPES | _ASSIGN_TYPES | _DECL_TYPES):
                mech = _callee(parsed, cur)
            if not inv and cur.type in _FUNC_TYPES:
                nm = cur.child_by_field_name("name") or _declarator_name(cur)
                inv = parsed.text(nm).strip() if nm is not None else "anon"
                if not trig:
                    trig = _trigger_of(parsed, cur)
            cur = cur.parent
        if broken and (held := _LINE_HOLDER.search(prefix)):
            # a large decompiled file can defeat the grammar (error recovery folded a class's
            # constants into one bogus initializer of ``num``): the line itself names the holder
            mech = held.group(1) + " ="
        if markup is not None:
            mech, trig = markup[0], (trig or markup[1])
        # Need a real mechanism (a call/assignment/declaration that HOLDS the seam) or markup context.
        # A declaration counts, so a URL in a data array (var imgs=[…]) is caught; a bare URL string in
        # a comment / generated-HTML with no binding is NOT a reach and is dropped (noise).
        if not mech and markup is None:
            continue
        key = (trig or "load", mech, val)
        if key in seen:
            continue
        seen.add(key)
        why = trig or "load"
        # ``JsonNamespaceUri = "http://…"``: an XML/JSON namespace identifier, never a reach
        ns = bool(host) and names_namespace(mech)
        facts.append(
            CodeFact(
                kind="fetch-mechanism" if host and not ns else "behavior",
                summary=f"on {why}: {mech}(→ {val[:70]})",
                detail={
                    "behavior_kind": "namespace-identifier"
                    if ns
                    else "network-call"
                    if host
                    else "navigation",
                    "seam": val,
                    "mechanism": mech,
                    "invoker_site": inv or member.rsplit("/", 1)[-1],
                    "trigger": why,
                    "via": "seam-causal",
                    # the literal IS the value assigned (``x = "http://…"``), not an argument of a
                    # call inside the assignment (``x = Client.Get("http://…")``)
                    "held_literal": bool(_LINE_HOLDER.search(prefix)),
                    **({"host": host} if host else {}),
                },
                evidence=f"seam-path in {member}",
                line=parsed.line(s),
                layer="network" if host else "guest",
                confidence="high" if markup is None else "medium",
            )
        )
    return facts


# ── shared resolution vocabulary ─────────────────────────────────────────────────────────────────
# The sink / removed-feature / fetch-tool NAME sets and the include/switch/case NODE-TYPE sets no
# longer live here — they moved into the ``.scm`` query files as structural ``#any-of?`` predicates
# (queries own LOCATION). What stays is the DATAFLOW/RESOLUTION layer that operates on the captures:
# the substring/tokenising regexes that pull a param name / handler / script path out of an ALREADY
# RESOLVED argument string (not a tree walk), plus the client-identity token set.
_SUPERGLOBALS = {"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SERVER", "$_FILES", "$_ENV"}
#: Client-identity tokens shipped in an outbound request → a telemetry/privacy signal.
_CLIENT_ID = (
    "getip",
    "remote_addr",
    "http_x_forwarded_for",
    "http_client_ip",
    "query_string",
    "http_user_agent",
    "http_referer",
)

_SUBSCRIPT_RE = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*['\"]?([A-Za-z0-9_]+)")
# NOTE: host-from-URL extraction is NATIVE via ``nethost.host_in`` (urllib.parse) — no URL/host regex.
# The two patterns below scan for a bundle SCRIPT/HANDLER filename token inside a command / include
# argument (a dataflow-resolution token scan, not a URL/host/IP classification).
_SCRIPT_RE = re.compile(r"([A-Za-z0-9_./\-]+\.(?:sh|bash|pl|cgi|py))\b", re.IGNORECASE)
_PHP_HANDLER_RE = re.compile(r"['\"]([A-Za-z0-9_./\-]+\.php)['\"]")


def _by_position(nodes: list[Any]) -> list[Any]:
    """Query captures in source order — so first-occurrence line + dedup match the old pre-order walk."""
    return sorted(nodes, key=lambda n: n.start_byte)


# ── small AST helpers (RESOLUTION over query captures — not location) ────────────────────────────
def _first_arg(call: Any) -> Any | None:
    args = next((c for c in call.children if c.type == "arguments"), None)
    if args is None:
        return None
    named = P.named_children(args)
    # an ``argument`` wrapper node may sit between ``arguments`` and the expression
    if named and named[0].type == "argument":
        inner = P.named_children(named[0])
        return inner[0] if inner else named[0]
    return named[0] if named else None


def _assign_index(parsed: P.ParsedSource) -> dict[str, Any]:
    """``$var -> RHS node`` (last write wins) — the shallow, same-file taint substrate.

    The assignment nodes are LOCATED by ``php/assignments.scm`` (query-first); this function does the
    RESOLUTION — pairing each ``$var`` name with its right-hand-side node."""
    idx: dict[str, Any] = {}
    for a in _by_position(Q.captures(parsed, "assignments").get("assign", [])):
        nc = P.named_children(a)
        if len(nc) < 2:
            continue
        name = parsed.text(nc[0]).strip()
        if name.startswith("$"):
            idx[name] = nc[1]
    return idx


def _resolve_text(parsed: P.ParsedSource, node: Any, idx: dict[str, Any], depth: int = 0) -> str:
    """Resolve ``node`` to text, following one same-file assignment hop for a bare ``$var``."""
    if depth > 3 or node is None:
        return parsed.text(node) if node is not None else ""
    if node.type in ("variable_name", "name"):
        rhs = idx.get(parsed.text(node).strip())
        if rhs is not None:
            return _resolve_text(parsed, rhs, idx, depth + 1)
    return parsed.text(node)


def _include_arg_text(parsed: P.ParsedSource, inc: Any) -> str:
    pe = next((c for c in inc.children if c.type == "parenthesized_expression"), None)
    return parsed.text(pe if pe is not None else inc)


# ── PHP: dispatcher / front-controller (M3) ─────────────────────────────────────────────────────
def dispatch_php(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    idx = _assign_index(parsed)
    # source vars: ``$m = $_GET['m']``
    src_params: dict[str, str] = {}
    for name, rhs in idx.items():
        m = _SUBSCRIPT_RE.search(parsed.text(rhs))
        if rhs.type == "subscript_expression" and m:
            src_params[name] = m.group(1)

    facts: list[CodeFact] = []
    # LOCATION: php/switch.scm finds the dispatcher anchors. Python assembles the flow below.
    for sw in _by_position(Q.captures(parsed, "switch").get("switch", [])):
        ncs = P.named_children(sw)
        cond = ncs[0] if ncs else None
        block = next((c for c in sw.children if c.type == "switch_block"), None)
        if cond is None or block is None:
            continue
        disc = parsed.text(cond).strip("() ").strip()
        param: str | None = None
        tainted = False
        if disc in src_params:
            param, tainted = src_params[disc], True
        else:
            sm = _SUBSCRIPT_RE.search(disc)
            if sm:
                param, tainted = sm.group(1), True

        routes: dict[str, str] = {}
        refs: list[str] = []
        # LOCATION: php/case.scm scoped to this switch_block; php/include.scm scoped to each case.
        for cs in _by_position(Q.captures(parsed, "case", node=block).get("case", [])):
            cn = P.named_children(cs)
            val = parsed.text(cn[0]).strip().strip("'\"") if cn else ""
            handler = ""
            for inc in _by_position(Q.captures(parsed, "include", node=cs).get("inc", [])):
                hm = _PHP_HANDLER_RE.search(_include_arg_text(parsed, inc))
                if hm:
                    handler = hm.group(1)
                    refs.append(handler)
                    break
            if val:
                routes[val] = handler

        handler_routes = {k: v for k, v in routes.items() if v}
        # a front-controller = a request-param-driven switch OR a fat include-routing switch
        if handler_routes and (tainted or len(routes) >= 3):
            facts.append(
                CodeFact(
                    kind="control-flow",
                    summary=(
                        f"{member.rsplit('/', 1)[-1]} is a FRONT CONTROLLER / dispatcher: "
                        f"request param {('$_' + 'GET[' + repr(param) + ']') if param else 'switch'} "
                        f"routes {len(handler_routes)} mode(s) to per-case include handlers"
                    ),
                    detail={
                        "role": "front-controller",
                        "param": param or "",
                        "tainted_by_request": tainted,
                        "routes": handler_routes,
                        "route_count": len(handler_routes),
                    },
                    evidence=f"switch on {disc} with {len(handler_routes)} include-dispatched cases",
                    line=parsed.line(sw),
                    layer="guest",
                    confidence="high" if tainted else "medium",
                    references=tuple(dict.fromkeys(refs)),
                )
            )
    return facts


# ── PHP: command-execution sinks + the fetch script they run (M4) ───────────────────────────────
def sinks_php(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    idx = _assign_index(parsed)
    facts: list[CodeFact] = []
    seen: set[str] = set()
    # LOCATION + membership: php/exec_sinks.scm (#any-of? the exec family). Per-match so each call is
    # paired with its own name. Python does the RESOLUTION (first arg -> command string).
    hits = sorted(Q.matches(parsed, "exec_sinks"), key=lambda m: m[1]["call"][0].start_byte)
    for _, caps in hits:
        call = caps["call"][0]
        name = parsed.text(caps["fn"][0]).strip().lower()
        arg = _first_arg(call)
        cmd = _resolve_text(parsed, arg, idx) if arg is not None else ""
        cmd_clean = cmd.strip().strip("'\"")
        sm = _SCRIPT_RE.search(cmd)
        argv_script = sm.group(1) if sm else ""
        key = f"{name}:{cmd_clean[:80]}"
        if key in seen:
            continue
        seen.add(key)
        refs = (argv_script,) if argv_script else ()
        facts.append(
            CodeFact(
                kind="exec-sink",
                summary=(
                    f"{member.rsplit('/', 1)[-1]}: {name}() runs an external command"
                    + (f" — invokes {argv_script}" if argv_script else "")
                ),
                detail={
                    "sink": name,
                    "command": cmd_clean[:200],
                    "argv_script": argv_script,
                    "resolved_from_variable": bool(
                        arg is not None and arg.type in ("variable_name", "name")
                    ),
                },
                evidence=f"{name}({cmd_clean[:80]})",
                line=parsed.line(call),
                layer="guest",
                confidence="high",
                references=refs,
            )
        )
    return facts


# ── PHP: remote-file-include (RFI) + what it ships (M5) ─────────────────────────────────────────
def includes_php(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    facts: list[CodeFact] = []
    # LOCATION: php/include.scm finds every include/require; Python keeps the URL/host/ships/
    # constructed flow (that is dataflow over the arg string, not location).
    for inc in _by_position(Q.captures(parsed, "include").get("inc", [])):
        arg = _include_arg_text(parsed, inc)
        if "://" not in arg:
            continue  # a local include — normal composition, cartography owns it
        host = NH.host_in(arg)  # native URL→host (urllib.parse) over the concat expression
        low = arg.lower()
        ships = [k for k in _CLIENT_ID if k in low]
        constructed = (
            "." in arg
            and ("'" in arg or '"' in arg)
            and (" . " in arg or "'." in arg or ".'" in arg)
        )
        facts.append(
            CodeFact(
                kind="remote-include",
                summary=(
                    f"{member.rsplit('/', 1)[-1]}: REMOTE-FILE-INCLUDE — include()s remote code"
                    + (f" from {host}" if host else "")
                    + (f"; ships {', '.join(ships)}" if ships else "")
                ),
                detail={
                    "host": host,
                    "url_template": arg.strip()[:300],
                    "constructed": constructed,
                    "ships": ships,
                    "rfi": True,
                },
                evidence=f"include({arg.strip()[:120]})",
                line=parsed.line(inc),
                layer="network",
                confidence="high",
            )
        )
        if ships:
            facts.append(
                CodeFact(
                    kind="behavior",
                    summary=(
                        f"{member.rsplit('/', 1)[-1]}: TELEMETRY / phone-home — the remote include "
                        f"ships {', '.join(ships)} to {host or 'a remote host'}"
                    ),
                    detail={
                        "behavior_kind": "telemetry",
                        "host": host,
                        "ships": ships,
                        "mechanism": "remote-file-include",
                    },
                    evidence=f"include({arg.strip()[:120]})",
                    line=parsed.line(inc),
                    layer="network",
                    confidence="high",
                )
            )
    return facts


# ── PHP: runtime-version ceiling from removed/deprecated features (M7) ──────────────────────────
def deadness_php(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    # LOCATION: php/deadness.scm. Pattern (1) = the exact removed set via #any-of?; pattern (2) =
    # every call name, over which Python applies the `mysql_*` PREFIX rule — a prefix is NOT a
    # structural predicate and #match? (regex) is banned, so that one test is the Python layer's job.
    records: list[tuple[int, str, int]] = []  # (start_byte, name, line) — sorted for source order
    for _, caps in Q.matches(parsed, "deadness"):
        if "removed_call" in caps:
            call = caps["removed_call"][0]
            records.append(
                (
                    call.start_byte,
                    parsed.text(caps["removed_fn"][0]).strip().lower(),
                    parsed.line(call),
                )
            )
        elif "any_call" in caps:
            name = parsed.text(caps["any_fn"][0]).strip().lower()
            if name.startswith("mysql_"):
                call = caps["any_call"][0]
                records.append((call.start_byte, name, parsed.line(call)))
    hits: dict[str, int] = {}
    lines: dict[str, int] = {}
    for _, name, line in sorted(records):
        hits[name] = hits.get(name, 0) + 1
        lines.setdefault(name, line)
    if not hits:
        return []
    ceiling = "5.6"  # everything here was removed in 7.0 → runs only on ≤ 5.6
    ordered = sorted(hits.items(), key=lambda kv: -kv[1])
    removed_names = [n for n, _ in ordered]
    return [
        CodeFact(
            kind="runtime-constraint",
            summary=(
                f"{member.rsplit('/', 1)[-1]}: uses PHP feature(s) REMOVED in PHP 7 "
                f"({', '.join(removed_names[:5])}) — runs only on PHP ≤ {ceiling}"
            ),
            detail={
                "interpreter": "php",
                "max_version": ceiling,
                "removed_in": "7.0",
                "removed_features": {n: hits[n] for n in removed_names},
                "evidence_lines": {n: lines[n] for n in removed_names[:8]},
            },
            evidence=f"{sum(hits.values())} call(s) to removed PHP: {', '.join(removed_names[:6])}",
            line=min(lines.values()),
            layer="guest",
            confidence="high",
        )
    ]


# ── PHP: defining behaviours — curation/override + auth (M8) ─────────────────────────────────────
_FILE_READ_RE = re.compile(r"\b(?:file|fopen|file_get_contents|readfile|fgets)\s*\(")


def behavior_php(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    facts: list[CodeFact] = []
    # LOCATION: php/func_def.scm finds the definitions; Python judges the name + body (resolution).
    for fn in _by_position(Q.captures(parsed, "func_def").get("func", [])):
        nm = fn.child_by_field_name("name")
        fname = parsed.text(nm).strip() if nm is not None else ""
        body = parsed.text(fn)
        if "filter" in fname.lower() and _FILE_READ_RE.search(body):
            facts.append(
                CodeFact(
                    kind="behavior",
                    summary=(
                        f"{member.rsplit('/', 1)[-1]}: CURATION / override — {fname}() reads "
                        f"operator-supplied filter file(s) and substitutes result content"
                    ),
                    detail={
                        "behavior_kind": "curation",
                        "function": fname,
                        "reads_sidecar": True,
                        "note": "operator filter/*.txt files override individual result nodes",
                    },
                    evidence=f"function {fname}() reads sidecar file(s) and overrides output",
                    line=parsed.line(fn),
                    layer="guest",
                    confidence="medium",
                )
            )
    # auth (light): a session gate or password check anywhere in the file
    low_all = parsed.text(parsed.root).lower()
    if "session_start" in low_all or "password_verify" in low_all or "$_session" in low_all:
        facts.append(
            CodeFact(
                kind="behavior",
                summary=f"{member.rsplit('/', 1)[-1]}: session/auth gate present",
                detail={"behavior_kind": "auth"},
                evidence="session_start / $_SESSION / password_verify present",
                line=1,
                layer="guest",
                confidence="low",
            )
        )
    return facts


# ── BASH: the fetch mechanism — lynx/wget/curl screen-scrape (M4 companion) ──────────────────────
#: HTTP verbs a ``curl -X`` / ``wget --method`` flag may name (the fetch tool's explicit verb).
_FETCH_HTTP_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}


def _fetch_http_verb(command: str) -> str:
    """The HTTP verb of a fetch-tool command — the word after ``-X`` / ``--request`` / ``--method`` (or
    the ``--request=POST`` glued form), else ``""``. A token scan over the command text (no regex)."""
    toks = command.split()
    for i, tok in enumerate(toks):
        low = tok.lower()
        if low in ("-x", "--request", "--method") and i + 1 < len(toks):
            verb = toks[i + 1].strip("\"'").upper()
            if verb in _FETCH_HTTP_VERBS:
                return verb
        elif low.startswith(("--request=", "--method=")):
            verb = tok.split("=", 1)[1].strip("\"'").upper()
            if verb in _FETCH_HTTP_VERBS:
                return verb
    return ""


def _bash_vars(parsed: P.ParsedSource) -> dict[str, str]:
    idx: dict[str, str] = {}
    # LOCATION: bash/assignments.scm finds the assignments; Python builds the name -> value index.
    for va in _by_position(Q.captures(parsed, "assignments").get("assign", [])):
        nc = P.named_children(va)
        if len(nc) >= 2:
            name = parsed.text(nc[0]).strip()
            idx[name] = parsed.text(nc[1])
            idx["$" + name] = parsed.text(nc[1])
    return idx


def fetch_bash(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    vars_ = _bash_vars(parsed)
    facts: list[CodeFact] = []
    seen: set[str] = set()
    # LOCATION + membership: bash/fetch.scm (#any-of? the fetch tools). Python keeps the
    # var-resolution (expansions -> assigned value) + host extraction.
    hits = sorted(Q.matches(parsed, "fetch"), key=lambda m: m[1]["cmd"][0].start_byte)
    for _, caps in hits:
        cmd = caps["cmd"][0]
        tool = parsed.text(caps["tool"][0]).strip()
        argtext = parsed.text(cmd)
        url = ""
        # LOCATION: bash/expansions.scm scoped to this command; Python resolves each via vars_.
        for exp in _by_position(Q.captures(parsed, "expansions", node=cmd).get("exp", [])):
            var = parsed.text(exp).lstrip("${").rstrip("}").strip()
            val = vars_.get("$" + var) or vars_.get(var) or ""
            if "http" in val:
                url = val
                break
        if not url:
            url = NH.url_in(argtext)  # native URL locate in the command (urllib.parse), no regex
        host = NH.host_of(url) or NH.host_in(argtext)
        # a fetch tool defaults to GET; an explicit ``-X POST`` / ``--method=…`` overrides it (both
        # determinable). The verb rides the dedup key so a GET and a POST to the same host both survive.
        method = _fetch_http_verb(argtext) or "GET"
        key = f"{tool}:{method}:{host}"
        if key in seen:
            continue
        seen.add(key)
        facts.append(
            CodeFact(
                kind="fetch-mechanism",
                summary=(
                    f"{member.rsplit('/', 1)[-1]}: fetches content by SCREEN-SCRAPING "
                    f"{host or 'a remote host'} via {tool} ({method}, HTML dump, not an API)"
                ),
                detail={
                    "mechanism": f"{tool} screen-scrape",
                    "tool": tool,
                    "method": method,
                    "host": host,
                    "url_template": (url or argtext).strip()[:300],
                    "scrape": True,
                },
                evidence=f"{tool} {url or argtext.strip()[:80]}",
                line=parsed.line(cmd),
                layer="network",
                confidence="high",
            )
        )
    return facts


#: The core registry — language id → analyzers, for the languages defined in THIS module.
_CORE_ANALYZERS: dict[str, list[Analyzer]] = {
    "php": [dispatch_php, sinks_php, includes_php, deadness_php, behavior_php],
    "bash": [fetch_bash],
}


def _discover_lang_analyzers() -> dict[str, list[Analyzer]]:
    """Auto-discover per-language analyzers from the ``codesem.lang`` package.

    Each ``codesem/lang/<name>.py`` module exposes ``ANALYZERS: dict[str, list[Analyzer]]``
    (lang id → analyzer fns). Dropping such a file is all it takes to add a language — no edit
    to this registry. Degrades to the core set if the package or a module is unimportable
    (charter guard — a broken language module must never sink the engine)."""
    import importlib
    import pkgutil

    merged: dict[str, list[Analyzer]] = {k: list(v) for k, v in _CORE_ANALYZERS.items()}
    try:
        from autopsy.readers.codesem import lang as _lang_pkg
    except Exception:  # no lang package yet
        return merged
    for mod in pkgutil.iter_modules(_lang_pkg.__path__):
        if mod.name.startswith("_"):
            continue
        try:
            m = importlib.import_module(f"autopsy.readers.codesem.lang.{mod.name}")
        except Exception as exc:  # a broken language module never sinks the others
            _log.debug("codesem: language module %s unimportable: %s", mod.name, exc)
            continue
        for lang_id, fns in getattr(m, "ANALYZERS", {}).items():
            merged.setdefault(lang_id, []).extend(fns)
    return merged


#: The live registry — core (php/bash here) + every auto-discovered ``codesem/lang/<lang>.py``.
ANALYZERS: dict[str, list[Analyzer]] = _discover_lang_analyzers()


__all__ = ["ANALYZERS", "Analyzer"]
