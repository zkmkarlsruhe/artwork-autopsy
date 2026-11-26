"""Lingo behaviour analyzers — the QUERY-FIRST port of the old ``reason/lingo_behavior.py`` regex scan.

Reads what a Director movie's ProjectorRays/DirectorCastRipper-decompiled Lingo (``.ls``) actually
DOES and lifts the identity-defining call BEHAVIOURS ``domain.behavior._lift_code_semantics`` turns
into behaviour-map nodes (same shape as ``web_behavior`` / the Java port):

  * ``net-navigation``   — the net-Lingo verbs (``goToNetPage`` / ``getNetText`` / ``postNetText`` /
    ``downloadNetThing`` / ``netDone`` / ``browserName`` / …) in EITHER syntax (``verb "url"`` command
    form or ``verb("url")`` paren-call form), plus ``open "http://…"`` — the classic hand-the-URL-to-
    the-browser navigation. A literal URL rides in ``detail['host']`` as enrichment.
  * ``score-navigation`` — the ``go`` / ``play`` statements that define the work's flow: ``go to movie
    "X"`` / ``play movie "X"`` (named movie → ``detail['ref']``), ``go to frame N`` / ``go the frame``,
    ``go to "label"`` / ``go(marker("label"))`` (named marker → ``detail['ref']``), ``go next|
    previous|loop``.
  * ``interaction`` / ``lifecycle`` — the handler surface: ``on mouseUp/keyDown/rollOver/…`` (input)
    vs ``on startMovie/enterFrame/idle/…`` (lifecycle) — which events drive the work.
  * ``external-call`` — reach-out of the sandbox: ``open window`` / ``open application`` / ``open … with``
    / ``openXlib`` / ``do`` (runtime Lingo eval) / ``value(…)`` / ``getOSDirectory`` / a system Xtra
    (``new(xtra "FileIO")`` / Shell / SystemTools / BuddyAPI).
  * ``media-control`` — ``puppetSprite`` / ``puppetSound`` / ``puppetTransition`` / ``sound playFile`` /
    ``sprite(…).member =`` / ``updateStage`` / ``cursor`` (kept terse — lower priority than the above).
  * ``fidelity_risk`` (pacing) — ``repeat while`` loops paced by the CPU (sprite moves / ``updateStage``
    with no clock) or busy-waiting on ``the ticks``/``the timer``.

Doctrine (the js.py / java.py pattern, copied):
  * LOCATION lives in ``codesem/queries/lingo/*.scm`` — tree-sitter queries, STRUCTURAL predicates only
    (``#eq?`` / ``#any-of?``); ``#match?`` (regex) is BANNED. Because Lingo is CASE-INSENSITIVE, the
    verb-set membership is a CASE-FOLD (a resolution step, not a structural predicate) and lives here in
    Python — exactly as the PHP ``mysql_*`` prefix rule does. The queries locate call SHAPES broadly.
  * DATAFLOW / resolution stays here — pairing a verb with its string argument, reading a URL's host
    (``nethost``, NEVER a regex), splitting the target shape of a ``go`` statement, classifying a
    handler name.
  * DIVISION OF LABOUR WITH ``causal`` — the generic causal pass owns the network ENDPOINT: a hosted
    ``goToNetPage "http://…"`` seam becomes a ``fetch-mechanism`` host node. THIS analyzer owns the call
    BEHAVIOUR — the net verb + its target — for EVERY relevant verb (hosted, relative, or computed),
    which causal cannot characterise. The two produce DIFFERENT node kinds; a hosted net verb is NOT a
    duplicate and is NEVER deduped against causal's endpoint. The ONLY de-dup is EXACT identity
    (behaviour_kind, mechanism, target) WITHIN this analyzer.

Auto-discovered by ``codesem.analyzers._discover_lang_analyzers`` via :data:`ANALYZERS`. Never raises
into the pipeline (the façade guards each analyzer).
"""

from __future__ import annotations

import logging
from typing import Any

from autopsy.readers.codesem import nethost as NH
from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem import queryrun as Q
from autopsy.readers.codesem.facts import CodeFact

_log = logging.getLogger(__name__)

#: Net-Lingo verbs (lowercased) — the network surface of a Director work. Mirrors the regex scanner.
_NET_VERBS = {
    "gotonetpage",
    "gotonetmovie",
    "getnettext",
    "nettextresult",
    "postnettext",
    "downloadnetthing",
    "preloadnetthing",
    "netdone",
    "neterror",
    "getlatestnetid",
    "browsername",
}
#: Net verbs that QUERY an operation's state or the browser, taking no address of their own.
_NET_STATUS_VERBS = {"nettextresult", "netdone", "neterror", "getlatestnetid", "browsername"}

#: Handler names (lowercased) → interaction (user/input) vs lifecycle (movie/frame) — from the scanner.
_INTERACTION_EVENTS = {
    "mouseup",
    "mousedown",
    "mouseenter",
    "mouseleave",
    "mousewithin",
    "mouseupoutside",
    "rollover",
    "keydown",
    "keyup",
    "rightmousedown",
    "rightmouseup",
    "mousemove",
    "doubleclick",
}
_LIFECYCLE_EVENTS = {
    "startmovie",
    "stopmovie",
    "preparemovie",
    "prepareframe",
    "enterframe",
    "exitframe",
    "idle",
    "stepframe",
    "beginsprite",
    "endsprite",
    "timeout",
    "activatewindow",
    "closewindow",
}

#: External / system reach-out COMMAND verbs (lowercased) → terse mechanism label.
_EXTERNAL_COMMANDS = {
    "openxlib": "openXlib (load an Xlibrary)",
    "closexlib": "closeXlib",
    "do": "do (runtime Lingo eval)",
    "getosdirectory": "getOSDirectory (probes the host filesystem)",
}
#: External / system reach-out CALL callees (lowercased) → terse mechanism label.
_EXTERNAL_CALLS = {
    "value": "value(…) (runtime Lingo eval)",
    "getosdirectory": "getOSDirectory (probes the host filesystem)",
}
#: System Xtras a ``new(xtra "…")`` may instantiate → the CAPABILITY the specific Xtra grants. Two
#: facts fire for a known Xtra: the generic "instantiates a system Xtra (<name>)" AND this
#: capability classification (disk / shell / system) — the specific reach is a distinct signal the
#: analyst judges. Resolved from the ``new(xtra …)`` string literal (structural), not a bare
#: word-match on the source (the regex scanner's ``\bFileIO\b`` false-fired on any mention).
_SYSTEM_XTRAS = {
    "fileio": "FileIO (disk read/write Xtra)",
    "shell": "Shell Xtra (runs a system command)",
    "systemtools": "SystemTools Xtra (system access)",
    "systemtool": "SystemTools Xtra (system access)",
    "buddyapi": "BuddyAPI Xtra (system/registry access)",
}

#: Media / sprite control COMMAND verbs (lowercased) → terse mechanism label.
_MEDIA_COMMANDS = {
    "puppetsprite": "puppetSprite (script takes over a sprite)",
    "puppetsound": "puppetSound (script-driven sound channel)",
    "puppettransition": "puppetTransition",
    "updatestage": "updateStage (forces a redraw)",
    "cursor": "cursor (changes the pointer)",
}


# ── small resolution helpers (operate ON the located captures — never LOCATE) ─────────────────────
def _str_value(parsed: P.ParsedSource, node: Any | None) -> str:
    """The literal value of a Lingo ``string`` node (double-quotes stripped), or ``""`` otherwise."""
    if node is None or node.type != "string":
        return ""
    return parsed.text(node).strip().strip('"')


def _args_container(node: Any) -> Any | None:
    """The argument container of a command (``command_arguments``) or call (``argument_list``)."""
    return node.child_by_field_name("arguments")


def _arg_nodes(node: Any) -> list[Any]:
    """The named argument nodes of a command/call (the args container's named children)."""
    args = _args_container(node)
    return P.named_children(args) if args is not None else []


def _first_url(parsed: P.ParsedSource, node: Any) -> str:
    """The first literal URL among a command/call's arguments (a string carrying a ``scheme://``)."""
    for a in _arg_nodes(node):
        val = _str_value(parsed, a)
        if "://" in val and NH.host_of(val):
            return val
    return ""


def _ref_keyword(parsed: P.ParsedSource, node: Any | None) -> str:
    """The leading entity keyword of a ``reference`` (``movie``/``frame``/``window``/…) or a bare
    identifier's text — lowercased. ``""`` for anything else."""
    if node is None:
        return ""
    if node.type == "reference":
        kid = next((c for c in P.named_children(node) if c.type == "identifier"), None)
        return parsed.text(kid).strip().lower() if kid is not None else ""
    if node.type == "identifier":
        return parsed.text(node).strip().lower()
    return ""


def _ref_from(parsed: P.ParsedSource, node: Any | None) -> tuple[str, str]:
    """A ``reference``'s ``from`` operand as ``(kind, text)`` — kind ``"string"``/``"integer"``/… ."""
    if node is None or node.type != "reference":
        return ("", "")
    frm = node.child_by_field_name("from")
    if frm is None:
        return ("", "")
    if frm.type == "string":
        return ("string", _str_value(parsed, frm))
    return (frm.type, parsed.text(frm).strip())


def _fact(
    *,
    behavior_kind: str,
    mechanism: str,
    summary: str,
    member: str,
    line: int,
    confidence: str = "high",
    host: str = "",
    ref: str = "",
) -> CodeFact:
    """One ``behavior`` CodeFact with the lingo detail schema (behaviour_kind + mechanism + optionals)."""
    detail: dict[str, object] = {
        "behavior_kind": behavior_kind,
        "mechanism": mechanism,
        "via": "code-semantics-lingo",
    }
    if host:
        detail["host"] = host
    if ref:
        detail["ref"] = ref
    return CodeFact(
        kind="behavior",
        summary=summary,
        detail=detail,
        evidence=f"Lingo call site in {member}",
        line=line,
        layer="network" if host else "guest",
        confidence=confidence,
    )


# ── the analyzers (parsed, member) -> list[CodeFact] ──────────────────────────────────────────────
def net_navigation(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Net-Lingo verbs (command + paren-call form) + ``open "http://…"`` → ``net-navigation``.

    Owns the call BEHAVIOUR (the verb + its target) for EVERY net verb — literal, relative or computed.
    ``causal`` owns the URL ENDPOINT (different node kind); a hosted net verb is NOT deduped here."""
    records: list[tuple[int, int, str, str]] = []  # (start_byte, line, verb, url)
    literal: dict[int, str] = {}  # start_byte -> a non-URL string target (a relative / local file)
    for _, caps in Q.matches(parsed, "commands"):
        node = caps["cmd"][0]
        verb = parsed.text(caps["name"][0]).strip()
        if verb.lower() not in _NET_VERBS:
            continue
        records.append((node.start_byte, parsed.line(node), verb, _first_url(parsed, node)))
        first = next(iter(_arg_nodes(node)), None)
        if first is not None and (val := _str_value(parsed, first)):
            literal[node.start_byte] = val
    for _, caps in Q.matches(parsed, "open"):
        node = caps["open"][0]
        target = node.child_by_field_name("target")
        url = _str_value(parsed, target)
        if "://" in url and NH.host_of(url):
            records.append((node.start_byte, parsed.line(node), "open", url))

    facts: list[CodeFact] = []
    seen: set[tuple[str, str]] = set()  # EXACT identity within this analyzer: (verb, url)
    for _byte, line, verb, url in sorted(records):
        key = (verb.lower(), url or literal.get(_byte, ""))
        if key in seen:
            continue
        seen.add(key)
        host = NH.host_of(url) if url else ""
        if url:
            summary = f"net navigation: {verb} → {url[:80]}"
        elif verb.lower() in _NET_STATUS_VERBS:
            summary = f"net navigation: {verb} (status of a net operation)"
        elif _byte in literal:  # getNetText("data.txt"): a file beside the movie, no address
            summary = f"net navigation: {verb} → {literal[_byte][:80]} (relative target)"
        else:
            summary = f"net navigation: {verb} (endpoint computed at runtime)"
        facts.append(
            _fact(
                behavior_kind="net-navigation",
                mechanism=verb,
                summary=summary,
                member=member,
                line=line,
                confidence="high" if url else "medium",
                host=host,
            )
        )
    return facts


def score_navigation(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``go`` / ``play`` statements → ``score-navigation`` (a named movie/marker rides in ``ref``)."""
    records: list[tuple[int, int, str, str, str]] = []  # (byte, line, summary, ref, mechanism)
    for name in ("go", "play"):
        for _, caps in Q.matches(parsed, "score"):
            if name not in caps:
                continue
            node = caps[name][0]
            summary, ref, mech = _resolve_score(parsed, node, name)
            if summary:
                records.append((node.start_byte, parsed.line(node), summary, ref, mech))

    facts: list[CodeFact] = []
    seen: set[str] = set()
    for _byte, line, summary, ref, mech in sorted(records):
        if summary in seen:
            continue
        seen.add(summary)
        facts.append(
            _fact(
                behavior_kind="score-navigation",
                mechanism=mech,
                summary=summary,
                member=member,
                line=line,
                confidence="high",
                ref=ref,
            )
        )
    return facts


def _resolve_score(parsed: P.ParsedSource, node: Any, verb: str) -> tuple[str, str, str]:
    """Resolve a ``go``/``play`` statement to ``(summary, ref, mechanism)`` from its target shape."""
    target = node.child_by_field_name("target")
    if target is not None:
        kw = _ref_keyword(parsed, target)
        if target.type == "reference":
            _kind, val = _ref_from(parsed, target)
            if kw == "movie" and _kind != "string":  # play movie node — computed at runtime
                return (f"score navigation: {verb} movie {val} (computed)", "", f"{verb} movie")
            if kw == "movie":
                return (f'score navigation: {verb} movie "{val}"', val, f"{verb} movie")
            if kw == "frame" and _kind == "string":  # go to frame "label" — a marker-label jump
                return (f'score navigation: {verb} to marker "{val}"', val, f"{verb} marker")
            if kw == "frame":
                arg = f" {val}" if val else ""
                return (f"score navigation: {verb} to frame{arg}", "", f"{verb} frame")
            if kw == "marker":
                return (f'score navigation: {verb}(marker "{val}")', val, f"{verb} marker")
            # any other entity reference (member/word/…) — keep it as a generic move
            return (f"score navigation: {verb} to {kw} {val}".rstrip(), val, f"{verb} {kw}")
        if target.type == "string":  # go to "label" — a marker-label jump
            label = _str_value(parsed, target)
            return (f'score navigation: {verb} to marker "{label}"', label, f"{verb} marker")
        if target.type == "identifier" and kw in ("next", "previous", "loop"):
            return (f"score navigation: {verb} {kw}", "", f"{verb} {kw}")
        if target.type == "the_expression":  # go the frame — loops the current frame
            prop = target.child_by_field_name("property")
            pid = (
                next((c for c in P.named_children(prop) if c.type == "identifier"), None)
                if prop is not None
                else None
            )
            pname = parsed.text(pid).strip() if pid is not None else "frame"
            return (f"score navigation: {verb} to the {pname} (loops)", "", f"{verb} the {pname}")
        return ("", "", "")
    # no target field → the parenthesised argument-list form: go(marker("x")) / play(frame N) / go(N)
    args = next((c for c in node.children if c.type == "argument_list"), None)
    arg_nodes = P.named_children(args) if args is not None else []
    first = next(iter(arg_nodes), None)
    if first is None:
        return (f"score navigation: {verb} (current frame)", "", verb)
    movie = _str_value(parsed, arg_nodes[1]) if len(arg_nodes) > 1 else ""
    if movie:  # go(frame, "movie") — the second argument names the movie to open
        return (f'score navigation: {verb} movie "{movie}"', movie, f"{verb} movie")
    if first.type == "call":
        fn = first.child_by_field_name("function")
        if fn is not None and parsed.text(fn).strip().lower() == "marker":
            label = _str_value(parsed, next(iter(_arg_nodes(first)), None))
            return (f'score navigation: {verb}(marker "{label}")', label, f"{verb} marker")
    if first.type == "reference" and _ref_keyword(parsed, first) == "frame":
        _kind, val = _ref_from(parsed, first)
        arg = f" {val}" if val else ""
        return (f"score navigation: {verb}(frame{arg})", "", f"{verb} frame")
    if first.type == "string":
        label = _str_value(parsed, first)
        return (f'score navigation: {verb}(marker "{label}")', label, f"{verb} marker")
    if first.type == "integer":
        return (
            f"score navigation: {verb}(frame {parsed.text(first).strip()})",
            "",
            f"{verb} frame",
        )
    return (f"score navigation: {verb} (computed target)", "", verb)


def handlers(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``on <event>`` handler definitions → ``interaction`` (input) vs ``lifecycle`` (movie/frame)."""
    facts: list[CodeFact] = []
    seen: set[str] = set()
    records: list[tuple[int, int, str]] = []  # (byte, line, event)
    for _, caps in Q.matches(parsed, "handlers"):
        node = caps["handler"][0]
        event = parsed.text(caps["name"][0]).strip()
        records.append((node.start_byte, parsed.line(node), event))
    for _byte, line, event in sorted(records):
        ev = event.lower()
        if ev in _INTERACTION_EVENTS:
            kind, verb = "interaction", "interaction"
        elif ev in _LIFECYCLE_EVENTS:
            kind, verb = "lifecycle", "lifecycle"
        else:
            continue
        if event in seen:
            continue
        seen.add(event)
        facts.append(
            _fact(
                behavior_kind=kind,
                mechanism=f"on {event}",
                summary=f"{verb}: on {event} handler",
                member=member,
                line=line,
                confidence="high",
            )
        )
    return facts


def external_calls(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """External / system reach-out (open window/app/with, openXlib, do, value, getOSDirectory,
    system Xtra) → ``external-call``."""
    records: list[tuple[int, int, str, str]] = []  # (byte, line, mechanism, label)
    for _, caps in Q.matches(parsed, "commands"):
        node = caps["cmd"][0]
        name = parsed.text(caps["name"][0]).strip()
        low = name.lower()
        if node.type == "command" and low in _EXTERNAL_COMMANDS:
            records.append((node.start_byte, parsed.line(node), name, _EXTERNAL_COMMANDS[low]))
        elif node.type == "call" and low in _EXTERNAL_CALLS:
            records.append((node.start_byte, parsed.line(node), name, _EXTERNAL_CALLS[low]))
        elif node.type == "call" and low.startswith("shell"):
            records.append(
                (node.start_byte, parsed.line(node), name, "Shell Xtra (runs a system command)")
            )
        elif node.type == "call" and low == "new":
            xtra = _new_xtra(parsed, node)
            if xtra:
                records.append(
                    (
                        node.start_byte,
                        parsed.line(node),
                        f'new(xtra "{xtra}")',
                        f"instantiates a system Xtra ({xtra})",
                    )
                )
                cap = _SYSTEM_XTRAS.get(xtra.lower())
                if (
                    cap
                ):  # a known Xtra also carries a specific capability signal (disk/shell/system)
                    records.append((node.start_byte, parsed.line(node), f'new(xtra "{xtra}")', cap))
    for _, caps in Q.matches(parsed, "open"):
        node = caps["open"][0]
        rec = _resolve_open_external(parsed, node)
        if rec is not None:
            records.append((node.start_byte, parsed.line(node), *rec))

    facts: list[CodeFact] = []
    seen: set[str] = set()
    for _byte, line, mech, label in sorted(records):
        if label in seen:
            continue
        seen.add(label)
        facts.append(
            _fact(
                behavior_kind="external-call",
                mechanism=mech,
                summary=f"external/system: {label}",
                member=member,
                line=line,
                confidence="high",
            )
        )
    return facts


def _new_xtra(parsed: P.ParsedSource, call: Any) -> str:
    """The Xtra name of a ``new(xtra "FileIO")`` call if it names a system Xtra, else ``""``."""
    first = next(iter(_arg_nodes(call)), None)
    if first is None or _ref_keyword(parsed, first) != "xtra":
        return ""
    _kind, val = _ref_from(parsed, first)
    return val if val.lower() in _SYSTEM_XTRAS else ""


def _resolve_open_external(parsed: P.ParsedSource, node: Any) -> tuple[str, str] | None:
    """An ``open_statement`` that is an EXTERNAL reach → ``(mechanism, label)``, else ``None`` (a
    ``open "http://…"`` URL is net-navigation, owned by :func:`net_navigation`)."""
    target = node.child_by_field_name("target")
    kw = _ref_keyword(parsed, target)
    if kw == "window":
        return ("open window", "open window (spawn a movie-in-a-window)")
    if kw == "application":
        return ("open application", "open application (launch another app)")
    if target is not None and target.type == "string":
        url = _str_value(parsed, target)
        if "://" in url:
            return None  # net-navigation owns it
        # ``open "doc" with "app"`` — a second string child is the app to hand the file to
        strings = [c for c in P.named_children(node) if c.type == "string"]
        if len(strings) >= 2:
            return ("open … with", "open … with (hand a file to an app)")
    return None


def media_control(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Media / sprite control (puppet*, sound playFile, sprite(…).member =, updateStage, cursor) →
    ``media-control`` (terse — lower priority than net / score / interaction)."""
    records: list[tuple[int, int, str, str]] = []  # (byte, line, mechanism, label)
    for _, caps in Q.matches(parsed, "commands"):
        node = caps["cmd"][0]
        if node.type != "command":
            continue
        name = parsed.text(caps["name"][0]).strip()
        low = name.lower()
        if low in _MEDIA_COMMANDS:
            records.append((node.start_byte, parsed.line(node), name, _MEDIA_COMMANDS[low]))
        elif low == "sound":  # ``sound playFile 1, "x.aif"`` — first arg names the sub-command
            first = next(iter(_arg_nodes(node)), None)
            if _ref_keyword(parsed, first) == "playfile":
                records.append(
                    (
                        node.start_byte,
                        parsed.line(node),
                        "sound playFile",
                        "sound playFile (streams an external audio file)",
                    )
                )
    for _, caps in Q.matches(parsed, "member_swap"):
        node = caps["assign"][0]
        if parsed.text(caps["prop"][0]).strip().lower() != "member":
            continue
        left = node.child_by_field_name("left")
        obj = left.child_by_field_name("object") if left is not None else None
        if obj is not None and obj.type == "call":
            fn = obj.child_by_field_name("function")
            if fn is not None and parsed.text(fn).strip().lower() == "sprite":
                records.append(
                    (
                        node.start_byte,
                        parsed.line(node),
                        "sprite(…).member =",
                        "sprite(…).member = (swaps a sprite's cast member)",
                    )
                )

    facts: list[CodeFact] = []
    seen: set[str] = set()
    for _byte, line, mech, label in sorted(records):
        if label in seen:
            continue
        seen.add(label)
        facts.append(
            _fact(
                behavior_kind="media-control",
                mechanism=mech,
                summary=f"media control: {label}",
                member=member,
                line=line,
                confidence="medium",
            )
        )
    return facts


def _handler_effects(parsed: P.ParsedSource, handler: Any) -> list[tuple[str, str]]:
    """The (effect_kind, effect_target) pairs a handler BODY drives — navigation / media / state.

    Reuses the same score/commands/member_swap queries + verb maps as the standalone analyzers, scoped
    to the handler subtree. NETWORK is deliberately excluded: the seam-first ``causal`` pass already
    carries a net effect's trigger (the enclosing handler), so the sink wires it — emitting it here too
    would double-count. What causal CAN'T see (go-to-frame, puppetSound, FileIO) is what this adds."""
    effects: list[tuple[str, str]] = []
    for name in ("go", "play"):
        for _, caps in Q.matches(parsed, "score", handler):
            if name not in caps:
                continue
            summary, ref, mech = _resolve_score(parsed, caps[name][0], name)
            if summary:
                effects.append(("navigation", mech + (f' "{ref}"' if ref else "")))
    for _, caps in Q.matches(parsed, "commands", handler):
        node = caps["cmd"][0]
        low = parsed.text(caps["name"][0]).strip().lower()
        if node.type == "command" and low in _MEDIA_COMMANDS:
            effects.append(("media", _MEDIA_COMMANDS[low]))
        elif node.type == "command" and low == "sound":
            first = next(iter(_arg_nodes(node)), None)
            if _ref_keyword(parsed, first) == "playfile":
                effects.append(("media", "sound playFile (streams an external audio file)"))
        elif node.type == "command" and low in _EXTERNAL_COMMANDS:
            effects.append(("state", _EXTERNAL_COMMANDS[low]))
        elif node.type == "call" and low == "new":
            xtra = _new_xtra(parsed, node)
            if xtra:
                effects.append(("state", _SYSTEM_XTRAS.get(xtra.lower(), f'new(xtra "{xtra}")')))
    for _, caps in Q.matches(parsed, "member_swap", handler):
        node = caps["assign"][0]
        if parsed.text(caps["prop"][0]).strip().lower() != "member":
            continue
        left = node.child_by_field_name("left")
        obj = left.child_by_field_name("object") if left is not None else None
        if obj is not None and obj.type == "call":
            fn = obj.child_by_field_name("function")
            if fn is not None and parsed.text(fn).strip().lower() == "sprite":
                effects.append(("media", "sprite(…).member = (swaps a sprite's cast member)"))
    return effects


def interactions(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Interaction map: each human-input handler (``on mouseUp`` / ``keyDown`` / ``rollOver``) wired to
    the effects its body drives → one ``interaction`` CodeFact per (event, effect). A handler that
    drives nothing emits nothing (a bare handler is noise — the signal is what the click DOES)."""
    facts: list[CodeFact] = []
    seen: set[tuple[str, str, str]] = set()
    for _, caps in Q.matches(parsed, "handlers"):
        event = parsed.text(caps["name"][0]).strip()
        if event.lower() not in _INTERACTION_EVENTS:
            continue
        handler = caps["handler"][0]
        for effect_kind, target in _handler_effects(parsed, handler):
            key = (event, effect_kind, target)
            if key in seen:
                continue
            seen.add(key)
            facts.append(
                CodeFact(
                    kind="behavior",
                    summary=f"interaction: on {event} → {target}",
                    detail={
                        "behavior_kind": "interaction",
                        "input_event": event,
                        "effect_kind": effect_kind,
                        "effect_target": target,
                        "via": "handler-body-lingo",
                    },
                    evidence=f"{target} in the on {event} handler of {member.rsplit('/', 1)[-1]}",
                    line=parsed.line(handler),
                    confidence="high",
                )
            )
    return facts


#: ``the`` properties that read a CLOCK — a loop testing one is paced by time, not by the CPU.
_CLOCK_PROPS = {"ticks", "timer", "milliseconds"}
#: ``the`` properties that MOVE a sprite — a loop doing this per iteration animates at CPU speed.
_MOTION_PROPS = {"loc", "loch", "locv", "rect"}


def _the_props(parsed: P.ParsedSource, node: Any | None) -> set[str]:
    """Lowercased first identifier of every ``the <prop>`` under ``node``."""
    out: set[str] = set()
    for n in P.descendants(node, {"the_expression"}) if node is not None else []:
        prop = n.child_by_field_name("property")
        kid = next((c for c in P.named_children(prop) if c.type == "identifier"), None)
        if kid is not None:
            out.add(parsed.text(kid).strip().lower())
    return out


#: Write statements and the field holding their destination.
_WRITE_TARGETS = {"set_statement": "left", "assignment": "left", "put_statement": "target"}


def _written_props(parsed: P.ParsedSource, node: Any) -> set[str]:
    """Lowercased properties ASSIGNED under ``node``: the ``the <prop> [of …]`` / ``obj.<prop>`` a
    ``set``, ``=`` or ``put … into`` writes — only the assigned property itself, never one read to
    compute the destination (``cache[sprite(1).locH] = 1`` writes a list slot, not a sprite)."""
    out: set[str] = set()
    for stmt in P.descendants(node, set(_WRITE_TARGETS)):
        dest = stmt.child_by_field_name(_WRITE_TARGETS[stmt.type])
        while dest is not None and dest.type == "of_expression":
            dest = next(iter(P.named_children(dest)), None)  # `the locH OF sprite 1` → `the locH`
        if dest is None:
            continue
        if dest.type == "the_expression":
            out |= _the_props(parsed, dest)
        elif dest.type == "property_access":
            prop = dest.child_by_field_name("property")
            if prop is not None:
                out.add(parsed.text(prop).strip().lower())
    return out


def pacing(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``repeat while`` loops whose speed depends on the host CPU → ``fidelity_risk`` facts.

    Two extracted signals, judged downstream: a loop that moves sprites / forces redraws with no clock
    in it (each iteration is one step, so a faster CPU animates faster), and a busy-wait on ``the
    ticks``/``the timer`` (time-correct, but it spins the CPU for the whole wait)."""
    facts: list[CodeFact] = []
    seen: set[str] = set()
    for _, caps in Q.matches(parsed, "pacing"):
        loop = caps["loop"][0]
        cond = loop.child_by_field_name("condition")
        if cond is None:
            continue  # `repeat with` — a bounded count, not a poll
        cond_props = _the_props(parsed, cond)
        body_props: set[str] = set()  # every `the <prop>` the body touches (a clock READ counts)
        moved: set[str] = set()  # only the properties the body WRITES (a read is not a move)
        for stmt in loop.children_by_field_name("body"):
            body_props |= _the_props(parsed, stmt)
            moved |= _written_props(parsed, stmt)
        redraws = any(
            parsed.text(n.child_by_field_name("name") or n.child_by_field_name("function"))
            .strip()
            .lower()
            == "updatestage"
            for n in P.descendants(loop, {"command", "call"})
            if (n.child_by_field_name("name") or n.child_by_field_name("function")) is not None
        )
        clock = (cond_props | body_props) & _CLOCK_PROPS
        cond_text = " ".join(parsed.text(cond).split())[:80]
        if clock and cond_props & _CLOCK_PROPS:
            kind = "clock-busy-wait"
            summary = f"busy-wait on the {sorted(clock)[0]}: repeat while {cond_text}"
        elif not clock and (redraws or moved & _MOTION_PROPS):
            kind = "cpu-paced-loop"
            summary = f"untimed animation loop (speed = CPU speed): repeat while {cond_text}"
        else:
            continue
        if summary in seen:
            continue
        seen.add(summary)
        facts.append(
            CodeFact(
                kind="fidelity_risk",
                summary=summary,
                detail={
                    "behavior": kind,
                    "condition": cond_text,
                    "moves_sprites": bool(moved & _MOTION_PROPS),
                    "updates_stage": redraws,
                    "via": "code-semantics-lingo",
                    "basis": "inferred",  # read from the code, not measured playback
                },
                evidence=f"repeat loop in {member.rsplit('/', 1)[-1]}",
                line=parsed.line(loop),
                confidence="medium" if kind == "cpu-paced-loop" else "low",
            )
        )
    return facts


#: Auto-discovered registry: language id -> analyzers.
#: Handlers whose ``return`` string is the artist's OWN documentation of the behaviour (Director's
#: self-description convention). Case-folded — Lingo is case-insensitive.
_DESCRIPTION_HANDLERS = {"getbehaviordescription", "getbehaviortooltip"}
#: Min length of a lifted description to keep (drop a stray one-word/empty return).
_MIN_DESC_LEN = 4
#: Cap a single description (the tooltip can be a paragraph — keep it, but bounded).
_MAX_DESC_LEN = 2000


def _strings_under(node: Any) -> list[Any]:
    """Every ``string`` node in ``node``'s subtree, left-to-right (structural walk, no regex)."""
    out: list[Any] = []
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type == "string":
            out.append(n)
        stack.extend(reversed(n.children))
    return out


def authored(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``on getBehaviorDescription`` / ``getBehaviorTooltip`` return strings → the ARTIST's own words
    (``artist-note`` findings). The human, art-historical layer of a Director work whose Lingo has no
    ``--`` comments; often the only place the author speaks. Query locates the handler + its return;
    Python resolves the name (case-fold) and lifts the return's string literals. No regex."""
    facts: list[CodeFact] = []
    seen: set[str] = set()
    for _, caps in Q.matches(parsed, "authored"):
        name = parsed.text(caps["name"][0]).strip()
        if name.lower() not in _DESCRIPTION_HANDLERS:
            continue
        ret = caps["return"][0]
        text = " ".join(
            v for n in _strings_under(ret) if (v := _str_value(parsed, n).strip())
        ).strip()
        if not (_MIN_DESC_LEN <= len(text) <= _MAX_DESC_LEN) or text in seen:
            continue
        seen.add(text)
        facts.append(
            CodeFact(
                kind="artist-note",
                summary=f"description: {text[:120]}",
                detail={"note_kind": "description", "text": text, "handler": name},
                evidence=f"on {name} return string",
                line=parsed.line(ret),
                confidence="high",
            )
        )
    return facts


ANALYZERS: dict[str, list[Any]] = {
    "lingo": [
        net_navigation,
        score_navigation,
        handlers,
        external_calls,
        media_control,
        authored,
        interactions,
        pacing,
    ],
}

__all__ = [
    "ANALYZERS",
    "external_calls",
    "handlers",
    "interactions",
    "media_control",
    "net_navigation",
    "pacing",
    "score_navigation",
]
