"""ActionScript (Flash) behaviour analyzer — QUERY-FIRST, the AS sibling of ``lang/js.py``.

What a Flash work DOES, lifted from FFDec-decompiled ActionScript (AS1/AS2/AS3). ``FlashDeepReader``
(``reason/flash.py``) decompiles a ``.swf`` to ``.as`` text and hands it here as an in-memory string
via ``codesem.analyze_text(src, "actionscript", …)``. This module lifts the identity-defining
mechanics ``domain.behavior._lift_code_semantics`` turns into behaviour-map nodes:

  * ``net-navigation``      — ``getURL`` / ``navigateToURL`` / ``loadVariables(Num)`` / ``LoadVars`` /
    ``sendAndLoad`` / ``URLLoader`` / ``URLRequest`` / ``XMLSocket`` / ``XML.load`` / ``loadPolicyFile``.
    A RELATIVE backend arg (``getURL("rss.php")``) rides in ``detail['ref']`` so the linker welds the
    Flash->script seam; a scheme URL is left to ``causal`` (which owns the hosted ENDPOINT).
  * ``timeline-navigation`` — ``gotoAndPlay/Stop`` / ``next/prevFrame`` / ``next/prevScene`` /
    ``stopAllSounds``, and ``loadMovie(Num)`` (a sibling ``.swf`` name -> ``detail['ref']``).
  * ``interaction``         — ``on(press/release/…)`` / ``onClipEvent(load/…)`` / ``addEventListener``.
  * ``external-call``       — ``fscommand`` / ``ExternalInterface`` / ``System.exec|setClipboard`` /
    ``flash.system.*`` (reach out of the player to the host / JS / OS).
  * ``media-control``       — ``attachSound`` / ``new Sound`` / ``loadSound`` / ``new Video`` /
    ``NetStream`` / ``attachMovie`` / ``new Camera`` / ``new Microphone``.

Doctrine (copied from ``lang/js.py``):
  * LOCATION lives in ``codesem/queries/actionscript/*.scm`` — tree-sitter queries with STRUCTURAL
    predicates only (``#eq?`` / ``#any-of?``); ``#match?`` (regex) is BANNED.
  * DATAFLOW / resolution stays here — reading a call's argument, deciding a relative backend ref,
    keeping the known event vocabulary. No source regex for location.
  * DIVISION OF LABOUR WITH ``causal`` — ``causal`` owns the hosted URL-literal ENDPOINT
    (fetch-mechanism + host node); this analyzer owns the call BEHAVIOUR (the verb + relative/computed
    target), which ``causal`` cannot characterise. Different node kinds, so a hosted call is not a dup.

Auto-discovered by ``codesem.analyzers._discover_lang_analyzers`` via :data:`ANALYZERS`. Never raises
into the pipeline (the façade guards each analyzer; helpers degrade to empty on any failure).
"""

from __future__ import annotations

import logging
from typing import Any

from autopsy.readers.codesem import authored_common as AC
from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem import queryrun as Q
from autopsy.readers.codesem.facts import CodeFact

_log = logging.getLogger(__name__)

#: Relative backend targets a net verb may name (the Flash->script seam) — a ref for the linker.
_BACKEND_EXTS = (".php", ".cgi", ".asp", ".aspx", ".jsp", ".txt", ".xml", ".swf")
#: on(<event>) button events kept (mirrors the scanner's restricted alternation).
_ON_EVENTS = {
    "press",
    "release",
    "releaseOutside",
    "rollOver",
    "rollOut",
    "dragOver",
    "dragOut",
    "keyPress",
}
#: onClipEvent(<event>) movie-clip events kept.
_CLIP_EVENTS = {
    "mouseDown",
    "mouseUp",
    "keyDown",
    "keyUp",
    "enterFrame",
    "load",
    "unload",
    "data",
    "press",
    "release",
    "rollOver",
    "rollOut",
    "dragOver",
    "dragOut",
}
#: addEventListener(<Class>.KIND, …) event classes kept (the first arg's object identifier).
_AEL_CLASSES = {"MouseEvent", "KeyboardEvent", "TouchEvent", "Event", "FocusEvent", "TimerEvent"}


# ── resolution helpers (operate ON the located captures — never LOCATE) ───────────────────────────
def _params(call: Any) -> list[Any]:
    """The named argument nodes of a call — this AS3 grammar labels each arg with the ``parameters``
    field (no wrapping ``arguments`` node), so we read the named ``parameters`` children directly."""
    return [c for c in call.children_by_field_name("parameters") if c.is_named]


def _str_value(parsed: P.ParsedSource, node: Any | None) -> str:
    """The literal value of an AS string node (quotes stripped), or ``""`` for a non-literal."""
    if node is None or node.type != "string":
        return ""
    return parsed.text(node).strip().strip("\"'`")


def _first_string_arg(parsed: P.ParsedSource, call: Any) -> str:
    for p in _params(call):
        if p.type == "string":
            return _str_value(parsed, p)
    return ""


def _is_backend_ref(arg: str) -> bool:
    """A relative backend/asset target (no scheme, a backend extension) — the linker weld seam."""
    if not arg or "://" in arg:
        return False
    return arg.lower().split("?", 1)[0].split("#", 1)[0].endswith(_BACKEND_EXTS)


# ── the analyzer (parsed, member) -> list[CodeFact] ───────────────────────────────────────────────
def actionscript_behavior(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """One pass over decompiled ActionScript → net / timeline / interaction / external / media facts.
    Locate every verb via the ``.scm`` queries; resolve its argument here. ``causal`` (run separately
    by the façade) owns the hosted URL ENDPOINT; this owns the call BEHAVIOUR."""
    facts: list[CodeFact] = []
    seen: set[str] = set()

    def _emit(
        kind_label: str, summary: str, line: int, conf: str = "high", ref: str = "", **extra: object
    ) -> None:
        key = f"{kind_label}:{summary}"
        if key in seen:
            return
        seen.add(key)
        detail: dict[str, object] = {
            "behavior_kind": kind_label,
            "via": "code-semantics-actionscript",
        }
        if ref:
            detail["ref"] = ref
        detail.update(extra)
        facts.append(
            CodeFact(
                kind="behavior",
                summary=summary,
                detail=detail,
                evidence=f"ActionScript {kind_label} in {member}",
                line=line,
                layer="guest",
                confidence=conf,
            )
        )

    # 1) NETWORK navigation — the call BEHAVIOUR (causal owns the hosted endpoint).
    for _, caps in Q.matches(parsed, "net"):
        call = caps["net_call"][0]
        verb = parsed.text(caps["net_verb"][0]).strip()
        if "net_obj" in caps:  # a qualified method form (XML.load) reads best fully named
            verb = f"{parsed.text(caps['net_obj'][0]).strip()}.{verb}"
        arg = _first_string_arg(parsed, call)
        ref = arg if _is_backend_ref(arg) else ""
        tail = f' -> "{arg}"' if ref else " (endpoint computed at runtime)" if not arg else ""
        _emit("net-navigation", f"net: {verb}{tail}", parsed.line(call), ref=ref, mechanism=verb)

    # 2) TIMELINE navigation — frame/scene moves + loading another movie.
    for _, caps in Q.matches(parsed, "timeline"):
        if "lm_call" in caps:
            call = caps["lm_call"][0]
            verb = parsed.text(caps["lm_verb"][0]).strip()
            arg = _first_string_arg(parsed, call)
            ref = arg if arg.lower().endswith(".swf") else ""
            _emit(
                "timeline-navigation",
                f'loads movie "{arg}"' if arg else f"{verb}() (target computed at runtime)",
                parsed.line(call),
                ref=ref,
                mechanism=verb,
            )
        else:
            call = caps["nav_call"][0]
            verb = parsed.text(caps["nav_verb"][0]).strip()
            args = [parsed.text(p).strip().strip("\"'") for p in _params(call)]
            arg = args[0] if args else ""
            _emit(
                "timeline-navigation",
                f"{verb}({arg})" if arg else f"{verb}()",
                parsed.line(call),
                mechanism=verb,
            )

    # 3) INTERACTION — collect the event vocabulary, emit ONE fact (source order).
    events: list[str] = []

    def _add_event(ev: str) -> None:
        if ev and ev not in events:
            events.append(ev)

    for _, caps in Q.matches(parsed, "interaction"):
        if "on_call" in caps:
            for p in _params(caps["on_call"][0]):
                name = parsed.text(p).strip()
                if name in _ON_EVENTS or name.startswith("keyPress"):
                    _add_event(name)
        elif "clip_call" in caps:
            for p in _params(caps["clip_call"][0]):
                name = parsed.text(p).strip()
                if name in _CLIP_EVENTS:
                    _add_event(name)
        elif "ael_call" in caps:
            first = next(iter(_params(caps["ael_call"][0])), None)
            if first is None:
                continue
            obj = first.child_by_field_name("object") if first.type == "member_expression" else None
            cls = parsed.text(obj).strip() if obj is not None else parsed.text(first).strip()
            if cls in _AEL_CLASSES:
                _add_event(cls)
    if events:
        first_line = 1
        _emit(
            "interaction",
            "Responds to: " + ", ".join(events[:10]),
            first_line,
            conf="medium",
            events=list(events),
        )

    # 4) EXTERNAL reach-out — out of the player to the host / JS / OS.
    for _, caps in Q.matches(parsed, "external"):
        if "fs_call" in caps:
            call = caps["fs_call"][0]
            cmd = _first_string_arg(parsed, call)
            _emit("external-call", f"fscommand{f': {cmd}' if cmd else ''}", parsed.line(call))
        elif "ei_call" in caps:
            _emit(
                "external-call",
                "ExternalInterface (calls host/JS)",
                parsed.line(caps["ei_call"][0]),
            )
        elif "sys_call" in caps:
            _emit("external-call", "System reach-out", parsed.line(caps["sys_call"][0]))
        elif "fsys_ref" in caps:
            _emit("external-call", "flash.system reach-out", parsed.line(caps["fsys_ref"][0]))

    # 5) MEDIA — terse, one fact naming the first mechanism seen.
    media_hits = Q.matches(parsed, "media")
    if media_hits:
        first = min(media_hits, key=lambda m: m[1]["media_call"][0].start_byte)
        call = first[1]["media_call"][0]
        token = parsed.text(first[1]["media_verb"][0]).strip()
        _emit("media-control", f"Drives media ({token}).", parsed.line(call), conf="medium")

    return facts


#: Auto-discovered registry: language id -> analyzers.
def authored(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Source comments -> the artist's own words (``artist-note``). The structural query locates each
    comment; :mod:`authored_common` strips the lead + classifies the note_kind (author / copyright /
    contact / description / comment) by substring — no regex."""
    return AC.comment_notes(parsed, member)


ANALYZERS: dict[str, list[Any]] = {"actionscript": [actionscript_behavior, authored]}

__all__ = ["ANALYZERS", "actionscript_behavior"]
