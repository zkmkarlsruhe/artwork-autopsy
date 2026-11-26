"""Static tool: ``hypercard_behavior`` — HyperTalk mechanics lifted out of a HyperCard stack.

A HyperCard stack is a classic interactive / net-art RUNTIME, and HyperTalk is its scriptable
language (the HyperCard analogue of Director's Lingo). The identity-defining behaviour of a stack
lives in its scripts — the ``on mouseUp`` / ``go to card`` / ``open file`` / ``play`` handlers that
say what the work DOES when you click, which cards it flows between, what it reaches out to. This
tool locates that script text and lifts the mechanics into ``behavior`` (+ ``fetch-mechanism``)
Findings that ``domain.behavior._lift_code_semantics`` turns into behavior-map nodes (same shape as
``lingo_behavior`` / ``nes_rom``):

  * **navigation** — ``go [to] card/stack/background "X"`` / ``go next|prev|back`` / ``push|pop
    card`` / ``visual effect`` — the stack's card-to-card flow. behavior_kind ``"navigation"``; a
    named target card/stack rides in ``detail['ref']`` for the cross-module linker.
  * **net / external** — a literal ``http(s)://`` URL (also emits a ``fetch-mechanism`` carrying
    ``detail['host']`` like ``web_behavior`` / ``lingo_behavior``, so the dead backend becomes a
    NETWORK_ENDPOINT), dialing/comms XCMDs (``SerialPort`` / ``Dial`` / network XCMDs)
    (behavior_kind ``"net-navigation"``); ``open file`` / ``read from file`` / ``do`` (runtime
    HyperTalk eval) / ``open <application>`` / other XCMD-XFCN reach-out (behavior_kind
    ``"external-call"``).
  * **interaction vs lifecycle** — handler defs ``on mouseUp/mouseDown/mouseEnter/keyDown``
    (behavior_kind ``"interaction"``) vs the lifecycle handlers ``on openStack/openCard/closeCard/
    idle/openBackground`` (behavior_kind ``"lifecycle"``) — which events drive the work.
  * **media** — ``play "sound"`` / ``play movie`` / QuickTime XCMDs / ``beep``. behavior_kind
    ``"media-control"``.

PARSE, NEVER EXECUTE (DESIGN §2.2 / §4): a pure regex/scan over the stack's script text. We locate
the HyperTalk (a stack stores its scripts as MacRoman text in the data fork's ``STAK``/``CARD``/
``BKGD``/``BTN `` blocks — "plain-ish text", so once found it is regex-able) and read it; we never
run the stack or a HyperCard interpreter. Bounded / guarded (a huge or hostile artifact is capped,
never fatal). A content GUARD (``STAK``/``WILD`` signature, a ``hypercard`` resource-fork verdict
from ``mac_resource``, or recognizable HyperTalk handlers) means the tool stays silent on bytes that
are not a HyperCard stack.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools.mac_resource import carrier_verdict

_SRC = "hypercard_behavior (script scan)"

#: Cap total findings so a big stack (hundreds of cards, each with scripts) can't flood the KB —
#: the high-value mechanics land first; the tail is dropped (mirrors lingo_behavior's cap).
_MAX_FINDINGS = 120

#: Hard read cap — a stack's script text is small relative to its bitmaps; this bounds the whole-file
#: read (same discipline as mac_resource's 16 MiB guard).
_MAX_READ = 24 * 1024 * 1024  # 24 MiB

#: HyperCard data-fork block signatures / creator code — the "these bytes are a stack" magic.
_STAK_SIG = b"STAK"
_WILD_CREATOR = b"WILD"

# ---------------------------------------------------------------------------
# HyperTalk vocabulary (case-insensitive throughout — HyperTalk is case-blind).
# ---------------------------------------------------------------------------

#: A quoted URL literal anywhere on a statement (``put URL "http://…"`` / ``get URL "…"``).
_URL_RE = re.compile(r"""["'](?P<url>[a-z][a-z0-9+.\-]*://[^"'\s]+)["']""", re.I)
#: ``open "http://…"`` — hand the URL to a helper/browser XCMD.
_OPEN_URL_RE = re.compile(r"""\bopen\s+["'](?P<url>[a-z][a-z0-9+.\-]*://[^"']+)["']""", re.I)

#: ``go [to] [the] {card|cd|stack|background|bkgnd|bg} ["]name["]`` — a NAMED navigation target
#: (rides in detail['ref'] for the cross-module linker). ``id N`` / ``card N`` (numeric) are handled
#: by the relative/ordinal branch, not here.
_GO_NAMED_RE = re.compile(
    r"""\bgo\b(?:\s+to)?\s+(?:the\s+)?(?P<what>card|cd|stack|background|bkgnd|bkgd|bg)\b"""
    r"""(?:\s+(?:id\s+\d+|number\s+\d+))?\s+["'](?P<name>[^"']+)["']""",
    re.I,
)
#: ``go next|previous|prev|back|forth|first|last`` (optionally ``… card``) — relative card moves.
_GO_REL_RE = re.compile(
    r"\bgo\s+(?:to\s+)?(?:the\s+)?(?P<dir>next|previous|prev|back|forth|first|last)\b(?:\s+card)?",
    re.I,
)
#: ``push [this] card`` / ``pop card`` — the recent-card stack (Back button plumbing).
_PUSHPOP_RE = re.compile(
    r"\b(?P<verb>push|pop)\s+(?:this\s+|recent\s+)?(?:card|cd|background|bkgnd)\b", re.I
)
#: ``visual [effect] <name>`` — a card-transition effect (part of the stack's flow feel).
_VISUAL_RE = re.compile(r"\bvisual(?:\s+effect)?\b", re.I)

#: Handler definitions ``on <message>`` at line start — the event/lifecycle surface.
_HANDLER_DEF_RE = re.compile(r"^[ \t]*on[ \t]+(?P<h>[A-Za-z_][A-Za-z0-9_]*)", re.M)
_INTERACTION_EVENTS = {
    "mouseup",
    "mousedown",
    "mousestilldown",
    "mouseenter",
    "mouseleave",
    "mousewithin",
    "mousedoubleclick",
    "keydown",
    "keyup",
    "returnkey",
    "enterkey",
    "tabkey",
    "functionkey",
    "controlkey",
    "arrowkey",
    "commandkeydown",
}
_LIFECYCLE_EVENTS = {
    "openstack",
    "closestack",
    "suspendstack",
    "resumestack",
    "startup",
    "quit",
    "openbackground",
    "closebackground",
    "newbackground",
    "opencard",
    "closecard",
    "newcard",
    "deletecard",
    "openfield",
    "closefield",
    "exitfield",
    "newfield",
    "idle",
    "resume",
    "suspend",
    "openpalette",
    "closepalette",
    "domenu",
}

#: Distinctive dialing / comms / network XCMD-XFCN names (word-matched). Kept curated so an ordinary
#: word in a script can't false-trigger; these NAME a network reach-out. behavior_kind net-navigation.
_NET_XCMD_RE = re.compile(
    r"\b(SerialPort|SerialXCMD|Dial|PhoneDialer|Modem|MacTCP|OpenTransport|TCPSocket|"
    r"URLDownloader|NetToob|Telnet|FTPClient|HTTPClient|ISPPPControl|WebSurfer)\b",
    re.I,
)

#: External / system reach-out patterns → (regex, terse label). behavior_kind external-call.
_EXTERNAL_PATS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bopen\s+file\b", re.I), "open file (host filesystem read/write)"),
    (re.compile(r"\bread\s+from\s+file\b", re.I), "read from file (reads a host file)"),
    (re.compile(r"\bwrite\s+(?:.+?\s+)?to\s+file\b", re.I), "write to file (writes a host file)"),
    (re.compile(r"\bclose\s+file\b", re.I), "close file"),
    (re.compile(r"^[ \t]*do\b(?![A-Za-z0-9_])", re.I | re.M), "do (runtime HyperTalk eval)"),
    (re.compile(r"\bopen\s+application\b", re.I), "open application"),
    (
        re.compile(r"""\bopen\s+["'][^"']+["']\s+with\s+["'][^"']+["']""", re.I),
        "open … with … (hand a document to an app)",
    ),
    (
        re.compile(r"\bstart\s+using\s+stack\b", re.I),
        "start using stack (loads another stack's scripts)",
    ),
    (re.compile(r"\bXFCN\b|\bXCMD\b", re.I), "XCMD/XFCN external-code call"),
)

#: Media / QuickTime control patterns → (regex, terse label). behavior_kind media-control.
_PLAY_RE = re.compile(r"""\bplay\b\s+(?:(?P<kw>movie|stop)\b|["'](?P<snd>[^"']+)["'])""", re.I)
_MEDIA_PATS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^[ \t]*beep\b", re.I | re.M), "beep (system alert sound)"),
    (
        re.compile(r"\b(QTMovie|MoviePlayer|PlayMovie|QuickTime|QTVR)\b", re.I),
        "QuickTime XCMD (plays an external movie)",
    ),
    (re.compile(r"\bpicture\b", re.I), "picture (shows an external image window)"),
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _line_at(src: str, pos: int) -> str:
    """The (stripped) source line containing ``pos`` — the grounding evidence for a match."""
    start = src.rfind("\n", 0, pos) + 1
    end = src.find("\n", pos)
    if end == -1:
        end = len(src)
    return src[start:end].strip()


def _host(url: str) -> str:
    try:
        return urlparse(url).netloc or ""
    except ValueError:
        return ""


def _decode(data: bytes) -> str:
    """Decode a stack's bytes to text and NORMALISE line endings. Classic-Mac scripts are MacRoman
    with CR (0x0D) line breaks; we normalise CR/CRLF → LF so the ``^on`` (re.M) handler scan works."""
    try:
        text = data.decode("mac_roman")
    except (UnicodeDecodeError, LookupError):
        text = data.decode("latin-1", errors="replace")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _has_hypertalk_handler(text: str) -> bool:
    """True iff the text contains a recognizable HyperTalk handler (``on <knownMessage>`` with a
    matching ``end``) — the guard signal when there is no STAK/WILD magic (a raw script export)."""
    if not re.search(r"^[ \t]*end\b", text, re.M):
        return False
    known = _INTERACTION_EVENTS | _LIFECYCLE_EVENTS
    return any(m.group("h").lower() in known for m in _HANDLER_DEF_RE.finditer(text))


def _looks_like_stack(data: bytes, text: str, path: str) -> bool:
    """Content GUARD: only fire when the bytes look like a HyperCard stack. Three independent
    signals — the ``STAK``/``WILD`` data-fork signature, a ``hypercard`` resource-fork verdict from
    the shared ``mac_resource`` parser (reuse, not duplicate), or recognizable HyperTalk handlers
    (a raw ``.hc`` script export). Non-stack bytes match none of these → the tool stays silent."""
    head = data[:1_000_000]
    if _STAK_SIG in head or _WILD_CREATOR in head:
        return True
    verdict = carrier_verdict(path)
    if verdict is not None and verdict.get("kind") == "hypercard":
        return True
    return _has_hypertalk_handler(text)


# ---------------------------------------------------------------------------
# The lift (pure, unit-testable on a snippet)
# ---------------------------------------------------------------------------


def hypertalk_behaviors(source: str, member: str) -> list[Finding]:
    """Lift the identity-defining mechanics out of HyperTalk ``source`` into ``behavior`` (+
    ``fetch-mechanism``) Findings the behavior map consumes. Pure text scan — empty/blank source
    yields no findings (never raises). Mirrors ``lingo_behavior.lingo_behaviors``."""
    if not source or not source.strip():
        return []
    source = source.replace("\r\n", "\n").replace("\r", "\n")

    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def _emit(
        behavior_kind: str,
        summary: str,
        *,
        confidence: Confidence = Confidence.HIGH,
        extra: dict[str, object] | None = None,
        evidence: str = "",
    ) -> None:
        key = (behavior_kind, summary)
        if key in seen or len(findings) >= _MAX_FINDINGS:
            return
        seen.add(key)
        detail: dict[str, object] = {"behavior_kind": behavior_kind}
        if extra:
            detail.update(extra)
        findings.append(
            Finding(
                kind="behavior",
                layer=Layer.GUEST,
                target_path=member,
                confidence=confidence,
                source_tool=_SRC,
                evidence=evidence or f"HyperTalk in {member}",
                summary=summary,
                detail=detail,
            )
        )

    def _emit_fetch(host: str, mech: str, url: str, evidence: str) -> None:
        key = ("fetch-mechanism", host)
        if key in seen or len(findings) >= _MAX_FINDINGS:
            return
        seen.add(key)
        findings.append(
            Finding(
                kind="fetch-mechanism",
                layer=Layer.NETWORK,
                target_path=member,
                confidence=Confidence.HIGH,
                source_tool=_SRC,
                evidence=evidence or f"{mech} {url}",
                summary=f"Reaches {host} at runtime via {mech} (HyperTalk).",
                detail={"host": host, "mechanism": mech, "tool": "hypercard_behavior"},
            )
        )

    # 1) Navigation — the card-to-card flow that defines the stack.
    for m in _GO_NAMED_RE.finditer(source):
        what = m.group("what").lower()
        name = m.group("name")
        target = (
            "stack"
            if what == "stack"
            else "background"
            if what in ("background", "bkgnd", "bkgd", "bg")
            else "card"
        )
        _emit(
            "navigation",
            f'navigation: go to {target} "{name}"',
            extra={"ref": name},
            evidence=_line_at(source, m.start())[:200],
        )
    for m in _GO_REL_RE.finditer(source):
        _emit(
            "navigation",
            f"navigation: go {m.group('dir').lower()}",
            evidence=_line_at(source, m.start())[:200],
        )
    for m in _PUSHPOP_RE.finditer(source):
        _emit(
            "navigation",
            f"navigation: {m.group('verb').lower()} card (recent-card stack)",
            evidence=_line_at(source, m.start())[:200],
        )
    for m in _VISUAL_RE.finditer(source):
        _emit(
            "navigation",
            "navigation: visual effect (card transition)",
            confidence=Confidence.MEDIUM,
            evidence=_line_at(source, m.start())[:200],
        )

    # 2) Net — literal URLs (+ a fetch host) and dialing/comms XCMDs.
    for m in _URL_RE.finditer(source):
        url = m.group("url")
        line = _line_at(source, m.start())
        _emit("net-navigation", f"net: URL literal {url}", evidence=line[:200])
        host = _host(url)
        if host:
            _emit_fetch(host, "URL", url, line[:200])
    for m in _OPEN_URL_RE.finditer(source):
        url = m.group("url")
        line = _line_at(source, m.start())
        _emit("net-navigation", f"net: open {url}", evidence=line[:200])
        host = _host(url)
        if host:
            _emit_fetch(host, "open", url, line[:200])
    for m in _NET_XCMD_RE.finditer(source):
        xcmd = m.group(1)
        _emit(
            "net-navigation",
            f"net: {xcmd} XCMD (dialing/comms external code)",
            confidence=Confidence.MEDIUM,
            evidence=_line_at(source, m.start())[:200],
        )

    # 3) External / system reach-out.
    for pat, label in _EXTERNAL_PATS:
        for m in pat.finditer(source):
            _emit(
                "external-call",
                f"external/system: {label}",
                evidence=_line_at(source, m.start())[:200],
            )

    # 4) Event handlers — interaction vs lifecycle (which events drive the work).
    for m in _HANDLER_DEF_RE.finditer(source):
        event = m.group("h")
        ev = event.lower()
        if ev in _INTERACTION_EVENTS:
            _emit("interaction", f"interaction: on {event} handler", evidence=f"on {event}")
        elif ev in _LIFECYCLE_EVENTS:
            _emit("lifecycle", f"lifecycle: on {event} handler", evidence=f"on {event}")

    # 5) Media / QuickTime control.
    for m in _PLAY_RE.finditer(source):
        if m.group("snd"):
            _emit(
                "media-control",
                f'media: play sound "{m.group("snd")}"',
                confidence=Confidence.MEDIUM,
                evidence=_line_at(source, m.start())[:200],
            )
        else:
            _emit(
                "media-control",
                f"media: play {m.group('kw').lower()}",
                confidence=Confidence.MEDIUM,
                evidence=_line_at(source, m.start())[:200],
            )
    for pat, label in _MEDIA_PATS:
        for m in pat.finditer(source):
            _emit(
                "media-control",
                f"media: {label}",
                confidence=Confidence.MEDIUM,
                evidence=_line_at(source, m.start())[:200],
            )

    return findings


# ---------------------------------------------------------------------------
# The registered tool
# ---------------------------------------------------------------------------


@register_tool(
    name="hypercard_behavior",
    phases=(1,),
    handles_ext=(".hc", ".stack", ".hqx", ".bin"),
    description="Lift HyperTalk mechanics (navigation / net / interaction / media) out of a "
    "HyperCard stack's scripts into behaviour findings.",
)
def hypercard_behavior(target: str, context: IntakeReport) -> list[Finding]:
    """Read a HyperCard stack, GUARD that the bytes really are a stack, then lift its HyperTalk
    mechanics into ``behavior`` (+ ``fetch-mechanism``) Findings. Silent on non-stack bytes; never
    raises (an unreadable/oversized artifact yields no findings rather than a crash)."""
    p = Path(target)
    try:
        if not p.is_file():
            return []
        with p.open("rb") as fh:
            data = fh.read(_MAX_READ)
    except OSError:
        return []
    if not data:
        return []

    text = _decode(data)
    if not _looks_like_stack(data, text, target):
        return []  # not a HyperCard stack — say nothing rather than guess
    return hypertalk_behaviors(text, target)


__all__ = ["hypercard_behavior", "hypertalk_behaviors"]
