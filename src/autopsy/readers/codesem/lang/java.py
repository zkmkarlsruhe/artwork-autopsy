"""Java behaviour analyzers — the QUERY-FIRST port of the old ``reason/java_behavior.py`` regex scanner.

Reads what a CFR/Vineflower-decompiled Java work DOES and lifts the identity-defining call BEHAVIOURS
``domain.behavior._lift_code_semantics`` turns into behaviour-map nodes:

  * ``network-call``  — the net primitives it reaches with (``new URL`` / ``openConnection`` /
    ``openStream`` / ``new Socket`` / ``ServerSocket`` / ``DatagramSocket`` / ``HttpClient`` /
    ``InetAddress`` / ``HttpURLConnection``);
  * ``shells-out``    — ``Runtime…exec`` / ``new ProcessBuilder`` (+ the ``.sh``/``.exe``/``.jar`` it
    runs, welded via ``ref``/``argv_script``);
  * ``external-call`` — reflection (``Class.forName`` / ``newInstance`` / ``invoke`` /
    ``getDeclaredMethod``) — a hole in the static call graph;
  * ``interaction``   — AWT/Swing surface (``extends Applet``/``JFrame``/``Canvas`` + mouse/key
    listeners) and the applet lifecycle (``init``/``start``/``stop``/``destroy``);
  * ``lifecycle``     — the render/animation loop (``paint``/``update``/``run``);
  * ``media-control`` — QuickTime-for-Java (``QTFactory``/``QTSession``/``new Movie``) and
    ``javax.sound``/``javax.media`` (``getAudioClip``/``Clip``/``SourceDataLine``);
  * ``file-io``       — ``new File``/``FileInputStream``/``RandomAccessFile``/… local file access.

Doctrine (the js.py pattern, copied):
  * LOCATION lives in ``codesem/queries/java/*.scm`` — tree-sitter queries, STRUCTURAL predicates only
    (``#eq?`` / ``#any-of?``); ``#match?`` (regex) is BANNED.
  * DATAFLOW / resolution stays here in Python — pairing a call with its string argument, reading a
    URL's host (``urllib.parse``, NEVER a regex), splitting lifecycle hooks by name.
  * DIVISION OF LABOUR WITH ``causal`` — the generic causal pass owns the network ENDPOINT (a hosted
    ``new URL("http://…")`` seam → a host node); this analyzer owns the network-call BEHAVIOUR, for
    EVERY net call. The two produce DIFFERENT node kinds; a hosted call is NOT a duplicate. The ONLY
    de-dup is EXACT identity (behaviour_kind, mechanism, target) WITHIN this analyzer.

Auto-discovered by ``codesem.analyzers._discover_lang_analyzers`` via :data:`ANALYZERS`. Never raises
into the pipeline (the façade guards each analyzer).
"""

from __future__ import annotations

import logging
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlparse

from autopsy.readers.codesem import authored_common as AC
from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem import queryrun as Q
from autopsy.readers.codesem.facts import CodeFact

_log = logging.getLogger(__name__)

#: Suffixes that make a spawned command argument a weldable script/binary reference (mirrors the
#: scanner replaced — its linker uses ``ref`` to wire the spawned file into the run graph).
_SCRIPT_SUFFIXES = (".sh", ".exe", ".bat", ".pl", ".py", ".jar")
#: Applet lifecycle hooks = interaction with the container; the rest (paint/update/run) = render loop.
_INTERACTION_LC = {"init", "start", "stop", "destroy"}


# ── small resolution helpers (operate ON the located captures — never LOCATE) ─────────────────────
def _str_value(parsed: P.ParsedSource, node: Any | None) -> str:
    """The literal value of a Java ``string_literal`` (quotes stripped), or ``""`` for a non-literal."""
    if node is None:
        return ""
    if node.type == "string_literal":
        frags = [parsed.text(c) for c in P.descendants(node, {"string_fragment"})]
        if frags:
            return "".join(frags)
        return parsed.text(node).strip().strip('"')
    return ""


def _arg_strings(parsed: P.ParsedSource, call: Any) -> list[str]:
    """The literal string arguments of a call/constructor (``arguments`` field named children)."""
    args = call.child_by_field_name("arguments")
    if args is None:
        return []
    return [_str_value(parsed, a) for a in P.named_children(args) if a.type == "string_literal"]


def _host(url: str) -> str:
    """The netloc of ``url`` if it carries a scheme+host, else ``""`` (urllib.parse, never regex)."""
    if "://" not in url:
        return ""
    try:
        return urlparse(url).netloc
    except ValueError:
        return ""


def _script_ref(command: str) -> str:
    """The first token of ``command`` if it names a ``.sh``/``.exe``/``.jar``/… script, else ``""``."""
    if not command:
        return ""
    token = command.split()[0]
    return token if PurePosixPath(token).suffix.lower() in _SCRIPT_SUFFIXES else ""


def _fact(
    *,
    behavior_kind: str,
    mechanism: str,
    summary: str,
    member: str,
    line: int,
    confidence: str = "medium",
    host: str = "",
    ref: str = "",
    argv_script: str = "",
) -> CodeFact:
    """One ``behavior`` CodeFact with the java detail schema (behaviour_kind + mechanism + optionals)."""
    detail: dict[str, object] = {
        "behavior_kind": behavior_kind,
        "mechanism": mechanism,
        "via": "code-semantics-java",
    }
    if host:
        detail["host"] = host
    if ref:
        detail["ref"] = ref
    if argv_script:
        detail["argv_script"] = argv_script
    return CodeFact(
        kind="behavior",
        summary=summary,
        detail=detail,
        evidence=f"Java call site in {member}",
        line=line,
        layer="guest",
        confidence=confidence,
    )


# ── the analyzers (parsed, member) -> list[CodeFact] ──────────────────────────────────────────────
def network(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Net-primitive call sites → a ``network-call`` behaviour per distinct (mechanism, host) call.

    Owns the call BEHAVIOUR only — ``causal`` owns the URL ENDPOINT (different node kind, never a
    duplicate). A URL-literal host is recorded here as enrichment, NOT deduped against causal."""
    facts: list[CodeFact] = []
    seen: set[tuple[str, str]] = set()
    records: list[tuple[int, int, str, str]] = []  # (start_byte, line, mechanism, host)
    for _, caps in Q.matches(parsed, "net"):
        if "net_new" in caps:
            call = caps["net_new"][0]
            mech = "new " + parsed.text(caps["net_ctor"][0]).strip()
            host = _host(next(iter(_arg_strings(parsed, call)), ""))
            records.append((call.start_byte, parsed.line(call), mech, host))
        elif "net_call" in caps:
            call = caps["net_call"][0]
            records.append(
                (call.start_byte, parsed.line(call), parsed.text(caps["net_method"][0]).strip(), "")
            )
        elif "net_factory" in caps:
            call = caps["net_factory"][0]
            obj = parsed.text(caps["net_obj"][0]).strip()
            name = call.child_by_field_name("name")
            mech = f"{obj}.{parsed.text(name).strip()}" if name is not None else obj
            records.append((call.start_byte, parsed.line(call), mech, ""))
        elif "net_type" in caps:
            node = caps["net_type"][0]
            records.append((node.start_byte, parsed.line(node), parsed.text(node).strip(), ""))
    for _byte, line, mech, host in sorted(records):
        key = (mech, host)
        if key in seen:
            continue
        seen.add(key)
        facts.append(
            _fact(
                behavior_kind="network-call",
                mechanism=mech,
                summary=f"Uses a JVM network primitive ({mech})"
                + (f" — reaches {host}" if host else ""),
                member=member,
                line=line,
                confidence="high",
                host=host,
            )
        )
    return facts


def process_exec(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``Runtime…exec`` / ``new ProcessBuilder`` → a ``shells-out`` behaviour per distinct command."""
    facts: list[CodeFact] = []
    seen: set[tuple[str, str]] = set()
    records: list[tuple[int, int, str, str]] = []  # (start_byte, line, mechanism, command)
    for _, caps in Q.matches(parsed, "exec"):
        if "exec_call" in caps:
            call = caps["exec_call"][0]
            records.append(
                (
                    call.start_byte,
                    parsed.line(call),
                    "Runtime.exec",
                    next(iter(_arg_strings(parsed, call)), ""),
                )
            )
        elif "pb_new" in caps:
            call = caps["pb_new"][0]
            records.append(
                (
                    call.start_byte,
                    parsed.line(call),
                    "ProcessBuilder",
                    next(iter(_arg_strings(parsed, call)), ""),
                )
            )
    for _byte, line, mech, command in sorted(records):
        key = (mech, command)
        if key in seen:
            continue
        seen.add(key)
        ref = _script_ref(command)
        facts.append(
            _fact(
                behavior_kind="shells-out",
                mechanism=mech,
                summary="Spawns an external process"
                + (f": {command[:80]}" if command else f" ({mech})."),
                member=member,
                line=line,
                confidence="high",
                ref=ref,
                argv_script=ref,
            )
        )
    return facts


def reflection(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Reflection API sites → an ``external-call`` behaviour per distinct reflection method."""
    facts: list[CodeFact] = []
    seen: set[str] = set()
    records: list[tuple[int, int, str]] = []
    for _, caps in Q.matches(parsed, "reflect"):
        call = caps["refl_call"][0]
        records.append(
            (call.start_byte, parsed.line(call), parsed.text(caps["refl_method"][0]).strip())
        )
    for _byte, line, name in sorted(records):
        if name in seen:
            continue
        seen.add(name)
        facts.append(
            _fact(
                behavior_kind="external-call",
                mechanism=name,
                summary=f"Loads classes / invokes methods by name at runtime (reflection: {name}).",
                member=member,
                line=line,
                confidence="medium",
            )
        )
    return facts


def ui_interaction(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """AWT/Swing surface (``extends Applet``/…) + mouse/key listeners → ``interaction`` behaviours."""
    facts: list[CodeFact] = []
    seen: set[str] = set()
    records: list[tuple[int, int, str]] = []  # (start_byte, line, mechanism)
    for _, caps in Q.matches(parsed, "ui"):
        if "ui_class" in caps:
            node = caps["ui_class"][0]
            records.append(
                (
                    node.start_byte,
                    parsed.line(node),
                    "extends " + parsed.text(caps["ui_super"][0]).strip(),
                )
            )
        elif "ui_wire" in caps:
            call = caps["ui_wire"][0]
            records.append(
                (call.start_byte, parsed.line(call), parsed.text(caps["ui_listener"][0]).strip())
            )
        elif "ui_impl" in caps:  # class implements a listener interface — the work IS the handler
            node = caps["ui_impl"][0]
            records.append(
                (
                    node.start_byte,
                    parsed.line(node),
                    "implements " + parsed.text(caps["ui_iface"][0]).strip(),
                )
            )
    for _byte, line, mech in sorted(records):
        if mech in seen:
            continue
        seen.add(mech)
        summary = (
            f"Renders + handles input via AWT/Swing ({mech})."
            if mech.startswith("extends")
            else f"Wires user input ({mech})."
        )
        facts.append(
            _fact(
                behavior_kind="interaction",
                mechanism=mech,
                summary=summary,
                member=member,
                line=line,
                confidence="medium",
            )
        )
    return facts


def lifecycle(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Overridden lifecycle hooks → ``interaction`` (applet lifecycle) / ``lifecycle`` (render loop)."""
    facts: list[CodeFact] = []
    seen: set[str] = set()
    records: list[tuple[int, int, str]] = []
    for _, caps in Q.matches(parsed, "lifecycle"):
        decl = caps["lc_decl"][0]
        records.append(
            (decl.start_byte, parsed.line(decl), parsed.text(caps["lc_method"][0]).strip())
        )
    for _byte, line, name in sorted(records):
        if name in seen:
            continue
        seen.add(name)
        interaction = name in _INTERACTION_LC
        facts.append(
            _fact(
                behavior_kind="interaction" if interaction else "lifecycle",
                mechanism=f"{name}()",
                summary=(
                    f"Applet lifecycle: {name}()"
                    if interaction
                    else f"Render / animation loop: {name}()"
                ),
                member=member,
                line=line,
                confidence="medium",
            )
        )
    return facts


def media(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """QuickTime-for-Java + javax.sound/JMF sites → ``media-control`` behaviours (QT high, sound med)."""
    facts: list[CodeFact] = []
    seen: set[str] = set()
    records: list[tuple[int, int, str, bool]] = []  # (start_byte, line, mechanism, is_qt)
    for _, caps in Q.matches(parsed, "media"):
        if "qt_new" in caps:
            call = caps["qt_new"][0]
            records.append(
                (
                    call.start_byte,
                    parsed.line(call),
                    "new " + parsed.text(caps["qt_ctor"][0]).strip(),
                    True,
                )
            )
        elif "qt_call" in caps:
            call = caps["qt_call"][0]
            records.append(
                (call.start_byte, parsed.line(call), parsed.text(caps["qt_obj"][0]).strip(), True)
            )
        elif "qt_type" in caps:
            node = caps["qt_type"][0]
            records.append((node.start_byte, parsed.line(node), parsed.text(node).strip(), True))
        elif "snd_call" in caps:
            call = caps["snd_call"][0]
            records.append(
                (
                    call.start_byte,
                    parsed.line(call),
                    parsed.text(caps["snd_method"][0]).strip(),
                    False,
                )
            )
        elif "snd_new" in caps:
            call = caps["snd_new"][0]
            records.append(
                (
                    call.start_byte,
                    parsed.line(call),
                    "new " + parsed.text(caps["snd_ctor"][0]).strip(),
                    False,
                )
            )
        elif "snd_type" in caps:
            node = caps["snd_type"][0]
            records.append((node.start_byte, parsed.line(node), parsed.text(node).strip(), False))
    for _byte, line, mech, is_qt in sorted(records):
        if mech in seen:
            continue
        seen.add(mech)
        facts.append(
            _fact(
                behavior_kind="media-control",
                mechanism=mech,
                summary=(
                    f"Drives QuickTime-for-Java ({mech}) — plays QuickTime media in-process."
                    if is_qt
                    else f"Plays media ({mech})."
                ),
                member=member,
                line=line,
                confidence="high" if is_qt else "medium",
            )
        )
    return facts


def file_io(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Local file constructors → a ``file-io`` behaviour per distinct primitive."""
    facts: list[CodeFact] = []
    seen: set[str] = set()
    records: list[tuple[int, int, str]] = []
    for _, caps in Q.matches(parsed, "file"):
        call = caps["file_new"][0]
        records.append(
            (call.start_byte, parsed.line(call), "new " + parsed.text(caps["file_ctor"][0]).strip())
        )
    for _byte, line, mech in sorted(records):
        if mech in seen:
            continue
        seen.add(mech)
        facts.append(
            _fact(
                behavior_kind="file-io",
                mechanism=mech,
                summary=f"Reads/writes local files ({mech}).",
                member=member,
                line=line,
                confidence="medium",
            )
        )
    return facts


#: Auto-discovered registry: language id -> analyzers.
def authored(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Source comments -> the artist's own words (``artist-note``). The structural query locates each
    comment; :mod:`authored_common` strips the lead + classifies the note_kind (author / copyright /
    contact / description / comment) by substring — no regex."""
    return AC.comment_notes(parsed, member)


ANALYZERS: dict[str, list[Any]] = {
    "java": [
        network,
        process_exec,
        reflection,
        ui_interaction,
        lifecycle,
        media,
        file_io,
        authored,
    ],
}

__all__ = [
    "ANALYZERS",
    "file_io",
    "lifecycle",
    "media",
    "network",
    "process_exec",
    "reflection",
    "ui_interaction",
]
