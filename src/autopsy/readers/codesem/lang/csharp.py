"""C# behaviour analyzers — the QUERY-FIRST replacement for ``reason.dotnet_behavior``.

Reads what a .NET/C# work actually DOES from ilspycmd-decompiled C# source and lifts the
identity-defining mechanics ``domain.behavior._lift_code_semantics`` turns into behaviour-map nodes:

  * ``network-call``   — ``System.Net`` primitives (``WebClient``/``HttpClient``/``Socket``/… + the
    ``Download*``/``GetResponse``/``Dns.*`` calls), with the reached host when the URL is a literal;
  * ``shells-out``     — ``Process.Start`` / ``new ProcessStartInfo`` / ``.FileName = …`` (a spawned
    command; a script/binary arg becomes ``ref``/``argv_script`` so the linker welds it);
  * ``external-call``  — reflection (``Assembly.Load*`` / ``Activator.CreateInstance`` / ``Type.GetType``
    / ``.GetMethod`` / ``.Invoke``): loads assemblies / invokes members by name at runtime;
  * ``interaction`` / ``console`` — WinForms/WPF are interactive GUIs; a ``Console``-only app is a text
    interaction;
  * ``media-control`` — ``System.Media`` (``SoundPlayer``/``SystemSounds``), ``NAudio``, ``WMPLib``;
  * ``file-io``       — ``File.*`` / ``StreamReader`` / ``StreamWriter`` / ``FileStream``.

Doctrine (copied from the ``lang/js.py`` exemplar):
  * LOCATION lives in ``codesem/queries/c_sharp/*.scm`` — tree-sitter queries, STRUCTURAL predicates
    only (``#eq?`` / ``#any-of?``); ``#match?`` (regex) is BANNED.
  * DATAFLOW / resolution stays here in Python — pairing a call with its command/URL argument, reading
    a host. Any host/URL work uses ``urllib.parse`` (native), NEVER a regex.
  * DIVISION OF LABOUR WITH ``causal``: the generic causal pass owns the URL-LITERAL ENDPOINT; this
    analyzer owns the call BEHAVIOUR (the .NET primitive + a host gloss) for EVERY relevant call. A
    hosted call is NOT a duplicate — emit the behaviour AND let causal emit the endpoint. The ONLY
    de-dup is EXACT identity WITHIN this analyzer.

Auto-discovered by ``codesem.analyzers._discover_lang_analyzers`` via :data:`ANALYZERS`. The language
id is ``c_sharp`` (the tree-sitter grammar name) — used consistently as the queries dir + registry key.
Never raises into the pipeline (the façade guards each analyzer; helpers degrade to empty on failure).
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

_VIA = "code-semantics-dotnet"

#: C# string-literal node types whose inner value we read (dataflow, not location).
_STRING_NODES = {
    "string_literal",
    "verbatim_string_literal",
    "raw_string_literal",
    "interpolated_string_expression",
}
#: file extensions that mark a spawned-process arg as naming a script/binary → weldable ``ref``.
_REF_EXTS = (".exe", ".bat", ".cmd", ".ps1", ".sh", ".dll", ".py", ".pl", ".vbs")


# ── small resolution helpers (operate ON the located captures — never LOCATE) ─────────────────────
def _str_value(parsed: P.ParsedSource, node: Any | None) -> str:
    """The literal value of a C# string node (quotes + ``@``/``$`` prefixes stripped)."""
    if node is None:
        return ""
    t = parsed.text(node).strip()
    while t[:1] in ("@", "$"):
        t = t[1:]
    if len(t) >= 2 and t[0] in "\"'" and t[-1] == t[0]:
        t = t[1:-1]
    return t


def _arg_list(call: Any) -> Any | None:
    return next((c for c in call.children if c.type == "argument_list"), None)


def _string_args(parsed: P.ParsedSource, call: Any) -> list[str]:
    """The literal string arguments of ``call`` (its own argument_list), in source order."""
    args = _arg_list(call)
    if args is None:
        return []
    return [_str_value(parsed, s) for s in P.descendants(args, _STRING_NODES)]


def _first_url_host(parsed: P.ParsedSource, call: Any) -> tuple[str, str]:
    """``(url, host)`` of the first http(s) literal argument of ``call`` — urllib.parse, never regex."""
    for val in _string_args(parsed, call):
        if "://" not in val:
            continue
        try:
            p = urlparse(val)
        except ValueError:
            continue
        if p.scheme in ("http", "https", "ftp", "rtsp", "ws", "wss") and p.netloc:
            return val, p.netloc
    return "", ""


# ── network behaviour ─────────────────────────────────────────────────────────────────────────────
def _network_facts(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Locate .NET net-call sites (query) → resolve mechanism/host (Python) → ``network-call``
    CodeFacts for EVERY call. Causal owns the URL ENDPOINT; this owns the primitive BEHAVIOUR. The
    only de-dup is EXACT identity — the same (mechanism, host) at the same site matched twice."""
    records: list[tuple[int, str, Any]] = []  # (start_byte, mechanism, call)
    for _, caps in Q.matches(parsed, "network"):
        if "net_new" in caps:
            call = caps["net_new"][0]
            records.append((call.start_byte, parsed.text(caps["net_ctor"][0]).strip(), call))
        elif "net_call" in caps:
            call = caps["net_call"][0]
            records.append((call.start_byte, parsed.text(caps["net_meth"][0]).strip(), call))
        elif "net_objcall" in caps:
            call = caps["net_objcall"][0]
            obj = parsed.text(caps["net_obj"][0]).strip()
            meth = parsed.text(caps["net_objmeth"][0]).strip()
            records.append((call.start_byte, f"{obj}.{meth}", call))

    facts: list[CodeFact] = []
    seen: set[tuple[str, str, int]] = set()
    for byte, mech, call in sorted(records, key=lambda r: r[0]):
        url, host = _first_url_host(parsed, call)
        key = (mech, host, byte)
        if key in seen:
            continue
        seen.add(key)
        facts.append(
            CodeFact(
                kind="behavior",
                summary=(
                    f"Uses a .NET network primitive ({mech})"
                    + (f" — reaches {host}" if host else " — endpoint computed at runtime")
                ),
                detail={
                    "behavior_kind": "network-call",
                    "mechanism": mech,
                    **({"url": url, "host": host} if host else {}),
                    "via": _VIA,
                },
                evidence=f"{mech} call site in {member}",
                line=parsed.line(call),
                layer="network" if host else "guest",
                confidence="high" if host else "medium",
            )
        )
    return facts


# ── process spawn ─────────────────────────────────────────────────────────────────────────────────
def _exec_facts(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``Process.Start`` / ``new ProcessStartInfo`` / ``.FileName = …`` → ``shells-out`` CodeFacts. A
    script/binary arg becomes ``ref``/``argv_script`` (so the causal linker welds it). De-dup on the
    exact (mechanism, command) identity."""
    records: list[tuple[int, str, str, Any]] = []  # (start_byte, mechanism, arg, node)
    for _, caps in Q.matches(parsed, "exec"):
        if "exec_call" in caps:
            call = caps["exec_call"][0]
            arg = next(iter(_string_args(parsed, call)), "")
            records.append((call.start_byte, "Process.Start", arg, call))
        elif "exec_new" in caps:
            call = caps["exec_new"][0]
            arg = next(iter(_string_args(parsed, call)), "")
            records.append((call.start_byte, "ProcessStartInfo", arg, call))
        elif "exec_assign" in caps:
            node = caps["exec_assign"][0]
            arg = _str_value(parsed, caps["fn_val"][0]) if "fn_val" in caps else ""
            records.append((node.start_byte, "ProcessStartInfo.FileName", arg, node))

    facts: list[CodeFact] = []
    seen: set[tuple[str, str]] = set()
    for _byte, mech, arg, node in sorted(records, key=lambda r: r[0]):
        arg = arg.strip()
        cmd = arg.split()[0] if arg else ""
        ref = cmd if cmd.lower().endswith(_REF_EXTS) else ""
        key = (mech, arg)
        if key in seen:
            continue
        seen.add(key)
        detail: dict[str, object] = {
            "behavior_kind": "shells-out",
            "mechanism": mech,
            "via": _VIA,
        }
        if ref:
            detail["ref"] = ref
            detail["argv_script"] = ref
        facts.append(
            CodeFact(
                kind="behavior",
                summary="Spawns an external process" + (f": {arg[:80]}" if arg else "."),
                detail=detail,
                evidence=f"{mech} call site in {member}",
                line=parsed.line(node),
                layer="guest",
                confidence="high",
                references=(ref,) if ref else (),
            )
        )
    return facts


# ── reflection ────────────────────────────────────────────────────────────────────────────────────
def _reflect_facts(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Presence of any reflection call → one ``external-call`` CodeFact."""
    hits = Q.captures(parsed, "reflect").get("reflect", [])
    if not hits:
        return []
    first = min(hits, key=lambda n: n.start_byte)
    return [
        CodeFact(
            kind="behavior",
            summary="Loads assemblies/invokes members by name at runtime (reflection).",
            detail={"behavior_kind": "external-call", "mechanism": "reflection", "via": _VIA},
            evidence=f"reflection call site in {member}",
            line=parsed.line(first),
            layer="guest",
            confidence="medium",
        )
    ]


# ── UI toolkit ────────────────────────────────────────────────────────────────────────────────────
def _ui_facts(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """WinForms/WPF → an ``interaction`` behaviour; a Console-only app → a ``console`` behaviour."""
    caps = Q.captures(parsed, "ui")
    forms = caps.get("forms") or []
    wpf = caps.get("wpf") or []
    console = caps.get("console") or []
    if forms or wpf:
        toolkit = "WinForms" if forms else "WPF"
        anchor = min((forms or wpf), key=lambda n: n.start_byte)
        return [
            CodeFact(
                kind="behavior",
                summary=f"Renders + handles input via {toolkit} (mouse/key/paint).",
                detail={"behavior_kind": "interaction", "mechanism": toolkit, "via": _VIA},
                evidence=f"{toolkit} usage in {member}",
                line=parsed.line(anchor),
                layer="guest",
                confidence="medium",
            )
        ]
    if console:
        anchor = min(console, key=lambda n: n.start_byte)
        return [
            CodeFact(
                kind="behavior",
                summary="Reads/writes the console (text UI).",
                detail={"behavior_kind": "console", "mechanism": "Console", "via": _VIA},
                evidence=f"Console usage in {member}",
                line=parsed.line(anchor),
                layer="guest",
                confidence="medium",
            )
        ]
    return []


# ── media / file-io ───────────────────────────────────────────────────────────────────────────────
def _media_facts(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    hits = Q.captures(parsed, "media").get("media", [])
    if not hits:
        return []
    first = min(hits, key=lambda n: n.start_byte)
    return [
        CodeFact(
            kind="behavior",
            summary=f"Plays media ({parsed.text(first).strip()[:40]}).",
            detail={
                "behavior_kind": "media-control",
                "mechanism": parsed.text(first).strip()[:40],
                "via": _VIA,
            },
            evidence=f"media API in {member}",
            line=parsed.line(first),
            layer="guest",
            confidence="medium",
        )
    ]


def _fileio_facts(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    hits = Q.captures(parsed, "fileio").get("fileio", [])
    if not hits:
        return []
    first = min(hits, key=lambda n: n.start_byte)
    return [
        CodeFact(
            kind="behavior",
            summary="Reads/writes local files.",
            detail={"behavior_kind": "file-io", "mechanism": "System.IO", "via": _VIA},
            evidence=f"file-IO API in {member}",
            line=parsed.line(first),
            layer="guest",
            confidence="medium",
        )
    ]


# ── the analyzer (parsed, member) -> list[CodeFact] ───────────────────────────────────────────────
def csharp_behavior(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """The full C# behaviour pass: network + process-spawn + reflection + UI + media + file-IO."""
    facts: list[CodeFact] = []
    facts.extend(_network_facts(parsed, member))
    facts.extend(_exec_facts(parsed, member))
    facts.extend(_reflect_facts(parsed, member))
    facts.extend(_ui_facts(parsed, member))
    facts.extend(_media_facts(parsed, member))
    facts.extend(_fileio_facts(parsed, member))
    return facts


#: Auto-discovered registry: language id -> analyzers. The grammar id is ``c_sharp``.
def _join_consecutive(pairs: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Join ``///`` XML-doc lines whose source lines are contiguous into one description block."""
    out: list[list[Any]] = []  # [first_line, joined_text, last_line]
    for line, text in sorted(pairs):
        if out and line == out[-1][2] + 1:
            out[-1][1] = out[-1][1] + "\n" + text
            out[-1][2] = line
        else:
            out.append([line, text, line])
    return [(int(first), str(text)) for first, text, _last in out]


def authored(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Comments (``//`` / ``/* */`` / ``///`` XML-doc, consecutive ``///`` joined) + the authored
    assembly metadata (``AssemblyCompany`` -> author, ``AssemblyCopyright`` -> copyright) -> the
    artist's own words. Structural query locates; :mod:`authored_common` resolves; no regex."""
    xmldoc: list[tuple[int, str]] = []  # consecutive ``///`` lines, joined below
    items: list[tuple[int, str, str]] = []
    for _, caps in Q.matches(parsed, "authored"):
        for node in caps.get("c", []):
            raw = parsed.text(node)
            clean = AC.strip_lead(raw)
            if raw.lstrip().startswith("///"):
                xmldoc.append((parsed.line(node), clean))
            else:
                items.append(
                    (
                        parsed.line(node),
                        clean,
                        AC.classify(clean, is_doc=raw.lstrip().startswith("/**")),
                    )
                )
        for nm, vl in zip(caps.get("attr_name", []), caps.get("attr_val", []), strict=False):
            val = parsed.text(vl).strip()
            kind = "copyright" if "copyright" in parsed.text(nm).lower() else "author"
            items.append((parsed.line(vl), val, kind))
    for line, text in _join_consecutive(xmldoc):
        items.append((line, text, AC.classify(text, is_doc=True)))
    return AC.dedup_notes(items, member)


ANALYZERS: dict[str, list[Any]] = {"c_sharp": [csharp_behavior, authored]}

__all__ = ["ANALYZERS", "csharp_behavior"]
