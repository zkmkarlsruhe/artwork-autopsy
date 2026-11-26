"""Lua behaviour analyzers — the QUERY-FIRST replacement for the Lua coverage of the old regex
``static/tools/script_behavior.py`` scanner.

Reads what a Lua source member DOES and lifts the identity-defining mechanics
``domain.behavior._lift_code_semantics`` turns into behaviour-map nodes (same shape as the js / csharp
/ lingo ports):

  * ``network-call`` — a network primitive: ``require("socket")``/``require("socket.http")`` (a client
    library load), a ``socket.*`` luasocket call, ``http.request``/``https.request`` — plus a shell-out
    that drives a network tool (``io.popen("curl …")`` / ``os.execute("wget …")``). A literal
    ``http(s)://`` URL rides in ``detail['host']`` (``nethost.host_of`` — NEVER a regex). causal owns
    the URL ENDPOINT; this owns the call BEHAVIOUR for EVERY relevant call (a hosted call is NOT a
    duplicate and is never deduped against causal's endpoint).
  * ``shells-out`` — ``os.execute`` / ``io.popen`` / ``os.spawn``; the first command token becomes
    ``detail['ref']``/``argv_script`` when it names a script (so the causal linker welds it).
  * ``input`` — ``arg`` (the argv table), ``io.read``, ``io.stdin`` — aggregated into one behaviour.
  * ``file-io`` — ``io.open`` / ``io.lines`` / ``os.remove`` (+ ``os.rename``/``os.tmpname``) —
    aggregated into one presence behaviour.

  ``process-control`` is DELIBERATELY absent: Lua has no native ``fork``/``exec``-family process
  primitive (spawning goes through ``os.execute``/``io.popen``, which is ``shells-out``). The old
  regex scanner detected no ``process-control`` on Lua source either — nothing to reproduce, so the
  category is genuinely empty for Lua (not faked).

Doctrine (the js.py / csharp.py / lingo.py exemplars, copied):
  * LOCATION lives in ``codesem/queries/lua/*.scm`` — tree-sitter queries, STRUCTURAL predicates only
    (``#eq?`` / ``#any-of?``); ``#match?`` (regex) is BANNED.
  * DATAFLOW / resolution stays here in Python — pairing a call with its command/URL/module argument,
    reading a host. Any host/URL work uses ``nethost`` (native ``urllib``/``ipaddress``), NEVER regex.
  * DIVISION OF LABOUR WITH ``causal``: the generic causal pass owns the URL-LITERAL ENDPOINT; this
    analyzer owns the call BEHAVIOUR. The ONLY de-dup is EXACT identity WITHIN this analyzer.

Auto-discovered by ``codesem.analyzers._discover_lang_analyzers`` via :data:`ANALYZERS`. The language
id is ``lua`` (the tree-sitter grammar name) — the queries dir + registry key. Never raises into the
pipeline (the façade guards each analyzer; helpers degrade to empty on failure).
"""

from __future__ import annotations

import logging
from typing import Any

from autopsy.readers.codesem import authored_common as AC
from autopsy.readers.codesem import nethost as NH
from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem import queryrun as Q
from autopsy.readers.codesem.facts import CodeFact

_log = logging.getLogger(__name__)

_VIA = "code-semantics-lua"

#: file extensions that mark a spawned-command's first token as naming a script → weldable ``ref``.
_REF_EXTS = (".sh", ".lua", ".pl", ".py", ".rb", ".php", ".cgi", ".bat", ".exe", ".command", ".tcl")

#: command-line tools whose presence in a shell-out means the work reaches the network. Cross-emits a
#: ``network-call`` behaviour (the old whole-file URL scan counted a ``curl http://…`` as a reach).
_NET_TOOLS = frozenset(
    {"curl", "wget", "nc", "ncat", "ftp", "sftp", "lynx", "links", "ssh", "scp", "rsync", "telnet"}
)


# ── small resolution helpers (operate ON the located captures — never LOCATE) ─────────────────────
def _str_value(parsed: P.ParsedSource, node: Any | None) -> str:
    """The literal value of a Lua ``string`` node (quotes/brackets stripped via ``string_content``)."""
    if node is None or node.type != "string":
        return ""
    frags = [parsed.text(c) for c in P.descendants(node, {"string_content"})]
    if frags:
        return "".join(frags)
    return parsed.text(node).strip().strip("\"'")


def _string_args(parsed: P.ParsedSource, call: Any) -> list[str]:
    """The literal string arguments of a ``function_call`` (its ``arguments`` node), in source order.

    Handles both the paren form (``f("x")``) and the bare-string form (``require "x"``) — the grammar
    wraps either in an ``arguments`` node — and reaches through a wrapping concat (``"a" .. b``)."""
    args = call.child_by_field_name("arguments")
    if args is None:
        return []
    return [_str_value(parsed, s) for s in P.descendants(args, {"string"})]


def _first_url_host(parsed: P.ParsedSource, call: Any) -> tuple[str, str]:
    """``(url, host)`` of the first http(s)-family URL among a call's string args — ``nethost``, no
    regex. ``url_in`` locates a scheme structurally (a bare URL or one embedded in a blob)."""
    for val in _string_args(parsed, call):
        url = NH.url_in(val)
        if url:
            return url, NH.host_of(url)
    return "", ""


#: HTTP verbs a luasocket/lua-http request field, a table ``method`` value, or a ``curl -X`` flag names.
_HTTP_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}


def _table_method(parsed: P.ParsedSource, call: Any) -> str:
    """The verb of a ``method = "POST"`` field in a call's table argument (``http.request{url=…,
    method="POST"}``), or ``""`` — a structural read of the located ``field`` nodes, never a regex."""
    args = call.child_by_field_name("arguments")
    if args is None:
        return ""
    for fld in P.descendants(args, {"field"}):
        name = fld.child_by_field_name("name")
        if name is not None and parsed.text(name).strip() == "method":
            val = fld.child_by_field_name("value")
            verb = _str_value(parsed, val).upper() if val is not None else ""
            return verb if verb in _HTTP_VERBS else ""
    return ""


def _lua_http_method(parsed: P.ParsedSource, obj: str, field: str, call: Any) -> str:
    """The HTTP verb of a Lua request call — a verb-named field (``http.post`` → POST), a table
    ``method`` field on ``http.request{…}``, else the luasocket default GET for a plain
    ``http.request(url)``. A ``socket.*`` raw primitive names no verb → ``""`` (never guessed)."""
    f = field.lower()
    if f in ("get", "post", "put", "delete", "head", "patch"):
        return f.upper()
    if f == "request":
        tbl = _table_method(parsed, call)
        if tbl:
            return tbl
        if obj.lower() in ("http", "https"):
            return "GET"
    return ""


def _shell_http_verb(command: str) -> str:
    """The HTTP verb from a shell command's flags (``curl -X POST`` / ``--request PUT`` /
    ``wget --method=POST``), or ``""`` when none is named — a token scan (pure Python, no regex)."""
    toks = command.split()
    for i, tok in enumerate(toks):
        low = tok.lower()
        if low in ("-x", "--request", "--method") and i + 1 < len(toks):
            verb = toks[i + 1].strip("\"'").upper()
            if verb in _HTTP_VERBS:
                return verb
        elif low.startswith(("--request=", "--method=")):
            verb = tok.split("=", 1)[1].strip("\"'").upper()
            if verb in _HTTP_VERBS:
                return verb
    return ""


def _is_net_module(mod: str) -> bool:
    """True when a ``require`` target names a network client library (socket* / http* / luasec …)."""
    m = mod.strip().lower()
    return (
        m.startswith("socket")
        or m.startswith("http")
        or m in {"ssl.https", "ssl", "luasec", "copas", "lua-http", "luasocket"}
    )


def _fact(
    *,
    behavior_kind: str,
    mechanism: str,
    summary: str,
    member: str,
    line: int,
    confidence: str,
    host: str = "",
    url: str = "",
    extra: dict[str, object] | None = None,
    references: tuple[str, ...] = (),
) -> CodeFact:
    """One ``behavior`` CodeFact with the lua detail schema (behaviour_kind + mechanism + optionals)."""
    detail: dict[str, object] = {
        "behavior_kind": behavior_kind,
        "mechanism": mechanism,
        "via": _VIA,
    }
    if url:
        detail["url"] = url
    if host:
        detail["host"] = host
    if extra:
        detail.update(extra)
    return CodeFact(
        kind="behavior",
        summary=summary,
        detail=detail,
        evidence=f"{mechanism} call site in {member}",
        line=line,
        layer="network" if host else "guest",
        confidence=confidence,
        references=references,
    )


# ── the analyzers (parsed, member) -> list[CodeFact] ──────────────────────────────────────────────
def network_calls(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Lua network primitives (``require`` of a net module, ``socket.*``, ``http.request`` …) →
    ``network-call``. Owns the call BEHAVIOUR for EVERY primitive; causal owns the URL ENDPOINT (a
    hosted call is NOT deduped against it). De-dup is EXACT identity WITHIN this analyzer."""
    records: list[
        tuple[int, int, str, str, str, str]
    ] = []  # (byte, line, mechanism, url, host, method)
    for _, caps in Q.matches(parsed, "network"):
        if "req_call" in caps:
            call = caps["req_call"][0]
            mod = next(iter(_string_args(parsed, call)), "")
            if not _is_net_module(mod):
                continue
            records.append((call.start_byte, parsed.line(call), f'require("{mod}")', "", "", ""))
        elif "net_call" in caps or "net_httpcall" in caps:
            _net_nodes = caps.get("net_call") or caps.get("net_httpcall") or []
            if not _net_nodes:
                continue
            call = _net_nodes[0]
            obj = parsed.text(caps["net_obj"][0]).strip()
            field = parsed.text(caps["net_field"][0]).strip()
            url, host = _first_url_host(parsed, call)
            method = _lua_http_method(parsed, obj, field, call)
            records.append(
                (call.start_byte, parsed.line(call), f"{obj}.{field}", url, host, method)
            )

    facts: list[CodeFact] = []
    seen: set[tuple[str, str, str, int]] = set()  # EXACT identity: (mechanism, url, host, byte)
    for byte, line, mech, url, host, method in sorted(records):
        key = (mech, url, host, byte)
        if key in seen:
            continue
        seen.add(key)
        summary = (
            f"Uses a network primitive ({mech})"
            + (f" [{method}]" if method else "")
            + (
                f" — reaches {host}"
                if host
                else " — loads a network module"
                if mech.startswith("require(")
                else " — endpoint computed at runtime"
            )
        )
        facts.append(
            _fact(
                behavior_kind="network-call",
                mechanism=mech,
                summary=summary,
                member=member,
                line=line,
                confidence="high" if host else "medium",
                host=host,
                url=url,
                extra={"method": method} if method else None,
            )
        )
    return facts


def shells_out(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``os.execute`` / ``io.popen`` / ``os.spawn`` → ``shells-out`` (a script arg → ``ref``/
    ``argv_script``). A command that drives a network tool (``curl``/``wget``/…) or carries a URL
    ALSO cross-emits a ``network-call`` behaviour — the old whole-file URL scan counted that reach."""
    records: list[tuple[int, int, str, str]] = []  # (byte, line, mechanism, command)
    for _, caps in Q.matches(parsed, "shell"):
        call = caps["sh_call"][0]
        mech = (
            f"{parsed.text(caps['sh_obj'][0]).strip()}.{parsed.text(caps['sh_field'][0]).strip()}"
        )
        cmd = next(iter(_string_args(parsed, call)), "").strip()
        records.append((call.start_byte, parsed.line(call), mech, cmd))

    facts: list[CodeFact] = []
    seen: set[tuple[str, str, int]] = set()  # EXACT identity: (mechanism, command, site) — per-call
    net_seen: set[tuple[str, str, str, int]] = set()
    for byte, line, mech, cmd in sorted(records):
        key = (mech, cmd, byte)
        if key in seen:
            continue
        seen.add(key)
        token = cmd.split()[0] if cmd else ""
        ref = token if token.lower().endswith(_REF_EXTS) else ""
        extra: dict[str, object] = {}
        if cmd:
            extra["command"] = cmd[:200]
        if ref:
            extra["ref"] = ref
            extra["argv_script"] = ref
        facts.append(
            _fact(
                behavior_kind="shells-out",
                mechanism=mech,
                summary=f"Shells out via {mech}" + (f": {cmd[:80]}" if cmd else "."),
                member=member,
                line=line,
                confidence="high",
                extra=extra,
                references=(ref,) if ref else (),
            )
        )
        # cross-emit a network-call when the shell-out drives the network (curl/wget/… or a URL blob)
        host = NH.host_in(cmd) if cmd else ""
        tool = token.rsplit("/", 1)[-1].lower()
        if tool in _NET_TOOLS or host:
            nkey = (mech, tool, host, byte)
            if nkey in net_seen:
                continue
            net_seen.add(nkey)
            label = tool or "a command"
            verb = _shell_http_verb(cmd)
            facts.append(
                _fact(
                    behavior_kind="network-call",
                    mechanism=f"{mech} ({tool})" if tool else mech,
                    summary=f"network via shell: {mech} runs {label}"
                    + (f" [{verb}]" if verb else "")
                    + (f" reaching {host}" if host else ""),
                    member=member,
                    line=line,
                    confidence="high" if host else "medium",
                    host=host,
                    extra={"method": verb} if verb else None,
                )
            )
    return facts


def input_reads(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``arg`` (argv) / ``io.read`` / ``io.stdin`` → ONE aggregated ``input`` behaviour (the old
    Perl/Python-oriented regex scanner had no Lua input patterns — this is genuine new coverage)."""
    mechs: dict[str, tuple[int, int]] = {}  # mechanism -> (byte, line), first occurrence
    for _, caps in Q.matches(parsed, "input"):
        if "in_arg" in caps:
            node, mech = caps["in_arg"][0], "arg (argv table)"
        elif "in_read" in caps:
            node, mech = caps["in_read"][0], "io.read"
        elif "in_stdin" in caps:
            node, mech = caps["in_stdin"][0], "io.stdin"
        else:
            continue
        prev = mechs.get(mech)
        if prev is None or node.start_byte < prev[0]:
            mechs[mech] = (node.start_byte, parsed.line(node))
    if not mechs:
        return []
    ordered = sorted(mechs.items(), key=lambda kv: kv[1][0])
    names = [m for m, _ in ordered]
    return [
        _fact(
            behavior_kind="input",
            mechanism=", ".join(names),
            summary="Reads external input: " + ", ".join(names),
            member=member,
            line=ordered[0][1][1],
            confidence="medium",
            extra={"mechanisms": names},
        )
    ]


def file_io(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``io.open`` / ``io.lines`` / ``os.remove`` (+ ``os.rename``/``os.tmpname``) → ONE aggregated
    ``file-io`` presence behaviour (mirrors the old scanner's single file-IO finding)."""
    mechs: dict[str, tuple[int, int]] = {}  # mechanism -> (byte, line), first occurrence
    for _, caps in Q.matches(parsed, "fileio"):
        call = caps["file_call"][0]
        mech = f"{parsed.text(caps['f_obj'][0]).strip()}.{parsed.text(caps['f_field'][0]).strip()}"
        prev = mechs.get(mech)
        if prev is None or call.start_byte < prev[0]:
            mechs[mech] = (call.start_byte, parsed.line(call))
    if not mechs:
        return []
    ordered = sorted(mechs.items(), key=lambda kv: kv[1][0])
    names = [m for m, _ in ordered]
    return [
        _fact(
            behavior_kind="file-io",
            mechanism=", ".join(names),
            summary="Reads/writes local files: " + ", ".join(names),
            member=member,
            line=ordered[0][1][1],
            confidence="medium",
            extra={"mechanisms": names},
        )
    ]


#: Auto-discovered registry: language id -> analyzers. The grammar id is ``lua``.
def authored(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Source comments -> the artist's own words (``artist-note``). The structural query locates each
    comment; :mod:`authored_common` strips the lead + classifies the note_kind (author / copyright /
    contact / description / comment) by substring — no regex."""
    return AC.comment_notes(parsed, member)


ANALYZERS: dict[str, list[Any]] = {
    "lua": [network_calls, shells_out, input_reads, file_io, authored]
}

__all__ = ["ANALYZERS", "file_io", "input_reads", "network_calls", "shells_out"]
