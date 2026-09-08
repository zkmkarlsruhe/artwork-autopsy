"""Tcl behaviour analyzers — the QUERY-FIRST port of the Tcl coverage of the old regex
``static/tools/script_behavior.py`` scanner.

Reads what a Tcl source member DOES and lifts the identity-defining mechanics
``domain.behavior._lift_code_semantics`` turns into behaviour-map nodes (same shape as the
perl / bash / lua ports):

  * ``network-call`` — ``socket`` (a raw TCP socket), the ``http`` package (``package require http``
    + ``::http::geturl``), and a shell-out that drives a network tool (``exec curl …`` /
    ``exec wget …``). A literal ``http(s)://`` URL rides in ``detail['host']`` (``nethost`` — NEVER a
    regex). causal owns the URL ENDPOINT; this owns the call BEHAVIOUR for EVERY relevant call.
  * ``shells-out`` — ``exec <cmd>`` (Tcl's process launcher) and ``open "| cmd"`` (a pipe channel
    spawns a process). The first script-looking command token becomes ``detail['ref']``/``argv_script``
    so the causal linker welds it.
  * ``input`` — ``$argv`` / ``$argc`` / ``$argv0`` (argv) and ``gets stdin`` (STDIN).
  * ``file-io`` — a non-pipe ``open`` / ``read`` / ``glob`` (reads/writes/enumerates local files).

  ``process-control`` is DELIBERATELY absent: Tcl has no native ``fork``/``exec``-family process
  primitive (spawning goes through ``exec``/pipe-``open``, which is ``shells-out``). The old regex
  scanner detected no ``process-control`` on Tcl source either — nothing to reproduce.

Doctrine (the perl.py / bash.py / lua.py exemplars, copied):
  * LOCATION lives in ``codesem/queries/tcl/*.scm`` — tree-sitter queries, STRUCTURAL predicates only
    (``#eq?`` / ``#any-of?``); ``#match?`` (regex) is BANNED. A Tcl ``command``'s first word IS the
    command name (positional, not a field), so the queries capture every ``command`` + its first word
    and the name membership/prefix test is RESOLUTION in Python (as the bash ``_INTERPRETERS`` rule is).
  * DATAFLOW / resolution stays here — pairing a command with its argument, reading a host
    (``nethost`` — urllib.parse), classifying a pipe-``open``. No ``re``.
  * DIVISION OF LABOUR WITH ``causal``: the generic causal pass owns the URL-LITERAL ENDPOINT; this
    analyzer owns the call BEHAVIOUR. The ONLY de-dup is EXACT identity WITHIN this analyzer.

Auto-discovered by ``codesem.analyzers._discover_lang_analyzers`` via :data:`ANALYZERS`. Never raises
into the pipeline (the façade guards each analyzer; helpers degrade to empty on failure).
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

_VIA = "code-semantics-tcl"

#: file extensions that mark a spawned-command's first token as naming a script → a weldable ``ref``.
_REF_EXTS = (
    ".sh",
    ".bash",
    ".tcl",
    ".pl",
    ".py",
    ".rb",
    ".php",
    ".cgi",
    ".bat",
    ".exe",
    ".command",
)
#: command-line tools whose presence in an ``exec`` means the work reaches the network → cross-emit a
#: ``network-call`` behaviour (the old whole-file scan counted an ``exec curl http://…`` as a reach).
_NET_TOOLS = frozenset(
    {
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "ftp",
        "lynx",
        "links",
        "ssh",
        "scp",
        "telnet",
        "rsync",
    }
)
#: argv-family variable names → an input read.
_ARGV_VARS = {"argv", "argc", "argv0"}
#: file-reading/enumerating Tcl commands (a non-pipe ``open`` is added by the pipe test).
_FILE_CMDS = {"read", "glob"}
#: HTTP verbs a ``-method`` option / ``curl -X`` flag may name.
_HTTP_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}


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


# ── small resolution helpers (operate ON the located captures — never LOCATE) ─────────────────────
def _cmd_name(parsed: P.ParsedSource, cmd: Any) -> str:
    """The command name — the FIRST ``simple_word`` child of a ``command`` node (its head word)."""
    for c in cmd.children:
        if c.type == "simple_word":
            return parsed.text(c).strip()
    return ""


def _arg_words(cmd: Any) -> list[Any]:
    """The argument word nodes of a ``command`` — the named children of its ``word_list`` (the head
    ``simple_word`` sits OUTSIDE the ``word_list``, so this yields the arguments only)."""
    wl = next((c for c in cmd.children if c.type == "word_list"), None)
    return P.named_children(wl) if wl is not None else []


def _word_text(parsed: P.ParsedSource, node: Any) -> str:
    """A Tcl word's literal text — quotes/braces stripped so ``"| gzip"`` and ``| gzip`` compare equal."""
    return parsed.text(node).strip().strip('"').strip("{}").strip()


def _script_ref(command: str) -> str:
    """The first whitespace-token of ``command`` that names a script/binary, else ``""``."""
    for tok in command.split():
        low = tok.strip("\"'").lower()
        if low.endswith(_REF_EXTS):
            return tok.strip("\"'")
    return ""


def _geturl_method(parsed: P.ParsedSource, args: list[Any]) -> str:
    """The HTTP verb of a ``::http::geturl`` call — the word after a ``-method`` option word, or ``""``.
    ``geturl`` defaults to GET but the query/method options are what make it a POST; the verb is only
    reported when a ``-method`` option NAMES it (never guessed)."""
    words = [_word_text(parsed, a) for a in args]
    for i, w in enumerate(words):
        if w.lower() == "-method" and i + 1 < len(words):
            verb = words[i + 1].strip("\"'").upper()
            if verb in _HTTP_VERBS:
                return verb
    return ""


def _fact(
    *,
    behavior_kind: str,
    mechanism: str,
    summary: str,
    member: str,
    line: int,
    confidence: str,
    host: str = "",
    command: str = "",
    ref: str = "",
    extra: dict[str, object] | None = None,
) -> CodeFact:
    """One ``behavior`` CodeFact with the Tcl detail schema (behaviour_kind + mechanism + optionals)."""
    detail: dict[str, object] = {
        "behavior_kind": behavior_kind,
        "mechanism": mechanism,
        "via": _VIA,
    }
    if host:
        detail["host"] = host
    if command:
        detail["command"] = command[:200]
    if ref:
        detail["ref"] = ref
        detail["argv_script"] = ref
    if extra:
        detail.update(extra)
    return CodeFact(
        kind="behavior",
        summary=summary[:400],
        detail=detail,
        evidence=f"{mechanism} in {member}",
        line=line,
        layer="network" if host else "guest",
        confidence=confidence,
        references=(ref,) if ref else (),
    )


# ── the analyzers (parsed, member) -> list[CodeFact] ──────────────────────────────────────────────
def shells_out(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``exec <cmd>`` (Tcl's process launcher) and ``open "| cmd"`` (a pipe channel) → ``shells-out``.
    A command that drives a network tool ALSO cross-emits a ``network-call`` behaviour."""
    records: list[tuple[int, int, str, str]] = []  # (byte, line, mechanism, command)
    for _, caps in Q.matches(parsed, "commands"):
        cmd = caps["cmd"][0]
        name = _cmd_name(parsed, cmd)
        args = _arg_words(cmd)
        if name == "exec":
            command = " ".join(_word_text(parsed, a) for a in args).strip()
            records.append((cmd.start_byte, parsed.line(cmd), "exec", command))
        elif name == "open" and args:
            target = _word_text(parsed, args[0])
            if target.startswith("|") or target.endswith("|"):
                records.append(
                    (cmd.start_byte, parsed.line(cmd), "open (pipe)", target.strip("|").strip())
                )

    facts: list[CodeFact] = []
    seen: set[tuple[str, str]] = set()  # EXACT identity: (mechanism, command)
    net_seen: set[tuple[str, str]] = set()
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
                summary=f"Shells out via {mech}"
                + (f": {command[:80]}" if command else ".")
                + (f" — invokes {ref}" if ref else ""),
                member=member,
                line=line,
                confidence="high",
                command=command,
                ref=ref,
            )
        )
        # cross-emit a network-call when the shell-out drives the network (curl/wget/… or a URL)
        token = command.split()[0].rsplit("/", 1)[-1].lower() if command else ""
        host = NH.host_in(command) if command else ""
        if token in _NET_TOOLS or host:
            nkey = (token, host)
            if nkey in net_seen:
                continue
            net_seen.add(nkey)
            verb = _shell_http_verb(command)
            facts.append(
                _fact(
                    behavior_kind="network-call",
                    mechanism=f"{mech} ({token})" if token else mech,
                    summary=f"network via shell: {mech} runs {token or 'a command'}"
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


def network_calls(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``socket`` (a raw TCP socket), the ``http`` package (``package require http`` +
    ``::http::geturl``) → ``network-call``. causal owns the URL ENDPOINT; this owns the BEHAVIOUR."""
    records: list[tuple[int, int, str, str, str]] = []  # (byte, line, mechanism, host, method)
    for _, caps in Q.matches(parsed, "commands"):
        cmd = caps["cmd"][0]
        name = _cmd_name(parsed, cmd)
        low = name.lower()
        args = _arg_words(cmd)
        host = NH.host_in(parsed.text(cmd))
        if low == "socket":
            # `socket <host> <port>` — the first arg is the peer host (a literal name, not a URL).
            peer = _word_text(parsed, args[0]) if args else ""
            records.append((cmd.start_byte, parsed.line(cmd), "socket", peer or host, ""))
        elif low.endswith("::geturl") or low in ("http::geturl", "geturl"):
            # `::http::geturl $url -method POST` — the verb rides in a ``-method`` option word.
            method = _geturl_method(parsed, args)
            records.append((cmd.start_byte, parsed.line(cmd), name, host, method))
        elif low == "package" and args and _word_text(parsed, args[0]).lower() == "require":
            pkg = _word_text(parsed, args[1]).lower() if len(args) > 1 else ""
            if pkg.startswith("http") or pkg == "tls":
                records.append((cmd.start_byte, parsed.line(cmd), f"package require {pkg}", "", ""))

    facts: list[CodeFact] = []
    seen: set[tuple[str, str, int]] = set()  # EXACT identity: (mechanism, host, byte)
    for byte, line, mech, host, method in sorted(records):
        key = (mech, host, byte)
        if key in seen:
            continue
        seen.add(key)
        facts.append(
            _fact(
                behavior_kind="network-call",
                mechanism=mech,
                summary=f"Uses a network client ({mech})"
                + (f" [{method}]" if method else "")
                + (f" — reaches {host}" if host else " — endpoint computed at runtime"),
                member=member,
                line=line,
                confidence="high" if host else "medium",
                host=host,
                extra={"method": method} if method else None,
            )
        )
    return facts


def input_sources(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``$argv`` / ``$argc`` / ``$argv0`` (argv) + ``gets stdin`` (STDIN) → ONE ``input`` behaviour."""
    mechs: dict[str, tuple[int, int]] = {}  # mechanism -> (byte, line), first occurrence

    def _note(mech: str, byte: int, line: int) -> None:
        prev = mechs.get(mech)
        if prev is None or byte < prev[0]:
            mechs[mech] = (byte, line)

    for var in Q.captures(parsed, "variables").get("var", []):
        name = parsed.text(var).strip()
        if name in _ARGV_VARS:
            _note(f"${name}", var.start_byte, parsed.line(var))
    for _, caps in Q.matches(parsed, "commands"):
        cmd = caps["cmd"][0]
        if _cmd_name(parsed, cmd).lower() == "gets":
            args = _arg_words(cmd)
            if args and _word_text(parsed, args[0]).lower() == "stdin":
                _note("gets stdin", cmd.start_byte, parsed.line(cmd))

    if not mechs:
        return []
    ordered = sorted(mechs.items(), key=lambda kv: kv[1][0])
    names = [m for m, _ in ordered]
    return [
        _fact(
            behavior_kind="input",
            mechanism=", ".join(names),
            summary="Reads input (" + ", ".join(names) + ") — arguments / STDIN.",
            member=member,
            line=ordered[0][1][1],
            confidence="medium",
            extra={"mechanisms": names},
        )
    ]


def file_io(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """A non-pipe ``open`` / ``read`` / ``glob`` → ONE aggregated ``file-io`` presence behaviour."""
    mechs: dict[str, tuple[int, int]] = {}  # mechanism -> (byte, line), first occurrence
    for _, caps in Q.matches(parsed, "commands"):
        cmd = caps["cmd"][0]
        name = _cmd_name(parsed, cmd).lower()
        args = _arg_words(cmd)
        if name == "open":
            target = _word_text(parsed, args[0]) if args else ""
            if target.startswith("|") or target.endswith("|"):
                continue  # a pipe open is a shell-out (see shells_out), not file-io
            mech = "open"
        elif name in _FILE_CMDS:
            mech = name
        else:
            continue
        prev = mechs.get(mech)
        if prev is None or cmd.start_byte < prev[0]:
            mechs[mech] = (cmd.start_byte, parsed.line(cmd))

    if not mechs:
        return []
    ordered = sorted(mechs.items(), key=lambda kv: kv[1][0])
    names = [m for m, _ in ordered]
    return [
        _fact(
            behavior_kind="file-io",
            mechanism=", ".join(names),
            summary="Reads/writes local files (" + ", ".join(names) + ").",
            member=member,
            line=ordered[0][1][1],
            confidence="medium",
            extra={"mechanisms": names},
        )
    ]


#: Auto-discovered registry: language id -> analyzers. The grammar id is ``tcl``.
def authored(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Source comments -> the artist's own words (``artist-note``). The structural query locates each
    comment; :mod:`authored_common` strips the lead + classifies the note_kind (author / copyright /
    contact / description / comment) by substring — no regex."""
    return AC.comment_notes(parsed, member)


ANALYZERS: dict[str, list[Any]] = {
    "tcl": [network_calls, shells_out, input_sources, file_io, authored]
}

__all__ = ["ANALYZERS", "file_io", "input_sources", "network_calls", "shells_out"]
