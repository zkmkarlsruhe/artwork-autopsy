"""BASH / shell behaviour analyzers — the QUERY-FIRST port of the shell half of the old
``static/tools/script_behavior.py`` regex scan.

The runme.org / net.art corpus is full of bare shell pieces (a fetch-and-display backend, a launcher,
a fork bomb). This module reads what a ``.sh`` actually DOES and lifts the identity-defining mechanics
``domain.behavior._lift_code_semantics`` turns into behaviour-map nodes. It runs ALONGSIDE the core
``analyzers.fetch_bash`` (auto-discovered + APPENDED to it): ``fetch_bash`` already owns the network
FETCH mechanism for the tool family (``curl``/``wget``/``lynx``/``w3m``/``links``/``GET``/``snarf``/
``fetch`` → a ``fetch-mechanism`` node), and the generic seam-first ``causal`` pass owns the URL
ENDPOINT (a literal ``http://…`` → a ``network-call`` node). So this module deliberately does NOT
re-emit either — it covers the GAPS ``fetch_bash`` + ``causal`` leave:

  * ``shells-out``     — the CORE of shell: invoking another program/script. A command whose name is a
    script (``./x.sh`` / ``python foo.py`` / ``perl bar.pl``), ``eval`` / ``exec`` (dynamic exec),
    ``source`` / ``.`` (runs another script into this shell), and every ``$(…)`` / backtick command
    substitution. The invoked script rides in ``detail['ref']`` / ``argv_script`` so the linker welds
    it — reproducing (and widening) the old scanner's exec/backtick detection.
  * ``process-control``— a background ``&`` job, and the classic shell FORK BOMB ``:(){ :|:& };:`` (a
    function that re-invokes itself backgrounded — a distinct, higher-severity summary). The old
    scanner's ``\\bfork\\b`` regex MISSES the shell bomb entirely (no literal "fork"); this closes it.
  * ``input``          — ``$1``..``$9`` / ``$@`` / ``$*`` (argv) and ``read`` (STDIN).
  * ``file-io``        — a redirection to/from a file (``> f`` / ``>> f`` / ``< f``).
  * ``network-call``   — ONLY the raw-socket gap ``fetch_bash`` does NOT cover: a ``/dev/tcp/`` //
    ``/dev/udp/`` pseudo-device reach and ``nc`` / ``ncat`` / ``netcat``. The fetch tools + literal
    URLs are left to ``fetch_bash`` + ``causal`` (no double network finding).

Doctrine (the ``lang/js.py`` / ``lang/lingo.py`` exemplar):
  * LOCATION lives in ``codesem/queries/bash/*.scm`` — tree-sitter queries, STRUCTURAL only
    (``#eq?`` / ``#any-of?``); ``#match?`` (regex) is BANNED. The queries locate call/redirect/param
    SHAPES broadly; the interpreter/fetch-tool/dynamic-verb membership is a Python SET check over the
    resolved name (a resolution step, exactly as the PHP ``mysql_*`` prefix rule lives in Python).
  * DATAFLOW / resolution stays here — pairing a command with its script argument, reading a redirect
    target, parsing a ``/dev/tcp/host/port``. No ``re``; any host work uses ``nethost`` (native).
  * DIVISION OF LABOUR: ``fetch_bash`` owns the fetch mechanism, ``causal`` owns the URL endpoint —
    this module owns the exec/process/input/file GAPS + the raw-socket network gap, and NEVER dedups
    against them (different node kinds). The only de-dup is EXACT identity WITHIN this module.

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

_VIA = "code-semantics-bash"

#: File extensions that mark a token as an invoked script/interpreter payload → a weldable ``ref``.
_SCRIPT_EXTS = (
    ".sh",
    ".bash",
    ".command",
    ".pl",
    ".pm",
    ".py",
    ".rb",
    ".cgi",
    ".php",
    ".lua",
    ".tcl",
    ".awk",
    ".js",
)
#: Interpreter command names — ``<interp> foo.py`` shells out to the script argument.
_INTERPRETERS = {
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "bash",
    "sh",
    "zsh",
    "ksh",
    "dash",
    "php",
    "node",
    "nodejs",
    "tclsh",
    "wish",
    "lua",
    "awk",
    "gawk",
}
#: Dynamic-exec builtins: ``eval`` runs an assembled string, ``exec`` replaces the shell with a program.
_DYNAMIC = {"eval": "eval (runtime shell eval)", "exec": "exec (replaces the shell with a program)"}
#: Source builtins: ``source`` / ``.`` run another script INTO the current shell.
_SOURCE = {"source", "."}
#: The fetch-tool family ``analyzers.fetch_bash`` already owns — EXCLUDED here (no double finding).
_FETCH_TOOLS = {"lynx", "wget", "curl", "w3m", "links", "GET", "snarf", "fetch"}
#: Raw-socket clients ``fetch_bash`` does NOT cover — the network GAP this module closes.
_NETCAT = {"nc", "ncat", "netcat"}
#: argv special variables (``$@`` all args, ``$*`` all args, ``$#`` arg count) → an input read.
_ARGV_SPECIALS = {"@", "*", "#"}


# ── small resolution helpers (operate ON the located captures — never LOCATE) ─────────────────────
def _name_text(parsed: P.ParsedSource, name_node: Any | None) -> str:
    """The resolved command-name text (a ``command_name`` node), stripped."""
    return parsed.text(name_node).strip() if name_node is not None else ""


def _cmd_args(parsed: P.ParsedSource, cmd: Any) -> list[Any]:
    """The argument nodes of a command — its named children minus the ``command_name`` node."""
    return [c for c in P.named_children(cmd) if c.type != "command_name"]


def _script_ref(token: str) -> str:
    """``token`` if it names a script/interpreter payload (ends with a known script ext), else ``""``."""
    return token if token.lower().endswith(_SCRIPT_EXTS) else ""


def _fact(
    *,
    behavior_kind: str,
    mechanism: str,
    summary: str,
    member: str,
    line: int,
    confidence: str = "high",
    layer: str = "guest",
    ref: str = "",
    host: str = "",
    command: str = "",
) -> CodeFact:
    """One ``behavior`` CodeFact with the bash detail schema (behaviour_kind + mechanism + optionals)."""
    detail: dict[str, object] = {
        "behavior_kind": behavior_kind,
        "mechanism": mechanism,
        "via": _VIA,
    }
    if ref:
        detail["ref"] = ref
        detail["argv_script"] = ref
    if host:
        detail["host"] = host
    if command:
        detail["command"] = command[:200]
    return CodeFact(
        kind="behavior",
        summary=summary[:400],
        detail=detail,
        evidence=f"bash source scan of {member}",
        line=line,
        layer=layer,
        confidence=confidence,
        references=(ref,) if ref else (),
    )


# ── the analyzers (parsed, member) -> list[CodeFact] ──────────────────────────────────────────────
def shells_out(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Invoking another program/script → ``shells-out``. Covers a script command (``./x.sh``), an
    interpreter + script arg (``python foo.py``), ``eval`` / ``exec`` (dynamic exec), ``source`` / ``.``
    (sourced script), and every ``$(…)`` / backtick command substitution. ``fetch_bash``'s network
    tools are EXCLUDED (they are a fetch mechanism, not a shell-out here)."""
    records: list[tuple[int, int, str, str, str]] = []  # (byte, line, mechanism, target, ref)
    for _, caps in Q.matches(parsed, "commands"):
        cmd = caps["cmd"][0]
        name = _name_text(parsed, caps["name"][0])
        low = name.lower()
        if not name or low in _FETCH_TOOLS or low in _NETCAT:
            continue
        args = _cmd_args(parsed, cmd)
        arg_texts = [parsed.text(a).strip() for a in args]
        if low in _DYNAMIC:  # eval / exec — a dynamic-exec sink
            payload = next((a for a in arg_texts if a and not a.startswith("-")), "")
            if not payload:
                # `exec >log` / bare `eval` only redirect fds — they run NO program (the redirect is
                # a sibling of the command, not an arg). Not a shell-out; skip (no false positive).
                continue
            records.append(
                (
                    cmd.start_byte,
                    parsed.line(cmd),
                    low,
                    payload,
                    _script_ref(payload.split()[0] if payload else ""),
                )
            )
        elif low in _SOURCE:  # source / . <file> — runs another script into this shell
            payload = next((a for a in arg_texts if a and not a.startswith("-")), "")
            records.append(
                (cmd.start_byte, parsed.line(cmd), "source", payload, _script_ref(payload))
            )
        elif _script_ref(name):  # the command itself IS a script (./x.sh, /opt/run.pl)
            records.append((cmd.start_byte, parsed.line(cmd), "script", name, name))
        elif low in _INTERPRETERS:  # <interp> foo.py — shells out to the script argument
            script = next((a for a in arg_texts if _script_ref(a)), "")
            payload = script or next((a for a in arg_texts if a and not a.startswith("-")), "")
            records.append((cmd.start_byte, parsed.line(cmd), low, payload, script))

    for sub in Q.captures(parsed, "cmdsub").get("sub", []):  # $(…) / `…` — runs an external command
        inner = next((c for c in P.descendants(sub, {"command"})), None)
        iname = _name_text(parsed, inner.child_by_field_name("name")) if inner is not None else ""
        records.append(
            (sub.start_byte, parsed.line(sub), "command-substitution", iname, _script_ref(iname))
        )

    facts: list[CodeFact] = []
    seen: set[tuple[str, str]] = set()  # EXACT identity within this analyzer: (mechanism, target)
    for _byte, line, mech, target, ref in sorted(records):
        key = (mech, target)
        if key in seen:
            continue
        seen.add(key)
        if mech == "command-substitution":
            summary = "Runs an external command via command substitution" + (
                f": {target}" if target else "."
            )
        elif mech == "script":
            summary = f"Shells out — runs the script {target}"
        elif mech in _DYNAMIC:
            summary = f"Shells out via {_DYNAMIC[mech]}" + (f": {target[:80]}" if target else ".")
        elif mech == "source":
            summary = "Sources another script into this shell" + (f": {target}" if target else ".")
        else:
            summary = f"Shells out via {mech}" + (f" — runs {target}" if target else ".")
        facts.append(
            _fact(
                behavior_kind="shells-out",
                mechanism=mech,
                summary=summary,
                member=member,
                line=line,
                ref=ref,
                command=target,
            )
        )
    return facts


def _is_fork_bomb(parsed: P.ParsedSource, func: Any, name: str, body: Any) -> bool:
    """The classic shell fork bomb: a function whose body re-invokes ITSELF in an AMPLIFYING way — the
    self-call is piped (``:|:`` doubles it) or directly backgrounded (``: &`` so it does not wait).
    Both are the exponential-spawn signature of ``:(){ :|:& };:`` / ``b(){ b & b & }``. Plain runaway
    recursion (``f(){ f; sleep 1 & }`` — the ``&`` is on a NEIGHBOUR, not the self-call) is NOT flagged:
    requiring the amplification on the self-call itself is what makes this precise."""
    if not name or body is None:
        return False
    for call in P.descendants(body, {"command"}):
        if _name_text(parsed, call.child_by_field_name("name")) != name:
            continue
        anc = call.parent  # piped self-call (`:|:`) — the classic doubling
        while anc is not None and anc is not body:
            if anc.type == "pipeline":
                return True
            anc = anc.parent
        nxt = call.next_sibling  # directly backgrounded self-call (`: &` / `b & b &`)
        if nxt is not None and nxt.type == "&":
            return True
    return False


def process_control(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Background ``&`` jobs + the classic shell FORK BOMB → ``process-control`` (the bomb gets a
    distinct, higher-severity summary; the old ``\\bfork\\b`` regex missed it entirely)."""
    facts: list[CodeFact] = []
    fork_ranges: list[tuple[int, int]] = []
    for _, caps in Q.matches(parsed, "funcdef"):
        func = caps["func"][0]
        name = _name_text(parsed, caps["name"][0])
        body = caps["body"][0] if "body" in caps else None
        if _is_fork_bomb(parsed, func, name, body):
            fork_ranges.append((func.start_byte, func.end_byte))
            facts.append(
                _fact(
                    behavior_kind="process-control",
                    mechanism="fork-bomb",
                    summary=(
                        f"FORK BOMB — the function {name}() recursively re-invokes itself in the "
                        "background, spawning processes without bound to exhaust the process table "
                        "(running it can hang the host)."
                    ),
                    member=member,
                    line=parsed.line(func),
                )
            )

    # background `&` jobs OUTSIDE a fork-bomb function (that `&` is already accounted for above).
    bg_jobs: list[str] = []
    bg_line = 0
    for amp in Q.captures(parsed, "background").get("bg", []):
        if any(lo <= amp.start_byte < hi for lo, hi in fork_ranges):
            continue
        prev = amp.prev_sibling
        job = parsed.text(prev).strip().replace("\n", " ")[:60] if prev is not None else ""
        if job:
            bg_jobs.append(job)
        if not bg_line:
            bg_line = parsed.line(amp)
    if bg_jobs:
        shown = ", ".join(dict.fromkeys(bg_jobs))[:200]
        facts.append(
            _fact(
                behavior_kind="process-control",
                mechanism="background-job",
                summary=f"Runs background job(s) with &: {shown}",
                member=member,
                line=bg_line or 1,
                confidence="medium",
            )
        )
    return facts


def input_sources(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Argv (``$1``..``$9`` / ``$@`` / ``$*`` / ``$#``) + STDIN (``read``) → ``input``."""
    caps = Q.captures(parsed, "params")
    argv = any(parsed.text(v).strip().isdigit() for v in caps.get("var", []))
    argv = argv or any(parsed.text(s).strip() in _ARGV_SPECIALS for s in caps.get("special", []))
    reads_stdin = any(
        _name_text(parsed, m[1]["name"][0]).lower() == "read" for m in Q.matches(parsed, "commands")
    )

    facts: list[CodeFact] = []
    if argv:
        facts.append(
            _fact(
                behavior_kind="input",
                mechanism="argv",
                summary="Reads command-line arguments ($1..$9 / $@ / $*).",
                member=member,
                line=1,
                confidence="medium",
            )
        )
    if reads_stdin:
        facts.append(
            _fact(
                behavior_kind="input",
                mechanism="read",
                summary="Reads input via read (STDIN, or a redirected/here-string source).",
                member=member,
                line=1,
                confidence="medium",
            )
        )
    return facts


#: File-descriptor DUPLICATION operators (``2>&1`` / ``>&-``) — an fd wiring, NOT a file write.
_DUP_OPS = {">&", "<&"}


def _redirect_target(parsed: P.ParsedSource, redir: Any) -> tuple[str, str]:
    """A ``file_redirect`` → ``(operator, target_text)``. The target is the redirect's word/string
    target (a leading ``file_descriptor`` like the ``2`` in ``2>f`` is skipped), quotes stripped so a
    quoted ``>"/dev/tcp/h/p"`` resolves to the same path as the bare form."""
    op = ""
    target_node = None
    for c in redir.children:
        # only real file_redirect operators; here-strings/heredocs are SEPARATE node types
        # (herestring_redirect / heredoc_redirect), so `<<`/`<<<` never reach this file_redirect walk.
        if not c.is_named and c.type in (">", ">>", "<", "&>", "&>>", ">&", "<&"):
            op = c.type
        elif c.is_named and c.type != "file_descriptor":
            target_node = c  # last wins — the actual target sits after the operator
    target = parsed.text(target_node).strip().strip("\"'`") if target_node is not None else ""
    return op, target


def file_io(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """A redirection to/from a real file (``> f`` / ``>> f`` / ``< f``) → ``file-io``. An fd
    DUPLICATION (``2>&1``) is a descriptor wiring, not a file, and a ``/dev/tcp/`` // ``/dev/udp/``
    target is a raw socket — both are excluded (the latter is left to :func:`raw_network`)."""
    records: list[tuple[int, int, str, str]] = []  # (byte, line, op, target)
    for redir in Q.captures(parsed, "redirect").get("redir", []):
        op, target = _redirect_target(parsed, redir)
        if not target or op in _DUP_OPS or target.startswith(("/dev/tcp/", "/dev/udp/")):
            continue
        records.append((redir.start_byte, parsed.line(redir), op, target))

    facts: list[CodeFact] = []
    seen: set[str] = set()
    for _byte, line, op, target in sorted(records):
        if target in seen:
            continue
        seen.add(target)
        verb = "reads from" if op == "<" else "writes to"
        facts.append(
            _fact(
                behavior_kind="file-io",
                mechanism=f"redirect {op}".strip(),
                summary=f"{verb.capitalize()} a local file: {target}",
                member=member,
                line=line,
                confidence="medium",
            )
        )
    return facts


def _devtcp(token: str) -> tuple[str, str]:
    """A ``/dev/tcp/HOST/PORT`` (or ``/dev/udp/…``) pseudo-device path → ``(host, proto)``, else
    ``("", "")``. Bash only opens the socket in a REDIRECTION, so the caller passes a redirect target
    (a bare word mention like ``echo /dev/tcp/h/p`` is text, not a connection, and is not counted)."""
    for proto in ("tcp", "udp"):
        prefix = f"/dev/{proto}/"
        if token.startswith(prefix):
            rest = token[len(prefix) :].split("/")
            return (rest[0] if rest and rest[0] else ""), proto
    return "", ""


def raw_network(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """The raw-socket network GAP ``fetch_bash`` does NOT cover: a ``/dev/tcp/`` // ``/dev/udp/``
    pseudo-device REDIRECTION (the only context in which Bash opens the socket) and ``nc`` / ``ncat`` /
    ``netcat``. The fetch tools (``curl``/``wget``/…) and literal URLs are OWNED by ``fetch_bash`` +
    ``causal`` — never re-emitted here."""
    records: list[tuple[int, int, str, str]] = []  # (byte, line, mechanism, host)
    for redir in Q.captures(parsed, "redirect").get("redir", []):
        _op, target = _redirect_target(parsed, redir)
        host, proto = _devtcp(target)
        if proto:
            records.append((redir.start_byte, parsed.line(redir), f"/dev/{proto} raw socket", host))
    for _, caps in Q.matches(parsed, "commands"):
        name = _name_text(parsed, caps["name"][0]).lower()
        if name in _NETCAT:
            cmd = caps["cmd"][0]
            records.append((cmd.start_byte, parsed.line(cmd), f"{name} (netcat)", ""))

    facts: list[CodeFact] = []
    seen: set[tuple[str, str]] = set()
    for _byte, line, mech, host in sorted(records):
        key = (mech, host)
        if key in seen:
            continue
        seen.add(key)
        facts.append(
            _fact(
                behavior_kind="network-call",
                mechanism=mech,
                summary=(
                    f"Opens a raw network socket via {mech}"
                    + (f" to {host}" if host else " (listener/relay).")
                ),
                member=member,
                line=line,
                layer="network",
                confidence="high" if host else "medium",
                host=host,
            )
        )
    return facts


#: Auto-discovered registry: language id -> analyzers. APPENDED to the core ``[fetch_bash]``.
def authored(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Source comments -> the artist's own words (``artist-note``). The structural query locates each
    comment; :mod:`authored_common` strips the lead + classifies the note_kind (author / copyright /
    contact / description / comment) by substring — no regex."""
    return AC.comment_notes(parsed, member)


ANALYZERS: dict[str, list[Any]] = {
    "bash": [shells_out, process_control, input_sources, file_io, raw_network, authored],
}

__all__ = [
    "ANALYZERS",
    "file_io",
    "input_sources",
    "process_control",
    "raw_network",
    "shells_out",
]
