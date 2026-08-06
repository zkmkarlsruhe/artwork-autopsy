"""AWK behaviour analyzers — the QUERY-FIRST port of the AWK coverage of the old regex
``static/tools/script_behavior.py`` scanner.

Reads what an AWK source member DOES and lifts the identity-defining mechanics
``domain.behavior._lift_code_semantics`` turns into behaviour-map nodes (same shape as the
perl / bash / lua ports):

  * ``shells-out`` — ``system("cmd")`` (the process launcher), ``print … | "cmd"`` (output piped INTO
    a command), and ``"cmd" | getline`` (input piped FROM a command). The first script-looking command
    token becomes ``detail['ref']``/``argv_script`` so the causal linker welds it.
  * ``network-call`` — a shell-out (``system``/pipe) that drives a network tool (``curl``/``wget``/
    ``nc``/…) or carries a literal ``http(s)://`` URL. causal owns the URL ENDPOINT; this owns the
    call BEHAVIOUR. A literal host rides in ``detail['host']`` (``nethost`` — NEVER a regex).
  * ``input`` — ``getline`` (``getline < "f"`` / ``cmd | getline`` / ``getline var``), a field
    reference ``$1``/``$0``, and the ``ARGV`` argument vector.
  * ``file-io`` — ``print … > "f"`` / ``printf … >> "f"`` (a redirected write) and ``getline < "f"``
    (a file read).

  ``process-control`` is DELIBERATELY absent: AWK has no native ``fork``/``exec``-family primitive
  (spawning goes through ``system``/pipes, which is ``shells-out``). The old regex scanner detected no
  ``process-control`` on AWK source either — nothing to reproduce.

Doctrine (the perl.py / bash.py / lua.py exemplars, copied):
  * LOCATION lives in ``codesem/queries/awk/*.scm`` — tree-sitter queries, STRUCTURAL predicates only
    (``#eq?`` / ``#any-of?``); ``#match?`` (regex) is BANNED.
  * DATAFLOW / resolution stays here — reading the command/file string off the located node, extracting
    a host (``nethost`` — urllib.parse), classifying the ``ARGV`` identifier. No ``re``.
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

_VIA = "code-semantics-awk"

#: file extensions that mark a spawned-command's first token as naming a script → a weldable ``ref``.
_REF_EXTS = (
    ".sh",
    ".bash",
    ".awk",
    ".pl",
    ".py",
    ".rb",
    ".php",
    ".cgi",
    ".bat",
    ".exe",
    ".command",
)
#: command-line tools whose presence in a shell-out means the work reaches the network.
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


# ── small resolution helpers (operate ON the located captures — never LOCATE) ─────────────────────
def _string_value(parsed: P.ParsedSource, node: Any) -> str:
    """The literal value of an AWK ``string`` node (surrounding double-quotes stripped)."""
    return parsed.text(node).strip().strip('"')


def _first_string_child(parsed: P.ParsedSource, node: Any) -> str:
    """The value of the first DIRECT ``string`` child of ``node`` — the command target of a pipe/
    redirect (``print|"cmd"`` → ``cmd``; ``print>"f"`` → ``f``; ``getline<"f"`` → ``f``)."""
    for c in P.named_children(node):
        if c.type == "string":
            return _string_value(parsed, c)
    return ""


def _first_string_desc(parsed: P.ParsedSource, node: Any) -> str:
    """The value of the first ``string`` DESCENDANT — for ``system("cmd")`` the literal sits inside the
    ``args`` node, not as a direct child, so the direct-child reader above cannot reach it."""
    strings = P.descendants(node, {"string"})
    return _string_value(parsed, strings[0]) if strings else ""


def _script_ref(command: str) -> str:
    """The first whitespace-token of ``command`` that names a script/binary, else ``""``."""
    for tok in command.split():
        low = tok.strip("\"'").lower()
        if low.endswith(_REF_EXTS):
            return tok.strip("\"'")
    return ""


#: HTTP verbs a ``curl -X`` / ``wget --method`` flag may name.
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
    """One ``behavior`` CodeFact with the AWK detail schema (behaviour_kind + mechanism + optionals)."""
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
    """``system(…)`` + ``print|"cmd"`` + ``"cmd"|getline`` → ``shells-out`` (a script arg → ``ref``);
    a command that drives a network tool / carries a URL ALSO cross-emits a ``network-call``."""
    records: list[tuple[int, int, str, str]] = []  # (byte, line, mechanism, command)
    for _, caps in Q.matches(parsed, "shell"):
        if "sys_call" in caps:
            call = caps["sys_call"][0]
            records.append(
                (call.start_byte, parsed.line(call), "system", _first_string_desc(parsed, call))
            )
        elif "pipe_out" in caps:
            node = caps["pipe_out"][0]
            records.append(
                (
                    node.start_byte,
                    parsed.line(node),
                    "pipe-out (| cmd)",
                    _first_string_child(parsed, node),
                )
            )
        elif "pipe_in" in caps:
            node = caps["pipe_in"][0]
            records.append(
                (
                    node.start_byte,
                    parsed.line(node),
                    "pipe-in (cmd | getline)",
                    _first_string_child(parsed, node),
                )
            )

    facts: list[CodeFact] = []
    seen: set[tuple[str, str]] = set()  # EXACT identity: (mechanism, command)
    net_seen: set[tuple[str, str]] = set()
    for _byte, line, mech, command in sorted(records):
        command = command.strip()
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


def input_sources(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``getline`` (file/pipe/var) + a field reference ``$1``/``$0`` + ``ARGV`` → ONE ``input``
    behaviour aggregating the distinct mechanisms."""
    mechs: dict[str, tuple[int, int]] = {}  # mechanism -> (byte, line), first occurrence

    def _note(mech: str, byte: int, line: int) -> None:
        prev = mechs.get(mech)
        if prev is None or byte < prev[0]:
            mechs[mech] = (byte, line)

    caps = Q.captures(parsed, "io")
    for n in caps.get("getline_file", []):
        _note("getline < file", n.start_byte, parsed.line(n))
    for n in caps.get("getline_input", []):
        _note("getline", n.start_byte, parsed.line(n))
    for n in caps.get("field", []):
        _note("$field", n.start_byte, parsed.line(n))
    for n in caps.get("id", []):
        if parsed.text(n).strip() == "ARGV":
            _note("ARGV", n.start_byte, parsed.line(n))

    if not mechs:
        return []
    ordered = sorted(mechs.items(), key=lambda kv: kv[1][0])
    names = [m for m, _ in ordered]
    return [
        _fact(
            behavior_kind="input",
            mechanism=", ".join(names),
            summary="Reads input (" + ", ".join(names) + ") — fields / getline / ARGV.",
            member=member,
            line=ordered[0][1][1],
            confidence="medium",
            extra={"mechanisms": names},
        )
    ]


def file_io(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``print … > "f"`` / ``printf … >> "f"`` (a redirected write) + ``getline < "f"`` (a file read)
    → ONE aggregated ``file-io`` presence behaviour."""
    mechs: dict[str, tuple[int, int]] = {}  # mechanism -> (byte, line), first occurrence

    def _note(mech: str, byte: int, line: int) -> None:
        prev = mechs.get(mech)
        if prev is None or byte < prev[0]:
            mechs[mech] = (byte, line)

    caps = Q.captures(parsed, "io")
    for n in caps.get("redir", []):
        _note("redirect > file", n.start_byte, parsed.line(n))
    for n in caps.get("getline_file", []):
        _note("getline < file", n.start_byte, parsed.line(n))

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


#: Auto-discovered registry: language id -> analyzers. The grammar id is ``awk``.
def authored(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Source comments -> the artist's own words (``artist-note``). The structural query locates each
    comment; :mod:`authored_common` strips the lead + classifies the note_kind (author / copyright /
    contact / description / comment) by substring — no regex."""
    return AC.comment_notes(parsed, member)


ANALYZERS: dict[str, list[Any]] = {"awk": [shells_out, input_sources, file_io, authored]}

__all__ = ["ANALYZERS", "file_io", "input_sources", "shells_out"]
