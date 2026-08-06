"""PHP behaviour analyzers — the QUERY-FIRST fold of the old regex ``static/tools/script_behavior.py``
PHP net/exec view INTO the codesem PHP analyzer set.

PHP already has a rich codesem analyzer suite in ``codesem.analyzers`` (dispatch / exec-sinks / RFI /
deadness / behaviour) + the generic seam-first ``causal`` pass. The one PHP-shaped view the old regex
scanner still carried — and which had no codesem home — was the NETWORK-CLIENT read, the PHP
``pcntl_fork`` PROCESS-CONTROL read, and the BACKTICK shell-out (the exec family
``exec``/``shell_exec``/``system``/… is already ``exec_sinks.scm`` → ``sinks_php``). This module folds
exactly those three, so the regex tool no longer needs to claim ``.php``:

  * ``network-call`` — ``curl_*`` / ``fsockopen`` / ``stream_socket_client`` (unconditional net
    clients) and the URL-GATED ``file_get_contents`` / ``fopen`` / ``get_headers`` / ``readfile`` (net
    ONLY when the first argument is a literal ``http(s)://`` URL — they also read local files). causal
    owns the URL ENDPOINT; this owns the call BEHAVIOUR (a hosted call is NOT deduped against causal).
  * ``process-control`` — ``pcntl_fork()``; a ``pcntl_fork`` inside a loop is a FORK BOMB (the same
    structural ancestor-walk the Perl port uses).
  * ``shells-out`` (``exec-sink``) — a backtick command `` `cmd` `` (PHP's shell-exec operator; its own
    node type, so ``exec_sinks.scm`` never sees it). The exec family is already ``sinks_php``.

Doctrine (the analyzers.py PHP set + perl.py / lua.py exemplars):
  * LOCATION lives in ``codesem/queries/php/network.scm`` — STRUCTURAL ``#any-of?``/``#eq?`` only;
    ``#match?`` (regex) is BANNED.
  * DATAFLOW / resolution stays here — URL-gating the ambiguous funcs, reading the host (``nethost`` —
    urllib.parse, never a regex), the fork-loop ancestor walk.
  * DIVISION OF LABOUR WITH ``causal``: the generic causal pass owns the URL-LITERAL ENDPOINT; this
    analyzer owns the call BEHAVIOUR. The ONLY de-dup is EXACT identity WITHIN this analyzer.

Auto-discovered by ``codesem.analyzers._discover_lang_analyzers`` via :data:`ANALYZERS` and APPENDED to
the core PHP analyzers. Never raises into the pipeline (the façade guards each analyzer)."""

from __future__ import annotations

import logging
from typing import Any

from autopsy.readers.codesem import authored_common as AC
from autopsy.readers.codesem import nethost as NH
from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem import queryrun as Q
from autopsy.readers.codesem.facts import CodeFact

_log = logging.getLogger(__name__)

_VIA = "code-semantics-php"

#: funcs that are network ONLY when the first argument is a literal ``http(s)://`` URL (they also read
#: local files) — the URL gate keeps a plain ``fopen("data.txt")`` from a false network finding.
_NET_URL_GATED = {"file_get_contents", "fopen", "get_headers", "readfile"}
#: the URL-fetch functions whose HTTP method is the language DEFAULT (a plain GET) unless a stream
#: context overrides it — a determinable verb (not a guess). ``curl_*`` needs handle-scoped
#: ``curl_setopt`` tracking to know its verb, and ``fsockopen``/``stream_socket_client`` are raw
#: sockets with no HTTP verb, so those emit NO ``method`` (never guessed).
_GET_DEFAULT_FUNCS = {"file_get_contents", "fopen", "get_headers", "readfile"}
#: loop node types — a ``pcntl_fork`` with one of these as an ancestor is a FORK BOMB.
_LOOP_TYPES = {"for_statement", "while_statement", "do_statement", "foreach_statement"}
#: file extensions that mark a backtick command's first token as naming a script → a weldable ``ref``.
_REF_EXTS = (".sh", ".bash", ".pl", ".py", ".rb", ".php", ".cgi", ".bat", ".exe", ".command")


# ── small resolution helpers (operate ON the located captures — never LOCATE) ─────────────────────
def _first_arg_text(parsed: P.ParsedSource, call: Any) -> str:
    """The literal text of a call's FIRST argument (quotes stripped), or ``""``."""
    args = call.child_by_field_name("arguments")
    if args is None:
        return ""
    first = next((c for c in P.named_children(args) if c.type == "argument"), None)
    if first is None:
        return ""
    inner = P.named_children(first)
    node = inner[0] if inner else first
    return parsed.text(node).strip().strip("\"'")


def _in_loop(node: Any) -> bool:
    """True when ``node`` sits (at any depth) inside a loop — the structural FORK-BOMB test."""
    cur = node.parent
    while cur is not None:
        if cur.type in _LOOP_TYPES:
            return True
        cur = cur.parent
    return False


def _script_ref(command: str) -> str:
    """The first whitespace-token of ``command`` that names a script/binary, else ``""``."""
    for tok in command.split():
        low = tok.strip("\"'`").lower()
        if low.endswith(_REF_EXTS):
            return tok.strip("\"'`")
    return ""


# ── the analyzers (parsed, member) -> list[CodeFact] ──────────────────────────────────────────────
def network_php(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """PHP network clients (``curl_*`` / ``fsockopen`` / URL-gated ``file_get_contents``/``fopen``/…)
    → ``network-call``. causal owns the URL ENDPOINT; this owns the call BEHAVIOUR."""
    records: list[tuple[int, int, str, str]] = []  # (byte, line, mechanism, host)
    for _, caps in Q.matches(parsed, "network"):
        if "net_call" not in caps:
            continue
        call = caps["net_call"][0]
        fn = parsed.text(caps["net_fn"][0]).strip()
        low = fn.lower()
        arg0 = _first_arg_text(parsed, call)
        host = NH.host_in(arg0) or NH.host_in(parsed.text(call))
        if low in _NET_URL_GATED and "://" not in arg0 and not host:
            continue  # a plain local-file fopen/file_get_contents — not a network reach
        records.append((call.start_byte, parsed.line(call), fn, host))

    facts: list[CodeFact] = []
    seen: set[tuple[str, str, int]] = set()  # EXACT identity: (mechanism, host, byte)
    for byte, line, fn, host in sorted(records):
        key = (fn, host, byte)
        if key in seen:
            continue
        seen.add(key)
        method = "GET" if fn.lower() in _GET_DEFAULT_FUNCS else ""
        facts.append(
            CodeFact(
                kind="behavior",
                summary=f"Uses a network client ({fn})"
                + (f" [{method}]" if method else "")
                + (f" — reaches {host}" if host else " — endpoint computed at runtime"),
                detail={
                    "behavior_kind": "network-call",
                    "mechanism": fn,
                    "via": _VIA,
                    **({"method": method} if method else {}),
                    **({"host": host} if host else {}),
                },
                evidence=f"{fn}(...) in {member}",
                line=line,
                layer="network" if host else "guest",
                confidence="high" if host else "medium",
            )
        )
    return facts


def process_php(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``pcntl_fork()`` → ``process-control``; a ``pcntl_fork`` inside a loop is a FORK BOMB (distinct,
    higher-severity summary), detected by a structural ancestor walk (mirrors the Perl port)."""
    forks = [
        caps["fork_call"][0] for _, caps in Q.matches(parsed, "network") if "fork_call" in caps
    ]
    if not forks:
        return []
    forks.sort(key=lambda n: n.start_byte)
    bomb = next((f for f in forks if _in_loop(f)), None)
    if bomb is not None:
        return [
            CodeFact(
                kind="behavior",
                summary=(
                    "Recursively forks in a loop — a FORK BOMB: spawns processes without bound to "
                    "exhaust the process table (running it can hang the host)."
                ),
                detail={
                    "behavior_kind": "process-control",
                    "mechanism": "pcntl_fork-loop",
                    "fork_bomb": True,
                    "via": _VIA,
                },
                evidence=f"pcntl_fork inside a loop in {member}",
                line=parsed.line(bomb),
                layer="guest",
                confidence="high",
            )
        ]
    return [
        CodeFact(
            kind="behavior",
            summary="Forks child process(es) via pcntl_fork().",
            detail={"behavior_kind": "process-control", "mechanism": "pcntl_fork", "via": _VIA},
            evidence=f"pcntl_fork() in {member}",
            line=parsed.line(forks[0]),
            layer="guest",
            confidence="high",
        )
    ]


def backticks_php(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """A backtick command `` `cmd` `` (PHP's shell-exec operator) → ``exec-sink``. The exec-family
    FUNCTIONS are already ``sinks_php`` (``exec_sinks.scm``); this closes the backtick gap."""
    facts: list[CodeFact] = []
    seen: set[str] = set()
    nodes = sorted(
        (caps["backtick"][0] for _, caps in Q.matches(parsed, "network") if "backtick" in caps),
        key=lambda n: n.start_byte,
    )
    for node in nodes:
        command = parsed.text(node).strip().strip("`").strip()
        if command in seen:
            continue
        seen.add(command)
        ref = _script_ref(command)
        facts.append(
            CodeFact(
                kind="exec-sink",
                summary=f"{member.rsplit('/', 1)[-1]}: backtick shell-exec runs an external command"
                + (f" — invokes {ref}" if ref else ""),
                detail={
                    "sink": "backtick",
                    "command": command[:200],
                    "argv_script": ref,
                    "behavior_kind": "shells-out",
                    "ref": ref,
                },
                evidence=f"`{command[:80]}` in {member}",
                line=parsed.line(node),
                layer="guest",
                confidence="medium",
                references=(ref,) if ref else (),
            )
        )
    return facts


#: Auto-discovered registry: language id -> analyzers. APPENDED to the core PHP analyzers.
def authored(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Source comments -> the artist's own words (``artist-note``). The structural query locates each
    comment; :mod:`authored_common` strips the lead + classifies the note_kind (author / copyright /
    contact / description / comment) by substring — no regex."""
    return AC.comment_notes(parsed, member)


ANALYZERS: dict[str, list[Any]] = {"php": [network_php, process_php, backticks_php, authored]}

__all__ = ["ANALYZERS", "backticks_php", "network_php", "process_php"]
