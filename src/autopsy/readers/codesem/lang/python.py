"""Python behaviour analyzers — the QUERY-FIRST replacement for the Python coverage of the regex
scanner ``static.tools.script_behavior``.

Reads what a Python source member actually DOES and lifts the identity-defining mechanics
``domain.behavior._lift_code_semantics`` turns into behaviour-map nodes (same shape as the C# / Lingo
ports):

  * ``network-call``    — a network client / verb: ``requests.get``/``.post``, ``urllib``/``urlopen``,
    ``http.client`` (``HTTP(S)Connection``), ``httpx``, ``socket.socket``/``create_connection``. A
    literal ``http(s)://`` URL argument carries its host in ``detail['host']`` (via ``nethost``).
  * ``shells-out``      — ``os.system`` / ``os.exec*`` / ``os.popen`` / ``subprocess.run``/``call``/
    ``Popen``/``check_*``. The command's first token becomes ``ref``/``argv_script`` when it names a
    script (``.sh``/``.py``/…), so the causal linker can weld the invoked script.
  * ``process-control`` — ``os.fork`` (a fork inside a loop is a FORK BOMB → higher severity + note).
  * ``input``           — ``sys.argv`` / ``input(`` / CGI ``param(`` / ``FieldStorage``.
  * ``file-io``         — ``open(`` / ``os.open`` / ``io.open``.

Doctrine (copied from ``lang/csharp.py`` + ``lang/lingo.py``):
  * LOCATION lives in ``codesem/queries/python/*.scm`` — tree-sitter queries, STRUCTURAL predicates
    only (``#eq?`` / ``#any-of?``); ``#match?`` (regex) is BANNED. The queries locate call SHAPES
    broadly; this module RESOLVES the dotted callee + classifies it against name sets (a membership
    test, not a structural predicate) — no ``re`` anywhere.
  * DATAFLOW / resolution stays here — pairing a call with its command/URL argument, reading a host
    (``nethost``, NEVER a regex), walking up to an enclosing loop for the fork-bomb verdict.
  * DIVISION OF LABOUR WITH ``causal``: the generic causal pass owns the URL-LITERAL ENDPOINT (it
    emits the ``fetch-mechanism`` node); this analyzer owns the network-call BEHAVIOUR (the client
    primitive + a host gloss) for EVERY relevant call and NEVER emits a ``fetch-mechanism`` finding. A
    hosted call is NOT a duplicate. The ONLY de-dup is EXACT identity WITHIN this analyzer.

Auto-discovered by ``codesem.analyzers._discover_lang_analyzers`` via :data:`ANALYZERS`. The language
id is ``python`` (the tree-sitter grammar name) — the queries dir + registry key. Never raises into
the pipeline (the façade guards each analyzer; helpers degrade to empty on failure).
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

_VIA = "code-semantics-python"

#: Known network modules → the verbs (on that module) that are a network reach. ``requests``/``httpx``
#: expose the HTTP verbs; ``socket`` exposes the two connection primitives the scanner recognised.
_NET_MODULE_VERBS: dict[str, set[str]] = {
    "requests": {"get", "post", "put", "delete", "head", "patch", "request"},
    "httpx": {"get", "post", "put", "delete", "head", "patch", "request", "stream"},
    "socket": {"socket", "create_connection"},
}
#: Leaf callee names that are a network reach on ANY object path (``urllib.request.urlopen`` /
#: ``http.client.HTTPConnection`` / a bare imported ``urlopen``).
_NET_LEAVES = {"urlopen", "urlretrieve", "HTTPConnection", "HTTPSConnection", "create_connection"}

#: ``os.*`` shell-out verbs (plus the ``exec*`` prefix, resolved in Python — a prefix is not a
#: structural predicate and ``#match?`` is banned, so the prefix test lives here).
_OS_EXEC = {"system", "popen"}
#: ``subprocess.*`` shell-out verbs (plus the ``check_*`` prefix, resolved in Python).
_SP_EXEC = {"run", "call", "Popen"}

#: File extensions that mark a spawned-command's first token as naming a script → weldable ``ref``.
_REF_EXTS = (".sh", ".bash", ".py", ".pl", ".rb", ".php", ".cgi", ".bat", ".cmd", ".ps1", ".exe")

#: HTTP verbs a resolved client leaf may name (``requests.post`` → ``POST``) or a ``request(METHOD,…)``
#: first argument may carry — used to gloss the call's METHOD (the old regex tool never read the verb).
_HTTP_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
#: ``requests``/``httpx`` keyword arguments that carry a request BODY / custom HEADERS — a cheap read
#: off the call's ``keyword_argument`` names for the ``request`` gloss (presence, not the value).
_BODY_KWARGS = {"data", "json", "files", "content"}

#: Python string node — its ``string_content`` child holds the literal value (quotes excluded).
_STRING_NODES = {"string"}


# ── small resolution helpers (operate ON the located captures — never LOCATE) ─────────────────────
def _str_value(parsed: P.ParsedSource, node: Any | None) -> str:
    """The literal value of a Python ``string`` node (quotes / prefixes stripped), else ``""``."""
    if node is None or node.type not in _STRING_NODES:
        return ""
    frags = [parsed.text(c) for c in P.descendants(node, {"string_content"})]
    if frags:
        return "".join(frags)
    return parsed.text(node).strip().strip("\"'")


def _dotted_callee(parsed: P.ParsedSource, call: Any) -> tuple[str, str, str]:
    """``(full_dotted, root, leaf)`` of a call's callee — ``requests.get`` → ``("requests.get",
    "requests", "get")``; ``urllib.request.urlopen`` → ``("urllib.request.urlopen", "urllib",
    "urlopen")``; a bare ``urlopen`` → ``("urlopen", "urlopen", "urlopen")``. Resolution over the
    located call, not a source scan."""
    fn = call.child_by_field_name("function")
    if fn is None:
        return ("", "", "")
    if fn.type == "identifier":
        name = parsed.text(fn).strip()
        return (name, name, name)
    if fn.type == "attribute":
        text = parsed.text(fn).strip()
        parts = text.split(".")
        return (text, parts[0] if parts else text, parts[-1] if parts else text)
    return ("", "", "")


def _arg_list(call: Any) -> Any | None:
    return next((c for c in call.children if c.type == "argument_list"), None)


def _string_args(parsed: P.ParsedSource, call: Any) -> list[str]:
    """The literal string values reachable from a call's ``argument_list`` (in source order) — direct
    string args AND strings nested one level in a list/tuple (``subprocess.run(["./x.sh"])``)."""
    args = _arg_list(call)
    if args is None:
        return []
    return [_str_value(parsed, s) for s in P.descendants(args, _STRING_NODES)]


def _first_url_host(parsed: P.ParsedSource, call: Any) -> tuple[str, str]:
    """``(url, host)`` of the first http(s)-style literal argument of ``call`` — ``nethost``, not regex."""
    for val in _string_args(parsed, call):
        if "://" not in val:
            continue
        host = NH.host_of(val)
        if host:
            return val, host
    return "", ""


def _kwarg_names(parsed: P.ParsedSource, call: Any) -> set[str]:
    """The keyword-argument NAMES of a call (``requests.post(url, json=…, headers=…)`` → ``{json,
    headers}``) — a presence read off the located ``keyword_argument`` nodes, never the values."""
    args = _arg_list(call)
    if args is None:
        return set()
    names: set[str] = set()
    for kw in P.descendants(args, {"keyword_argument"}):
        name = kw.child_by_field_name("name")
        if name is not None:
            names.add(parsed.text(name).strip())
    return names


def _http_method(parsed: P.ParsedSource, root: str, leaf: str, call: Any) -> str:
    """The HTTP verb of a resolved network call, or ``""`` when not statically determinable. A verb-named
    ``requests``/``httpx`` leaf IS the method (``.post`` → ``POST``); ``request(METHOD, url)`` reads the
    verb off the first string argument. ``urlopen`` / ``socket`` / ``HTTPConnection`` name no verb."""
    if root in ("requests", "httpx"):
        if leaf.upper() in _HTTP_VERBS:
            return leaf.upper()
        if leaf == "request":
            first = next(iter(_string_args(parsed, call)), "").strip().upper()
            return first if first in _HTTP_VERBS else ""
    return ""


def _request_gloss(parsed: P.ParsedSource, call: Any) -> str:
    """A cheap request-options gloss — whether the call carries a BODY and/or custom HEADERS, read off
    its keyword-argument names (``sends a body``; ``sets headers``). ``""`` when neither is present."""
    kws = _kwarg_names(parsed, call)
    bits: list[str] = []
    if kws & _BODY_KWARGS:
        bits.append("sends a body")
    if "headers" in kws:
        bits.append("sets headers")
    return "; ".join(bits)


def _in_loop(node: Any) -> bool:
    """True when ``node`` sits inside a ``while``/``for`` loop body — walked up the AST (dataflow the
    query cannot express). The fork-bomb verdict: a fork under a loop replicates without bound."""
    cur = node.parent
    while cur is not None:
        if cur.type in ("while_statement", "for_statement"):
            return True
        cur = cur.parent
    return False


# ── network behaviour ─────────────────────────────────────────────────────────────────────────────
def _is_net(root: str, leaf: str) -> bool:
    """Classify a resolved ``(root, leaf)`` callee as a network reach (membership, not a predicate)."""
    verbs = _NET_MODULE_VERBS.get(root)
    if verbs is not None and leaf in verbs:
        return True
    return leaf in _NET_LEAVES


def network_calls(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Network client / verb calls → ``network-call`` CodeFacts for EVERY call. Causal owns the URL
    ENDPOINT (this NEVER emits a ``fetch-mechanism``); this owns the client BEHAVIOUR. The only de-dup
    is EXACT identity — the same (mechanism, host) at the same call site matched by two patterns."""
    records: list[tuple[int, str, str, str, Any]] = []  # (start_byte, mechanism, root, leaf, call)
    for _, caps in Q.matches(parsed, "network"):
        call = next(iter(caps.get("net_call", [])), None)
        if call is None:
            continue
        mech, root, leaf = _dotted_callee(parsed, call)
        if mech and _is_net(root, leaf):
            records.append((call.start_byte, mech, root, leaf, call))

    facts: list[CodeFact] = []
    seen: set[tuple[str, str, int]] = set()
    for byte, mech, root, leaf, call in sorted(records, key=lambda r: r[0]):
        url, host = _first_url_host(parsed, call)
        key = (mech, host, byte)
        if key in seen:
            continue
        seen.add(key)
        method = _http_method(parsed, root, leaf, call)
        request = _request_gloss(parsed, call)
        reach = f"reaches {host}" if host else "endpoint computed at runtime"
        facts.append(
            CodeFact(
                kind="behavior",
                summary=(
                    f"Uses a network client ({mech})"
                    + (f" — {method} {reach}" if method else f" — {reach}")
                ),
                detail={
                    "behavior_kind": "network-call",
                    "mechanism": mech,
                    **({"method": method} if method else {}),
                    **({"request": request} if request else {}),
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


# ── shell-out / process spawn ───────────────────────────────────────────────────────────────────
def _is_exec(root: str, leaf: str) -> bool:
    """Classify a resolved ``(root, leaf)`` callee as a shell-out (os.* / subprocess.* verb sets)."""
    if root == "os":
        return leaf in _OS_EXEC or leaf.startswith("exec")
    if root == "subprocess":
        return leaf in _SP_EXEC or leaf.startswith("check_")
    return False


def shells_out(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``os.system`` / ``os.exec*`` / ``os.popen`` / ``subprocess.*`` → ``shells-out`` CodeFacts. A
    script-naming first token becomes ``ref``/``argv_script`` (so the causal linker welds it). De-dup
    on the exact (mechanism, command) identity within this analyzer."""
    records: list[tuple[int, str, str, Any]] = []  # (start_byte, mechanism, command, call)
    for _, caps in Q.matches(parsed, "exec"):
        call = next(iter(caps.get("exec_call", [])), None)
        if call is None:
            continue
        mech, root, leaf = _dotted_callee(parsed, call)
        if not (mech and _is_exec(root, leaf)):
            continue
        cmd = next(iter(_string_args(parsed, call)), "")
        records.append((call.start_byte, mech, cmd, call))

    facts: list[CodeFact] = []
    seen: set[tuple[str, str]] = set()
    for _byte, mech, cmd, call in sorted(records, key=lambda r: r[0]):
        cmd = cmd.strip()
        first = cmd.split()[0] if cmd else ""
        ref = first if first.lower().endswith(_REF_EXTS) else ""
        key = (mech, cmd)
        if key in seen:
            continue
        seen.add(key)
        detail: dict[str, object] = {
            "behavior_kind": "shells-out",
            "mechanism": mech,
            "command": cmd[:200],
            "via": _VIA,
        }
        if ref:
            detail["ref"] = ref
            detail["argv_script"] = ref
        facts.append(
            CodeFact(
                kind="behavior",
                summary=f"Shells out via {mech}" + (f": {cmd[:80]}" if cmd else "."),
                detail=detail,
                evidence=f"{mech} call site in {member}",
                line=parsed.line(call),
                layer="guest",
                confidence="high",
                references=(ref,) if ref else (),
            )
        )
    return facts


# ── process control (fork / fork bomb) ─────────────────────────────────────────────────────────────
def process_control(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``os.fork`` (or a bare ``fork``) → ``process-control``. A fork inside a loop is a FORK BOMB —
    higher severity + a ``forkbomb`` flag. De-dup on the call site (two patterns can match one call)."""
    records: list[tuple[int, Any]] = []
    for _, caps in Q.matches(parsed, "process"):
        call = next(iter(caps.get("fork_call", [])), None)
        if call is not None:
            records.append((call.start_byte, call))

    facts: list[CodeFact] = []
    seen: set[int] = set()
    for byte, call in sorted(records, key=lambda r: r[0]):
        if byte in seen:
            continue
        seen.add(byte)
        bomb = _in_loop(call)
        if bomb:
            summary = (
                "Recursively forks in a loop — a FORK BOMB: spawns processes without bound to "
                "exhaust the process table (running it can hang the host)."
            )
        else:
            summary = "Forks child process(es)."
        facts.append(
            CodeFact(
                kind="behavior",
                summary=summary,
                detail={
                    "behavior_kind": "process-control",
                    "mechanism": "fork",
                    "forkbomb": bomb,
                    "via": _VIA,
                },
                evidence=f"fork call site in {member}",
                line=parsed.line(call),
                layer="guest",
                confidence="high",
            )
        )
    return facts


# ── input (argv / STDIN / CGI) ──────────────────────────────────────────────────────────────────
def input_sources(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``sys.argv`` / ``input(`` / CGI ``param(`` / ``FieldStorage`` → ONE ``input`` CodeFact (a
    presence signal — the work reads arguments / STDIN / CGI params). Anchored to the first site."""
    caps = Q.captures(parsed, "input")
    hits: list[tuple[int, str]] = []  # (start_byte, mechanism)
    for node in caps.get("input_argv", []):
        hits.append((node.start_byte, "sys.argv"))
    for node in caps.get("input_call", []):
        mech, _root, _leaf = _dotted_callee(parsed, node)
        hits.append((node.start_byte, f"{mech}()"))
    for node in caps.get("input_fs", []):
        mech, _root, _leaf = _dotted_callee(parsed, node)
        hits.append((node.start_byte, f"{mech}()"))
    if not hits:
        return []
    hits.sort()
    mechs: list[str] = []
    for _byte, mech in hits:
        if mech not in mechs:
            mechs.append(mech)
    first_byte = hits[0][0]
    anchor = min(
        (n for grp in caps.values() for n in grp if n.start_byte == first_byte),
        key=lambda n: n.start_byte,
        default=None,
    )
    return [
        CodeFact(
            kind="behavior",
            summary="Reads input (" + ", ".join(mechs[:6]) + ") — arguments / STDIN / CGI params.",
            detail={
                "behavior_kind": "input",
                "mechanisms": mechs,
                "via": _VIA,
            },
            evidence=f"input source(s) in {member}",
            line=parsed.line(anchor) if anchor is not None else 1,
            layer="guest",
            confidence="medium",
        )
    ]


# ── file-io ─────────────────────────────────────────────────────────────────────────────────────
def file_io(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``open(`` / ``os.open`` / ``io.open`` → ONE ``file-io`` CodeFact (presence — reads/writes local
    files). Anchored to the first site."""
    hits = Q.captures(parsed, "fileio").get("file_call", [])
    if not hits:
        return []
    first = min(hits, key=lambda n: n.start_byte)
    return [
        CodeFact(
            kind="behavior",
            summary="Reads/writes local files.",
            detail={"behavior_kind": "file-io", "mechanism": "open", "via": _VIA},
            evidence=f"file-I/O call site in {member}",
            line=parsed.line(first),
            layer="guest",
            confidence="medium",
        )
    ]


#: Auto-discovered registry: language id -> analyzers. The grammar id is ``python``.
def _docstring_text(parsed: P.ParsedSource, node: Any) -> str:
    """The prose of a docstring ``string`` node — its ``string_content`` children, quotes excluded."""
    parts = [parsed.text(c) for c in node.children if c.type == "string_content"]
    return " ".join(p.strip() for p in parts if p.strip()).strip()


def authored(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``#`` comments + module/function/class DOCSTRINGS (the body's first ``string``) -> the artist's
    own words. Structural query locates; :mod:`authored_common` classifies the note_kind; no regex."""
    items: list[tuple[int, str, str]] = []
    for _, caps in Q.matches(parsed, "authored"):
        for node in caps.get("c", []):
            raw = parsed.text(node)
            if raw.lstrip().startswith("#!"):
                continue
            clean = AC.strip_lead(raw)
            items.append((parsed.line(node), clean, AC.classify(clean)))
        for node in caps.get("doc", []):
            text = _docstring_text(parsed, node)
            items.append((parsed.line(node), text, AC.classify(text, is_doc=True)))
    return AC.dedup_notes(items, member)


ANALYZERS: dict[str, list[Any]] = {
    "python": [network_calls, shells_out, process_control, input_sources, file_io, authored],
}

__all__ = [
    "ANALYZERS",
    "file_io",
    "input_sources",
    "network_calls",
    "process_control",
    "shells_out",
]
