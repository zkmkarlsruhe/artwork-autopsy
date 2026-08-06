"""Perl behaviour analyzers — the QUERY-FIRST port of the Perl coverage of ``script_behavior.py``.

The runme.org / net.art corpus is heavy on bare Perl: a fork bomb (``forkbomb.pl``), a CGI backend,
an ``LWP`` fetcher. This reads what such a Perl member DOES and lifts the identity-defining mechanics
``domain.behavior._lift_code_semantics`` turns into behaviour-map nodes:

  * ``network-call``    — the network clients it pulls in / calls (``use LWP`` / ``LWP::UserAgent`` /
    ``HTTP::Tiny`` / ``Net::HTTP`` / ``Net::FTP`` / ``IO::Socket``, the ``LWP::Simple`` functions
    ``getstore``/``getprint``/``mirror``, and a URL-bearing ``$ua->get("http://…")``). A literal
    ``http(s)://`` argument rides in ``detail['host']`` (via ``nethost``) as enrichment;
  * ``shells-out``      — ``system`` / ``exec`` / backticks / ``qx`` / an ``open`` with a PIPE. The
    first command token becomes ``detail['ref']``/``argv_script`` when it names a script the linker
    can weld;
  * ``process-control`` — ``fork``; a ``fork`` inside ANY loop is a FORK BOMB (``forkbomb.pl`` is THE
    case — the forked child re-enters the loop → exponential) — higher severity, a distinct summary —
    detected by a structural ancestor walk, not a regex;
  * ``input``           — ``@ARGV`` / ``$ARGV`` / ``<STDIN>`` / ``CGI`` / ``param(…)``;
  * ``file-io``         — ``open`` / ``sysopen`` / ``opendir`` / ``use File::…`` / ``IO::File``.

Doctrine (the ``lang/{csharp,lingo,js}.py`` pattern, copied):
  * LOCATION lives in ``codesem/queries/perl/*.scm`` — tree-sitter queries, STRUCTURAL predicates only
    (``#eq?`` / ``#any-of?``); ``#match?`` (regex) is BANNED. A prefix/membership test (``File::…``,
    ``fork`` on an anonymous func0op token, a pipe inside a string) is RESOLUTION and lives here in
    Python — exactly as the PHP ``mysql_*`` prefix rule does.
  * DATAFLOW / resolution stays here — pairing a call with its command/URL argument, reading a host
    (``nethost`` — urllib.parse, NEVER a regex), walking up to a loop.
  * DIVISION OF LABOUR WITH ``causal``: the generic causal pass owns the URL-literal ENDPOINT (a
    ``fetch-mechanism`` host node). THIS analyzer owns the network-call BEHAVIOUR (the client + a host
    gloss) for EVERY relevant site. A hosted call is NOT a duplicate — emit the behaviour AND let
    causal emit the endpoint. NO ``fetch-mechanism`` is emitted here. The ONLY de-dup is EXACT
    identity WITHIN this analyzer.

Because the queries operate on the AST, a ``system``/URL/``fork`` mentioned in a ``# comment``, a
``=pod`` block, or the ``__END__``/``__DATA__`` trailer is NOT a call node and never false-fires — the
whole point of query-first over the regex scanner. Auto-discovered by
``codesem.analyzers._discover_lang_analyzers`` via :data:`ANALYZERS`. Never raises (the façade guards
each analyzer; helpers degrade to empty on any failure).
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

_VIA = "code-semantics-perl"

#: Perl string-literal node types whose inner value we read (dataflow, not location).
_STRING_NODES = {"interpolated_string_literal", "string_literal"}
#: Loop node types — a ``fork`` with one of these as an ancestor is a FORK BOMB. ANY loop counts,
#: because a forked child is a copy of the parent AT the fork point and CONTINUES the loop, so the
#: process count grows exponentially — a ``foreach (1..N)`` / C-style ``for`` is NOT a bounded spawn
#: pool (each child re-enters the loop), it is just as explosive as ``while (1)`` / the postfix
#: ``fork while fork``. Covers block loops (``while``/``until``/``foreach``/C-style ``for``) AND the
#: postfix modifier form (``fork while 1`` / ``do {…} while``) — the classic ``forkbomb.pl`` shapes.
_LOOP_TYPES = {
    "loop_statement",
    "for_statement",
    "cstyle_for_statement",
    "postfix_loop_expression",
}
#: file extensions that mark a command token as naming a script/binary → a weldable ``ref``.
_SCRIPT_EXTS = (
    ".sh",
    ".bash",
    ".pl",
    ".pm",
    ".py",
    ".rb",
    ".php",
    ".cgi",
    ".bat",
    ".exe",
    ".command",
)

#: bareword invocant classes whose ``->method(…)`` is a network client (``LWP::UserAgent->new`` /
#: ``Net::FTP->new`` / …). Membership is a RESOLUTION test on the located invocant, not a query.
_NET_CLASSES = {
    "lwp::useragent",
    "lwp::simple",
    "http::tiny",
    "net::http",
    "net::https",
    "net::ftp",
    "io::socket",
    "io::socket::inet",
    "io::socket::inet6",
    "io::socket::ssl",
}
#: methods that are a network fetch ONLY when the first argument is a literal ``http(s)://`` URL — the
#: URL gate keeps a plain ``$hash->get`` from false-firing (the old regex could not tell them apart).
_NET_METHODS = {"get", "post", "head", "put", "delete", "request", "mirror", "getstore", "getprint"}
#: HTTP verbs a resolved network function/method may name.
_HTTP_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}


def _verb_of(name: str) -> str:
    """The HTTP verb a Perl net function/method names — ``getstore``/``getprint``/``mirror``/``get`` are
    a GET, ``head`` a HEAD, the ``$ua->post``/``->put``/``->delete``/``->patch`` methods the named verb.
    ``request`` (``$ua->request($req)``) carries the verb in an ``HTTP::Request`` object, so it is not
    statically determinable → ``""`` (never guessed)."""
    n = name.lower()
    if n in ("get", "getstore", "getprint", "mirror"):
        return "GET"
    if n.upper() in _HTTP_VERBS:
        return n.upper()
    return ""


# ── small resolution helpers (operate ON the located captures — never LOCATE) ─────────────────────
def _str_value(parsed: P.ParsedSource, node: Any | None) -> str:
    """The literal value of a Perl string node (quote/backtick delimiters stripped), or ``""``."""
    if node is None:
        return ""
    contents = P.descendants(node, {"string_content"})
    if contents:
        return "".join(parsed.text(c) for c in contents)
    return parsed.text(node).strip().strip("\"'`")


#: Call node types — a string nested inside one of these (a NESTED call) is NOT ``call``'s own
#: argument, so it must not be read as ``call``'s command/URL (``$ua->get(helper("http://x"))``).
_CALL_NODES = {
    "function_call_expression",
    "ambiguous_function_call_expression",
    "method_call_expression",
    "func0op_call_expression",
}


def _string_values(parsed: P.ParsedSource, call: Any) -> list[str]:
    """``call``'s OWN literal string arguments, in source order — a string inside a NESTED call within
    ``call`` is excluded (it is the nested call's argument, not ``call``'s command/URL target)."""
    out: list[str] = []
    for s in P.descendants(call, _STRING_NODES):
        # tree-sitter recreates Node objects on access, so identity (`is`) is unreliable — compare the
        # stable ``Node.id``. Walk up to ``call``; a _CALL_NODES boundary crossed first means nested.
        cur = s.parent
        nested = False
        while cur is not None and cur.id != call.id:
            if cur.type in _CALL_NODES:
                nested = True
                break
            cur = cur.parent
        if not nested:
            out.append(_str_value(parsed, s))
    return out


def _arg_nodes(call: Any) -> list[Any]:
    """``call``'s POSITIONAL argument nodes (literal AND non-literal), in source order — so a leading
    non-literal slot (``$ua->post($target, …)``) still occupies position 0. Args ride either in a
    ``list_expression`` (multi-arg) or directly after the callee (single-arg)."""
    lst = next((c for c in call.children if c.type == "list_expression"), None)
    if lst is not None:
        return P.named_children(lst)
    skip = {
        c.id
        for c in (
            call.child_by_field_name("function"),
            call.child_by_field_name("invocant"),
            call.child_by_field_name("method"),
        )
        if c is not None
    }
    return [c for c in P.named_children(call) if c.id not in skip]


def _first_url_host(parsed: P.ParsedSource, call: Any) -> tuple[str, str]:
    """``(url, host)`` of the request-TARGET argument of ``call`` — POSITION 0 (that is where
    ``getstore``/``$ua->get``/… take the URL). Position-aware, so a URL in a later slot (a POST body,
    ``$ua->post($target, "http://tracker/")``) is NOT mis-read as the target, and a non-literal target
    (``$ua->get($url)``) yields no host. nethost (urllib.parse), never regex; ``("", "")`` otherwise."""
    args = _arg_nodes(call)
    if args and args[0].type in _STRING_NODES:
        val = _str_value(parsed, args[0])
        if "://" in val:
            host = NH.host_of(val)
            if host:
                return val, host
    return "", ""


def _open_is_pipe(parsed: P.ParsedSource, call: Any) -> bool:
    """True when an ``open`` call is a PIPE (spawns a process), POSITION-aware over its arguments
    (``arg[0]`` is the filehandle; the mode/target is ``arg[1]``):

      * 2-arg form (``open FH, "cmd |"``) — ``arg[1]`` has a leading/trailing ``|``;
      * 3-arg form (``open FH, "-|", "cmd"``) — the MODE ``arg[1]`` is exactly ``-|`` / ``|-``.

    A ``|`` in the MIDDLE of a filename (``"notes | final.txt"``), a literal ``"|-"`` in the PATH slot
    of a non-pipe mode (``open FH, "<", "|-"``), or a non-literal mode (``open FH, $mode, …``) is NOT a
    pipe open."""
    args = _arg_nodes(call)
    if len(args) < 2 or args[1].type not in _STRING_NODES:
        return False
    v = _str_value(parsed, args[1]).strip()
    if len(args) >= 3:  # 3-arg form: arg[1] is the MODE
        return v in ("-|", "|-")
    return v.startswith("|") or v.endswith("|")  # 2-arg form: arg[1] is the target


def _script_ref(command: str) -> str:
    """The first whitespace-token of ``command`` that names a script/binary (weldable ``ref``), else ``""``."""
    for tok in command.split():
        low = tok.strip("\"'`").lower()
        if low.endswith(_SCRIPT_EXTS):
            return tok.strip("\"'`")
    return ""


def _in_loop(node: Any) -> bool:
    """True when ``node`` sits (at any depth) inside a loop — the structural FORK-BOMB test (a forked
    child re-enters the loop, so ANY loop → exponential growth)."""
    cur = node.parent
    while cur is not None:
        if cur.type in _LOOP_TYPES:
            return True
        cur = cur.parent
    return False


def _func0op_name(parsed: P.ParsedSource, node: Any) -> str:
    """The builtin name of a ``func0op_call_expression`` (its ``function`` field is an anonymous token)."""
    fn = node.child_by_field_name("function")
    return parsed.text(fn).strip().lower() if fn is not None else ""


# ── network behaviour ─────────────────────────────────────────────────────────────────────────────
def perl_network(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``use`` of a net client, an ``LWP::Simple`` function, or a net class/URL method → ``network-call``.

    Causal owns the URL ENDPOINT; this owns the client BEHAVIOUR. De-dup on EXACT identity within this
    analyzer only — never against causal's endpoint (that would silently delete the enrichment)."""
    records: list[
        tuple[int, str, str, str, str, str, Any]
    ] = []  # (byte, mech, method, host, url, conf, node)

    # (1) `use <net module>` — a declared network capability.
    for _, caps in Q.matches(parsed, "uses"):
        pkg = parsed.text(caps["pkg"][0]).strip()
        if _net_module(pkg):
            use = caps["use"][0]
            records.append((use.start_byte, f"use {pkg}", "", "", "", "medium", use))

    # (2) LWP::Simple functions `getstore`/`getprint`/`mirror`, and every method call (resolved below).
    for _, caps in Q.matches(parsed, "net"):
        if "net_call" in caps:
            call = caps["net_call"][0]
            fn = parsed.text(caps["net_fn"][0]).strip()
            url, host = _first_url_host(parsed, call)
            # `get`/`head` are common words → count them as LWP::Simple ONLY with an http URL target
            # (URL-gated, like the methods). `getstore`/`getprint`/`mirror` are distinctive → always.
            if fn.lower() in {"get", "head"} and not host:
                continue
            records.append(
                (call.start_byte, fn, _verb_of(fn), host, url, "high" if host else "medium", call)
            )
        elif "net_mcall" in caps:
            call = caps["net_mcall"][0]
            inv = parsed.text(caps["net_inv"][0]).strip()
            meth = parsed.text(caps["net_meth"][0]).strip()
            url, host = _first_url_host(parsed, call)
            if inv.lower() in _NET_CLASSES:
                records.append(
                    (call.start_byte, f"{inv}->{meth}", _verb_of(meth), host, url, "medium", call)
                )
            elif meth.lower() in _NET_METHODS and host:  # `$ua->get("http://…")` — URL-gated
                records.append(
                    (call.start_byte, f"->{meth}", _verb_of(meth), host, url, "high", call)
                )

    facts: list[CodeFact] = []
    seen: set[tuple[str, str, int]] = set()  # EXACT identity: (mechanism, host, byte)
    for byte, mech, method, host, url, conf, node in sorted(records, key=lambda r: r[0]):
        key = (mech, host, byte)
        if key in seen:
            continue
        seen.add(key)
        detail: dict[str, object] = {
            "behavior_kind": "network-call",
            "mechanism": mech,
            "via": _VIA,
        }
        if method:
            detail["method"] = method
        if host:
            detail["host"] = host
            detail["url"] = url
        facts.append(
            CodeFact(
                kind="behavior",
                summary=(
                    f"Uses a network client ({mech})"
                    + (f" [{method}]" if method else "")
                    + (f" — reaches {host}" if host else " — endpoint computed at runtime")
                ),
                detail=detail,
                evidence=f"{mech} in {member}",
                line=parsed.line(node),
                layer="network" if host else "guest",
                confidence=conf,
            )
        )
    return facts


def _net_module(pkg: str) -> bool:
    """True when a ``use``d package is a network client (membership + a small prefix set)."""
    low = pkg.lower()
    if low in _NET_CLASSES or low in {"lwp", "net::http", "net::ftp", "http::tiny", "io::socket"}:
        return True
    return low.startswith(("lwp", "io::socket")) or low in {"net::smtp", "net::telnet"}


# ── shells-out ────────────────────────────────────────────────────────────────────────────────────
def perl_shells_out(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``system`` / ``exec`` / backticks / ``qx`` / ``open`` with a PIPE → ``shells-out``. The first
    script-looking command token becomes ``ref``/``argv_script`` so the causal linker can weld it."""
    records: list[tuple[int, str, str, Any]] = []  # (byte, mechanism, command, node)
    for _, caps in Q.matches(parsed, "shell"):
        if "sh_call" in caps:
            call = caps["sh_call"][0]
            mech = parsed.text(caps["sh_fn"][0]).strip()
            command = " ".join(v for v in _string_values(parsed, call) if v)
            records.append((call.start_byte, mech, command, call))
        elif "backtick" in caps:
            node = caps["backtick"][0]
            mech = "qx" if parsed.text(node).strip().startswith("qx") else "backticks"
            records.append((node.start_byte, mech, _str_value(parsed, node), node))
    # `open(FH, "cmd |")` — a pipe open spawns a process (located by open.scm; pipe test in Python).
    for _, caps in Q.matches(parsed, "open"):
        call = caps["open_call"][0]
        vals = _string_values(parsed, call)
        if _open_is_pipe(parsed, call):
            records.append((call.start_byte, "open (pipe)", " ".join(v for v in vals if v), call))

    facts: list[CodeFact] = []
    seen: set[tuple[str, str]] = set()  # EXACT identity: (mechanism, command)
    for _byte, mech, command, node in sorted(records, key=lambda r: r[0]):
        command = command.strip()
        key = (mech, command)
        if key in seen:
            continue
        seen.add(key)
        ref = _script_ref(command)
        detail: dict[str, object] = {
            "behavior_kind": "shells-out",
            "mechanism": mech,
            "command": command[:200],
            "via": _VIA,
        }
        if ref:
            detail["ref"] = ref
            detail["argv_script"] = ref
        facts.append(
            CodeFact(
                kind="behavior",
                summary=(
                    f"Shells out via {mech}"
                    + (f": {command[:80]}" if command else ".")
                    + (f" — invokes {ref}" if ref else "")
                ),
                detail=detail,
                evidence=f"{mech} sink in {member}",
                line=parsed.line(node),
                layer="guest",
                confidence="high",
                references=(ref,) if ref else (),
            )
        )
    return facts


# ── process-control (fork / fork bomb) ─────────────────────────────────────────────────────────────
def perl_process(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``fork`` → ``process-control``; a ``fork`` inside a loop is a FORK BOMB (distinct, higher severity).

    ONE fact — the defining behaviour: the fork-bomb classification when any fork loops, else a plain
    fork. The fork-bomb (``forkbomb.pl``) is the canonical net.art case, so it is called out by name."""
    forks = [
        n
        for n in P.descendants(parsed.root, {"func0op_call_expression"})
        if _func0op_name(parsed, n) == "fork"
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
                    "mechanism": "fork-loop",
                    "fork_bomb": True,
                    "via": _VIA,
                },
                evidence=f"fork inside a loop in {member}",
                line=parsed.line(bomb),
                layer="guest",
                confidence="high",
            )
        ]
    return [
        CodeFact(
            kind="behavior",
            summary="Forks child process(es).",
            detail={"behavior_kind": "process-control", "mechanism": "fork", "via": _VIA},
            evidence=f"fork() in {member}",
            line=parsed.line(forks[0]),
            layer="guest",
            confidence="high",
        )
    ]


# ── input surface ──────────────────────────────────────────────────────────────────────────────────
def perl_input(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``@ARGV`` / ``$ARGV`` / ``<STDIN>`` / ``param(…)`` / ``use CGI`` → ONE ``input`` behaviour fact."""
    mechanisms: list[str] = []
    line = 1
    anchor: int | None = None

    def _note(mech: str, byte: int) -> None:
        nonlocal anchor
        if mech not in mechanisms:
            mechanisms.append(mech)
        if anchor is None or byte < anchor:
            anchor = byte

    for _, caps in Q.matches(parsed, "input"):
        if "argv" in caps:
            _note("@ARGV", caps["argv"][0].start_byte)
        elif "argv_el" in caps:
            _note("$ARGV", caps["argv_el"][0].start_byte)
        elif "stdin" in caps:
            _note("<STDIN>", caps["stdin"][0].start_byte)
        elif "param" in caps:
            _note("param()", caps["param"][0].start_byte)
    for _, caps in Q.matches(parsed, "uses"):
        pkg = parsed.text(caps["pkg"][0]).strip()
        if pkg == "CGI" or pkg.lower().startswith("cgi::"):
            _note("CGI", caps["use"][0].start_byte)

    if not mechanisms:
        return []
    if anchor is not None:
        for n in P.descendants(parsed.root, {"array", "container_variable", "readline_expression"}):
            if n.start_byte == anchor:
                line = parsed.line(n)
                break
    return [
        CodeFact(
            kind="behavior",
            summary="Reads input (" + ", ".join(mechanisms) + ") — arguments / STDIN / CGI params.",
            detail={"behavior_kind": "input", "mechanisms": mechanisms, "via": _VIA},
            evidence=f"input surface in {member}",
            line=line,
            layer="guest",
            confidence="medium",
        )
    ]


# ── file-io ──────────────────────────────────────────────────────────────────────────────────────
def perl_fileio(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``open`` / ``sysopen`` / ``opendir`` / ``use File::…`` / ``IO::File`` → ONE ``file-io`` fact."""
    mechanisms: list[str] = []
    anchor: int | None = None

    def _note(mech: str, byte: int) -> None:
        nonlocal anchor
        if mech not in mechanisms:
            mechanisms.append(mech)
        if anchor is None or byte < anchor:
            anchor = byte

    for _, caps in Q.matches(parsed, "open"):
        _note(parsed.text(caps["open_fn"][0]).strip(), caps["open_call"][0].start_byte)
    for _, caps in Q.matches(parsed, "uses"):
        pkg = parsed.text(caps["pkg"][0]).strip()
        low = pkg.lower()
        if low.startswith("file::") or low == "io::file" or low.startswith("io::file"):
            _note(pkg, caps["use"][0].start_byte)

    if not mechanisms:
        return []
    line = 1
    if anchor is not None:
        for _, caps in Q.matches(parsed, "open"):
            node = caps["open_call"][0]
            if node.start_byte == anchor:
                line = parsed.line(node)
                break
    return [
        CodeFact(
            kind="behavior",
            summary="Reads/writes local files (" + ", ".join(mechanisms[:6]) + ").",
            detail={"behavior_kind": "file-io", "mechanisms": mechanisms, "via": _VIA},
            evidence=f"file-I/O in {member}",
            line=line,
            layer="guest",
            confidence="medium",
        )
    ]


#: Auto-discovered registry: language id -> analyzers.
def authored(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``#`` comments + POD (``=pod`` / ``=head1 … =cut``, a dedicated ``pod`` node) -> the artist's
    own words. Structural query locates; :mod:`authored_common` strips + classifies; no regex."""
    items: list[tuple[int, str, str]] = []
    for _, caps in Q.matches(parsed, "authored"):
        for node in caps.get("c", []):
            raw = parsed.text(node)
            if raw.lstrip().startswith("#!"):
                continue
            clean = AC.strip_lead(raw)
            items.append((parsed.line(node), clean, AC.classify(clean)))
        for node in caps.get("pod", []):
            clean = AC.strip_lead(parsed.text(node))
            items.append((parsed.line(node), clean, AC.classify(clean, is_doc=True)))
    return AC.dedup_notes(items, member)


ANALYZERS: dict[str, list[Any]] = {
    "perl": [perl_network, perl_shells_out, perl_process, perl_input, perl_fileio, authored],
}

__all__ = [
    "ANALYZERS",
    "perl_fileio",
    "perl_input",
    "perl_network",
    "perl_process",
    "perl_shells_out",
]
