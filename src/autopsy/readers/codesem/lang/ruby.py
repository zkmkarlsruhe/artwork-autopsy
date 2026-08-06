"""Ruby behaviour analyzers — the QUERY-FIRST replacement for the Ruby coverage of the old
``static/tools/script_behavior.py`` regex scanner.

Reads what a Ruby source member DOES and lifts the identity-defining call BEHAVIOURS
``domain.behavior._lift_code_semantics`` turns into behaviour-map nodes (same shape as the js / java /
lingo ports):

  * ``network-call``   — a reach onto the net: ``Net::HTTP`` / ``Net::FTP`` (and friends), ``open-uri``
    (``URI.open`` / ``open("http://…")``), a net-lib ``require`` (``net/http`` / ``open-uri`` /
    ``socket``), and the socket classes (``TCPSocket`` / ``UDPSocket`` / ``TCPServer`` / …). A literal
    URL argument rides in ``detail['host']`` as enrichment (``nethost.host_of``). Does NOT emit a
    ``fetch-mechanism`` — the generic ``causal`` pass owns the URL ENDPOINT; this owns the BEHAVIOUR.
  * ``shells-out``     — ``system`` / ``exec`` / ``spawn`` / backticks + ``%x()`` / ``Open3.*`` /
    ``IO.popen`` / ``Process.spawn`` (+ a ``.sh``/``.rb``/… command token welded via ``ref`` /
    ``argv_script``).
  * ``process-control``— ``fork`` (a fork inside a loop = a FORK BOMB — a distinct, higher-severity
    behaviour; a lone ``fork`` is the terser signal).
  * ``input``          — ``ARGV`` / ``gets`` / ``STDIN`` (``$stdin``) / CGI ``params``.
  * ``file-io``        — ``File.*`` / a read-or-write ``IO.*`` / ``open("path")`` on a local path.

Doctrine (the js.py / java.py pattern, copied):
  * LOCATION lives in ``codesem/queries/ruby/*.scm`` — tree-sitter queries, STRUCTURAL predicates only
    (``#eq?`` / ``#any-of?``); ``#match?`` (regex) is BANNED.
  * DATAFLOW / resolution stays here in Python — pairing a call with its command / URL argument,
    reading a URL's host (``nethost``, NEVER a regex), routing a ``(constant, method)`` pair to a
    behaviour family, and deciding fork-in-a-loop.
  * DIVISION OF LABOUR WITH ``causal`` — the generic causal pass owns the network ENDPOINT; this
    analyzer owns the network-call BEHAVIOUR for EVERY reach. The two produce DIFFERENT node kinds; a
    hosted call is NOT a duplicate and is NEVER deduped against causal's endpoint. The ONLY de-dup is
    EXACT identity WITHIN this analyzer.

Auto-discovered by ``codesem.analyzers._discover_lang_analyzers`` via :data:`ANALYZERS`. Never raises
into the pipeline (the façade guards each analyzer; helpers degrade to empty on any failure).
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

_VIA = "code-semantics-ruby"

#: Net client libraries whose ``require`` is itself a reach signal (the scanner's ``_NET_HINTS`` set).
_NET_LIBS = {
    "net/http",
    "net/https",
    "net/ftp",
    "net/smtp",
    "net/pop",
    "net/imap",
    "net/telnet",
    "open-uri",
    "socket",
    "httparty",
    "http",
    "faraday",
    "rest-client",
    "mechanize",
    "typhoeus",
    "excon",
    "curb",
}
#: Socket classes — a constant receiver naming one of these is a raw-socket NETWORK reach.
#: ``UNIXSocket``/``UNIXServer`` are DELIBERATELY excluded: a Unix-domain socket is local IPC, not a
#: network reach.
_SOCKET_CONSTS = {
    "TCPSocket",
    "UDPSocket",
    "TCPServer",
    "SOCKSSocket",
    "Socket",
}
#: (constant, method) pairs that shell out (``IO.popen`` / ``Process.spawn`` / ``Kernel.system``); the
#: ``Open3`` module is any-method (its whole surface spawns a subprocess).
_EXEC_CONST_METHODS = {
    ("IO", "popen"),
    ("Process", "spawn"),
    ("PTY", "spawn"),
    ("PTY", "getpty"),
    ("Kernel", "system"),
    ("Kernel", "exec"),
    ("Kernel", "spawn"),
}
#: A read/write ``IO.*`` method → local file-io (``IO.popen`` is a spawn, routed to shells-out above).
_IO_FILE_METHODS = {
    "read",
    "write",
    "readlines",
    "foreach",
    "binread",
    "binwrite",
    "readline",
    "sysopen",
}
#: ``File.*`` methods that actually TOUCH the filesystem (open/read/write/delete/…). The pure PATH
#: helpers (``File.join`` / ``File.basename`` / ``File.dirname`` / ``File.extname`` / ``File.exist?`` /
#: …) are string ops, NOT file-io, so they are excluded to avoid inventing a file-io behaviour.
_FILE_METHODS = {
    "open",
    "new",
    "read",
    "write",
    "readlines",
    "foreach",
    "readline",
    "binread",
    "binwrite",
    "sysopen",
    "delete",
    "unlink",
    "rename",
    "truncate",
    "copy_stream",
    "chmod",
    "chown",
    "symlink",
    "link",
}
#: Command tokens ending in one of these name a script/binary → a weldable ``ref``/``argv_script``.
_SCRIPT_EXTS = (".sh", ".bash", ".rb", ".pl", ".py", ".cgi", ".php", ".exe", ".bat", ".command")


# ── small resolution helpers (operate ON the located captures — never LOCATE) ─────────────────────
def _str_value(parsed: P.ParsedSource, node: Any | None) -> str:
    """The literal value of a Ruby ``string`` node (``string_content`` fragments joined), else ``""``."""
    if node is None:
        return ""
    if node.type == "string":
        frags = [parsed.text(c) for c in P.descendants(node, {"string_content"})]
        return "".join(frags)
    if node.type == "string_content":
        return parsed.text(node)
    return ""


def _arg_list(call: Any) -> Any | None:
    return call.child_by_field_name("arguments")


def _first_string_arg(parsed: P.ParsedSource, call: Any) -> str:
    """The first DIRECT string argument's value (its own ``argument_list``), or ``""``."""
    args = _arg_list(call)
    if args is None:
        return ""
    for a in P.named_children(args):
        if a.type == "string":
            return _str_value(parsed, a)
    return ""


def _url_host(parsed: P.ParsedSource, call: Any) -> tuple[str, str]:
    """``(url, host)`` of the first http(s)/ftp URL literal ANYWHERE in the call's arguments — direct
    (``open("http://…")``) or nested (``Net::HTTP.get(URI("http://…"))``). ``nethost``, never a regex.

    Interpolation-aware: an ``#{…}`` inside the string can splice INTO the host (``"https://api#{d}"``
    → ``api``), so for an interpolated string the host is trusted STRICTLY (a real DNS host / IP only,
    never a bare label) — otherwise the reach is reported with a computed (empty) host."""
    args = _arg_list(call)
    if args is None:
        return "", ""
    for s in P.descendants(args, {"string"}):
        lit = _str_value(parsed, s)  # the joined literal fragments (interpolation dropped)
        if "://" not in lit:
            continue
        interpolated = any(c.type == "interpolation" for c in s.children)
        host = NH.host_of(lit)
        if host and _trust_host(host, strict=interpolated):
            return lit, host
    return "", ""


def _script_ref(command: str) -> str:
    """The first token of ``command`` if it names a script/binary (``.sh``/``.rb``/…), else ``""``."""
    token = command.split()[0] if command.strip() else ""
    return token if token.lower().endswith(_SCRIPT_EXTS) else ""


def _classify_open(parsed: P.ParsedSource, call: Any) -> tuple[str, str, str]:
    """Classify a ``Kernel#open`` (bare ``open`` or ``Kernel.open``) by its first string argument →
    ``(category, target, host)`` where category is ``shells`` / ``network`` / ``file``:

      * ``open("|cmd")``       → ``("shells", "<cmd>", "")`` — Ruby runs a shell pipeline on a ``|`` path;
      * ``open("http://h/x")`` → ``("network", url, host)`` — an open-uri reach (host from ``nethost``);
      * ``open("http://#{h}")``→ ``("network", literal, "")`` — an interpolated-host URL: the literal
        fragments carry the ``://`` scheme, so it is still a net reach with a computed (empty) host;
      * ``open("path")``       → ``("file", "", "")`` — a local file.

    The literal is the joined ``string_content`` fragments (interpolation dropped), so an interpolated
    scheme/pipe is still recognised — the misclassification a fragment-blind read would make."""
    lit = _first_string_arg(parsed, call)
    if lit.startswith("|"):
        return "shells", lit[1:].strip(), ""
    url, host = _url_host(parsed, call)
    if host:
        return "network", url, host
    if (
        "://" in lit
    ):  # an interpolated-host URL literal (``http://#{host}/x``) — a net reach, no host
        return "network", lit, ""
    return "file", "", ""


def _no_receiver(call: Any) -> bool:
    """True when ``call`` has NO receiver — a bare Kernel call (``open``/``system``/``fork``), not a
    method on an object (``x.open``/``logger.system``/``repo.fork``)."""
    return call.child_by_field_name("receiver") is None


def _receiver_leaf(parsed: P.ParsedSource, recv: Any) -> str:
    """The LEAF constant of a call's receiver — ``File`` for ``File``; ``URI`` for ``::URI`` /
    ``A::B::URI`` (the ``scope_resolution`` ``name`` field). ``""`` for a non-constant receiver."""
    if recv is None:
        return ""
    if recv.type == "constant":
        return parsed.text(recv).strip()
    if recv.type == "scope_resolution":
        name = recv.child_by_field_name("name")
        return parsed.text(name).strip() if name is not None else ""
    return ""


def _trust_host(host: str, *, strict: bool = False) -> bool:
    """Whether ``host`` is a REAL literal host, not a fragment of an interpolated URL. A valid DNS host
    or an IP is always trusted. A bare single label (``localhost``) is trusted ONLY when NOT ``strict``
    — for an interpolated string a bare label is almost always a splice remnant (``https://api#{d}``
    → ``api``), so ``strict`` requires a full DNS host / IP. ``"api."`` (trailing dot) is never trusted."""
    if not host or host.endswith("."):
        return False
    if NH.is_ip(host) or NH.is_valid_host(host):
        return True
    return (
        not strict and "." not in host
    )  # a bare single label (localhost) — only for a clean literal


def _ruby_http_method(mech: str) -> str:
    """The HTTP verb of a resolved ruby net mechanism, or ``""`` when none is named. ``Net::HTTP.get`` /
    ``.get_response`` → GET, ``.post``/``.post_form`` → POST, ``.head``/``.put``/``.patch``/``.delete``
    the named verb; an open-uri reach is a GET. A raw socket, a client CONSTRUCTION (``.new``), or a
    bare ``require`` names no verb (never guessed)."""
    low = mech.lower()
    if "open-uri" in low:
        return "GET"
    if low.startswith("require") or "socket" in low:
        return ""
    tail = mech.rsplit(".", 1)[-1].lower()
    if tail.startswith("get"):
        return "GET"
    if tail.startswith("post"):
        return "POST"
    if tail in ("head", "put", "patch", "delete"):
        return tail.upper()
    return ""


def _net_mech(const: str, meth: str) -> str:
    """The network mechanism label for a ``(constant, method)`` receiver call, or ``""`` if not a net
    reach. ``Kernel.open`` is NOT handled here — it needs argument classification (see network())."""
    if const in _SOCKET_CONSTS:
        return f"{const}.{meth}"
    if const == "URI" and meth == "open":
        return "URI.open (open-uri)"
    if const == "OpenURI":
        return f"OpenURI.{meth}"
    return ""


def _in_unbounded_loop(parsed: P.ParsedSource, node: Any) -> bool:
    """True when ``node`` sits in an UNBOUNDED loop — a ``while``/``until``, or a ``loop { … }`` block —
    which makes a ``fork`` a fork BOMB. A BOUNDED iterator (``3.times { fork }`` / a finite ``.each`` /
    ``for i in 1..n``) is deliberately NOT a bomb: it spawns a fixed number of children, so a fork there
    stays the terser ``process-control`` signal, not the higher-severity bomb."""
    cur = node.parent
    while cur is not None:
        if cur.type in ("while", "until"):
            return True
        if cur.type in ("do_block", "block"):
            par = cur.parent
            if par is not None and par.type == "call":
                m = par.child_by_field_name("method")
                recv = par.child_by_field_name("receiver")
                # ``loop { … }`` / ``Kernel.loop { … }`` — the infinite Kernel loop (receiver-less or
                # explicitly on Kernel); ``obj.loop`` on some other object is not the Kernel loop.
                if (
                    m is not None
                    and parsed.text(m).strip() == "loop"
                    and (recv is None or _receiver_leaf(parsed, recv) == "Kernel")
                ):
                    return True
        cur = cur.parent
    return False


def _fact(
    *,
    behavior_kind: str,
    mechanism: str,
    summary: str,
    member: str,
    line: int,
    confidence: str = "high",
    host: str = "",
    url: str = "",
    ref: str = "",
    method: str = "",
) -> CodeFact:
    """One ``behavior`` CodeFact with the ruby detail schema (behaviour_kind + mechanism + optionals)."""
    detail: dict[str, object] = {
        "behavior_kind": behavior_kind,
        "mechanism": mechanism,
        "via": _VIA,
    }
    if method:
        detail["method"] = method
    if host:
        detail["host"] = host
    if url:
        detail["url"] = url
    if ref:
        detail["ref"] = ref
        detail["argv_script"] = ref
    return CodeFact(
        kind="behavior",
        summary=summary,
        detail=detail,
        evidence=f"Ruby call site in {member}",
        line=line,
        layer="network" if host else "guest",
        confidence=confidence,
        references=(ref,) if ref else (),
    )


# ── the analyzers (parsed, member) -> list[CodeFact] ──────────────────────────────────────────────
def network(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Net-reach sites → a ``network-call`` behaviour per distinct (mechanism, host) call. Owns the
    call BEHAVIOUR only — ``causal`` owns the URL ENDPOINT (different node kind, never a duplicate)."""
    records: list[tuple[int, int, str, str, str]] = []  # (byte, line, mechanism, url, host)
    for _, caps in Q.matches(parsed, "net"):
        if "req_call" in caps:
            lib = parsed.text(caps["req_lib"][0])
            if lib in _NET_LIBS:
                call = caps["req_call"][0]
                records.append((call.start_byte, parsed.line(call), f"require '{lib}'", "", ""))
        elif "net_recv_call" in caps:
            recv = caps["net_recv"][0]
            recv_text = parsed.text(recv).strip()
            meth = parsed.text(caps["net_recv_m"][0]).strip()
            call = caps["net_recv_call"][0]
            if recv_text.lstrip(":").startswith("Net::"):  # Net::HTTP.get / ::Net::FTP.new / …
                url, host = _url_host(parsed, call)
                records.append(
                    (call.start_byte, parsed.line(call), f"{recv_text}.{meth}", url, host)
                )
                continue
            const = _receiver_leaf(parsed, recv)  # ``File`` / ``URI`` / ``TCPSocket`` / ``Kernel``
            mech = _net_mech(const, meth)
            if mech:
                url, host = _url_host(parsed, call)
                records.append((call.start_byte, parsed.line(call), mech, url, host))
            elif const == "Kernel" and meth == "open":  # qualified Kernel#open — only a URL is net
                cat, target, host = _classify_open(parsed, call)
                if cat == "network":
                    records.append(
                        (call.start_byte, parsed.line(call), "Kernel.open (open-uri)", target, host)
                    )
        elif "net_open_call" in caps:
            call = caps["net_open_call"][0]
            if not _no_receiver(call):
                continue  # ``x.open`` (e.g. ``URI.open``) is routed above, not Kernel#open
            cat, target, host = _classify_open(parsed, call)
            if (
                cat == "network"
            ):  # a URL open is a reach; a path is file-io, a ``|`` open is a spawn
                records.append(
                    (call.start_byte, parsed.line(call), "open (open-uri)", target, host)
                )

    facts: list[CodeFact] = []
    # per-call-site identity: (mechanism, host, byte) — two distinct call sites with the same mechanism
    # and host each surface (the earlier (mechanism, host) key collapsed them); an identical site
    # matched twice is still de-duped.
    seen: set[tuple[str, str, int]] = set()
    for byte, line, mech, url, host in sorted(records, key=lambda r: r[0]):
        key = (mech, host, byte)
        if key in seen:
            continue
        seen.add(key)
        method = _ruby_http_method(mech)
        facts.append(
            _fact(
                behavior_kind="network-call",
                mechanism=mech,
                summary=f"Uses a Ruby network primitive ({mech})"
                + (f" [{method}]" if method else "")
                + (f" — reaches {host}" if host else " — endpoint computed at runtime"),
                member=member,
                line=line,
                confidence="high" if host else "medium",
                host=host,
                url=url,
                method=method,
            )
        )
    return facts


def shells_out(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``system`` / ``exec`` / ``spawn`` / backticks + ``%x()`` / ``Open3.*`` / ``IO.popen`` /
    ``Process.spawn`` → a ``shells-out`` behaviour per distinct (mechanism, command)."""
    records: list[tuple[int, int, str, str]] = []  # (byte, line, mechanism, command)
    for _, caps in Q.matches(parsed, "exec"):
        if "exec_bare_call" in caps:
            call = caps["exec_bare_call"][0]
            if not _no_receiver(call):
                continue  # ``obj.system(...)`` is a method call, not a Kernel spawn (routed elsewhere)
            mech = parsed.text(caps["exec_bare_m"][0]).strip()
            records.append(
                (call.start_byte, parsed.line(call), mech, _first_string_arg(parsed, call))
            )
        elif "exec_recv_call" in caps:
            call = caps["exec_recv_call"][0]
            const = _receiver_leaf(parsed, caps["exec_recv"][0])
            meth = parsed.text(caps["exec_recv_m"][0]).strip()
            if const == "Open3" or (const, meth) in _EXEC_CONST_METHODS:
                records.append(
                    (
                        call.start_byte,
                        parsed.line(call),
                        f"{const}.{meth}",
                        _first_string_arg(parsed, call),
                    )
                )
            elif const == "Kernel" and meth == "open":  # Kernel.open("|cmd") is a shell pipeline
                cat, cmd, _host = _classify_open(parsed, call)
                if cat == "shells":
                    records.append((call.start_byte, parsed.line(call), "Kernel.open (pipe)", cmd))
        elif "exec_open_call" in caps:
            call = caps["exec_open_call"][0]
            if _no_receiver(call):  # bare open("|cmd") — Kernel#open runs a shell pipeline
                cat, cmd, _host = _classify_open(parsed, call)
                if cat == "shells":
                    records.append((call.start_byte, parsed.line(call), "open (pipe)", cmd))
        elif "subshell" in caps:
            node = caps["subshell"][0]
            mech = "%x()" if parsed.text(node).strip().startswith("%x") else "backticks"
            content = next(iter(P.descendants(node, {"string_content"})), None)
            command = parsed.text(content) if content is not None else ""
            records.append((node.start_byte, parsed.line(node), mech, command))

    facts: list[CodeFact] = []
    seen: set[tuple[str, str]] = set()
    for _byte, line, mech, command in sorted(records, key=lambda r: r[0]):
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
                ref=ref,
            )
        )
    return facts


def _is_bare_fork(parsed: P.ParsedSource, n: Any) -> bool:
    """Whether a bare ``fork`` IDENTIFIER is a Kernel#fork (an implicit-receiver call), not a variable
    named ``fork`` (``fork = 1``), a ``def fork`` / ``def self.fork`` name, or the method identifier of
    an ``obj.fork`` call (already owned by the call patterns / a non-Kernel method)."""
    par = n.parent
    if par is None:
        return True
    if par.type == "call":
        meth = par.child_by_field_name("method")
        if meth is not None and meth.start_byte == n.start_byte and meth.end_byte == n.end_byte:
            return False  # the method id of a call — owned by fork_call / fork_const_call
    if par.type in ("method", "singleton_method"):
        name = par.child_by_field_name("name")
        if name is not None and name.start_byte == n.start_byte and name.end_byte == n.end_byte:
            return False  # ``def fork`` / ``def self.fork``
    if par.type == "assignment":
        left = par.child_by_field_name("left")
        if left is not None and left.start_byte == n.start_byte and left.end_byte == n.end_byte:
            return False  # ``fork = …`` — a local variable named fork
    return True


def process_control(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``fork`` → a ``process-control`` behaviour; a fork inside a loop is a FORK BOMB (a distinct,
    higher-severity summary), a lone fork the terser signal. One fact per severity."""
    bomb_line = -1
    fork_line = -1
    for _, caps in Q.matches(parsed, "process"):
        if "fork_call" in caps:
            n = caps["fork_call"][0]
            if not _no_receiver(n):
                continue  # ``repo.fork(...)`` is a method named fork, not Kernel#fork
        elif "fork_const_call" in caps:
            n = caps["fork_const_call"][0]
            if _receiver_leaf(parsed, caps["fork_recv"][0]) not in ("Process", "Kernel"):
                continue  # ``git.fork`` / ``model.fork`` — a domain method, not a process fork
        elif "fork_ident" in caps:
            n = caps["fork_ident"][0]
            if not _is_bare_fork(parsed, n):
                continue  # a ``fork`` var / ``def fork`` / an ``obj.fork`` method id — not Kernel#fork
        else:
            continue
        if _in_unbounded_loop(parsed, n):
            if bomb_line < 0 or parsed.line(n) < bomb_line:
                bomb_line = parsed.line(n)
        elif fork_line < 0 or parsed.line(n) < fork_line:
            fork_line = parsed.line(n)

    facts: list[CodeFact] = []
    if bomb_line >= 0:
        facts.append(
            _fact(
                behavior_kind="process-control",
                mechanism="fork (in loop)",
                summary=(
                    "Recursively forks in a loop — a FORK BOMB: spawns processes without bound to "
                    "exhaust the process table (running it can hang the host)."
                ),
                member=member,
                line=bomb_line,
                confidence="high",
            )
        )
    if fork_line >= 0:
        facts.append(
            _fact(
                behavior_kind="process-control",
                mechanism="fork",
                summary="Forks child process(es).",
                member=member,
                line=fork_line,
                confidence="high",
            )
        )
    return facts


def _kernel_gets(parsed: P.ParsedSource, nodes: list[Any]) -> list[Any]:
    """Keep only BARE ``gets`` (Kernel reads STDIN); drop ``x.gets`` (a stream/file read — ``gets`` is
    the method of a call WITH a receiver) and a ``def gets`` method definition (``gets`` is the name)."""

    def _same(
        a: Any, b: Any
    ) -> bool:  # py-tree-sitter returns fresh Node wrappers → compare by span
        return (
            a is not None
            and b is not None
            and a.start_byte == b.start_byte
            and a.end_byte == b.end_byte
        )

    out: list[Any] = []
    for n in nodes:
        par = n.parent
        if par is None:
            out.append(n)
            continue
        if par.type == "call" and _same(par.child_by_field_name("method"), n):
            recv = par.child_by_field_name("receiver")
            # ``io.gets`` / ``file.gets`` is a stream read (drop); ``Kernel.gets`` / ``::Kernel.gets``
            # IS STDIN (keep — the receiver's leaf constant is ``Kernel``).
            if recv is not None and _receiver_leaf(parsed, recv) != "Kernel":
                continue
        if par.type in ("method", "singleton_method") and _same(par.child_by_field_name("name"), n):
            continue  # ``def gets`` / ``def self.gets`` — a definition, not a read
        if par.type == "assignment" and _same(par.child_by_field_name("left"), n):
            continue  # ``gets = 1`` — a local variable named gets, not a STDIN read
        out.append(n)
    return out


def user_input(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``ARGV`` / ``gets`` / ``STDIN`` / CGI ``params`` → an ``input`` behaviour per distinct source."""
    caps = Q.captures(parsed, "input")
    found: list[tuple[int, str, str, Any]] = []  # (byte, mechanism, gloss, node)

    def _add(nodes: list[Any], mech: str, gloss: str) -> None:
        if nodes:
            first = min(nodes, key=lambda n: n.start_byte)
            found.append((first.start_byte, mech, gloss, first))

    _add(caps.get("argv", []), "ARGV", "command-line arguments (ARGV)")
    _add(_kernel_gets(parsed, caps.get("gets_id", [])), "gets", "a line from STDIN (gets)")
    _add(
        (caps.get("stdin_const", []) + caps.get("stdin_gvar", [])),
        "STDIN",
        "the standard-input stream (STDIN)",
    )
    # CGI request input needs BOTH a ``params``/``param`` reader AND a ``CGI`` constant in the member
    # (the CGI context) — either alone is a false positive (``config.params`` / ``CGI.escape``).
    if caps.get("cgi_call") and caps.get("cgi_const"):
        _add(caps["cgi_call"], "CGI params", "CGI request parameters")

    facts: list[CodeFact] = []
    seen: set[str] = set()
    for _byte, mech, gloss, node in sorted(found, key=lambda r: r[0]):
        if mech in seen:
            continue
        seen.add(mech)
        facts.append(
            _fact(
                behavior_kind="input",
                mechanism=mech,
                summary=f"Reads input — {gloss}.",
                member=member,
                line=parsed.line(node),
                confidence="medium",
            )
        )
    return facts


def file_io(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``File.*`` / a read-or-write ``IO.*`` / ``open("path")`` → a ``file-io`` behaviour per distinct
    mechanism. A bare ``open`` on an http URL is a network reach (network()), excluded here."""
    records: list[tuple[int, int, str]] = []  # (byte, line, mechanism)
    for _, caps in Q.matches(parsed, "file"):
        if "file_const_call" in caps:
            call = caps["file_const_call"][0]
            const = _receiver_leaf(parsed, caps["file_recv"][0])
            meth = parsed.text(caps["file_recv_m"][0]).strip()
            if const == "File" and meth in _FILE_METHODS:
                records.append((call.start_byte, parsed.line(call), f"File.{meth}"))
            elif const == "IO" and meth in _IO_FILE_METHODS:
                records.append((call.start_byte, parsed.line(call), f"IO.{meth}"))
            elif (
                const == "Kernel" and meth == "open" and _classify_open(parsed, call)[0] == "file"
            ):  # Kernel.open on a local path (not a URL reach / a ``|`` shell pipeline)
                records.append((call.start_byte, parsed.line(call), "Kernel.open"))
        elif "file_open_call" in caps:
            call = caps["file_open_call"][0]
            if not _no_receiver(call):
                continue  # ``x.open`` is a method on a receiver, not Kernel#open on a path
            if _classify_open(parsed, call)[0] == "file":  # URL open = network; ``|`` open = spawn
                records.append((call.start_byte, parsed.line(call), "open"))

    facts: list[CodeFact] = []
    seen: set[str] = set()
    for _byte, line, mech in sorted(records, key=lambda r: r[0]):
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


#: Auto-discovered registry: language id -> analyzers. The grammar id is ``ruby``.
def authored(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Source comments -> the artist's own words (``artist-note``). The structural query locates each
    comment; :mod:`authored_common` strips the lead + classifies the note_kind (author / copyright /
    contact / description / comment) by substring — no regex."""
    return AC.comment_notes(parsed, member)


ANALYZERS: dict[str, list[Any]] = {
    "ruby": [network, shells_out, process_control, user_input, file_io, authored],
}

__all__ = [
    "ANALYZERS",
    "file_io",
    "network",
    "process_control",
    "shells_out",
    "user_input",
]
