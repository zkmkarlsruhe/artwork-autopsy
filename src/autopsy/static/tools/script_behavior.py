"""Static tool: ``script_behavior`` — PARSE-ONLY read of what an interpreted-script work DOES.

The runme.org / net.art corpus is full of bare scripts (a Perl fork bomb, a shell piece, a CGI
backend). ``entry_point`` now resolves such a script AS the work, but the understand doc still had
nothing work-specific to say. This tool reads the script SOURCE (regex scan, no interpreter) and
lifts the identity-defining mechanics into ``behavior`` findings that ``domain.behavior.
_lift_code_semantics`` turns into behavior-map nodes:

  * NETWORK — fetch/serve (``LWP``/``requests``/``Net::HTTP``/``file_get_contents``/``curl``/``wget``/
    raw sockets); a literal URL also emits a ``fetch-mechanism`` finding so it becomes a reachable
    endpoint the linker welds or keeps as the work's boundary.
  * PROCESS-CONTROL — ``fork`` (a recursive fork loop is a FORK BOMB — the whole point of forkbomb.pl),
    and ``exec``/``system``/backticks/``subprocess``/``shell_exec`` shelling out (an ``exec-sink`` the
    linker can weld to the invoked script).
  * FILE-I/O, INPUT (argv / STDIN / CGI params) — terser, they shade the work.

PARSE, NEVER EXECUTE (DESIGN §2.2 / §4): we scan the source text. Perl/Python/Ruby/Lua/shell/PHP/Tcl/
AWK/PowerShell are now read by the tree-sitter code-semantics analyzers (``readers/codesem/lang/*``);
this regex tool no longer claims them. What it still covers is the ONE tail case with NO single
tree-sitter grammar — ``.cgi`` — which is language-AMBIGUOUS (a CGI script may be Perl, shell, Python,
C, …), so ``codesem.parse`` deliberately routes no grammar to it (see ``parse.LANG_BY_EXT``). The
generic source scan below is therefore the right (and only) static reader for a bare ``.cgi``. Should
CGI ever gain a disambiguation (shebang → language), this too folds into codesem and the tool is deleted.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

_CAP = 512 * 1024

# Perl/Python/Ruby/Lua/shell/PHP/Tcl/AWK/PowerShell all moved to the codesem QUERY-FIRST analyzers
# (readers/codesem/lang/*.py), routed via _SERVER_SCRIPT_EXTS — this regex scanner no longer claims
# them (it would double-count against codesem). What remains is the ONE language-AMBIGUOUS tail: a
# bare ``.cgi`` (Perl / shell / Python / C — no single grammar), which ``codesem.parse`` gives no
# grammar, so this generic source scan is its only static reader.
_LANG: dict[str, str] = {
    ".cgi": "CGI script",
}

_URL = re.compile(r"""["'`(\s](?P<url>https?://[^\s"'`)]+)""")
# Network client/verbs across languages (presence -> the work reaches the network).
_NET_HINTS = re.compile(
    r"\b(LWP::UserAgent|HTTP::Tiny|Net::HTTP|Net::FTP|IO::Socket|use\s+LWP|getstore|"
    r"requests\.(get|post)|urllib|urlopen|http\.client|httpx|socket\.(socket|create_connection)|"
    r"open-uri|URI\.open|file_get_contents\s*\(\s*[\"']https?|curl_(init|exec)|fsockopen|fopen\s*\(\s*[\"']https?|"
    r"curl\s+-|wget\s+|/dev/tcp/|nc\s+-)\b"
)
# Shell-out / dynamic-exec sinks. Group 'arg' captures the first token of the command when quoted.
_EXEC = re.compile(
    r"""(?P<sink>\bsystem|\bexec|\bpopen|os\.system|os\.exec\w*|subprocess\.(?:run|call|Popen|check_\w+)|"""
    r"""shell_exec|passthru|proc_open|\bqx|\bspawn)\s*[\(/]?\s*["'`]?(?P<arg>[^"'`)\n;|&]+)?"""
)
_BACKTICK = re.compile(r"`(?P<arg>[^`\n]+)`|\$\((?P<arg2>[^)\n]+)\)")
_FORK = re.compile(r"\bfork\b")
_FORK_LOOP = re.compile(
    r"(while\s*\(?\s*(?:not\s+)?fork|fork\s+while|for\s*\([^)]*fork|:\s*while\s*\(\s*fork)"
)
_INPUT = re.compile(
    r"@ARGV|\$ARGV|\bARGV\b|sys\.argv|<STDIN>|\bgets\b|\$_(GET|POST|REQUEST)|CGI|param\s*\(|\binput\s*\("
)
_FILE = re.compile(r"\bopen\s*\(|File::|IO::File|os\.open|io\.open|fopen\s*\(|readfile\s*\(")


#: Perl POD blocks + Perl ``__END__``/``__DATA__`` trailers + block comments — PROSE, not code. A
#: license/AUTHOR POD lists URLs and words like "system"; scanning it invents behaviour (forkbomb.pl's
#: doc mentions cpan.org and "can damage your system"). Strip before the behaviour scan.
_POD = re.compile(r"(?ms)^=[a-zA-Z]\w*.*?^=cut[^\n]*$")
_PERL_END = re.compile(r"(?ms)^__(END|DATA)__.*$")
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)


def _strip_noncode(src: str, lang: str) -> str:
    """Remove documentation/comments so the behaviour scan sees CODE, not prose (parse-never-execute
    keeps us conservative — better to miss a commented-out call than to invent one from a doc)."""
    src = _PERL_END.sub("", _POD.sub("", src))
    src = _BLOCK_COMMENT.sub("", src)
    out: list[str] = []
    for i, line in enumerate(src.splitlines()):
        if i == 0 and line.startswith("#!"):
            out.append(line)  # keep the shebang (interpreter signal), not a comment
            continue
        # Cut a line comment: # (perl/python/ruby/shell/tcl), // (php/js), -- (lua). Approximate —
        # a # inside a string/regex is rare in these works and losing it costs only a behaviour hint.
        for mark in ("#", "//", "--"):
            if mark == "//":
                # don't cut inside a URL scheme (``http://``): find the first // NOT preceded by ':'.
                j, k = -1, line.find("//")
                while k != -1:
                    if k == 0 or line[k - 1] != ":":
                        j = k
                        break
                    k = line.find("//", k + 2)
            else:
                j = line.find(mark)
            if j != -1:
                line = line[:j]
        out.append(line)
    return "\n".join(out)


def _host(url: str) -> str:
    try:
        return urlparse(url).netloc
    except ValueError:
        return ""


@register_tool(
    name="script_behavior",
    phases=(1, 3),
    handles_ext=tuple(_LANG),
    description="Read an interpreted script's behaviour — network, fork/exec, file-I/O, input.",
)
def script_behavior(target: str, context: IntakeReport) -> list[Finding]:
    p = Path(target)
    try:
        src = p.read_text("utf-8", "replace")[:_CAP]
    except OSError:
        return []
    member, lang = p.name, _LANG.get(p.suffix.lower(), "script")
    src = _strip_noncode(src, lang)
    findings: list[Finding] = []

    def _b(kind_label: str, summary: str, conf: Confidence = Confidence.HIGH) -> Finding:
        return Finding(
            kind="behavior",
            layer=Layer.GUEST,
            target_path=member,
            confidence=conf,
            source_tool="script_behavior (source scan)",
            evidence=f"{lang} source scan of {member}",
            summary=summary,
            detail={"behavior_kind": kind_label},
        )

    # 1) NETWORK — concrete URLs first (they carry a host to weld/flag), then client-lib presence.
    hosts_seen: set[str] = set()
    for m in _URL.finditer(src):
        url = m.group("url").rstrip(".,);")
        host = _host(url)
        if not host or host in hosts_seen:
            continue
        hosts_seen.add(host)
        findings.append(_b("network-call", f"Reaches {url}"))
        findings.append(
            Finding(
                kind="fetch-mechanism",
                layer=Layer.NETWORK,
                target_path=member,
                confidence=Confidence.HIGH,
                source_tool="script_behavior (source scan)",
                evidence=f"literal URL {url} in {member}",
                summary=f"Reaches {host} at runtime.",
                detail={"host": host, "tool": "script_behavior"},
            )
        )
    if not hosts_seen and (net_hint := _NET_HINTS.search(src)):
        findings.append(
            _b(
                "network-call",
                f"Uses a network client ({net_hint.group(0)}) — reaches a host computed at runtime.",
                Confidence.MEDIUM,
            )
        )

    # 2) PROCESS-CONTROL — the fork bomb, and shelling out.
    if _FORK.search(src):
        if _FORK_LOOP.search(src):
            findings.append(
                _b(
                    "process-control",
                    "Recursively forks in a loop — a FORK BOMB: spawns processes without bound to exhaust "
                    "the process table (running it can hang the host).",
                )
            )
        else:
            findings.append(_b("process-control", "Forks child process(es)."))
    exec_seen: set[str] = set()
    for m in _EXEC.finditer(src):
        arg = (m.group("arg") or "").strip()
        cmd = arg.split()[0] if arg else ""
        key = f"{m.group('sink')}:{cmd}"
        if key in exec_seen:
            continue
        exec_seen.add(key)
        script_ref = cmd if re.search(r"\.(sh|pl|py|rb|php|cgi|bat|exe)$", cmd) else ""
        findings.append(
            Finding(
                kind="exec-sink",
                layer=Layer.GUEST,
                target_path=member,
                confidence=Confidence.HIGH,
                source_tool="script_behavior (source scan)",
                evidence=f"{m.group('sink')}(...) in {member}",
                summary=f"Shells out via {m.group('sink')}" + (f": {arg[:80]}" if arg else "."),
                detail={
                    "sink": m.group("sink"),
                    "command": arg[:200],
                    "argv_script": script_ref,
                    "behavior_kind": "shells-out",
                    "ref": script_ref,
                },
            )
        )
    for m in _BACKTICK.finditer(src):
        arg = (m.group("arg") or m.group("arg2") or "").strip()
        cmd = arg.split()[0] if arg else ""
        if not cmd or f"backtick:{cmd}" in exec_seen:
            continue
        exec_seen.add(f"backtick:{cmd}")
        findings.append(
            Finding(
                kind="exec-sink",
                layer=Layer.GUEST,
                target_path=member,
                confidence=Confidence.MEDIUM,
                source_tool="script_behavior (source scan)",
                evidence=f"command substitution in {member}",
                summary=f"Runs an external command: {arg[:80]}",
                detail={
                    "sink": "backtick",
                    "command": arg[:200],
                    "behavior_kind": "shells-out",
                    "ref": cmd if re.search(r"\.(sh|pl|py|rb|php|cgi)$", cmd) else "",
                },
            )
        )

    # 3) INPUT + FILE-I/O — terser context.
    if input_hint := _INPUT.search(src):
        findings.append(
            _b(
                "input",
                f"Reads input ({input_hint.group(0)}) — arguments / STDIN / CGI params.",
                Confidence.MEDIUM,
            )
        )
    if _FILE.search(src):
        findings.append(_b("file-io", "Reads/writes local files.", Confidence.MEDIUM))

    return findings[:120]
