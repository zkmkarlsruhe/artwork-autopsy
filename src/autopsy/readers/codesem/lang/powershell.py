"""PowerShell behaviour analyzers — the QUERY-FIRST port of the PowerShell coverage of the old regex
``static/tools/script_behavior.py`` scanner.

Reads what a ``.ps1`` source member DOES and lifts the identity-defining mechanics
``domain.behavior._lift_code_semantics`` turns into behaviour-map nodes (same shape as the
perl / bash / lua ports):

  * ``network-call`` — a web cmdlet (``Invoke-WebRequest``/``iwr``/``Invoke-RestMethod``/``irm``/
    ``Start-BitsTransfer`` + the ``curl``/``wget`` aliases), a ``New-Object … WebClient``/``Net.Sockets``,
    and a ``.DownloadString``/``.DownloadFile``/``.OpenRead``/``.UploadString`` .NET method call. A
    literal ``http(s)://`` URL rides in ``detail['host']`` (``nethost`` — NEVER a regex). causal owns
    the URL ENDPOINT; this owns the call BEHAVIOUR.
  * ``shells-out`` — ``Start-Process`` (``saps``), ``Invoke-Expression`` (``iex`` — a dynamic-code
    sink), ``Invoke-Item`` (``ii``), and the call operators ``& <cmd>`` / ``. <script>``. A
    script-looking target becomes ``detail['ref']``/``argv_script`` so the causal linker welds it.
  * ``input`` — the automatic variables ``$args`` / ``$input`` / ``$MyInvocation`` (argv-equivalent)
    and ``Read-Host`` (interactive input).
  * ``file-io`` — ``Get-Content`` (``gc``/``cat``/``type``), ``Set-Content`` (``sc``), ``Out-File``,
    ``Add-Content`` (``ac``) — reads/writes local files.

  ``process-control`` is DELIBERATELY absent: a ``.ps1`` spawns via ``Start-Process``/``&`` (which is
  ``shells-out``), not a native ``fork``. The old regex scanner detected no ``process-control`` on
  PowerShell source either — nothing to reproduce.

Doctrine (the perl.py / bash.py / lua.py exemplars, copied):
  * LOCATION lives in ``codesem/queries/powershell/*.scm`` — tree-sitter queries, STRUCTURAL
    predicates only (``#eq?`` / ``#any-of?``); ``#match?`` (regex) is BANNED. PowerShell command names
    are case-INsensitive, so the name membership test is RESOLUTION in Python (over the lower-cased
    resolved name), exactly as the bash ``_INTERPRETERS`` rule is.
  * DATAFLOW / resolution stays here — reading the command's argument text, extracting a host
    (``nethost`` — urllib.parse), classifying a cmdlet/method name. No ``re``.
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

_VIA = "code-semantics-powershell"

#: file extensions that mark an invoked target as naming a script/binary → a weldable ``ref``.
_REF_EXTS = (".ps1", ".psm1", ".bat", ".cmd", ".exe", ".sh", ".py", ".pl", ".vbs", ".js")
#: web cmdlets (+ the curl/wget aliases) → a network reach. Lower-cased membership (case-insensitive).
_NET_CMDLETS = {
    "invoke-webrequest",
    "iwr",
    "invoke-restmethod",
    "irm",
    "start-bitstransfer",
    "curl",
    "wget",
}
#: .NET method names that perform a network transfer (``$wc.DownloadString(url)`` …).
_NET_METHODS = {
    "downloadstring",
    "downloadfile",
    "downloaddata",
    "openread",
    "uploadstring",
    "uploadfile",
    "uploaddata",
    "getresponse",
    "getstream",
}
#: shell-out cmdlets: process launch + the dynamic-code (``iex``) + item-open sinks. Lower-cased.
_SHELL_CMDLETS = {"start-process", "saps", "invoke-expression", "iex", "invoke-item", "ii"}
#: file cmdlets (read/write local files). Lower-cased membership.
_FILE_CMDLETS = {
    "get-content",
    "gc",
    "cat",
    "type",
    "set-content",
    "sc",
    "out-file",
    "add-content",
    "ac",
    "export-csv",
    "import-csv",
}
#: automatic input variables (argv-equivalent). Lower-cased (``$Args`` == ``$args``).
_INPUT_VARS = {"$args", "$input", "$myinvocation"}
#: HTTP verbs a ``-Method`` parameter may name.
_HTTP_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
#: .NET transfer methods whose verb is fixed by the method name — a Download*/OpenRead/GetResponse is a
#: GET, an Upload* a POST (the WebClient contract). Lower-cased membership.
_NET_GET_METHODS = {
    "downloadstring",
    "downloadfile",
    "downloaddata",
    "openread",
    "getresponse",
    "getstream",
}
_NET_POST_METHODS = {"uploadstring", "uploadfile", "uploaddata"}


def _dash_method(text: str) -> str:
    """The verb of a ``-Method POST`` parameter in a cmdlet's argument text, else ``""`` — a token scan
    over the located command text (pure Python; no regex). ``-Method:POST`` (colon form) is handled."""
    toks = text.replace(":", " ").split()
    for i, tok in enumerate(toks):
        if tok.lower() == "-method" and i + 1 < len(toks):
            verb = toks[i + 1].strip("\"'`").upper()
            if verb in _HTTP_VERBS:
                return verb
    return ""


def _request_gloss(text: str) -> str:
    """A cheap request-options gloss from a cmdlet's argument text — a ``-Body`` and/or ``-Headers``
    parameter (presence, not value). ``""`` when neither is named."""
    low = text.lower()
    bits: list[str] = []
    if "-body" in low or "-infile" in low:
        bits.append("sends a body")
    if "-headers" in low:
        bits.append("sets headers")
    return "; ".join(bits)


# ── small resolution helpers (operate ON the located captures — never LOCATE) ─────────────────────
def _cmd_args_text(parsed: P.ParsedSource, cmd: Any, name_node: Any) -> str:
    """A command's argument text — the command's full text minus the leading command name."""
    full = parsed.text(cmd).strip()
    name = parsed.text(name_node).strip()
    if full.lower().startswith(name.lower()):
        return full[len(name) :].strip()
    return full


def _script_ref(text: str) -> str:
    """The first whitespace-token of ``text`` that names a script/binary, else ``""``."""
    for tok in text.replace("&", " ").split():
        low = tok.strip("\"'`").lower()
        if low.endswith(_REF_EXTS):
            return tok.strip("\"'`")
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
    """One ``behavior`` CodeFact with the PowerShell detail schema (behaviour_kind + mechanism + …)."""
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
def network_calls(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Web cmdlets, ``New-Object … WebClient``, and ``.Download*``/``.Upload*`` .NET methods →
    ``network-call``. causal owns the URL ENDPOINT; this owns the BEHAVIOUR (a hosted call is NOT
    deduped against causal's endpoint). De-dup is EXACT identity WITHIN this analyzer."""
    records: list[
        tuple[int, int, str, str, str, str]
    ] = []  # (byte, line, mech, host, method, request)
    for _, caps in Q.matches(parsed, "commands"):
        if "cmd" not in caps:
            continue
        cmd = caps["cmd"][0]
        name = parsed.text(caps["name"][0]).strip()
        low = name.lower()
        cmd_text = parsed.text(cmd)
        full_low = cmd_text.lower()
        host = NH.host_in(cmd_text)
        if low in _NET_CMDLETS:
            # a web cmdlet defaults to GET; ``-Method POST`` overrides it (both determinable).
            method = _dash_method(cmd_text) or "GET"
            records.append(
                (cmd.start_byte, parsed.line(cmd), name, host, method, _request_gloss(cmd_text))
            )
        elif low == "new-object" and (
            "webclient" in full_low or "net.sockets" in full_low or "webrequest" in full_low
        ):
            # a client CONSTRUCTION names no verb (the transfer verb rides on the later method call).
            records.append(
                (cmd.start_byte, parsed.line(cmd), "New-Object (Net client)", host, "", "")
            )
    for _, caps in Q.matches(parsed, "invoke"):
        call = caps["call"][0]
        method_name = parsed.text(caps["method"][0]).strip()
        low_m = method_name.lower()
        if low_m in _NET_METHODS:
            host = NH.host_in(parsed.text(call))
            verb = (
                "GET"
                if low_m in _NET_GET_METHODS
                else ("POST" if low_m in _NET_POST_METHODS else "")
            )
            records.append((call.start_byte, parsed.line(call), f".{method_name}", host, verb, ""))

    facts: list[CodeFact] = []
    seen: set[tuple[str, str, int]] = set()  # EXACT identity: (mechanism, host, byte)
    for byte, line, mech, host, method, request in sorted(records):
        key = (mech, host, byte)
        if key in seen:
            continue
        seen.add(key)
        extra: dict[str, object] = {}
        if method:
            extra["method"] = method
        if request:
            extra["request"] = request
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
                extra=extra,
            )
        )
    return facts


def shells_out(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``Start-Process`` / ``Invoke-Expression`` (``iex``) / ``Invoke-Item`` + the call operators
    ``& <cmd>`` / ``. <script>`` → ``shells-out`` (a script target → ``ref``/``argv_script``)."""
    records: list[tuple[int, int, str, str]] = []  # (byte, line, mechanism, command)
    for _, caps in Q.matches(parsed, "commands"):
        if "cmd" in caps:
            cmd = caps["cmd"][0]
            name = parsed.text(caps["name"][0]).strip()
            if name.lower() in _SHELL_CMDLETS:
                records.append(
                    (
                        cmd.start_byte,
                        parsed.line(cmd),
                        name,
                        _cmd_args_text(parsed, cmd, caps["name"][0]),
                    )
                )
        elif "invok" in caps:
            node = caps["invok"][0]
            op = parsed.text(caps["op"][0]).strip()
            target = parsed.text(caps["op_target"][0]).strip().strip("\"'`")
            mech = "call-operator (&)" if op == "&" else "dot-source (.)"
            records.append((node.start_byte, parsed.line(node), mech, target))

    facts: list[CodeFact] = []
    seen: set[tuple[str, str]] = set()  # EXACT identity: (mechanism, command)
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
    return facts


def input_sources(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``$args`` / ``$input`` / ``$MyInvocation`` (argv-equivalent) + ``Read-Host`` → ONE ``input``
    behaviour aggregating the distinct mechanisms."""
    mechs: dict[str, tuple[int, int]] = {}  # mechanism -> (byte, line), first occurrence

    def _note(mech: str, byte: int, line: int) -> None:
        prev = mechs.get(mech)
        if prev is None or byte < prev[0]:
            mechs[mech] = (byte, line)

    for var in Q.captures(parsed, "variables").get("var", []):
        name = parsed.text(var).strip()
        if name.lower() in _INPUT_VARS:
            _note(name, var.start_byte, parsed.line(var))
    for _, caps in Q.matches(parsed, "commands"):
        if "cmd" in caps and parsed.text(caps["name"][0]).strip().lower() == "read-host":
            cmd = caps["cmd"][0]
            _note("Read-Host", cmd.start_byte, parsed.line(cmd))

    if not mechs:
        return []
    ordered = sorted(mechs.items(), key=lambda kv: kv[1][0])
    names = [m for m, _ in ordered]
    return [
        _fact(
            behavior_kind="input",
            mechanism=", ".join(names),
            summary="Reads input (" + ", ".join(names) + ") — arguments / interactive.",
            member=member,
            line=ordered[0][1][1],
            confidence="medium",
            extra={"mechanisms": names},
        )
    ]


def file_io(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """``Get-Content`` / ``Set-Content`` / ``Out-File`` / ``Add-Content`` (+ aliases) → ONE aggregated
    ``file-io`` presence behaviour."""
    mechs: dict[str, tuple[int, int]] = {}  # mechanism -> (byte, line), first occurrence
    for _, caps in Q.matches(parsed, "commands"):
        if "cmd" not in caps:
            continue
        name = parsed.text(caps["name"][0]).strip()
        if name.lower() in _FILE_CMDLETS:
            cmd = caps["cmd"][0]
            prev = mechs.get(name)
            if prev is None or cmd.start_byte < prev[0]:
                mechs[name] = (cmd.start_byte, parsed.line(cmd))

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


#: Auto-discovered registry: language id -> analyzers. The grammar id is ``powershell``.
def authored(parsed: P.ParsedSource, member: str) -> list[CodeFact]:
    """Source comments -> the artist's own words (``artist-note``). The structural query locates each
    comment; :mod:`authored_common` strips the lead + classifies the note_kind (author / copyright /
    contact / description / comment) by substring — no regex."""
    return AC.comment_notes(parsed, member)


ANALYZERS: dict[str, list[Any]] = {
    "powershell": [network_calls, shells_out, input_sources, file_io, authored],
}

__all__ = ["ANALYZERS", "file_io", "input_sources", "network_calls", "shells_out"]
