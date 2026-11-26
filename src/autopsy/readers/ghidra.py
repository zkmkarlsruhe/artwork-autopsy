"""The pyghidra-mcp ``DeepReader`` adapter — binary deep-read via the Ghidra side-car (DESIGN §4).

Implements the :class:`~autopsy.domain.ports.DeepReader` port: at the deep-read seam the pipeline
hands an OWN binary node (the entry ``.exe`` / a non-system ``.exe``) to this adapter, which drives
the configured **pyghidra-mcp** side-car (``Settings.sidecars.pyghidra_mcp_url``) to decompile it
and extract strings / imports / referenced resources / pseudocode as finished ``Finding`` objects.
Those re-enter the next build-graph as ``imports`` / ``reads`` / ``connects`` edges.

Lives in ``reason/`` (the RE/MCP layer) — but imports NO ``pydantic_ai``: the MCP call is a thin
JSON-RPC-over-HTTP client, lazily imported, so a slim build without an MCP client still loads this
module and degrades. (The PydanticAI-native MCP toolset wiring in ``pydanticai.py`` exposes the same
side-car to the THINK agent; THIS adapter is the deterministic, pipeline-driven deep-reader.)

GUARD (charter / STRUCTURAL_LOOP.md §5): if ``pyghidra_mcp_url`` is unset OR the server is
unreachable, every method DEGRADES to a single flagged ``re-deep-read`` note Finding — it NEVER
raises into the deterministic pipeline. System libraries are never decompiled (the caller filters by
node role; this adapter additionally refuses obvious system DLLs as defence-in-depth).
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import time
from pathlib import Path

from autopsy.config import Settings
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.phases.causal import record_decompile_results

_log = logging.getLogger(__name__)

#: Side-car-side budget for ONE function (the tool's own ``timeout_sec``).
_FUNC_TIMEOUT_S = 30
#: How many symbols to LIST before ranking. A real program has thousands (2506 in a small MFC
#: artwork), and listing only the first ``_MAX_FUNCTIONS`` of them meant ranking an already-truncated
#: slice — the selection never saw the functions it was supposed to choose between.
_SYMBOL_LIMIT = 5000

#: Name shapes Ghidra recovers for LIBRARY code, which is exactly what a conservation read does not
#: need: C runtime (``_memset``, ``__ftol``), MFC (``Afx*``, ``~CWnd``), and compiler-emitted
#: helpers. Ghidra's signature databases name these well and name the artwork's own code not at all,
#: so "has a name" is close to the OPPOSITE of "is the work" — the 857 named functions in that MFC
#: binary were almost entirely runtime. Ranked last, never dropped: a revival may still need to see
#: which runtime the work was built against.
_COMMODITY_FUNC_PREFIXES = ("_", "__", "afx", "~c", "std::", "operator", "@")

#: Labels GHIDRA generates when there is no symbol: not names at all, whatever they look like.
#: ``Catch_00414c24`` and ``Unwind_0043b950`` are compiler-emitted exception machinery that Ghidra
#: labels by address, and they arrived ranked as "named" — filling the entire decompile budget with
#: unwind stubs while the work's own code waited behind them. Measured on an MFC artwork: 200 of the
#: 200 selected functions were these.
_GENERATED_NAME_PREFIXES = (
    "fun_",
    "lab_",
    "sub_",
    "catch_",
    "unwind_",
    "thunk_",
    "switchd_",
    "cased_",
    "j_",
)
_COMMODITY_FUNC_SUBSTRINGS = ("::__", "_CxxThrow", "_amsg_", "crt", "malloc", "free", "memcpy")

#: Cap on functions asked of the side-car per binary — recon, not a full decompilation.
_MAX_FUNCTIONS = 200
#: Functions per decompile call: enough to amortise the round-trip, small enough that one bad batch
#: costs little.
_BATCH = 16
#: Wall-clock budget for the whole decompile of ONE binary. Ghidra can spend minutes on a single
#: pathological function; the watchdog restarts a wedged side-car, this stops us waiting for it.
_DECOMPILE_BUDGET_S = 240.0
#: Cap on recovered text kept per binary.
_MAX_SOURCE_CHARS = 2 * 1024 * 1024

#: Obvious Windows/system libraries we refuse to decompile even if asked (defence-in-depth — the
#: graph already routes only OWN binaries here; this is a second guard, DESIGN §4 "don't decompile
#: system libraries").
_SYSTEM_LIB_PREFIXES = (
    "kernel32",
    "user32",
    "gdi32",
    "ntdll",
    "advapi32",
    "msvcrt",
    "ole32",
    "shell32",
    "ws2_32",
    "comctl32",
    "comdlg32",
    "d3d",
    "opengl32",
    "winmm",
    "version",
)


def _is_system_lib(name: str) -> bool:
    low = Path(name).name.lower()
    return any(low.startswith(p) for p in _SYSTEM_LIB_PREFIXES)


#: Enough of the front of a file to reach the PE Optional-Header data directories (e_lfanew is a few
#: hundred bytes in even for oddly-linked images).
_PE_HEAD_BYTES = 4096


def refuse_reason(target: str) -> str | None:
    """Why ``target`` must NOT be handed to Ghidra — ``None`` when it may.

    THE shared gate in front of the pyghidra-mcp side-car: the deterministic ``GhidraDeepReader``
    asks it before decompiling, the Amiga m68k deep reader asks it before its ELF hand-off, and the
    analyst agent's MCP toolset asks it before an ``import_binary`` tool call reaches the side-car
    (``ai.pydanticai``). One gate, so a new call site cannot forget the rule. Both refusals are generic
    — a name prefix and header arithmetic, no artwork-specific knowledge:

      * an obvious Windows system library (``_SYSTEM_LIB_PREFIXES``) — commodity, never authored;
      * a MANAGED (.NET/CLR) PE — Ghidra sees only the tiny native stub, the real code is CIL and
        belongs to ``DotNetDeepReader``. Feeding one in is pure waste AND can wedge the side-car:
        on 2026-08-05 a managed Unity assembly the agent imported spun a Ghidra ``decompile`` child
        at 100% CPU for 29 days (the compose watchdog now restarts the side-car; this stops it
        being asked in the first place).

    An unreadable/absent path returns ``None`` — FAIL OPEN. This is a waste guard, not a trust
    boundary, and the side-car reads paths on its OWN filesystem, which need not be visible here.
    """
    if _is_system_lib(target):
        return "looks like a system library"
    try:
        with open(target, "rb") as fh:
            head = fh.read(_PE_HEAD_BYTES)
    except OSError:
        return None
    if head[:2] != b"MZ":
        return None
    from autopsy.runtime.models import pe_class

    if pe_class(head) == "pe.net":
        return "managed .NET PE — Ghidra sees only the native stub; the .NET deep-read owns this"
    return None


#: A bundled runtime's own folder layout: ``jre/bin``, ``jdk-17/lib``, a jlink ``runtime/bin``.
_RUNTIME_LAYOUT = re.compile(r"(?:^|/)(?:jre|jdk[^/]*|runtime)/(?:bin|lib)(?:/|$)", re.IGNORECASE)
#: Distinct binaries one VERSIONINFO vendor must sign before it reads as a bundled runtime.
_VENDOR_MIN_FILES = 3


def _vendor_of(f: Finding) -> str:
    v = f.detail.get("version") if isinstance(f.detail, dict) else None
    name = str(v.get("CompanyName") or "") if isinstance(v, dict) else ""
    return " ".join(name.split()).casefold() if "todo" not in name.casefold() else ""


def skip_reason(target: str, kb: IntakeReport) -> str | None:
    """Why ``target`` is commodity and not worth a Ghidra analysis — ``None`` when it may be read.

    The deterministic deep-read hands Ghidra every executable the graph ranks, and a bundled Java
    or .NET runtime is dozens of them (one work: 33 JRE DLLs and launchers, 3 copies each, 300 s
    apiece). Generic signals only, the work's own entry is never skipped:

      * the same bytes (or name + version) occur in other works of the corpus (prevalence);
      * the file sits in a subtree the scoping phase judged a bundled runtime / vendored library;
      * a runtime's folder layout (``jre/bin``, ``jdk*/lib``, ``runtime/bin``);
      * its VERSIONINFO vendor signs at least :data:`_VENDOR_MIN_FILES` binaries of the copy and
        is not the (known) vendor of the work's own entry (a runtime ships as a family of one
        vendor's DLLs).
    """
    from autopsy.domain.scoping import PREVALENCE_MIN_WORKS

    path = target.replace("\\", "/")

    def _is(rel: str) -> bool:
        rel = rel.replace("\\", "/").strip("/")
        return bool(rel) and (path == rel or path.endswith("/" + rel))

    entry = kb.entry_point.path if kb.entry_point is not None else ""
    if entry and _is(entry):
        return None
    if any(n >= PREVALENCE_MIN_WORKS and _is(m) for m, n in kb.member_prevalence.items()):
        return f"commodity: the same file occurs in {PREVALENCE_MIN_WORKS}+ other works"
    for sub in kb.opaque_subtrees:
        root = sub.root.replace("\\", "/").strip("/")
        if sub.opaque and root and ("/" + root + "/") in ("/" + path.lstrip("/")):
            return f"commodity: inside the bundled {sub.kind or 'runtime'} subtree {root}/"
    if _RUNTIME_LAYOUT.search(path):
        return "commodity: inside a bundled runtime's folder layout (jre/bin, jdk/lib, runtime/bin)"
    files: dict[str, set[str]] = {}
    mine = ""
    entry_vendor = ""
    for f in kb.findings:
        if f.kind != "toolchain" or not f.target_path or not (vendor := _vendor_of(f)):
            continue
        files.setdefault(vendor, set()).add(f.target_path)
        if _is(f.target_path) or Path(f.target_path).name == Path(path).name:
            mine = mine or vendor
        if entry and Path(f.target_path).name == Path(entry).name:
            entry_vendor = vendor
    # only against a KNOWN entry vendor: with none, three binaries of the artist's own studio would
    # read as a runtime family
    if (
        mine
        and entry_vendor
        and mine != entry_vendor
        and len(files.get(mine, ())) >= _VENDOR_MIN_FILES
    ):
        return f"commodity: one of {len(files[mine])} binaries of the vendor {mine!r}"
    return None


class SidecarError(RuntimeError):
    """The side-car ANSWERED, and the answer was an error (an MCP ``isError`` result, an import that
    queued nothing). Distinct from unreachable: the message is the side-car's own, and it is the
    reason the deep-read stops — immediately, not after the analysis poll runs out."""


def _flag_note(target: str, reason: str) -> list[Finding]:
    """A single FLAGGED note when the deep-read can't run — the graceful-degradation path."""
    return [
        Finding(
            kind="re-deep-read",
            layer=Layer.GUEST,
            summary=f"binary deep-read SKIPPED for {Path(target).name}: {reason}",
            detail={"target": Path(target).name, "status": "flagged", "reason": reason},
            evidence="pyghidra-mcp deep-read unavailable",
            source_tool="ghidra-deep-read (degraded)",
            confidence=Confidence.LOW,
            target_path=target,
        )
    ]


class NullDeepReader:
    """A DeepReader that is never available — the ``--no-llm`` / no-side-car default.

    ``available`` is ``False`` and ``deep_read_binary`` returns a flagged note, so the deterministic
    pipeline runs unchanged and the manifest carries an explicit "requires the side-car" flag.
    """

    @property
    def available(self) -> bool:
        return False

    @property
    def availability(self) -> tuple[bool, str]:
        """``(available?, reason)`` for the native path (the router's per-runtime map)."""
        return False, "no pyghidra-mcp side-car configured"

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        return _flag_note(target, "no pyghidra-mcp side-car configured")


class GhidraDeepReader:
    """Drives pyghidra-mcp to decompile an OWN binary -> Findings (DESIGN §4 ``decompile``).

    Construction never connects — ``available`` reflects only whether a URL is configured. The
    actual MCP call is made lazily in ``deep_read_binary`` and any failure (unreachable side-car,
    no MCP client installed, a tool error) is caught and degraded to a flagged note.
    """

    def __init__(self, settings: Settings) -> None:
        self._url = settings.sidecars.pyghidra_mcp_url

    @property
    def available(self) -> bool:
        return bool(self._url)

    @property
    def availability(self) -> tuple[bool, str]:
        """``(available?, reason)`` for the pyghidra-mcp side-car (the router's per-runtime map)."""
        if not self._url:
            return False, "pyghidra_mcp_url not configured"
        return True, f"pyghidra-mcp at '{self._url}'"

    def _mcp_url(self) -> str:
        """The streamable-HTTP MCP endpoint: the configured base URL with ``/mcp/`` appended.

        Delegates to the shared ``autopsy.mcp.streamable_http_url`` normaliser so this deterministic
        adapter and the THINK-agent toolset (``reason.pydanticai``) always address the SAME endpoint.
        """
        from autopsy.mcp import streamable_http_url

        return streamable_http_url(self._url)

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        if not self._url:
            _log.warning(
                "ghidra: no pyghidra-mcp side-car configured — %s deferred", Path(target).name
            )
            return _flag_note(target, "no pyghidra-mcp side-car configured")
        refused = refuse_reason(target) or skip_reason(target, kb)
        if refused:
            _log.info("ghidra deep-read REFUSED %s — %s", Path(target).name, refused)
            return _flag_note(target, f"refused: {refused}")
        digest = _sha1(target)
        if digest and (first := _BUDGET.read.get(digest)):
            return _flag_note(
                target,
                f"byte-identical to {Path(first).name}, which Ghidra read (or tried) once in this "
                "job; that result stands for this copy",
            )
        if _BUDGET.timeouts_in_a_row >= _MAX_CONSECUTIVE_TIMEOUTS:
            return _flag_note(
                target,
                f"the side-car finished none of the last {_BUDGET.timeouts_in_a_row} analyses "
                "(backlogged); the remaining binaries of this job are not queued",
            )
        if _BUDGET.left() <= 0:
            return _flag_note(
                target, f"the job's Ghidra time budget ({_JOB_BUDGET_S / 60:.0f} min) is used up"
            )
        if digest:
            _BUDGET.read[digest] = target
        _log.info("ghidra deep-read START %s via %s", Path(target).name, self._mcp_url())
        started = time.monotonic()
        try:
            findings = await self._decompile(target)
            # The typed decompile→causal channel: a `decompile` finding alone is invisible to the
            # causal pass, so the recovered tree would be written and never read.
            record_decompile_results(kb, findings)
        except SidecarError as exc:
            _log.warning(
                "ghidra deep-read FAILED for %s — side-car error: %s", Path(target).name, exc
            )
            return _flag_note(target, f"side-car error: {exc}")
        except Exception as exc:  # unreachable side-car / no client — DEGRADE, never crash
            _log.warning(
                "ghidra deep-read UNREACHABLE for %s (%s) — degrading to flagged note",
                Path(target).name,
                exc,
            )
            return _flag_note(target, f"side-car unreachable: {exc}")
        finally:
            _BUDGET.spent += time.monotonic() - started
        _log.info("ghidra deep-read END %s — %d finding(s)", Path(target).name, len(findings))
        return findings

    async def _decompile(self, target: str) -> list[Finding]:
        """Call pyghidra-mcp 0.2.2 over MCP-streamable-HTTP: import + read imports/strings.

        Lazily imports ``mcp`` (the official client). The real 0.2.2 tool surface (verified against
        the live side-car) is:

          * ``import_binary(binary_path)`` — QUEUES an async import; the binary then registers under
            a GENERATED id (``/<basename>-<hash>``) read back from ``list_project_binaries`` once
            Ghidra's analysis + string index finish (``analysis_complete`` + ``strings_indexed``).
          * ``list_imports(binary_name, query, offset, limit)`` — the PE import table
            (``{"imports": [{"name", "library"}, …]}``).
          * ``search_strings(binary_name, query, limit)`` — a SEMANTIC string search that REQUIRES a
            non-empty ``query`` (``{"strings": [{"value", "address", …}, …]}``); we sweep a small set
            of targeted queries (URL schemes, common resource extensions) to harvest endpoints +
            referenced files without dumping the whole string table.

        pyghidra-mcp reads ``binary_path`` from ITS OWN filesystem (the shared ``state`` volume), so
        ``target`` is passed through verbatim. Output is normalized into ``Finding`` objects the
        graph projects into imports / connects / reads edges.
        """
        name = await self._import_and_wait(target)
        if name is None:
            return _flag_note(target, "side-car analysis did not complete in time")

        findings: list[Finding] = []
        try:
            imports = await self._call(
                "list_imports", {"binary_name": name, "limit": _IMPORTS_LIMIT}
            )
            findings += _imports_to_findings(target, imports)
        except SidecarError as exc:  # strings + pseudo-C below are still worth having
            _log.warning("ghidra: list_imports failed for %s (%s)", Path(target).name, exc)
        findings += await self._harvest_strings(target, name)
        findings += await self._recover_pseudo_c(target, name)
        if not findings:
            _log.warning("ghidra: side-car returned no structural facts for %s", Path(target).name)
            return _flag_note(target, "side-car returned no structural facts")
        _log.info("ghidra deep-read on %s produced %d finding(s)", Path(target).name, len(findings))
        return findings

    async def _recover_pseudo_c(self, target: str, binary: str) -> list[Finding]:
        """Decompile the binary into a persisted pseudo-C tree -> the ``decompile`` handback.

        Until now this reader asked the side-car for imports and strings and never for CODE, so a
        native artwork yielded a list of DLLs, a handful of URLs, and nothing readable — while
        ``decompile_function`` sat available in the same side-car. The recovered tree enters the
        source inventory (``phases/causal.py``) like any other decompiled output.

        What it is and is not: a compiler destroyed the authored names and comments, so this is
        Ghidra's reading of the machine code — ``FUN_00401000``, ``iVar1`` — and it will never
        return the artist's vocabulary the way a Max patcher or a Director movie does. It is worth
        having for control flow, for what the entry point actually reaches, and as something a
        conservator can read at all. Named functions are decompiled FIRST: a symbol that survived
        (an export, a debug name) carries more meaning per byte of budget than an anonymous one.

        Bounded three ways (function count, wall clock, recovered text) and degrading: a side-car
        that refuses or times out costs this step, never the imports and strings above.
        """
        try:
            functions = await self._function_names(binary)
        except Exception as exc:  # the structural facts already gathered must survive this
            _log.warning("ghidra: could not list functions for %s (%s)", Path(target).name, exc)
            return []
        if not functions:
            return []
        order = {n: i for i, n in enumerate(_rank_functions(sorted({n for n, _ in functions})))}
        functions = sorted(functions, key=lambda f: order[f[0]])[:_MAX_FUNCTIONS]
        try:
            source, decompiled = await self._pseudo_c(binary, functions)
        except Exception as exc:
            _log.warning("ghidra: decompile failed for %s (%s)", Path(target).name, exc)
            return []
        if not source.strip():
            return []
        from autopsy.readers._analysis_root import analysis_root

        try:
            srcdir = analysis_root(target, "native") / "src"
            srcdir.mkdir(parents=True, exist_ok=True)
            out = srcdir / (Path(target).name + ".c")
            out.write_text(source, encoding="utf-8")
        except OSError as exc:
            _log.warning("ghidra: could not persist pseudo-C for %s (%s)", Path(target).name, exc)
            return []
        # Count with the SAME rule the ranking uses: a Ghidra address label (`Catch_00414c24`) is
        # not a symbol, and counting it as one made the summary claim 200 named functions for a
        # binary that has two.
        named = sum(1 for name, _ in functions if _has_real_symbol(name))
        return [
            Finding(
                kind="decompile",
                layer=Layer.GUEST,
                summary=f"{Path(target).name}: Ghidra recovered {decompiled} function(s) of "
                f"pseudo-C ({named} with a surviving symbol name, the rest anonymous) "
                f"into {srcdir.name}/",
                detail={
                    "from": Path(target).name,
                    "outdir": str(srcdir),
                    "path": str(out),
                    "runtime": "native",
                    "tool": "ghidra (pseudo-C via pyghidra-mcp)",
                    "functions_listed": len(functions),
                    "functions_decompiled": decompiled,
                    "named_functions": named,
                    "note": "compiled code: the authored names and comments were destroyed at build "
                    "time. Read this for control flow and reachability, not for the artist's hand.",
                },
                evidence=f"decompile_function over {len(functions)} symbol(s)",
                source_tool="ghidra-deep-read (pseudo-C)",
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        ]

    async def _import_and_wait(self, target: str) -> str | None:
        """Import ``target`` into the side-car project and block until Ghidra has finished analysis +
        string indexing -> the project's GENERATED binary id, or ``None`` if the analysis overran
        :data:`_ANALYSIS_TIMEOUT_S`.

        Shared by the native deep-read and the Amiga m68k path (:mod:`autopsy.readers.amiga`), which
        must not re-implement the poll loop. A side-car that ANSWERS with an error — the path is not
        visible to it, no Ghidra loader claims the file — raises :class:`SidecarError` at once with
        its own message; only a genuinely slow analysis waits out the deadline.
        """
        # Each MCP call uses its OWN short-lived streamable-HTTP session. Holding ONE session open
        # across Ghidra's (~tens-of-seconds) first-import analysis poll makes the idle streamable-HTTP
        # connection drop → an anyio "unhandled errors in a TaskGroup" teardown. Short calls + a
        # plain ``asyncio.sleep`` between polls (no live connection during the wait) is robust.
        import asyncio

        # IDEMPOTENT import: reuse a binary already imported + analysed (faster + avoids a re-import).
        content_id = _content_id(target)
        name = await self._project_binary_id(target, ready_only=True, content_id=content_id)
        if name is not None:
            _log.info("ghidra REUSE %s — already imported + analysed", Path(target).name)
            return name
        if _BUDGET.timeouts_in_a_row >= _MAX_CONSECUTIVE_TIMEOUTS or _BUDGET.left() <= 0:
            _log.info("ghidra SKIP %s — side-car backlogged or job budget spent", Path(target).name)
            return None  # every caller (the Amiga reader too) stops queueing here
        if (content_id or target) in _TIMED_OUT:  # overran once in this job: never wait again
            _log.info("ghidra SKIP %s — analysis timed out earlier in this job", Path(target).name)
            return None
        timeout = _analysis_timeout(target)
        _log.info(
            "ghidra IMPORT %s — queuing analysis (up to %.0fs)",
            Path(target).name,
            timeout,
        )
        queued = await self._call("import_binary", {"binary_path": target})
        # pyghidra-mcp SKIPS a file no Ghidra loader claims (a raw blob only ``BinaryLoader`` would
        # take) and says so in the result. Without this check the poll below burns the full
        # _ANALYSIS_TIMEOUT_S waiting for an import that was never queued. An unparseable result
        # leaves queued_count None, which falls through to the poll — the old, safe behaviour.
        result = _tool_json(queued)
        if result.get("queued_count") == 0:
            skipped = result.get("skipped")
            reasons = (
                [str(s.get("reason")) for s in skipped if isinstance(s, dict) and s.get("reason")]
                if isinstance(skipped, list)
                else []
            )
            raise SidecarError(
                f"import not queued: {'; '.join(reasons) or result.get('message') or 'no reason given'}"
            )
        # Bound on WALL-CLOCK elapsed, not cumulative sleep: each _project_binary_id poll is an MCP
        # round-trip that itself takes time, so summing _POLL_INTERVAL_S undercounts real elapsed and
        # a slow analysis overruns the budget. time.monotonic() measures the true deadline.
        start = time.monotonic()
        while True:
            name = await self._project_binary_id(target, ready_only=True, content_id=content_id)
            waited = time.monotonic() - start
            if name is not None:
                _log.info("ghidra ANALYSED %s after %.0fs (id %s)", Path(target).name, waited, name)
                _BUDGET.timeouts_in_a_row = 0
                return name
            if waited >= timeout:
                _log.warning(
                    "ghidra TIMEOUT %s — analysis did not complete in %.0fs",
                    Path(target).name,
                    timeout,
                )
                _TIMED_OUT.add(content_id or target)
                _BUDGET.slow.add(_size_class(target))
                _BUDGET.timeouts_in_a_row += 1
                return None
            await asyncio.sleep(_POLL_INTERVAL_S)

    async def _function_names(self, binary: str) -> list[tuple[str, str]]:
        """Every function symbol Ghidra recovered as ``(name, ref)``, capped at :data:`_SYMBOL_LIMIT`.

        ``ref`` is what ``decompile_function`` is asked for: the ADDRESS when the side-car gives one,
        else the name. A name is not a key — C++ overloads and same-named methods of different
        classes (``Bot`` six times, ``set_dir_0`` twice) come back "Ambiguous match" or "not found",
        which on one Mach-O binary left 1 of 200 functions decompiled. An address is unique.

        ``search_symbols_by_name`` takes a case-insensitive REGEX; ``.`` matches any symbol, which is
        how the tool is asked for "all of them" (there is no bare list-functions tool). A stripped
        Amiga binary has no symbol table, so these are Ghidra's own ``FUN_<addr>`` labels — generic,
        which is the point: no name list, no format assumption.
        """
        res = await self._call(
            "search_symbols_by_name",
            {"binary_name": binary, "query": ".", "functions_only": True, "limit": _SYMBOL_LIMIT},
        )
        symbols = _tool_json(res).get("symbols")
        names: list[tuple[str, str]] = []
        for sym in symbols if isinstance(symbols, list) else []:
            if isinstance(sym, dict) and isinstance(sym.get("name"), str) and sym["name"]:
                addr = sym.get("address")
                names.append((sym["name"], addr if isinstance(addr, str) and addr else sym["name"]))
        return names[:_SYMBOL_LIMIT]

    async def _pseudo_c(self, binary: str, functions: list[tuple[str, str]]) -> tuple[str, int]:
        """Decompile ``functions`` in batches -> ``(concatenated pseudo-C, functions recovered)``.

        Three independent bounds, because this is the step that can run away: a per-function budget
        the side-car enforces, a wall-clock budget across batches, and a cap on the text kept. A
        batch that errors is skipped rather than sinking the whole tree — partial recovered source is
        worth far more than none.
        """
        chunks: list[str] = []
        total = 0
        recovered = 0
        started = time.monotonic()
        limit = min(_DECOMPILE_BUDGET_S, _BUDGET.left())  # never past the job's Ghidra budget
        for i in range(0, len(functions), _BATCH):
            if time.monotonic() - started >= limit or total >= _MAX_SOURCE_CHARS:
                _log.warning(
                    "ghidra: decompile budget reached after %d/%d function(s)",
                    recovered,
                    len(functions),
                )
                break
            batch = functions[i : i + _BATCH]
            # An address query comes back named `<name>-<address>`; map it to the bare name.
            label = {ref: name for name, ref in batch}
            try:
                res = await self._call(
                    "decompile_function",
                    {
                        "binary_name": binary,
                        "name_or_address": [ref for _, ref in batch],
                        "timeout_sec": _FUNC_TIMEOUT_S,
                    },
                )
            except Exception as exc:  # one bad batch never sinks the harvest
                _log.debug("ghidra: decompile batch %r failed (%s) — skipping", batch[:1], exc)
                continue
            for row in _tool_rows(res):
                code = row.get("code")
                if not isinstance(code, str) or not code.strip():
                    continue  # a per-function error arrives as an empty body + an 'error' field
                row_name = str(row.get("name") or "")
                name = label.get(row_name) or label.get(row_name.rsplit("-", 1)[-1], row_name)
                chunks.append(annotate_pseudo_c(code.rstrip(), name))
                total += len(code)
                recovered += 1
        return "\n\n".join(chunks) + ("\n" if chunks else ""), recovered

    async def _call(self, tool: str, args: dict[str, object]) -> object:
        """One MCP tool call over a FRESH short-lived streamable-HTTP session (connect → call → close).

        Short sessions sidestep the streamable-HTTP idle-drop that a single long-lived session hits
        during Ghidra's first-import analysis poll (the anyio TaskGroup teardown error).
        """
        import inspect as _inspect

        from mcp import ClientSession  # type: ignore[import-not-found]  # lazy: optional client dep
        from mcp.client import streamable_http as _sh  # type: ignore[import-not-found]

        from autopsy.mcp import local_host_client

        connect = getattr(_sh, "streamable_http_client", None) or _sh.streamablehttp_client
        url = self._mcp_url()
        # Same DNS-rebinding workaround as the analyst toolset: a Host-rewriting httpx client so a
        # side-car with a frozen localhost-only allowlist (pyghidra-mcp) accepts us instead of
        # 421-ing. The SDK ships two connect helpers with different client seams — one takes a prebuilt
        # ``http_client``, the other an ``httpx_client_factory`` — so route the client to whichever
        # this version exposes. None → the connect helper's own default client.
        client = local_host_client(url)
        params = set(_inspect.signature(connect).parameters)
        if client is not None and "http_client" in params:
            cm = connect(url, http_client=client)  # type: ignore[call-arg]  # kwarg only passed when the runtime signature has it
        elif client is not None and "httpx_client_factory" in params:
            cm = connect(url, httpx_client_factory=lambda **_kw: client)  # type: ignore[arg-type]  # factory shim for the older streamablehttp_client signature
        else:
            cm = connect(url)

        async def _do() -> object:
            async with (
                cm as (read, write, _),  # type: ignore[arg-type]
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                res = await session.call_tool(tool, args)
            # A tool that raised server-side (file not visible, binary not found) comes back as a
            # NORMAL result with ``isError`` set and the exception text as content. Read as JSON it is
            # just ``{}`` — which is how an invisible path used to look like a slow analysis.
            if getattr(res, "isError", False):
                raise SidecarError(f"{tool}: {_tool_text(res).strip()[:500] or 'error, no text'}")
            return res

        # Bound the WHOLE round-trip (connect + initialize + call): a hang anywhere in here must not
        # wedge the deep-read. On timeout wait_for cancels ``_do``, unwinding the ``async with`` so
        # the transport is torn down; the TimeoutError degrades to a flagged note in the caller.
        return await asyncio.wait_for(_do(), timeout=_CALL_TIMEOUT_S)

    async def _project_binary_id(
        self, target: str, *, ready_only: bool, content_id: str | None = None
    ) -> str | None:
        """The GENERATED id of ``target`` in the project, if present.

        Matched by ``file_path`` OR by the side-car's own content id (:func:`_content_id`). The
        content match is the one that matters on every run after the first: pyghidra-mcp keys a
        program on ``<basename>-<sha1 prefix>``, so the same bytes imported from a NEW job path reopen
        the existing program — whose ``file_path`` stays the FIRST job's path. Matching on the path
        alone, every re-run of a work waited out the full analysis deadline for a program that had
        been analysed days earlier.

        ``import_binary`` is async: the binary first appears with ``analysis_complete``/
        ``strings_indexed`` false (``list_imports``/``search_strings`` error until both are true), so
        with ``ready_only`` we only return the id once it is fully analysed + string-indexed.
        """
        result = await self._call("list_project_binaries", {})
        programs = _tool_json(result).get("programs")
        for prog in programs if isinstance(programs, list) else []:
            if not isinstance(prog, dict):
                continue
            name = str(prog.get("name") or "")
            same_content = content_id is not None and name.rsplit("/", 1)[-1] == content_id
            if not (same_content or _same_binary(str(prog.get("file_path", "")), target)):
                continue
            if ready_only and not (prog.get("analysis_complete") and prog.get("strings_indexed")):
                continue
            return name or None
        return None

    async def _harvest_strings(self, target: str, name: str) -> list[Finding]:
        """Sweep targeted ``search_strings`` queries → endpoint + file-reference Findings.

        ``search_strings`` REQUIRES a non-empty query, so we issue a small fixed set of probes (URL
        schemes + common resource extensions) and union the hits, then run the same URL/filename
        extraction the strings path always used. The string index can lag the analysis flag by a
        moment, so a transient "incomplete" error per query is swallowed (best-effort harvest).
        """
        values: set[str] = set()
        for query in _STRING_QUERIES:
            try:
                res = await self._call(
                    "search_strings", {"binary_name": name, "query": query, "limit": _STRINGS_LIMIT}
                )
            except Exception as exc:  # one bad query never sinks the harvest — keep sweeping
                _log.debug("ghidra: search_strings query %r failed (%s) — skipping", query, exc)
                continue
            strings = _tool_json(res).get("strings")
            for s in strings if isinstance(strings, list) else []:
                if isinstance(s, dict) and isinstance(s.get("value"), str):
                    values.add(s["value"])
        return _strings_to_findings(target, "\n".join(sorted(values)))


#: How many import-table rows to pull (native-GL-exe alone has ~404 — generous, the side-car paginates).
_IMPORTS_LIMIT = 2000
#: Per-query string-search cap (semantic top-K) — kept small; the queries are targeted.
_STRINGS_LIMIT = 200
#: Targeted ``search_strings`` probes — URL schemes + common referenced-resource extensions. The
#: index needs a non-empty query, so we sweep these and union the hits (cheap, deterministic).
_STRING_QUERIES: tuple[str, ...] = (
    "http",
    "https",
    "ftp",
    "://",
    "www.",
    ".com",
    ".txt",
    ".ini",
    ".cfg",
    ".dat",
    ".dll",
    ".dir",
    ".dcr",
    ".swf",
    ".jpg",
    ".png",
    ".mov",
    ".wav",
)
#: How long to wait for Ghidra's analysis + string index before degrading to a flagged note.
_ANALYSIS_TIMEOUT_S = 300.0
#: The wait for a file of a type and size class that has already overrun once in this job. The
#: side-car analyses one import at a time, and a timed-out import keeps running there, so the next
#: similar file mostly waits behind it: measured on one work, 33 x 300 s in a row, small DLLs included.
_LOWERED_TIMEOUT_S = 60.0
#: Wall-clock budget for ALL Ghidra work of one job (every analysis wait + decompile, whichever
#: phase or tool asks). Past it every further binary gets a flagged note at once.
_JOB_BUDGET_S = 20 * 60.0
#: Consecutive timeouts after which the side-car counts as backlogged for the rest of the job.
_MAX_CONSECUTIVE_TIMEOUTS = 3
#: Binaries (content id) whose analysis overran :data:`_ANALYSIS_TIMEOUT_S` in this process (one
#: job). Without it every later deep-read of the same file re-queued it and waited the full budget
#: again: bench, one .jnilib, 12 x 300 s.
_TIMED_OUT: set[str] = set()


class _JobBudget:
    """Per-process (= per-job) Ghidra accounting: time spent, slow file classes, the run of
    consecutive timeouts, and which contents were already read (by sha1 -> the path read)."""

    def __init__(self) -> None:
        self.spent = 0.0
        self.slow: set[tuple[str, int]] = set()
        self.timeouts_in_a_row = 0
        self.read: dict[str, str] = {}

    def left(self) -> float:
        return _JOB_BUDGET_S - self.spent


_BUDGET = _JobBudget()


def _reset_job_state() -> None:
    """A fresh job (tests; the runner starts one process per job)."""
    global _BUDGET
    _TIMED_OUT.clear()
    _BUDGET = _JobBudget()


def _size_class(target: str) -> tuple[str, int]:
    """(suffix, power-of-two size bucket): what "a similar file" means for the lowered timeout."""
    try:
        size = os.path.getsize(target)
    except OSError:
        size = 0
    return Path(target).suffix.lower(), max(size, 1).bit_length()


def _analysis_timeout(target: str) -> float:
    full = _LOWERED_TIMEOUT_S if _size_class(target) in _BUDGET.slow else _ANALYSIS_TIMEOUT_S
    return max(0.0, min(full, _BUDGET.left()))


_POLL_INTERVAL_S = 2.0
#: Hard bound on ANY single MCP round-trip (connect + initialize + call). The analysis poll loop's
#: 300s deadline only governs the sleep BETWEEN polls — without this, one wedged ``call_tool`` (dead
#: sidecar / stuck JVM) blocks the deep-read forever and the poll deadline can never fire.
_CALL_TIMEOUT_S = 120.0


#: String literals and API calls worth naming in a function header. Kept generic: any quoted literal
#: and any CamelCase/underscore call that is not the function itself.
_C_STRING_RE = re.compile(r'"([^"\\\n]{4,80})"')
_C_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{3,40})\s*\(")
_CONTEXT_MAX = 6
#: C keywords and decompiler idioms that LOOK like calls to a regex. Without this the context header
#: of an anonymous function reads "calls: while", which is worse than saying nothing: it spends the
#: reader's attention on syntax instead of on what the function reaches for.
_C_NON_CALLS = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "switch",
        "case",
        "return",
        "sizeof",
        "do",
        "goto",
        "break",
        "continue",
        "typedef",
        "struct",
        "union",
        "enum",
        "static",
        "const",
        "void",
        "int",
        "char",
        "long",
        "short",
        "float",
        "double",
        "unsigned",
        "signed",
        "uint",
        "undefined",
        "undefined1",
        "undefined2",
        "undefined4",
        "undefined8",
        "code",
        "halt_baddata",
    }
)


def annotate_pseudo_c(code: str, name: str) -> str:
    """Prefix one decompiled function with the literals and calls it uses.

    The names a compiler destroyed cannot be recovered — but what a function TOUCHES survives in the
    code, and that is usually what a conservator needs: ``FUN_00401710`` says nothing,
    ``FUN_00401710`` next to ``"Cannot open movie file"`` and ``CreateFileA`` says what it is for.
    Deterministic and additive: the pseudo-C itself is untouched, so nothing is invented and nothing
    is renamed in the side-car's project.
    """
    strings = list(dict.fromkeys(_C_STRING_RE.findall(code)))[:_CONTEXT_MAX]
    calls = [
        c
        for c in dict.fromkeys(_C_CALL_RE.findall(code))
        if c != name and not c.isupper() and c.lower() not in _C_NON_CALLS
    ]
    # A call to another anonymous function is a fact about the graph, not about this function's
    # purpose — the graph edge carries it better than a context line would.
    calls = [c for c in calls if not c.lower().startswith(("fun_", "thunk_fun_"))][:_CONTEXT_MAX]
    if not strings and not calls:
        return code
    header = [f"/* {name} — recovered context (literals + calls this function uses):"]
    for lit in strings:
        header.append(f' *   string: "{lit}"')
    if calls:
        header.append(f" *   calls:  {', '.join(calls)}")
    header.append(" */")
    return "\n".join(header) + "\n" + code


def _is_commodity_function(name: str) -> bool:
    """Whether a recovered function name looks like runtime/library code rather than the work."""
    low = name.lower()
    if any(low.startswith(p) for p in _COMMODITY_FUNC_PREFIXES):
        return True
    return any(sub.lower() in low for sub in _COMMODITY_FUNC_SUBSTRINGS)


def _has_real_symbol(name: str) -> bool:
    """Whether a function name came from the BINARY rather than from Ghidra labelling an address.

    The distinction the ranking and the summary must share: `CheckError` survived the build,
    `Catch_00414c24` and `FUN_00401710` did not exist until Ghidra invented them.
    """
    low = name.lower()
    return not any(low.startswith(p) for p in _GENERATED_NAME_PREFIXES)


def _rank_functions(names: list[str]) -> list[str]:
    """Order functions by how likely they are to BE the artwork, best first.

    Three tiers, and the middle one is counter-intuitive: an anonymous ``FUN_<addr>`` outranks a
    named runtime helper. Ghidra's signature databases recognise the C runtime and MFC and name them
    precisely; the artwork's own code has no signature to match and stays anonymous. So a name is
    evidence of COMMODITY here, not of authorship — the opposite of the usual assumption, and worth
    stating because the first version of this ranking sorted named-first and filled its whole budget
    with ``_memset`` and ``AfxGetThread``.

    1. named, not commodity — an export or surviving symbol from the work itself;
    2. anonymous — ``FUN_*`` and every other GHIDRA-GENERATED label (``Catch_``, ``Unwind_``,
       ``LAB_``, ``thunk_``…): unnamed code, and therefore probably the work's own;
    3. named commodity — runtime and framework, kept last so a revival can still see them.
    """

    def tier(name: str) -> int:
        if not _has_real_symbol(name):
            return 1  # Ghidra made this label up; it is anonymous code, not a symbol
        return 2 if _is_commodity_function(name) else 0

    return sorted(names, key=lambda n: (tier(n), n))


def _tool_text(result: object) -> str:
    """Best-effort flatten of an MCP CallToolResult's content into text (client-shape-agnostic)."""
    content = getattr(result, "content", None) or []
    parts: list[str] = []
    for item in content:
        text = getattr(item, "text", None)
        if isinstance(text, str):
            parts.append(text)
    return "\n".join(parts)


def _tool_json(result: object) -> dict[str, object]:
    """Parse an MCP tool result's text content as JSON (pyghidra-mcp 0.2.2 returns JSON blobs)."""
    import json

    text = _tool_text(result).strip()
    if not text:
        return {}
    try:
        data = json.loads(text)
    except ValueError as exc:
        _log.debug("ghidra: side-car returned non-JSON tool result (%s)", exc)
        return {}
    return data if isinstance(data, dict) else {}


def _tool_rows(result: object) -> list[dict[str, object]]:
    """Rows from an MCP tool result whose payload is a LIST of objects (``decompile_function``
    returns one entry per requested function).

    ``_tool_json`` only handles the single-object shape. A list-returning tool reaches the client in
    one of two shapes depending on SDK version — a single content item holding a JSON array (possibly
    wrapped as ``{"result": [...]}``), or one content item PER element — so parse each item on its own
    instead of flattening to text first. Anything unparseable is skipped, never raised.
    """
    import json

    rows: list[dict[str, object]] = []
    for item in getattr(result, "content", None) or []:
        text = getattr(item, "text", None)
        if not isinstance(text, str) or not text.strip():
            continue
        try:
            data = json.loads(text)
        except ValueError:
            continue
        if isinstance(data, dict) and isinstance(data.get("result"), list):
            data = data["result"]
        if isinstance(data, dict):
            rows.append(data)
        elif isinstance(data, list):
            rows.extend(r for r in data if isinstance(r, dict))
    return rows


def _content_id(target: str) -> str | None:
    """pyghidra-mcp's program id for ``target``: ``<basename>-<first 6 hex of sha1(bytes)>``.

    The side-car's ``PyGhidraContext._gen_unique_bin_name`` — mirrored, not imported, because it
    lives in the side-car. Different bytes under the same basename get different ids, so this never
    aliases two members; ``None`` when the file is not readable here (path match only, as before).
    """
    digest = _sha1(target)
    return f"{Path(target).name}-{digest[:6]}" if digest else None


def _sha1(target: str) -> str | None:
    """sha1 of ``target``'s bytes, ``None`` when it is not readable here."""
    sha1 = hashlib.sha1()
    try:
        with open(target, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 16), b""):
                sha1.update(chunk)
    except OSError:
        return None
    return sha1.hexdigest()


def _same_binary(file_path: str, target: str) -> bool:
    """Whether a project entry's ``file_path`` is the binary we imported — keyed on the FULL path, never
    the basename: two different members with the same basename (``a/setup.exe`` vs ``b/setup.exe``) must
    NOT alias, or reused analysis findings attach to the WRONG binary. A path-form mismatch degrades to a
    fresh re-import (safe/slower), never a wrong-attach."""
    if not file_path:
        return False
    return file_path == target or os.path.normpath(file_path) == os.path.normpath(target)


def _imports_to_findings(target: str, result: object) -> list[Finding]:
    """pyghidra-mcp ``list_imports`` → a guest-layer ``dependency`` Finding (feeds ``imports`` edges).

    The 0.2.2 shape is ``{"imports": [{"name", "library"}, …]}``; the graph's dependency edges are
    keyed on the imported LIBRARY (DLL) names, so we surface the distinct libraries as ``needs`` and
    keep the per-library function lists in ``imports`` (the fidelity heuristics read ``timeGetTime``
    etc. out of there).
    """
    data = _tool_json(result)
    rows = data.get("imports") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return []
    by_lib: dict[str, list[str]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        lib = str(row.get("library") or "").strip()
        fn = str(row.get("name") or "").strip()
        if not lib:
            continue
        by_lib.setdefault(lib, [])
        if fn:
            by_lib[lib].append(fn)
    if not by_lib:
        return []
    libs = sorted(by_lib)
    return [
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary=f"{Path(target).name}: ghidra import table ({len(libs)} librar(ies))",
            detail={
                "from": Path(target).name,
                "needs": libs,
                "imports": {lib: sorted(set(fns)) for lib, fns in by_lib.items()},
                "format": "pe",
                "via": "ghidra",
            },
            evidence=f"pyghidra-mcp list_imports ({len(rows)} entries)",
            source_tool="ghidra-deep-read (pyghidra-mcp)",
            confidence=Confidence.HIGH,
            target_path=target,
        )
    ]


def _strings_to_findings(target: str, text: str) -> list[Finding]:
    """Harvested strings → referenced-resource / endpoint Findings (feed reads/connects edges)."""
    if not text:
        return []
    url_re = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s\"'<>)\]]+", re.IGNORECASE)
    file_re = re.compile(r"\b[\w\-]+\.[A-Za-z0-9]{1,5}\b")
    urls = sorted({u for u in url_re.findall(text) if len(u) > len("http://")})
    refs = sorted({m for m in file_re.findall(text) if m.lower() != Path(target).name.lower()})
    findings: list[Finding] = []
    for url in urls:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"endpoint in {Path(target).name} (ghidra): {url}",
                detail={
                    "url": url,
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive",
                },
                evidence="pyghidra-mcp search_strings",
                source_tool="ghidra-deep-read (pyghidra-mcp)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    if refs:
        findings.append(
            Finding(
                kind="file-reference",
                layer=Layer.GUEST,
                summary=f"{Path(target).name} references {len(refs)} filename(s) (ghidra)",
                detail={"from": Path(target).name, "references": refs, "via": "ghidra"},
                evidence="pyghidra-mcp search_strings",
                source_tool="ghidra-deep-read (pyghidra-mcp)",
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
    return findings


def build_deep_reader(settings: Settings) -> GhidraDeepReader | NullDeepReader:
    """Build the DeepReader for the run: the real Ghidra reader when a URL is configured, else null.

    Either satisfies the ``DeepReader`` port; the null reader keeps the deterministic / ``--no-llm``
    path fully functional (it just emits the flagged "requires side-car" note).
    """
    if settings.sidecars.pyghidra_mcp_url:
        return GhidraDeepReader(settings)
    return NullDeepReader()


__all__ = [
    "GhidraDeepReader",
    "NullDeepReader",
    "SidecarError",
    "build_deep_reader",
    "refuse_reason",
]
