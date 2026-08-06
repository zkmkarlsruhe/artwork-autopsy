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
import logging
import os
import re
import time
from pathlib import Path

from autopsy.config import Settings
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer

_log = logging.getLogger(__name__)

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
        if _is_system_lib(target):
            _log.info("ghidra deep-read REFUSED %s — system library", Path(target).name)
            return _flag_note(target, "refused: looks like a system library")
        _log.info("ghidra deep-read START %s via %s", Path(target).name, self._mcp_url())
        try:
            findings = await self._decompile(target)
        except (
            Exception
        ) as exc:  # unreachable side-car / no client / tool error — DEGRADE, never crash
            _log.warning(
                "ghidra deep-read UNREACHABLE for %s (%s) — degrading to flagged note",
                Path(target).name,
                exc,
            )
            return _flag_note(target, f"side-car unreachable: {exc}")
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
        # Each MCP call uses its OWN short-lived streamable-HTTP session. Holding ONE session open
        # across Ghidra's (~tens-of-seconds) first-import analysis poll makes the idle streamable-HTTP
        # connection drop → an anyio "unhandled errors in a TaskGroup" teardown. Short calls + a
        # plain ``asyncio.sleep`` between polls (no live connection during the wait) is robust.
        import asyncio

        # IDEMPOTENT import: reuse a binary already imported + analysed (faster + avoids a re-import).
        name = await self._project_binary_id(target, ready_only=True)
        if name is not None:
            _log.info("ghidra REUSE %s — already imported + analysed", Path(target).name)
        else:
            _log.info(
                "ghidra IMPORT %s — queuing analysis (up to %.0fs)",
                Path(target).name,
                _ANALYSIS_TIMEOUT_S,
            )
            await self._call("import_binary", {"binary_path": target})
            # Bound on WALL-CLOCK elapsed, not cumulative sleep: each _project_binary_id poll is an MCP
            # round-trip that itself takes time, so summing _POLL_INTERVAL_S undercounts real elapsed and
            # a slow analysis overruns the budget. time.monotonic() measures the true deadline.
            start = time.monotonic()
            while True:
                name = await self._project_binary_id(target, ready_only=True)
                waited = time.monotonic() - start
                if name is not None:
                    _log.info(
                        "ghidra ANALYSED %s after %.0fs (id %s)", Path(target).name, waited, name
                    )
                    break
                if waited >= _ANALYSIS_TIMEOUT_S:
                    break
                await asyncio.sleep(_POLL_INTERVAL_S)
        if name is None:
            _log.warning(
                "ghidra TIMEOUT %s — analysis did not complete in %.0fs",
                Path(target).name,
                _ANALYSIS_TIMEOUT_S,
            )
            return _flag_note(target, "side-car analysis did not complete in time")

        findings: list[Finding] = []
        imports = await self._call("list_imports", {"binary_name": name, "limit": _IMPORTS_LIMIT})
        findings += _imports_to_findings(target, imports)
        findings += await self._harvest_strings(target, name)
        if not findings:
            _log.warning("ghidra: side-car returned no structural facts for %s", Path(target).name)
            return _flag_note(target, "side-car returned no structural facts")
        _log.info("ghidra deep-read on %s produced %d finding(s)", Path(target).name, len(findings))
        return findings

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
                return await session.call_tool(tool, args)

        # Bound the WHOLE round-trip (connect + initialize + call): a hang anywhere in here must not
        # wedge the deep-read. On timeout wait_for cancels ``_do``, unwinding the ``async with`` so
        # the transport is torn down; the TimeoutError degrades to a flagged note in the caller.
        return await asyncio.wait_for(_do(), timeout=_CALL_TIMEOUT_S)

    async def _project_binary_id(self, target: str, *, ready_only: bool) -> str | None:
        """The GENERATED id of ``target`` in the project (matched by ``file_path``), if present.

        ``import_binary`` is async: the binary first appears with ``analysis_complete``/
        ``strings_indexed`` false (``list_imports``/``search_strings`` error until both are true), so
        with ``ready_only`` we only return the id once it is fully analysed + string-indexed.
        """
        result = await self._call("list_project_binaries", {})
        programs = _tool_json(result).get("programs")
        for prog in programs if isinstance(programs, list) else []:
            if not isinstance(prog, dict):
                continue
            if not _same_binary(str(prog.get("file_path", "")), target):
                continue
            if ready_only and not (prog.get("analysis_complete") and prog.get("strings_indexed")):
                continue
            name = prog.get("name")
            return str(name) if name else None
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
_POLL_INTERVAL_S = 2.0
#: Hard bound on ANY single MCP round-trip (connect + initialize + call). The analysis poll loop's
#: 300s deadline only governs the sleep BETWEEN polls — without this, one wedged ``call_tool`` (dead
#: sidecar / stuck JVM) blocks the deep-read forever and the poll deadline can never fire.
_CALL_TIMEOUT_S = 120.0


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


__all__ = ["GhidraDeepReader", "NullDeepReader", "build_deep_reader"]
