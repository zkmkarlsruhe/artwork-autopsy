"""MCP server CONFIG (charter rule #3): which MCP servers + their URLs/commands — not an isolation layer.

MCP is consumed via PydanticAI's NATIVE toolsets (idiomatic; charter rule #3). This package is
just where the server config lives. Fan-out P3 adds the concrete toolset wiring inside
``autopsy.ai.pydanticai`` (the only ``pydantic_ai`` consumer), reading these definitions.

Servers (MODELS.md §2, DESIGN §4 ``decompile``): pyghidra-mcp (headless Ghidra + JVM, side-car),
radare2-mcp, binwalk, filesystem. They run as docker-compose side-cars, reached over their URLs.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass

from autopsy.config import SidecarSettings

_log = logging.getLogger("autopsy.mcp")

#: Hard bound on a one-shot ``call_tool`` round-trip (connect + initialize + call). Without it a
#: slow/broken side-car (e.g. a wedged wayback CDX host) hangs the analyst loop indefinitely — the
#: caller ``_prognose_archives`` awaits this unwrapped.
_CALL_TIMEOUT_S = 60.0


@dataclass(frozen=True, slots=True)
class MCPServer:
    """A declared MCP server: how the reason adapter reaches it."""

    name: str
    url: str | None = None
    command: tuple[str, ...] = ()
    description: str = ""


def streamable_http_url(base_url: str | None) -> str:
    """Normalise a side-car base URL to its streamable-HTTP MCP endpoint (the ``/mcp`` path).

    FastMCP servers (pyghidra-mcp, wayback-mcp) SERVE the streamable transport at ``/mcp`` and
    Starlette 307-redirects the trailing-slash ``/mcp/`` to it. We target the canonical no-slash path
    directly: the redirect is otherwise a problem when a client rewrites the Host header (see
    ``local_host_client``) — the server builds the redirect ``Location`` from the (overridden) Host,
    sending the client to ``localhost`` instead of the side-car. The config carries the bare service
    URL (``http://pyghidra-mcp:8000``); we strip any existing ``/mcp`` suffix and re-append it exactly
    once (idempotent). Single source of truth for the deterministic ``reason.ghidra`` adapter and the
    THINK-agent toolset in ``reason.pydanticai`` (they MUST address the same endpoint — charter #3).
    """
    base = (base_url or "").rstrip("/")
    if base.endswith("/mcp"):
        base = base[: -len("/mcp")]
    return f"{base}/mcp"


def local_host_client(url: str | None) -> object | None:
    """An ``httpx.AsyncClient`` that rewrites the request ``Host`` header to ``localhost:<port>``.

    Companion to :func:`local_host_header`: some MCP side-cars (``clearbluejar/pyghidra-mcp``) run an
    MCP SDK that froze a localhost-only DNS-rebinding allowlist at import (before the CLI rebinds to
    ``0.0.0.0``), so a request arriving with a compose-DNS ``Host`` (``pyghidra-mcp:8000``) is
    rejected with ``421 Misdirected Request`` mid-session. We satisfy the allowlist with a per-REQUEST
    Host rewrite via an event hook — a client-level default Host header instead breaks connection
    routing, and the rewrite must NOT change which host TCP dials. Passed as the ``http_client`` of
    the MCP transport (both the analyst ``MCPToolset`` and the ``reason.ghidra`` short session).
    Harmless to a side-car that does NOT enforce the check (our ``wayback-mcp`` binds ``0.0.0.0`` →
    protection off → the Host header is ignored). Returns ``None`` when there is no port to override
    or ``httpx`` is unavailable — the caller then builds the transport with its default client.
    """
    header = local_host_header(url)
    if not header:
        return None
    try:
        import httpx  # noqa: TID251
    except Exception:
        return None
    host = header["host"]

    async def _set_host(request: object) -> None:
        request.headers["Host"] = host  # type: ignore[attr-defined]

    return httpx.AsyncClient(event_hooks={"request": [_set_host]})


def local_host_header(url: str | None) -> dict[str, str]:
    """The ``Host`` header that satisfies the MCP SDK's DNS-rebinding allowlist for a local side-car.

    The MCP SDK's ``TransportSecurityMiddleware`` validates the HTTP ``Host`` header. When a FastMCP
    server is constructed with the DEFAULT host (``127.0.0.1``) — as ``clearbluejar/pyghidra-mcp``
    does at import time, BEFORE its CLI rebinds the socket to ``0.0.0.0`` — the SDK freezes a
    localhost-only allowlist (``127.0.0.1:*`` / ``localhost:*`` / ``[::1]:*``). Reached over a compose
    service DNS name the Host header is e.g. ``pyghidra-mcp:8000``, which the allowlist rejects with
    ``421 Misdirected Request`` — and the failure surfaces INSIDE the agent/tool call, sinking an
    otherwise-good analyst session. Sending the Host as ``localhost:<port>`` satisfies the allowlist
    while TCP still routes via the URL's real host. It is harmless to a server that does NOT enforce
    the check (our ``wayback-mcp`` binds ``0.0.0.0`` → protection off → the Host header is ignored).

    Returns ``{}`` when the URL has no parseable port (nothing to override safely).
    """
    from urllib.parse import urlparse

    port = urlparse(url or "").port
    return {"host": f"localhost:{port}"} if port else {}


async def call_tool(url: str | None, tool_name: str, arguments: dict) -> dict | None:
    """One-shot MCP tool call to a streamable-HTTP side-car — for a CHEAP deterministic tool the
    analyst wants WITHOUT spawning a sub-agent (e.g. ``wayback_prognosis`` triage before the slow
    per-URL resolve). Opens a short ClientSession over the SAME normalised ``/mcp`` endpoint + Host
    rewrite the analyst toolset uses, calls the tool, and returns its structured/text result as a
    dict. Best-effort: returns ``None`` on any transport/parse failure (the caller degrades)."""
    if not url:
        return None
    endpoint = streamable_http_url(url)
    hdr = local_host_header(url)
    headers = {"Host": hdr["host"]} if hdr.get("host") else {}
    try:
        import json  # stdlib

        from mcp import ClientSession
        from mcp.client.streamable_http import streamablehttp_client
    except Exception:
        return None

    async def _do() -> object:
        async with (
            streamablehttp_client(endpoint, headers=headers) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            return await session.call_tool(tool_name, arguments)

    try:
        # Bound the whole round-trip so a wedged side-car can't hang the analyst loop.
        result = await asyncio.wait_for(_do(), timeout=_CALL_TIMEOUT_S)
        structured = getattr(result, "structuredContent", None)
        if isinstance(structured, dict):
            return structured
        for block in getattr(result, "content", None) or []:
            text = getattr(block, "text", None)
            if text:
                try:
                    return json.loads(text)
                except Exception:
                    return {"text": text}
        return {}
    except Exception as exc:  # transport/parse/timeout — degrade, but NOT silently
        _log.warning("MCP call_tool %s @ %s failed: %s", tool_name, endpoint, exc)
        return None


def configured_servers(sidecars: SidecarSettings) -> list[MCPServer]:
    """Build the MCP server list from settings (only those with a configured URL).

    Fan-out P3 turns these into PydanticAI ``toolsets`` inside ``reason.pydanticai``.
    """
    servers: list[MCPServer] = []
    if sidecars.pyghidra_mcp_url:
        servers.append(
            MCPServer(
                name="pyghidra-mcp",
                url=sidecars.pyghidra_mcp_url,
                description="Headless Ghidra decompile (DESIGN §4).",
            )
        )
    if sidecars.radare2_mcp_url:
        servers.append(
            MCPServer(
                name="radare2-mcp",
                url=sidecars.radare2_mcp_url,
                description="radare2 RE server (MODELS.md §2).",
            )
        )
    if sidecars.wayback_mcp_url:
        servers.append(
            MCPServer(
                name="wayback-mcp",
                url=sidecars.wayback_mcp_url,
                description="Internet Archive Wayback (CDX / availability / raw-fetch) — the "
                "wayback specialist resolves a dead artwork endpoint's original response.",
            )
        )
    return servers
