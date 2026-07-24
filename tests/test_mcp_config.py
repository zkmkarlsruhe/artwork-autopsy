"""MCP server CONFIG (charter rule #3): ``autopsy.mcp.configured_servers`` returns the right
plain SPECs from ``SidecarSettings`` — empty when URLs are unset, one per configured MCP URL —
and stays framework-free (no ``pydantic_ai`` import). No live MCP server is touched here; this
asserts only the config contract that ``reason.pydanticai`` consumes.
"""

from __future__ import annotations

import ast
from pathlib import Path

from autopsy.config import SidecarSettings
from autopsy.mcp import (
    MCPServer,
    configured_servers,
    local_host_client,
    local_host_header,
    streamable_http_url,
)

_MCP_INIT = Path(__file__).resolve().parent.parent / "src" / "autopsy" / "mcp" / "__init__.py"


def test_no_servers_when_urls_unset() -> None:
    """Default ``SidecarSettings`` (both MCP URLs ``None``) -> empty list (standalone slim run)."""
    assert configured_servers(SidecarSettings()) == []


def test_pyghidra_only() -> None:
    """Only ``pyghidra_mcp_url`` set -> exactly one pyghidra-mcp spec carrying that URL."""
    sidecars = SidecarSettings(pyghidra_mcp_url="http://ghidra:8080/mcp")
    servers = configured_servers(sidecars)

    assert [s.name for s in servers] == ["pyghidra-mcp"]
    assert servers[0].url == "http://ghidra:8080/mcp"
    assert isinstance(servers[0], MCPServer)


def test_radare2_only() -> None:
    """Only ``radare2_mcp_url`` set -> exactly one radare2-mcp spec carrying that URL."""
    sidecars = SidecarSettings(radare2_mcp_url="http://r2:9090/mcp")
    servers = configured_servers(sidecars)

    assert [s.name for s in servers] == ["radare2-mcp"]
    assert servers[0].url == "http://r2:9090/mcp"


def test_both_configured() -> None:
    """Both URLs set -> one spec per configured MCP URL, in declaration order."""
    sidecars = SidecarSettings(
        pyghidra_mcp_url="http://ghidra:8080/mcp",
        radare2_mcp_url="http://r2:9090/mcp",
    )
    servers = configured_servers(sidecars)

    assert [s.name for s in servers] == ["pyghidra-mcp", "radare2-mcp"]
    assert [s.url for s in servers] == ["http://ghidra:8080/mcp", "http://r2:9090/mcp"]


def test_jvm_sidecars_do_not_produce_mcp_servers() -> None:
    """Non-MCP side-cars (JHOVE/Tika HTTP services) never become MCP specs."""
    sidecars = SidecarSettings(
        jhove_url="http://jhove:8000",
        tika_url="http://tika:9998",
    )
    assert configured_servers(sidecars) == []


def test_servers_are_plain_specs() -> None:
    """The returned specs are the plain ``MCPServer`` dataclass — config only, no framework binding.

    ``reason.pydanticai`` turns these into PydanticAI toolsets; ``mcp/`` only carries config.
    """
    sidecars = SidecarSettings(pyghidra_mcp_url="http://ghidra:8080/mcp")
    server = configured_servers(sidecars)[0]

    # The spec exposes exactly the config fields the reason adapter reads (``server.url``), and is
    # frozen (immutable config). No PydanticAI types involved.
    assert server.name and server.url and server.description
    assert type(server).__module__ == "autopsy.mcp"


def test_streamable_http_url_is_canonical_no_slash_path() -> None:
    """``streamable_http_url`` targets the no-slash ``/mcp`` path FastMCP actually serves.

    A trailing slash 307-redirects and the redirect Location is built from the (Host-rewritten)
    request, so we must address the canonical path directly. Idempotent across all suffix forms.
    """
    assert streamable_http_url("http://pyghidra-mcp:8000") == "http://pyghidra-mcp:8000/mcp"
    assert streamable_http_url("http://pyghidra-mcp:8000/") == "http://pyghidra-mcp:8000/mcp"
    assert streamable_http_url("http://pyghidra-mcp:8000/mcp") == "http://pyghidra-mcp:8000/mcp"
    assert streamable_http_url("http://pyghidra-mcp:8000/mcp/") == "http://pyghidra-mcp:8000/mcp"


def test_local_host_header_overrides_to_localhost_port() -> None:
    """The Host override targets ``localhost:<port>`` so a localhost-frozen MCP allowlist accepts us;
    a URL with no port yields ``{}`` (nothing to override)."""
    assert local_host_header("http://pyghidra-mcp:8000/mcp") == {"host": "localhost:8000"}
    assert local_host_header("http://ghidra:9999") == {"host": "localhost:9999"}
    assert local_host_header("http://ghidra/mcp") == {}
    assert local_host_header(None) == {}


async def test_local_host_client_hook_rewrites_host_per_request() -> None:
    """``local_host_client`` builds an httpx client whose request hook rewrites Host to localhost:port
    (per-request, so TCP still dials the real host); no port → ``None`` (default transport)."""
    client = local_host_client("http://pyghidra-mcp:8000/mcp")
    assert client is not None
    try:
        # Drive the registered request hook over a real (unsent) request and assert the rewrite.
        import httpx

        request = httpx.Request("POST", "http://pyghidra-mcp:8000/mcp")
        for hook in client.event_hooks["request"]:
            await hook(request)
        assert request.headers["Host"] == "localhost:8000"
    finally:
        await client.aclose()
    assert local_host_client("http://ghidra/mcp") is None  # no port → nothing to override


def test_mcp_package_imports_no_pydantic_ai() -> None:
    """The import-ban (charter rule #1): ``mcp/`` must not import ``pydantic_ai`` in any form.

    Static AST scan (no execution) — the binding to PydanticAI MCP toolsets lives only in
    ``reason.pydanticai``.
    """
    tree = ast.parse(_MCP_INIT.read_text(encoding="utf-8"))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)

    assert not any(name.split(".")[0] == "pydantic_ai" for name in imported), imported
