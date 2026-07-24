"""Tests for the pyghidra-mcp ``GhidraDeepReader`` adapter against a FAKE MCP surface (P1a).

These pin the adapter to the REAL pyghidra-mcp 0.2.2 tool contract (verified live against the
side-car): ``import_binary(binary_path)`` queues an async import; the binary registers under a
GENERATED id read back from ``list_project_binaries`` once ``analysis_complete`` + ``strings_indexed``
are both true; ``list_imports`` returns ``{"imports": [{"name","library"}, …]}``; ``search_strings``
requires a non-empty ``query`` and returns ``{"strings": [{"value", …}, …]}``. The adapter must also
append ``/mcp/`` to the configured base URL and keep the degrade-to-flagged-note contract.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from autopsy.config import Settings
from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.reason.ghidra import GhidraDeepReader, _imports_to_findings, _strings_to_findings


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _result(payload: dict[str, Any]) -> SimpleNamespace:
    """Shape an MCP CallToolResult: ``.content`` is a list of items with a ``.text`` JSON blob."""
    return SimpleNamespace(content=[SimpleNamespace(text=json.dumps(payload))])


class _FakeSession:
    """A fake pyghidra-mcp 0.2.2 streamable-HTTP session recording the calls the adapter makes."""

    def __init__(self, generated_id: str, file_path: str) -> None:
        self._id = generated_id
        self._file_path = file_path
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self._list_calls = 0

    async def initialize(self) -> None:
        pass

    async def call_tool(self, name: str, args: dict[str, Any] | None = None) -> SimpleNamespace:
        args = args or {}
        self.calls.append((name, args))
        if name == "import_binary":
            return _result({"queued_count": 1, "queued_paths": [args["binary_path"]]})
        if name == "list_project_binaries":
            self._list_calls += 1
            # First poll: registered but NOT yet analysed (mirrors the real async import).
            ready = self._list_calls >= 2
            return _result(
                {
                    "programs": [
                        {
                            "name": self._id,
                            "file_path": self._file_path,
                            "analysis_complete": ready,
                            "strings_indexed": ready,
                        }
                    ]
                }
            )
        if name == "list_imports":
            assert args["binary_name"] == self._id
            return _result(
                {
                    "imports": [
                        {"name": "glBegin", "library": "OPENGL32.DLL"},
                        {"name": "timeGetTime", "library": "WINMM.DLL"},
                        {"name": "InternetOpenA", "library": "WININET.DLL"},
                    ]
                }
            )
        if name == "search_strings":
            assert args["binary_name"] == self._id
            assert args.get("query"), "search_strings requires a non-empty query"
            if args["query"] == ".txt":
                return _result({"strings": [{"value": "params208.txt", "address": "0x1"}]})
            if args["query"] in ("http", "https", "://"):
                return _result(
                    {"strings": [{"value": "http://192.168.122.1/?q=1", "address": "0x2"}]}
                )
            return _result({"strings": []})
        raise AssertionError(f"unexpected tool call {name!r}")


@pytest.fixture
def _patched(monkeypatch: pytest.MonkeyPatch) -> _FakeSession:
    """Patch the lazy MCP client imports so ``_decompile`` drives the fake session."""
    target = "/state/jobs/recon/rec208_full_screen_rel.exe"
    session = _FakeSession(generated_id="/rec208_full_screen_rel.exe-397b1d", file_path=target)

    class _FakeConnCtx:
        async def __aenter__(self) -> tuple[object, object, object]:
            return (object(), object(), object())

        async def __aexit__(self, *exc: object) -> None:
            pass

    class _FakeSessionCtx:
        async def __aenter__(self) -> _FakeSession:
            return session

        async def __aexit__(self, *exc: object) -> None:
            pass

    import mcp
    import mcp.client.streamable_http as sh

    monkeypatch.setattr(mcp, "ClientSession", lambda *a, **k: _FakeSessionCtx(), raising=False)
    monkeypatch.setattr(sh, "streamablehttp_client", lambda url: _FakeConnCtx(), raising=False)
    # Stash the URL the adapter would connect to for the /mcp/ assertion.
    session.calls.append(("__url__", {}))  # placeholder; real URL checked via _mcp_url below
    return session


def _reader(url: str | None = "http://pyghidra-mcp:8000") -> GhidraDeepReader:
    s = Settings()
    s.sidecars.pyghidra_mcp_url = url
    return GhidraDeepReader(s)


def test_mcp_url_appends_path() -> None:
    """The configured bare service URL gets the no-slash ``/mcp`` path appended (idempotently).

    No trailing slash: FastMCP serves the transport at ``/mcp`` and 307-redirects ``/mcp/`` — and
    that redirect is poisoned once the client rewrites the Host header (see local_host_client), so we
    address the canonical path directly.
    """
    assert _reader("http://pyghidra-mcp:8000")._mcp_url() == "http://pyghidra-mcp:8000/mcp"
    assert _reader("http://pyghidra-mcp:8000/")._mcp_url() == "http://pyghidra-mcp:8000/mcp"
    assert _reader("http://pyghidra-mcp:8000/mcp/")._mcp_url() == "http://pyghidra-mcp:8000/mcp"
    assert _reader("http://pyghidra-mcp:8000/mcp")._mcp_url() == "http://pyghidra-mcp:8000/mcp"


@pytest.mark.asyncio
async def test_deep_read_drives_real_0_2_2_tool_contract(_patched: _FakeSession) -> None:
    """import_binary → poll for the generated id → list_imports + search_strings → Findings."""
    reader = _reader()
    target = "/state/jobs/recon/rec208_full_screen_rel.exe"
    findings = await reader.deep_read_binary(target, _kb())

    called = [name for name, _ in _patched.calls]
    assert "import_binary" in called
    assert "list_project_binaries" in called  # the generated-id read-back
    assert "list_imports" in called
    assert "search_strings" in called

    # import_binary used binary_path (NOT path/import_program).
    imp = next(a for n, a in _patched.calls if n == "import_binary")
    assert imp == {"binary_path": target}

    kinds = {f.kind for f in findings}
    assert "dependency" in kinds  # the import table
    assert "dead-link" in kinds  # the harvested endpoint
    dep = next(f for f in findings if f.kind == "dependency")
    assert set(dep.detail["needs"]) == {"OPENGL32.DLL", "WINMM.DLL", "WININET.DLL"}
    assert dep.detail["format"] == "pe"
    link = next(f for f in findings if f.kind == "dead-link")
    assert link.detail["url"] == "http://192.168.122.1/?q=1"
    ref = next(f for f in findings if f.kind == "file-reference")
    assert "params208.txt" in ref.detail["references"]


def test_imports_parses_0_2_2_shape() -> None:
    """``list_imports`` JSON → a dependency Finding keyed on the distinct libraries (PE format)."""
    result = SimpleNamespace(
        content=[
            SimpleNamespace(
                text=json.dumps(
                    {
                        "imports": [
                            {"name": "glBegin", "library": "OPENGL32.DLL"},
                            {"name": "glEnd", "library": "OPENGL32.DLL"},
                            {"name": "timeGetTime", "library": "WINMM.DLL"},
                        ]
                    }
                )
            )
        ]
    )
    out = _imports_to_findings("/x/app.exe", result)
    assert len(out) == 1
    assert set(out[0].detail["needs"]) == {"OPENGL32.DLL", "WINMM.DLL"}
    assert out[0].detail["imports"]["OPENGL32.DLL"] == ["glBegin", "glEnd"]
    assert out[0].detail["format"] == "pe"


def test_strings_harvest_extracts_urls_and_refs() -> None:
    """Harvested string values → dead-link (URL) + file-reference Findings."""
    out = _strings_to_findings("/x/app.exe", "http://example.com/api\nparams208.txt\nsplash.jpg")
    kinds = {f.kind for f in out}
    assert kinds == {"dead-link", "file-reference"}


@pytest.mark.asyncio
async def test_unset_url_degrades_to_flagged_note() -> None:
    """No configured side-car URL → a single flagged ``re-deep-read`` note, never a raise."""
    reader = _reader(url=None)
    out = await reader.deep_read_binary("/state/jobs/x/app.exe", _kb())
    assert len(out) == 1
    assert out[0].kind == "re-deep-read"
    assert out[0].detail["status"] == "flagged"


@pytest.mark.asyncio
async def test_unreachable_sidecar_degrades_to_flagged_note(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A configured-but-unreachable side-car degrades to a flagged note (charter guard), no raise."""

    async def _boom(self: GhidraDeepReader, target: str) -> list[Any]:
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(GhidraDeepReader, "_decompile", _boom, raising=True)
    reader = _reader()
    out = await reader.deep_read_binary("/state/jobs/x/app.exe", _kb())
    assert len(out) == 1
    assert out[0].kind == "re-deep-read"
    assert "unreachable" in out[0].detail["reason"]


@pytest.mark.asyncio
async def test_system_lib_is_refused() -> None:
    """An obvious system DLL is refused up-front (defence-in-depth), degrading to a flagged note."""
    reader = _reader()
    out = await reader.deep_read_binary("/state/jobs/x/KERNEL32.DLL", _kb())
    assert len(out) == 1
    assert out[0].kind == "re-deep-read"
    assert "system library" in out[0].detail["reason"]


@pytest.mark.asyncio
async def test_analysis_timeout_degrades_to_flagged_note(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When the side-car never reports ``analysis_complete`` in time → a flagged note, no raise."""
    import autopsy.reason.ghidra as ghidra_mod

    # Shrink the poll window so the test doesn't actually wait 300s.
    monkeypatch.setattr(ghidra_mod, "_ANALYSIS_TIMEOUT_S", 0.05, raising=True)
    monkeypatch.setattr(ghidra_mod, "_POLL_INTERVAL_S", 0.01, raising=True)

    calls: list[str] = []

    class _NeverReadySession:
        async def initialize(self) -> None:
            pass

        async def call_tool(
            self, name: str, args: dict[str, Any] | None = None
        ) -> SimpleNamespace:
            calls.append(name)
            if name == "import_binary":
                return _result({"queued_count": 1})
            if name == "list_project_binaries":
                # Registered but analysis NEVER completes → id stays unavailable.
                return _result(
                    {
                        "programs": [
                            {
                                "name": "/app.exe-deadbeef",
                                "file_path": "/state/jobs/x/app.exe",
                                "analysis_complete": False,
                                "strings_indexed": False,
                            }
                        ]
                    }
                )
            raise AssertionError(f"unexpected tool {name!r}")

    class _ConnCtx:
        async def __aenter__(self) -> tuple[object, object, object]:
            return (object(), object(), object())

        async def __aexit__(self, *exc: object) -> None:
            pass

    class _SessCtx:
        async def __aenter__(self) -> _NeverReadySession:
            return _NeverReadySession()

        async def __aexit__(self, *exc: object) -> None:
            pass

    import mcp
    import mcp.client.streamable_http as sh

    monkeypatch.setattr(mcp, "ClientSession", lambda *a, **k: _SessCtx(), raising=False)
    monkeypatch.setattr(sh, "streamablehttp_client", lambda url: _ConnCtx(), raising=False)

    reader = _reader()
    out = await reader.deep_read_binary("/state/jobs/x/app.exe", _kb())
    assert len(out) == 1
    assert out[0].kind == "re-deep-read"
    assert "did not complete" in out[0].detail["reason"]
    assert "import_binary" in calls  # it did try to import before timing out
