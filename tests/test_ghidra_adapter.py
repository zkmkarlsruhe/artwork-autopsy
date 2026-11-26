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
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from autopsy.config import Settings
from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.readers.ghidra import GhidraDeepReader, _imports_to_findings, _strings_to_findings


@pytest.fixture(autouse=True)
def _fresh_timeouts() -> None:
    """The timed-out set is per process (one job); every test starts as a fresh job."""
    import autopsy.readers.ghidra as ghidra_mod

    ghidra_mod._reset_job_state()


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
    import autopsy.readers.ghidra as ghidra_mod

    # Shrink the poll window so the test doesn't actually wait 300s.
    monkeypatch.setattr(ghidra_mod, "_ANALYSIS_TIMEOUT_S", 0.05, raising=True)
    monkeypatch.setattr(ghidra_mod, "_POLL_INTERVAL_S", 0.01, raising=True)

    calls: list[str] = []

    class _NeverReadySession:
        async def initialize(self) -> None:
            pass

        async def call_tool(self, name: str, args: dict[str, Any] | None = None) -> SimpleNamespace:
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
    # Bench: one .jnilib waited out the budget 12 times in one job. Once is enough.
    calls.clear()
    again = await reader.deep_read_binary("/state/jobs/x/app.exe", _kb())
    assert "did not complete" in again[0].detail["reason"]
    assert "import_binary" not in calls


# ---------------------------------------------------------------------------
# The shared refusal gate — both the deterministic reader and the analyst agent's MCP toolset ask
# it before a binary reaches the side-car (2026-08-05: 38 agent-imported managed assemblies, one of
# which wedged a Ghidra decompile child at 100% CPU for 29 days).
# ---------------------------------------------------------------------------


def _pe_bytes(*, dotnet: bool) -> bytes:
    """A minimal-but-valid-enough PE32 header; ``dotnet`` sets data-directory 14 (CLR)."""
    import struct

    buf = bytearray(b"\x00" * 1024)
    buf[0:2] = b"MZ"
    e_lfanew = 0x80
    buf[0x3C:0x40] = struct.pack("<I", e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    oh = e_lfanew + 4 + 20
    buf[oh : oh + 2] = struct.pack("<H", 0x10B)
    if dotnet:
        clr_off = oh + 96 + 14 * 8
        buf[clr_off : clr_off + 8] = struct.pack("<II", 0x2000, 0x48)
    return bytes(buf)


def test_refuse_reason_managed_pe_native_pe_and_missing(tmp_path: Any) -> None:
    """Managed PE refused, native PE allowed, unreadable path fails OPEN (waste guard, not a gate)."""
    from autopsy.readers.ghidra import refuse_reason

    managed = tmp_path / "Unity.Recorder.Base.dll"
    managed.write_bytes(_pe_bytes(dotnet=True))
    native = tmp_path / "artwork.exe"
    native.write_bytes(_pe_bytes(dotnet=False))

    assert "managed" in (refuse_reason(str(managed)) or "")
    assert refuse_reason(str(native)) is None
    assert refuse_reason(str(tmp_path / "gone.exe")) is None
    assert "system library" in (refuse_reason(str(tmp_path / "kernel32.dll")) or "")


@pytest.mark.asyncio
async def test_agent_mcp_call_refuses_managed_binary(tmp_path: Any) -> None:
    """The agent's ``import_binary`` is gated by the same rule — refused as a tool RESULT, no call."""
    from autopsy.ai.pydanticai import _refuse_commodity_binary

    called: list[str] = []

    async def _call_tool(name: str, args: dict[str, Any], **_kw: Any) -> str:
        called.append(name)
        return "imported"

    managed = tmp_path / "System.Xml.dll"
    managed.write_bytes(_pe_bytes(dotnet=True))
    out = await _refuse_commodity_binary(
        None, _call_tool, "import_binary", {"binary_path": str(managed)}
    )
    assert isinstance(out, str) and out.startswith("REFUSED")
    assert called == []  # never reached the side-car

    native = tmp_path / "artwork.exe"
    native.write_bytes(_pe_bytes(dotnet=False))
    assert (
        await _refuse_commodity_binary(
            None, _call_tool, "import_binary", {"binary_path": str(native)}
        )
        == "imported"
    )
    assert called == ["import_binary"]


# ---------------------------------------------------------------------------
# Pseudo-C recovery. Until now this reader asked the side-car for imports and strings and never for
# CODE, so a native artwork yielded a DLL list, a few URLs and nothing readable — while
# `decompile_function` sat available in the same side-car.
# ---------------------------------------------------------------------------


class _FakeSideCar:
    """Records the tool calls a decompile makes and answers them like pyghidra-mcp 0.2.x."""

    def __init__(self, symbols: list[str]) -> None:
        self.symbols = symbols
        self.decompiled: list[str] = []

    async def __call__(self, tool: str, args: dict) -> object:
        if tool == "search_symbols_by_name":
            return SimpleNamespace(
                content=[
                    SimpleNamespace(
                        text=json.dumps({"symbols": [{"name": n} for n in self.symbols]})
                    )
                ]
            )
        if tool == "decompile_function":
            names = args.get("name_or_address") or []
            self.decompiled += list(names)
            rows = [{"name": n, "code": f"void {n}(void) {{ /* … */ }}"} for n in names]
            return SimpleNamespace(content=[SimpleNamespace(text=json.dumps(rows))])
        return SimpleNamespace(content=[SimpleNamespace(text="{}")])


@pytest.mark.asyncio
async def test_named_functions_are_decompiled_before_anonymous_ones(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A symbol that survived the build carries more meaning per byte of budget than FUN_<addr>."""
    reader = _reader()
    side_car = _FakeSideCar(["FUN_00401000", "DrawFrame", "FUN_00402000", "main"])
    monkeypatch.setattr(type(reader), "_call", lambda self, tool, args: side_car(tool, args))

    work = tmp_path / "w.zip.unpacked"
    work.mkdir()
    binary = work / "art.exe"
    binary.write_bytes(b"MZ\x00\x00")

    out = await reader._recover_pseudo_c(str(binary), "art.exe-abcd")
    assert side_car.decompiled[:2] == ["DrawFrame", "main"], side_car.decompiled

    dec = next(f for f in out if f.kind == "decompile")
    assert dec.detail["named_functions"] == 2  # DrawFrame + main; FUN_* are not names
    assert dec.detail["functions_decompiled"] == 4
    assert Path(dec.detail["path"]).read_text().count("void ") == 4
    assert "not for the artist's hand" in dec.detail["note"]


@pytest.mark.asyncio
async def test_no_functions_means_no_decompile_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty symbol list is not a failure worth a note — the imports/strings above still stand."""
    reader = _reader()
    side_car = _FakeSideCar([])
    monkeypatch.setattr(type(reader), "_call", lambda self, tool, args: side_car(tool, args))

    binary = tmp_path / "art.exe"
    binary.write_bytes(b"MZ\x00\x00")
    assert await reader._recover_pseudo_c(str(binary), "art.exe-abcd") == []


@pytest.mark.asyncio
async def test_a_side_car_error_costs_only_the_decompile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The structural facts already gathered must survive a decompile that falls over."""
    reader = _reader()

    async def _boom(self, tool: str, args: dict) -> object:
        raise RuntimeError("side-car gone")

    monkeypatch.setattr(type(reader), "_call", _boom)
    binary = tmp_path / "art.exe"
    binary.write_bytes(b"MZ\x00\x00")
    assert await reader._recover_pseudo_c(str(binary), "art.exe-abcd") == []


def test_function_ranking_puts_the_work_before_the_runtime() -> None:
    """Counter-intuitive on purpose: an anonymous FUN_* outranks a NAMED runtime helper.

    Ghidra's signature databases recognise the C runtime and MFC precisely and the artwork's own code
    not at all — so a recovered name is evidence of COMMODITY, not of authorship. The first version of
    this ranking sorted named-first and spent its whole budget on `_memset` and `AfxGetThread`.
    """
    from autopsy.readers.ghidra import _rank_functions

    ranked = _rank_functions(
        ["_memset", "FUN_00401710", "DrawFrame", "AfxGetThread", "FUN_00402000", "~CWnd", "main"]
    )
    assert ranked[:2] == ["DrawFrame", "main"], ranked
    assert ranked[2:4] == ["FUN_00401710", "FUN_00402000"], ranked
    assert set(ranked[4:]) == {"AfxGetThread", "_memset", "~CWnd"}, ranked


def test_ghidra_generated_labels_are_not_mistaken_for_symbols() -> None:
    """`Catch_00414c24` / `Unwind_0043b950` LOOK named and are not: Ghidra labels compiler-emitted
    exception machinery by address. Ranked as symbols they filled the entire decompile budget —
    measured on a real MFC artwork, 200 of 200 selected functions were unwind stubs.
    """
    from autopsy.readers.ghidra import _rank_functions

    ranked = _rank_functions(
        [
            "Catch_00414c24",
            "_memset",
            "FUN_00401710",
            "CheckError",
            "Unwind_0043b950",
            "OpenRequest",
        ]
    )
    assert ranked[:2] == ["CheckError", "OpenRequest"], ranked
    assert set(ranked[2:5]) == {"Catch_00414c24", "FUN_00401710", "Unwind_0043b950"}, ranked
    assert ranked[-1] == "_memset", ranked


def test_symbols_are_listed_before_they_are_ranked() -> None:
    """Regression: listing only `_MAX_FUNCTIONS` symbols ranked an already-truncated slice.

    A small MFC artwork has 2506 functions; asking for 200 and then sorting them never let the
    selection see what it was choosing between.
    """
    from autopsy.readers.ghidra import _MAX_FUNCTIONS, _SYMBOL_LIMIT

    assert _SYMBOL_LIMIT > _MAX_FUNCTIONS * 10


def test_recovered_context_makes_an_anonymous_function_readable() -> None:
    """The compiler destroyed the name; what the function TOUCHES survives and is what is needed."""
    from autopsy.readers.ghidra import annotate_pseudo_c

    code = (
        "void FUN_00401710(void) {\n"
        '  HANDLE h = CreateFileA("movie.mov", 0x80000000);\n'
        '  if (h == 0) MessageBoxA(0, "Cannot open movie file", 0, 0);\n'
        "}"
    )
    out = annotate_pseudo_c(code, "FUN_00401710")
    assert '"movie.mov"' in out and '"Cannot open movie file"' in out
    assert "CreateFileA, MessageBoxA" in out
    assert code in out, "the pseudo-C itself must be untouched"

    # nothing to say -> nothing added
    plain = "void FUN_1(void) { return; }"
    assert annotate_pseudo_c(plain, "FUN_1") == plain


def test_the_summary_counts_symbols_the_way_the_ranking_does() -> None:
    """One definition, two users. Counting Ghidra's address labels as symbols made the summary claim
    200 named functions for a binary that has two — a plausible-looking number that was wrong.
    """
    from autopsy.readers.ghidra import _has_real_symbol

    assert _has_real_symbol("CheckError") and _has_real_symbol("_memset")
    for generated in ("FUN_00401710", "Catch_00414c24", "Unwind_0043b950", "thunk_FUN_1"):
        assert not _has_real_symbol(generated), generated


def test_context_header_names_reachable_work_not_syntax() -> None:
    """`calls: while` is worse than saying nothing — it spends the reader's attention on syntax.

    Seen in the first live m68k run: an Amiga MIDI module's functions were annotated with `while`
    and with calls to other anonymous functions, neither of which says anything about purpose. What
    belongs here is what the function reaches OUTSIDE itself: literals and named APIs.
    """
    from autopsy.readers.ghidra import annotate_pseudo_c

    code = (
        "uint FUN_00021188(void) {\n"
        '  while (iVar2 != 0) { bVar1 = OpenDevice("serial.device", 0); }\n'
        "  if (bVar1) thunk_FUN_0002324c(0);\n"
        "  return DoIO(0);\n"
        "}"
    )
    out = annotate_pseudo_c(code, "FUN_00021188")
    assert '"serial.device"' in out
    assert "OpenDevice, DoIO" in out
    for noise in ("while", "if", "return", "thunk_FUN_", "FUN_0002324c"):
        assert f"calls:  {noise}" not in out and f", {noise}" not in out, noise


# ---------------------------------------------------------------------------
# Re-runs and side-car errors. pyghidra-mcp keys a program on `<basename>-<sha1 prefix>`, so the
# same bytes imported from a new job path reopen the program whose `file_path` is still the FIRST
# job's. Matching on the path alone, every re-run waited out the whole analysis deadline (300 s)
# for a binary analysed days before; and a side-car that answered with an error looked the same.
# ---------------------------------------------------------------------------


def _serve(monkeypatch: pytest.MonkeyPatch, call_tool: Any) -> None:
    """Route ``GhidraDeepReader._call`` through a fake MCP session answering with ``call_tool``."""

    class _Session:
        async def initialize(self) -> None:
            pass

        async def call_tool(self, name: str, args: dict[str, Any] | None = None) -> Any:
            return call_tool(name, args or {})

    class _Ctx:
        def __init__(self, value: Any) -> None:
            self.value = value

        async def __aenter__(self) -> Any:
            return self.value

        async def __aexit__(self, *exc: object) -> None:
            pass

    import mcp
    import mcp.client.streamable_http as sh

    monkeypatch.setattr(mcp, "ClientSession", lambda *a, **k: _Ctx(_Session()), raising=False)
    monkeypatch.setattr(
        sh, "streamablehttp_client", lambda url: _Ctx((object(), object(), object())), raising=False
    )


@pytest.mark.asyncio
async def test_rerun_reuses_the_program_by_content_not_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same bytes at a new job path -> the analysed program is reused, no import, no poll."""
    import hashlib

    from autopsy.readers.ghidra import _content_id

    payload = b"MZ" + b"\x00" * 64
    binary = tmp_path / "job-new" / "saver.scr"
    binary.parent.mkdir()
    binary.write_bytes(payload)
    pid = f"saver.scr-{hashlib.sha1(payload).hexdigest()[:6]}"
    assert _content_id(str(binary)) == pid
    calls: list[str] = []

    def _answer(name: str, args: dict[str, Any]) -> Any:
        calls.append(name)
        if name == "list_project_binaries":
            prog = {"name": f"/{pid}", "file_path": "/state/jobs/job-old/saver.scr"}
            return _result(
                {"programs": [prog | {"analysis_complete": True, "strings_indexed": True}]}
            )
        if name == "list_imports":
            assert args["binary_name"] == f"/{pid}"
            return _result({"imports": [{"name": "timeGetTime", "library": "WINMM.DLL"}]})
        return _result({})

    _serve(monkeypatch, _answer)
    out = await _reader().deep_read_binary(str(binary), _kb())
    assert "import_binary" not in calls
    assert calls.count("list_project_binaries") == 1
    assert next(f for f in out if f.kind == "dependency").target_path == str(binary)

    # Same basename, DIFFERENT bytes: not the same program, so it must be imported afresh.
    other = tmp_path / "job-other" / "saver.scr"
    other.parent.mkdir()
    other.write_bytes(payload + b"\x01")
    assert _content_id(str(other)) != pid
    calls.clear()
    import autopsy.readers.ghidra as ghidra_mod

    monkeypatch.setattr(ghidra_mod, "_ANALYSIS_TIMEOUT_S", 0.0)
    await _reader().deep_read_binary(str(other), _kb())
    assert "import_binary" in calls


@pytest.mark.asyncio
async def test_a_side_car_error_fails_fast_with_its_own_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An ``isError`` result (path not visible to the side-car) stops at once, message preserved."""
    calls: list[str] = []

    def _answer(name: str, args: dict[str, Any]) -> Any:
        calls.append(name)
        if name == "import_binary":
            msg = "Error executing tool import_binary: The file /state/x/a.exe cannot be found"
            return SimpleNamespace(content=[SimpleNamespace(text=msg)], isError=True)
        return _result({"programs": []})

    _serve(monkeypatch, _answer)
    out = await _reader().deep_read_binary("/state/x/a.exe", _kb())
    assert calls == ["list_project_binaries", "import_binary"]  # no poll after the error
    assert out[0].kind == "re-deep-read"
    assert out[0].detail["reason"].startswith("side-car error: import_binary:")
    assert "cannot be found" in out[0].detail["reason"]


@pytest.mark.asyncio
async def test_an_import_that_queues_nothing_says_why(monkeypatch: pytest.MonkeyPatch) -> None:
    """``queued_count == 0`` carries the side-car's skip reason instead of 'did not complete'."""

    def _answer(name: str, args: dict[str, Any]) -> Any:
        if name == "import_binary":
            skipped = [{"path": "/state/x/blob.bin", "reason": "no Ghidra loader supports it"}]
            return _result({"queued_count": 0, "skipped": skipped})
        return _result({"programs": []})

    _serve(monkeypatch, _answer)
    out = await _reader().deep_read_binary("/state/x/blob.bin", _kb())
    assert (
        out[0].detail["reason"] == "side-car error: import not queued: no Ghidra loader supports it"
    )


@pytest.mark.asyncio
async def test_functions_are_decompiled_by_address_not_by_ambiguous_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """C++ overloads share a name; asked by name the side-car answers 'Ambiguous match' for each."""
    reader = _reader()
    asked: list[str] = []

    async def _side_car(self: GhidraDeepReader, tool: str, args: dict[str, Any]) -> object:
        if tool == "search_symbols_by_name":
            syms = [{"name": "Bot", "address": "0001"}, {"name": "Bot", "address": "0002"}]
            return _result({"symbols": syms})
        refs = list(args["name_or_address"])  # type: ignore[call-overload]
        asked.extend(refs)
        rows = [
            {"name": f"Bot-{r}", "code": f"void Bot(void) {{ Bot(); Step{r}(); }}"} for r in refs
        ]
        return SimpleNamespace(content=[SimpleNamespace(text=json.dumps(rows))])

    monkeypatch.setattr(GhidraDeepReader, "_call", _side_car)
    binary = tmp_path / "art"
    binary.write_bytes(b"\xfe\xed\xfa\xce")
    out = await reader._recover_pseudo_c(str(binary), "art-abcd")
    assert asked == ["0001", "0002"]
    dec = next(f for f in out if f.kind == "decompile")
    assert dec.detail["functions_decompiled"] == 2
    text = Path(dec.detail["path"]).read_text()
    assert (
        "/* Bot — recovered context" in text and "calls:  Step0001" in text
    )  # bare name, no self-call


@pytest.mark.asyncio
async def test_job_budget_lowered_timeouts_backlog_dedup_and_commodity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A side-car that never finishes costs one full wait per file class, then lowered waits, then
    nothing once it is backlogged; byte-identical copies and a bundled runtime's DLLs are never
    queued; the job budget stops everything (regression: 33 x 300 s on one work)."""
    import autopsy.readers.ghidra as ghidra_mod
    from autopsy.domain.model import Authority, EntryPoint, Finding, Layer

    monkeypatch.setattr(ghidra_mod, "_ANALYSIS_TIMEOUT_S", 0.2)
    monkeypatch.setattr(ghidra_mod, "_LOWERED_TIMEOUT_S", 0.02)
    monkeypatch.setattr(ghidra_mod, "_POLL_INTERVAL_S", 0.01)
    imported: list[str] = []

    def _answer(name: str, args: dict[str, Any]) -> Any:
        if name == "import_binary":
            imported.append(Path(args["binary_path"]).name)
            return _result({"queued_count": 1})
        return _result({"programs": []})  # never analysed

    _serve(monkeypatch, _answer)

    def _bin(name: str, payload: bytes) -> str:
        p = tmp_path / "work" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(payload)
        return str(p)

    kb = _kb()
    kb.entry_point = EntryPoint(
        path="work/main.exe", kind="pe", authority=Authority.DETERMINISTIC, evidence="pe"
    )
    for i, name in enumerate(("rt0.dll", "rt1.dll", "rt2.dll", "main.exe")):
        vendor = "Own Studio" if name == "main.exe" else "Runtime Vendor Inc."  # 3 + the entry's
        kb.findings.append(
            Finding(
                kind="toolchain",
                layer=Layer.GUEST,
                summary=f"pe {i}",
                detail={"version": {"CompanyName": vendor}},
                evidence="PE VERSIONINFO",
                source_tool="lief",
                target_path=name,
            )
        )
    reader = _reader()
    vendor = await reader.deep_read_binary(_bin("rt1.dll", b"MZ" + b"r" * 64), kb)
    assert "commodity" in vendor[0].detail["reason"] and imported == []

    # record the wait the reader CHOSE (not wall time: under a loaded parallel test run the
    # overhead around a 0.02 s wait exceeds half of 0.2 s and a wall-clock check flaked)
    waits: list[float] = []
    chosen = ghidra_mod._analysis_timeout

    def _spy(target: str) -> float:
        waits.append(chosen(target))
        return waits[-1]

    monkeypatch.setattr(ghidra_mod, "_analysis_timeout", _spy)
    await reader.deep_read_binary(_bin("main.exe", b"MZ" + b"e" * 64), kb)  # entry: full wait
    copy = await reader.deep_read_binary(_bin("copy of main.exe", b"MZ" + b"e" * 64), kb)
    assert "byte-identical" in copy[0].detail["reason"]
    await reader.deep_read_binary(_bin("other.exe", b"MZ" + b"o" * 64), kb)  # same class: lowered
    assert waits[:2] == [0.2, 0.02]
    await reader.deep_read_binary(_bin("third.exe", b"MZ" + b"t" * 64), kb)
    backlog = await reader.deep_read_binary(_bin("fourth.exe", b"MZ" + b"f" * 64), kb)
    assert "backlogged" in backlog[0].detail["reason"]
    assert imported == ["main.exe", "other.exe", "third.exe"]

    ghidra_mod._BUDGET.timeouts_in_a_row = 0
    ghidra_mod._BUDGET.spent = ghidra_mod._JOB_BUDGET_S
    spent = await reader.deep_read_binary(_bin("fifth.exe", b"MZ" + b"5" * 64), kb)
    assert "budget" in spent[0].detail["reason"] and len(imported) == 3
