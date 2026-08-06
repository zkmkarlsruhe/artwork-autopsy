"""Unit tests for the ``pe_behavior`` static tool (native PE import -> behaviour)."""

from __future__ import annotations

from autopsy.domain.model import IntakeReport
from autopsy.static.tools.pe_behavior import _DLL_BEHAVIORS, _FUNC_HINTS, pe_behavior


def test_non_pe_yields_nothing(tmp_path, empty_kb: IntakeReport):
    p = tmp_path / "x.exe"
    p.write_bytes(b"not a pe" * 8)
    assert pe_behavior(str(p), empty_kb) == []


def test_dll_map_covers_the_native_signals():
    kinds = {k for _, k, _ in _DLL_BEHAVIORS}
    assert {"render", "network-call", "media-control", "runtime-wrapped"} <= kinds


def test_opengl_and_winsock_map_to_render_and_network():
    # unit-check the mapping table directly (a hand-built PE import table is overkill here).
    m = {n: (k, s) for n, k, s in _DLL_BEHAVIORS}
    assert m["opengl32"][0] == "render"
    assert m["ws2_32"][0] == "network-call"
    assert m["dsound"][0] == "media-control"
    assert m["msvbvm"][0] == "runtime-wrapped"


def test_func_hints_name_process_spawn():
    kinds = {k for _, k, _ in _FUNC_HINTS}
    assert "shells-out" in kinds
