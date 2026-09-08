"""Unit tests for the ``hypercard_behavior`` static tool + its ``hypertalk_behaviors`` lift.

Pure text scan over representative HyperTalk snippets — NO real stack needed (none exists in the
classic-Mac corpus; real-work validation is otherwise pending). Asserts the right ``behavior``
kinds/behavior_kinds land, that a literal URL yields a ``fetch-mechanism`` host, that a named target
card rides in ``detail['ref']`` for the cross-module linker, that the tool self-registers, and that
the content guard does NOT fire on non-stack bytes.
"""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.hypercard_behavior import (
    hypercard_behavior,
    hypertalk_behaviors,
)

# The realistic synthetic HyperTalk fixture from the task brief.
_FIXTURE = (
    "on mouseUp\n"
    '  go to card "menu"\n'
    '  put URL "http://example.org/data" into field 1\n'
    '  play "beep"\n'
    "end mouseUp\n"
    "on openStack\n"
    '  do the value of field "cmd"\n'
    "end openStack\n"
)


def _kinds(findings: list[Finding], kind: str = "behavior") -> set[str]:
    return {str(f.detail.get("behavior_kind")) for f in findings if f.kind == kind}


def test_empty_source_yields_nothing() -> None:
    assert hypertalk_behaviors("", "home.stack") == []
    assert hypertalk_behaviors("   \n\t ", "home.stack") == []


def test_fixture_covers_all_behavior_kinds() -> None:
    out = hypertalk_behaviors(_FIXTURE, "home.stack")
    kinds = _kinds(out)

    # NAVIGATION with the named card in detail['ref'].
    assert "navigation" in kinds
    nav = next(f for f in out if f.detail.get("behavior_kind") == "navigation")
    assert nav.detail["ref"] == "menu"
    assert "menu" in nav.summary
    assert nav.target_path == "home.stack"

    # NET: the literal URL becomes net-navigation + a fetch-mechanism carrying the host.
    assert "net-navigation" in kinds
    fetch = [f for f in out if f.kind == "fetch-mechanism"]
    assert len(fetch) == 1
    assert fetch[0].layer is Layer.NETWORK
    assert fetch[0].detail["host"] == "example.org"
    assert fetch[0].detail["tool"] == "hypercard_behavior"

    # INTERACTION (mouseUp) + LIFECYCLE (openStack).
    assert "interaction" in kinds
    assert "lifecycle" in kinds
    assert any(
        "mouseUp" in f.summary for f in out if f.detail.get("behavior_kind") == "interaction"
    )
    assert any(
        "openStack" in f.summary for f in out if f.detail.get("behavior_kind") == "lifecycle"
    )

    # EXTERNAL-CALL: `do` runtime HyperTalk eval.
    assert "external-call" in kinds
    assert any(
        "do (runtime HyperTalk eval)" in f.summary
        for f in out
        if f.detail.get("behavior_kind") == "external-call"
    )

    # MEDIA: play "beep".
    assert "media-control" in kinds
    assert any("beep" in f.summary for f in out if f.detail.get("behavior_kind") == "media-control")


def test_navigation_relative_and_pushpop() -> None:
    src = (
        "on mouseUp\n"
        "  go next card\n"
        "  push card\n"
        '  go to stack "Addresses"\n'
        "  visual effect dissolve\n"
        "end mouseUp\n"
    )
    out = hypertalk_behaviors(src, "nav.stack")
    navs = {f.summary for f in out if f.detail.get("behavior_kind") == "navigation"}
    assert any("go next" in s for s in navs)
    assert any("push card" in s for s in navs)
    assert any("visual effect" in s for s in navs)
    stack_ref = next(f for f in out if f.detail.get("ref") == "Addresses")
    assert "stack" in stack_ref.summary


def test_comms_xcmd_and_file_io_are_net_and_external() -> None:
    src = (
        "on openStack\n"
        "  SerialPort 0\n"
        '  Dial "555-1234"\n'
        '  open file "data.txt"\n'
        '  read from file "data.txt"\n'
        "end openStack\n"
    )
    out = hypertalk_behaviors(src, "modem.stack")
    net = {f.summary for f in out if f.detail.get("behavior_kind") == "net-navigation"}
    assert any("SerialPort" in s for s in net)
    assert any("Dial" in s for s in net)
    ext = {f.summary for f in out if f.detail.get("behavior_kind") == "external-call"}
    assert any("open file" in s for s in ext)
    assert any("read from file" in s for s in ext)


def test_dedup_and_cap() -> None:
    dup = "\n".join('go to card "loop"' for _ in range(300))
    out = hypertalk_behaviors(dup, "m.stack")
    assert len([f for f in out if f.detail.get("behavior_kind") == "navigation"]) == 1

    flood = "\n".join(f'put URL "http://h{i}.example/" into field 1' for i in range(400))
    capped = hypertalk_behaviors(flood, "m.stack")
    assert len(capped) <= 120


def test_self_registration() -> None:
    spec = REGISTRY.get("hypercard_behavior")
    assert spec.phases == (1,)
    assert ".hc" in spec.handles_ext
    assert ".stack" in spec.handles_ext


def test_tool_fires_on_stak_signature_and_guards_non_stack(tmp_path: Path) -> None:
    ctx = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="s.stack"))

    # A stack-shaped file: STAK data-fork signature + HyperTalk script text.
    stack = tmp_path / "work.stack"
    # STAK block header, then the script text with a CR break before the first handler (as a real
    # data-fork block stores it — the tool normalises CR → LF so ``^on`` matches).
    stack.write_bytes(b"\x00\x00\x08\x00STAK\x00\r" + _FIXTURE.encode("mac_roman"))
    out = hypercard_behavior(str(stack), ctx)
    assert out, "tool should fire on STAK-signed bytes"
    assert "navigation" in _kinds(out)
    assert "interaction" in _kinds(out)

    # A raw HyperTalk script export (no STAK magic) — the handler guard still fires.
    raw = tmp_path / "script.hc"
    raw.write_text(_FIXTURE)
    assert hypercard_behavior(str(raw), ctx), "handler guard should fire on a raw script export"

    # Non-stack bytes: random binary + an NES header. Guard must NOT fire.
    junk = tmp_path / "rom.nes"
    junk.write_bytes(b"NES\x1a" + bytes(range(256)) * 8)
    assert hypercard_behavior(str(junk), ctx) == []

    prose = tmp_path / "readme.txt"
    prose.write_text("This is an ordinary text file. It mentions cards and stacks of paper.\n")
    assert hypercard_behavior(str(prose), ctx) == []


def test_lifecycle_and_interaction_handler_classification() -> None:
    src = (
        "on idle\n  pass idle\nend idle\n"
        "on mouseEnter\n  set the cursor to 4\nend mouseEnter\n"
        "on keyDown k\n  pass keyDown\nend keyDown\n"
        "on closeCard\n  hide field 1\nend closeCard\n"
    )
    out = hypertalk_behaviors(src, "events.stack")
    inter = {f.summary for f in out if f.detail.get("behavior_kind") == "interaction"}
    life = {f.summary for f in out if f.detail.get("behavior_kind") == "lifecycle"}
    assert any("mouseEnter" in s for s in inter)
    assert any("keyDown" in s for s in inter)
    assert any("idle" in s for s in life)
    assert any("closeCard" in s for s in life)
