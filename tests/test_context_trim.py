"""The ProcessHistory context-budget trim: stub tool-return payloads older than the recent window so
the analyst's re-sent context stops growing linearly (the measured ~48k-tok/turn TPM death on long
runs). Lossless — the payload is still on disk; the analyst re-calls the tool if it needs old content."""

from __future__ import annotations

from autopsy.ai.investigate import _STUB_PREFIX, _trim_tool_history


class _Part:
    def __init__(self, part_kind, *, content=None, tool_name=None):
        self.part_kind = part_kind
        self.content = content
        self.tool_name = tool_name


class _Msg:
    def __init__(self, kind, parts):
        self.kind = kind
        self.parts = parts


def _tool_return(content, tool="read_slice"):
    return _Part("tool-return", content=content, tool_name=tool)


def _transcript(n_turns: int):
    """A realistic request/response alternation: the initial KB user-prompt, then each turn is a
    response (tool-call) followed by a request carrying that tool's return payload ``R{i}``."""
    msgs = [_Msg("request", [_Part("user-prompt", content="KB DIGEST")])]
    for i in range(1, n_turns + 1):
        msgs.append(_Msg("response", [_Part("tool-call", tool_name="read_slice")]))
        msgs.append(_Msg("request", [_tool_return(f"R{i}")]))
    return msgs


def test_old_tool_returns_stubbed_recent_kept_verbatim() -> None:
    msgs = _transcript(5)  # 5 turns; keep the last 2 verbatim
    _trim_tool_history(keep_last=2)(msgs)
    returns = [p.content for m in msgs for p in m.parts if p.part_kind == "tool-return"]
    # R1..R3 fell out of the window -> stubbed; R4,R5 are recent -> untouched
    assert returns[0].startswith(_STUB_PREFIX) and "read_slice" in returns[0]
    assert [returns[1].startswith(_STUB_PREFIX), returns[2].startswith(_STUB_PREFIX)] == [
        True,
        True,
    ]
    assert returns[3:] == ["R4", "R5"]
    # the initial KB user-prompt is not a tool-return -> never touched (stable front)
    assert msgs[0].parts[0].content == "KB DIGEST"


def test_short_run_is_untouched() -> None:
    """turns <= keep_last -> nothing has fallen out of the recent window yet."""
    msgs = _transcript(3)
    _trim_tool_history(keep_last=8)(msgs)
    assert [p.content for m in msgs for p in m.parts if p.part_kind == "tool-return"] == [
        "R1",
        "R2",
        "R3",
    ]


def test_idempotent_across_turns() -> None:
    """Runs before every request; a second pass must not re-stub or corrupt an already-stubbed part."""
    msgs = _transcript(5)
    proc = _trim_tool_history(keep_last=2)
    proc(msgs)
    first = [p.content for m in msgs for p in m.parts if p.part_kind == "tool-return"]
    proc(msgs)
    assert [p.content for m in msgs for p in m.parts if p.part_kind == "tool-return"] == first


def test_whole_request_held_to_the_budget() -> None:
    """Bench: eight big tool results plus the opening prompt overran a 262k-token window. Over
    budget the oldest tool results go first, the newest stays; a lone oversize text is clipped."""
    from autopsy.ai.investigate.prompts import _fit_history

    msgs = _transcript(3)
    for m in msgs[2::2]:
        m.parts[0].content = "x" * 10_000
    _fit_history(15_000)(msgs)
    returns = [p.content for m in msgs for p in m.parts if p.part_kind == "tool-return"]
    assert returns[0].startswith(_STUB_PREFIX) and returns[1].startswith(_STUB_PREFIX)
    assert returns[2] == "x" * 10_000

    msgs = [_Msg("request", [_Part("user-prompt", content="y" * 50_000)])]
    _fit_history(20_000)(msgs)
    assert len(msgs[0].parts[0].content) <= 20_000 and "clipped" in msgs[0].parts[0].content
