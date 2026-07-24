"""The ProcessHistory tool-name repair (the fix for gwdg-mistral's malformed ' neighbors' → 400 that
killed investigate sessions): strip/snap a bad tool name to a real one so the session survives."""

from __future__ import annotations

from autopsy.reason.investigate import _repair_tool_names


class _Part:
    def __init__(self, tool_name):
        self.tool_name = tool_name


class _Msg:
    def __init__(self, parts):
        self.parts = parts


def test_repair_strips_and_snaps_to_valid_tool_names() -> None:
    proc = _repair_tool_names({"neighbors", "read_slice", "note_finding"})
    msg = _Msg(
        [
            _Part(" neighbors"),  # leading space (the observed 400)
            _Part("read_slice "),  # trailing space
            _Part("Neighbors"),  # wrong case
            _Part("note_finding"),  # already valid — untouched
            _Part(None),  # a non-tool part — ignored
        ]
    )
    proc([msg])
    assert [p.tool_name for p in msg.parts] == [
        "neighbors",
        "read_slice",
        "neighbors",
        "note_finding",
        None,
    ]


def test_repair_unknown_name_still_stripped_even_with_empty_valid_set() -> None:
    """Empty valid set (the private-attr lookup failed) → still strip whitespace so it passes the
    provider's name validation (a-z/0-9/_/-)."""
    proc = _repair_tool_names(set())
    msg = _Msg([_Part(" neighbors ")])
    proc([msg])
    assert msg.parts[0].tool_name == "neighbors"
