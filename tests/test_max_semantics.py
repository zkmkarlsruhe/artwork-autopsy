"""Patcher semantics: tree, connect indices, attached data, labelled parameters."""

from __future__ import annotations

from autopsy.static.tools.max_semantics import build_tree, mxt_statements, summary, walk

PATCH = """max v2;
#N vpatcher 10 10 400 400;
#N vpatcher 20 20 200 200;
#P newex 10 10 40 196617 metro 34;
#P outlet 10 40 15 0;
#P connect 1 0 0 0;
#P pop;
#P newobj 10 10 60 196617 p clock;
#P comment 80 50 60 196617 shell threshold;
#P number 20 50 35 9 0 0 0 3;
#P newex 20 80 60 196617 s shellThresh;
#P user umenu 20 120 85 37 1 64;
#X add idle;
#X add scanning;
#N coll armory;
#T nstore rifle 1 79 5 0;
#P newobj 20 160 60 196617 coll armory;
#P connect 3 0 2 0;
#P pop;
"""


def test_tree_menus_tables_and_labelled_parameters():
    root = build_tree(mxt_statements(PATCH))
    paths = [p for p, _ in walk(root)]
    assert paths == ["/", "/clock"]
    clock = root.boxes[0].sub
    assert clock is not None and clock.box(1).text == "metro 34"  # connect index = reverse order
    s = summary(root)
    assert s["menus"] == [{"patcher": "/", "items": ["idle", "scanning"]}]
    assert s["tables"] == [
        {"patcher": "/", "name": "coll armory", "entries": ["nstore rifle 1 79 5 0"]}
    ]
    assert s["parameters"] == [
        {"patcher": "/", "label": "shell threshold", "feeds": ["s shellThresh"]}
    ]
