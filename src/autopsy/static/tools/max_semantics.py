"""Patcher semantics for Max 2/3 patches (binary ``pmax`` and text ``max v2;``).

``max_patch`` inventories classes and texts. A restoration needs more: which subpatcher does what, what
is wired to what, what the menus and tables hold, and which numbers the artist exposed as parameters.
This module rebuilds the patcher tree from the decoded statements:

* **boxes per patcher**, numbered the way ``#P connect a b c d`` counts them: in reverse order of
  appearance, a nested ``#N vpatcher … #P pop`` counting as the one ``#P newobj … p name`` box after it;
* **connections** resolved to box texts;
* **data** attached to its box: ``umenu`` items (``#X add``), ``coll`` contents (``#N coll`` / ``#T``),
  ``preset`` slots (``#X append``), inlet/outlet labels (``#N comlet``);
* a **parameter table**: every number box with the comment next to it (same row, nearest) as its
  name, and what it feeds. In Max 2/3 patches the artist's comments ARE the parameter names.
"""

from __future__ import annotations

from dataclasses import dataclass, field

_LINK_KINDS = ("connect", "fasten")
_STRUCTURE = ("pop", "window", "flags", "nobox", "toolbarvisible")
_NUMBER_BOXES = ("number", "flonum")
_ROW_TOLERANCE = 10  # px: a label sits on the same row as its number box
_MAX_PARAMS = 400


@dataclass
class Box:
    kind: str
    text: str
    x: int
    y: int
    data: list[str] = field(default_factory=list)
    label: str = ""  # comlet text for inlets/outlets
    sub: Patcher | None = None


@dataclass
class Patcher:
    name: str
    boxes: list[Box] = field(default_factory=list)
    links: list[tuple[int, int, int, int]] = field(default_factory=list)

    def box(self, idx: int) -> Box | None:
        """Box by connect index (reverse order of appearance)."""
        i = len(self.boxes) - 1 - idx
        return self.boxes[i] if 0 <= i < len(self.boxes) else None


def _num(tok: object) -> int:
    return int(tok) if isinstance(tok, (int, float)) else 0


def _text_tokens(st: list) -> list[str]:
    return [str(t) for t in st]


def build_tree(statements: list[list]) -> Patcher:
    """Statements (tokens per ``;``) -> the root patcher with nested subpatchers. Never raises."""
    root: Patcher | None = None
    stack: list[Patcher] = []
    pending_sub: Patcher | None = None
    pending_label = ""
    pending_data: list[str] = []
    for st in statements:
        if len(st) < 2:
            continue
        head, kind = st[0], st[1]
        rest = st[2:]
        if head == "#N":
            if kind == "vpatcher":
                p = Patcher(name="")
                if root is None:
                    root = p
                stack.append(p)
            elif kind == "comlet":
                pending_label = " ".join(_text_tokens(rest))
            elif kind == "coll":
                pending_data = []
            continue
        if head == "#T":
            pending_data.append(" ".join(_text_tokens(st[1:])))
            continue
        if head == "#X":
            if stack and stack[-1].boxes:
                stack[-1].boxes[-1].data.append(" ".join(_text_tokens(st[1:])))
            else:
                pending_data.append(" ".join(_text_tokens(st[1:])))
            continue
        if head != "#P" or not stack:
            continue
        cur = stack[-1]
        if kind == "hidden" and rest:
            kind, rest = str(rest[0]), rest[1:]
        if kind in _LINK_KINDS:
            nums = [t for t in rest if isinstance(t, (int, float))]
            if kind == "fasten":  # fasten a b c d x1 y1 x2 y2: the first four are the link
                nums = nums[:4]
            if len(nums) >= 4:
                cur.links.append((_num(nums[0]), _num(nums[1]), _num(nums[2]), _num(nums[3])))
            continue
        if kind == "pop":
            done = stack.pop()
            pending_sub = done
            continue
        if kind in _STRUCTURE:
            continue
        nums = [t for t in rest if isinstance(t, (int, float))]
        words = _text_tokens([t for t in rest if not isinstance(t, (int, float))])
        if kind in ("newex", "newobj", "message", "comment"):
            # numbers after the geometry belong to the text (e.g. "metro 34"); keep the original order
            text_tokens = rest[4:] if len(rest) > 4 else []
            text = " ".join(_text_tokens(text_tokens))
        else:
            text = " ".join(words)
        box = Box(
            kind=str(kind),
            text=text,
            x=_num(nums[0]) if nums else 0,
            y=_num(nums[1]) if len(nums) > 1 else 0,
        )
        if pending_label and kind in ("inlet", "outlet"):
            box.label = pending_label
        pending_label = ""
        if pending_data:
            box.data, pending_data = pending_data, []
        if pending_sub is not None and kind == "newobj" and text.startswith("p "):
            pending_sub.name = text[2:].strip()
            box.sub = pending_sub
        pending_sub = None
        cur.boxes.append(box)
    return root or Patcher(name="")


def walk(p: Patcher, path: str = ""):
    """Yield ``(path, patcher)`` depth-first."""
    here = f"{path}/{p.name}" if p.name else (path or "/")
    yield here, p
    for b in p.boxes:
        if b.sub is not None:
            yield from walk(b.sub, here.rstrip("/"))


def parameters(root: Patcher) -> list[dict]:
    """Number boxes with the comment beside them as their name, and what they feed."""
    out = []
    for path, p in walk(root):
        comments = [b for b in p.boxes if b.kind == "comment" and b.text]
        index = {id(b): len(p.boxes) - 1 - i for i, b in enumerate(p.boxes)}
        for b in p.boxes:
            if b.kind not in _NUMBER_BOXES:
                continue
            row = [c for c in comments if abs(c.y - b.y) <= _ROW_TOLERANCE]
            label = min(row, key=lambda c: abs(c.x - b.x)).text if row else ""
            src = index[id(b)]
            feeds = []
            for a, _o, c, _i in p.links:
                if a == src:
                    t = p.box(c)
                    if t is not None:
                        feeds.append(t.text or t.kind)
            out.append({"patcher": path, "label": label, "feeds": feeds[:4]})
            if len(out) >= _MAX_PARAMS:
                return out
    return out


def summary(root: Patcher) -> dict:
    """A bounded, JSON-able description: patchers, menus, tables, presets, parameters."""
    patchers, menus, tables, presets = [], [], [], []
    instances: dict[str, int] = {}
    for path, p in walk(root):
        patchers.append({"path": path, "boxes": len(p.boxes), "links": len(p.links)})
        for b in p.boxes:
            if b.kind in ("newex", "newobj") and b.text and not b.text.startswith("p "):
                cls = b.text.split()[0]
                instances[cls] = instances.get(cls, 0) + 1
            if b.kind == "user" and b.text.startswith("umenu") and b.data:
                menus.append(
                    {"patcher": path, "items": [d.removeprefix("add ") for d in b.data][:64]}
                )
            elif b.text.startswith("coll") and b.data:
                tables.append({"patcher": path, "name": b.text, "entries": b.data[:64]})
            elif b.text.startswith("preset") and b.data:
                presets.append({"patcher": path, "slots": b.data[:16]})
    return {
        "patchers": patchers[:200],
        "menus": menus[:50],
        "tables": tables[:50],
        "presets": presets[:20],
        "parameters": parameters(root),
        # object class -> number of instances across all patchers (how many units a device external drives)
        "instances": dict(sorted(instances.items(), key=lambda kv: -kv[1])[:300]),
    }


def mxt_statements(text: str) -> list[list]:
    """A ``max v2;`` text patch -> token lists with numbers as numbers (same shape as pmax)."""
    out = []
    for chunk in text.split(";"):
        toks: list = []
        for t in chunk.split():
            try:
                toks.append(int(t))
            except ValueError:
                try:
                    toks.append(float(t))
                except ValueError:
                    toks.append(t)
        if toks:
            out.append(toks)
    return out


# ---------------------------------------------------------------------------
# Data flow: where does a value come from? (MIDI channels, settings read by `coll`)
# ---------------------------------------------------------------------------

_MIDI_OUT = {
    "noteout": 2,
    "ctlout": 2,
    "pgmout": 1,
    "bendout": 1,
    "xnoteout": 3,
}  # class -> channel inlet
_ARITH = ("+", "-", "*", "/")
_MAX_DEPTH = 8


def parse_coll(text: str) -> dict[str, list[str]]:
    """A Max ``coll`` text file (``key, v1 v2 …;``) -> {key: [values]}."""
    out: dict[str, list[str]] = {}
    for entry in text.replace("\r", "\n").split(";"):
        if "," not in entry:
            continue
        key, _, vals = entry.partition(",")
        if key.strip():
            out[key.strip()] = vals.split()
    return out


class _Flow:
    def __init__(self, root: Patcher, colls: dict[str, dict[str, list[str]]] | None) -> None:
        self.colls = colls or {}
        self.parent: dict[int, tuple[Patcher, int]] = {}
        for _path, p in walk(root):
            for i, b in enumerate(p.boxes):
                if b.sub is not None:
                    self.parent[id(b.sub)] = (p, len(p.boxes) - 1 - i)

    def _index(self, p: Patcher, box: Box) -> int:
        return len(p.boxes) - 1 - p.boxes.index(box)

    def sources(self, p: Patcher, idx: int, inlet: int, depth: int = 0) -> list[str]:
        """Human-readable origins of what arrives at inlet ``inlet`` of box ``idx`` in ``p``."""
        if depth > _MAX_DEPTH:
            return []
        out: list[str] = []
        for a, o, c, i in p.links:
            if c != idx or i != inlet:
                continue
            s = p.box(a)
            if s is not None:
                out += self._describe(p, s, a, o, depth + 1)
        return out

    def _describe(self, p: Patcher, s: Box, idx: int, outlet: int, depth: int) -> list[str]:
        if s.kind == "inlet":
            inlets = sorted((b for b in p.boxes if b.kind == "inlet"), key=lambda b: b.x)
            rank = inlets.index(s)
            parent = self.parent.get(id(p))
            if parent is None:
                return [f"inlet '{s.label}'" if s.label else "an inlet"]
            up = self.sources(parent[0], parent[1], rank, depth)
            return up or [f"inlet '{s.label}'" if s.label else "an inlet"]
        if s.kind in _NUMBER_BOXES:
            up = self.sources(p, idx, 0, depth)
            return up or ["a number box"]
        if s.text.startswith("unpack"):
            for a, _o, c, _i in p.links:
                if c == idx:
                    src = p.box(a)
                    if src is not None and src.text.startswith("coll "):
                        name = src.text.split(None, 1)[1]
                        return [self._coll_value(name, outlet)]
            return [f"value {outlet + 1} of an unpack"]
        if s.text.startswith("loadbang") or (
            s.kind == "message" and s.text.strip().lstrip("-").isdigit()
        ):
            return [f"constant {s.text}"] if s.kind == "message" else ["loadbang"]
        head = s.text.split()
        if head and head[0] in _ARITH and len(head) > 1:
            base = self.sources(p, idx, 0, depth)
            return [f"({b}) {head[0]} {head[1]}" for b in base] or [s.text]
        if s.kind == "newex" and head and head[0].lstrip("-").isdigit() and len(head) == 1:
            return [f"constant {head[0]}"]
        return [s.text or s.kind]

    def _coll_value(self, name: str, outlet: int) -> str:
        data = self.colls.get(name)
        if data:
            vals = next(iter(data.values()))
            if outlet < len(vals):
                return f"{vals[outlet]} (value {outlet + 1} of coll '{name}')"
        return f"value {outlet + 1} of coll '{name}'"


def _int(tok: str) -> int | None:
    t = tok.strip()
    return int(t) if t.lstrip("-").isdigit() else None


def note_values(
    root: Patcher, p: Patcher, idx: int, inlet: int, colls: dict[str, dict[str, list[str]]] | None
) -> list[int]:
    """Integer constants that can reach ``inlet`` of box ``idx``: message/number constants, values of
    ``coll`` tables (embedded ``#T`` data or a sibling file) through ``unpack``, followed upstream
    through any inlet, into subpatchers through their outlets, and out through their inlets."""
    flow = _Flow(root, colls)
    found: set[int] = set()
    seen: set[tuple[int, int, int]] = set()

    def coll_column(box: Box, outlet: int) -> None:
        rows = []
        for entry in box.data:
            words = entry.split()
            if words and words[0] in ("nstore", "store") and len(words) > 3:
                rows.append(words[3:])  # nstore KEY INDEX v1 v2 …
            elif words and words[0] not in ("flags",):
                rows.append(words[1:])
        name = box.text.split(None, 1)[1] if len(box.text.split()) > 1 else ""
        for vals in (flow.colls.get(name) or {}).values():
            rows.append(vals)
        for vals in rows:
            if outlet < len(vals) and (v := _int(vals[outlet])) is not None:
                found.add(v)

    def walk_up(pp: Patcher, i: int, depth: int, outlet: int = 0) -> None:
        if depth > 10 or (id(pp), i, outlet) in seen or len(found) > 64:
            return
        seen.add((id(pp), i, outlet))
        box = pp.box(i)
        if box is None:
            return
        words = box.text.split()
        if box.kind == "message" and words and all(_int(w) is not None for w in words[:1]):
            found.add(int(words[0]))
            return
        if box.kind == "newex" and len(words) == 1 and _int(words[0]) is not None:
            found.add(int(words[0]))
            return
        if words[:1] == ["unpack"]:
            for a, _o, c, _in in pp.links:
                src = pp.box(a)
                if c == i and src is not None and src.text.startswith("coll"):
                    coll_column(src, outlet)
            return
        if box.sub is not None:  # into the subpatcher through the outlet that feeds us
            outs = sorted((b for b in box.sub.boxes if b.kind == "outlet"), key=lambda b: b.x)
            if outlet < len(outs):
                walk_up(box.sub, flow._index(box.sub, outs[outlet]), depth + 1)
            return
        if box.kind == "inlet":
            inlets = sorted((b for b in pp.boxes if b.kind == "inlet"), key=lambda b: b.x)
            parent = flow.parent.get(id(pp))
            if parent:
                rank = inlets.index(box)
                for a, o, c, in_ in parent[0].links:
                    if c == parent[1] and in_ == rank:
                        walk_up(parent[0], a, depth + 1, o)
            return
        for a, o, c, _in in pp.links:
            if c == i:
                walk_up(pp, a, depth + 1, o)

    for a, o, c, in_ in p.links:
        if c == idx and in_ == inlet:
            walk_up(p, a, 0, o)
    return sorted(v for v in found if 0 <= v <= 127)


def midi_out(root: Patcher, colls: dict[str, dict[str, list[str]]] | None = None) -> list[dict]:
    """Every MIDI output object with its channel: the argument default and what sets it at run time."""
    flow = _Flow(root, colls)
    out = []
    for path, p in walk(root):
        for i, b in enumerate(p.boxes):
            words = b.text.split()
            if not words or words[0] not in _MIDI_OUT:
                continue
            idx = len(p.boxes) - 1 - i
            default = next((int(w) for w in words[1:] if w.isdigit()), None)
            out.append(
                {
                    "patcher": path,
                    "object": b.text,
                    "default_channel": default,
                    "channel_from": flow.sources(p, idx, _MIDI_OUT[words[0]])[:6],
                    "note_from": flow.sources(p, idx, 0)[:6],
                    "notes": note_values(root, p, idx, 0, colls)[:64],
                }
            )
    return out[:64]


def channel_values(descriptions: list[str]) -> list[int]:
    """Concrete MIDI channels from ``midi_out`` descriptions ("3 (value 3 of coll …)", "(constant 1) + 4")."""
    import re

    out = set()
    for d in descriptions:
        m = re.search(r"-?\d+", d)
        if not m or "value" in d[: m.start()]:
            continue
        v = int(m.group())
        for op, k in re.findall(r"\)\s*([+\-*/])\s*(-?\d+)", d):
            k = int(k)
            v = (
                v + k
                if op == "+"
                else v - k
                if op == "-"
                else v * k
                if op == "*"
                else (v // k if k else v)
            )
        if 1 <= v <= 16:
            out.add(v)
    return sorted(out)


def coll_names(root: Patcher) -> list[str]:
    """Names of `coll` objects that carry no embedded data (they read a file of that name)."""
    names = []
    for _path, p in walk(root):
        for b in p.boxes:
            words = b.text.split()
            if len(words) >= 2 and words[0] == "coll" and not b.data:
                names.append(words[1])
    return sorted(set(names))
