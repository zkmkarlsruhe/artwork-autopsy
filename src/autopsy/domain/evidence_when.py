"""Evidence predicates: the catalog's ``when:`` clauses, evaluated over one work's findings.

A runtime module's ``fidelity_notes`` and ``env_recipe`` describe the runtime FAMILY. Whether a
note or a step applies to THIS work is a question for its evidence, written next to the note as
data (``runtime-catalog.yaml``)::

    when: {imports: [timeGetTime, timeBeginPeriod]}  # one clause: every key must hold
    when: [{imports: [ddraw.dll]}, {display: {max_depth: 8}}]  # a list: any clause holds

Keys (a list value means any of them):
  * ``imports``  — a library (``winmm.dll``, a framework ``Quesa``) or an imported symbol of the
    WORK's own binaries. A player binary that opens a document entry (a stack, a movie) is the
    engine, not the work, so its imports never count.
  * ``finding``  — ``{kind: K, detail: {key: value}}``: some finding of kind K whose detail matches
    every key (``true`` = present and non-empty; a list detail value = any overlap).
  * ``display``  — the display the work's own files declare (:func:`display_facts`):
    ``max_depth`` / ``max_width`` (at most), ``full_screen`` (the stage fills a standard screen),
    ``stage`` (a stage size was read at all).
  * ``entry``    — substrings of the entry point's file name.

Deterministic and framework-free; :meth:`Evidence.holds` returns the matched evidence as text
(the risk/step cites it) or ``None``.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from autopsy.domain.model import IntakeReport

#: Entry kinds that are a DOCUMENT an engine opens: every bundled executable is then the engine.
DOCUMENT_ENTRY_KINDS = frozenset(
    {"hyperstudio-stack", "hypercard-stack", "director-movie", "flash-movie"}
)

#: Screen sizes a period machine shipped with — a stage this size fills the screen.
STANDARD_SCREENS = frozenset(
    {
        (512, 342),
        (512, 384),
        (640, 400),
        (640, 480),
        (800, 600),
        (832, 624),
        (1024, 768),
        (1152, 870),
        (1280, 1024),
    }
)


def document_entry(kb: IntakeReport) -> bool:
    ep = kb.entry_point
    if ep is None:
        return False
    kind = ep.kind.lower()
    return kind in DOCUMENT_ENTRY_KINDS or "stack" in kind


def _dominant(sizes: Counter[tuple[int, int]]) -> tuple[tuple[int, int], int] | None:
    if not sizes:
        return None
    top = max(sizes, key=lambda k: (sizes[k], k[0] * k[1]))
    return top, sizes[top]


def display_facts(kb: IntakeReport) -> dict[str, Any]:
    """What the work's own files say about the display, each value with the count behind it.

    ``stage``  ((w, h), movies, total movies)   — Director movie config (stage rect); the other
               stage sizes as ``stage_other`` [((w, h), movies)]
    ``depth``  (bits, movies, total movies)      — Director movie config (bit depth)
    ``card``   ((w, h), stacks, total stacks)    — HyperStudio card size
    """
    stages: Counter[tuple[int, int]] = Counter()
    depths: Counter[int] = Counter()
    cards: Counter[tuple[int, int]] = Counter()
    for f in kb.findings:
        d = f.detail
        w, h = d.get("stage_width"), d.get("stage_height")
        if isinstance(w, int) and isinstance(h, int) and w > 0 and h > 0:
            stages[(w, h)] += 1
        depth = d.get("color_depth")
        if isinstance(depth, int) and depth > 0:
            depths[depth] += 1
        cw, ch = d.get("card_width"), d.get("card_height")
        if (
            d.get("module_id") == "hyperstudio"
            and isinstance(cw, int)
            and isinstance(ch, int)
            and cw > 0
            and ch > 0
        ):
            cards[(cw, ch)] += 1
    out: dict[str, Any] = {}
    if top := _dominant(stages):
        out["stage"] = (top[0], top[1], sum(stages.values()))
        out["stage_other"] = sorted(
            ((wh, n) for wh, n in stages.items() if wh != top[0]), key=lambda x: (-x[1], x[0])
        )
    if depths:
        bits = max(depths, key=lambda k: (depths[k], k))
        out["depth"] = (bits, depths[bits], sum(depths.values()))
    if top := _dominant(cards):
        out["card"] = (top[0], top[1], sum(cards.values()))
    return out


def _work_imports(kb: IntakeReport) -> set[str]:
    """Lower-cased library basenames (``winmm.dll``, ``quesa``) + imported symbols (leading ``_``
    stripped) of the work's own binaries — nothing when the entry is a document an engine opens."""
    if document_entry(kb):
        return set()
    out: set[str] = set()
    for f in kb.findings:
        d = f.detail
        needs = d.get("needs") if f.kind == "dependency" else None
        if isinstance(needs, list):
            out.update(Path(str(n)).name.lower() for n in needs)
        imports = d.get("imports")
        if isinstance(imports, dict):
            out.update(Path(str(k)).name.lower() for k in imports)
            for fns in imports.values():
                if isinstance(fns, list):
                    out.update(str(fn).lstrip("_").lower() for fn in fns)
        symbols = d.get("imported") if f.kind == "exports" else None
        if isinstance(symbols, list):
            out.update(str(s).lstrip("_").lower() for s in symbols if len(str(s)) < 200)
    return out


def _detail_matches(detail: dict[str, Any], want: dict[str, Any]) -> bool:
    for key, expected in want.items():
        got = detail.get(key)
        if expected is True:
            if not got:
                return False
            continue
        options = {str(x).lower() for x in (expected if isinstance(expected, list) else [expected])}
        have = (
            {str(x).lower() for x in (got if isinstance(got, list) else [got])}
            if got is not None
            else set()
        )
        if not options & have:
            return False
    return True


class Evidence:
    """One work's evidence, read once, against which ``when:`` clauses are evaluated."""

    def __init__(self, kb: IntakeReport) -> None:
        self.kb = kb
        self.display = display_facts(kb)
        self._import_names: set[str] | None = None

    @property
    def import_names(self) -> set[str]:
        if self._import_names is None:
            self._import_names = _work_imports(self.kb)
        return self._import_names

    def holds(self, when: object) -> str | None:
        """The evidence that satisfies ``when`` (text), or ``None``. A missing/empty ``when`` never holds."""
        if isinstance(when, list):
            return next((hit for clause in when if (hit := self.holds(clause))), None)
        if not isinstance(when, dict) or not when:
            return None
        hits: list[str] = []
        for key, value in when.items():
            check = {
                "imports": self._imports,
                "finding": self._finding,
                "display": self._display,
                "entry": self._entry,
            }.get(key)
            hit = check(value) if check else None  # an unknown key never holds
            if not hit:
                return None
            hits.append(hit)
        return "; ".join(hits)

    def _imports(self, names: object) -> str | None:
        wanted = [str(n) for n in (names if isinstance(names, list) else [names])]
        got = [n for n in wanted if n.lstrip("_").lower() in self.import_names]
        return f"imports {', '.join(got)}" if got else None

    def _finding(self, spec: object) -> str | None:
        if not isinstance(spec, dict):
            return None
        kind, want = spec.get("kind"), spec.get("detail") or {}
        for f in self.kb.findings:
            if (
                (kind is None or f.kind == kind)
                and isinstance(want, dict)
                and _detail_matches(f.detail, want)
            ):
                return f"{f.kind}: {f.summary[:120]}"
        return None

    def _display(self, spec: object) -> str | None:
        if not isinstance(spec, dict):
            return None
        stage, depth = self.display.get("stage"), self.display.get("depth")
        size = stage[0] if stage else (self.display.get("card") or (None,))[0]
        said: list[str] = []
        for key, value in spec.items():
            if key == "stage" and stage:
                said.append(f"stage {stage[0][0]}x{stage[0][1]} ({stage[1]} of {stage[2]} movies)")
            elif key == "full_screen" and size and tuple(size) in STANDARD_SCREENS:
                said.append(f"{size[0]}x{size[1]} fills a standard screen")
            elif key == "max_width" and size and isinstance(value, int) and size[0] <= value:
                said.append(f"{size[0]} px wide")
            elif key == "max_depth" and depth and isinstance(value, int) and depth[0] <= value:
                said.append(f"{depth[0]}-bit colour ({depth[1]} of {depth[2]} movies)")
            else:
                return None
        return "display: " + ", ".join(said)

    def _entry(self, parts: object) -> str | None:
        ep = self.kb.entry_point
        name = Path(ep.path).name.lower() if ep is not None else ""
        got = [
            p
            for p in (parts if isinstance(parts, list) else [parts])
            if name and str(p).lower() in name
        ]
        return f"entry point {Path(ep.path).name}" if got and ep is not None else None


#: Lattice pitch (px) under which Finder labels collide — no Finder clean-up places icons this tight.
_TIGHT_PITCH = 40


def finder_layout_authored(kb: IntakeReport) -> bool:
    """Whether the stored Finder layout looks like content: custom icons dominate the volume, or a
    window holds continuous bands / a lattice tighter than the Finder's own spacing. A generic
    layout (stock icons, Finder-placed) says nothing about the screen the work needs."""
    rows = [f.detail for f in kb.findings if f.kind == "finder-layout"]

    def _d(v: object) -> dict[str, Any]:
        return v if isinstance(v, dict) else {}

    def _tight(d: dict[str, Any]) -> bool:
        lat = _d(d.get("lattice"))
        pitch = min(int(lat.get("pitch_v") or 0), int(lat.get("pitch_h") or 0))
        return 0 < pitch < _TIGHT_PITCH

    vols = [d for d in rows if d.get("scope") == "volume"]
    wins = [d for d in rows if d.get("scope") != "volume"]
    return any(_d(d.get("custom_icons")).get("dominate") for d in vols) or any(
        d.get("vertical_bands") or d.get("horizontal_bands") or _tight(d) for d in wins
    )


__all__ = [
    "DOCUMENT_ENTRY_KINDS",
    "STANDARD_SCREENS",
    "Evidence",
    "display_facts",
    "document_entry",
    "finder_layout_authored",
]
