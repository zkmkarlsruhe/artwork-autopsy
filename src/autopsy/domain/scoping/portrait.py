"""Bundle portrait — a compact, LLM-facing PROJECTION of the static-1 output for the
entry-point / work-vs-commodity judgment (docs/design/entry-point-and-commodity-scoping.md).

Deterministic EXTRACTS, the agent JUDGES. This module is the extract-side *assembler*: it does NO
parsing of its own — it projects the file tree + the per-executable metadata the ``binary_parse``
static tool already emitted into ``kb.findings`` (``toolchain`` findings carry subsystem / is_dotnet /
is_dll / size / VERSIONINFO ``version``; ``dependency`` findings carry the imported DLLs) into one
portrait the ``orient_bundle`` judge reads. Pure over (findings + member list): no filesystem, no
LIEF, framework-free — so it is trivially testable and cannot starve the deterministic pipeline.

Joins metadata to members by BASENAME (``binary_parse`` keys its findings by ``path.name``); the
diagnostic binaries a judgment turns on — the launcher, the crash handler, the engine DLL, the
authored assembly — carry unique basenames in practice.
"""

from __future__ import annotations

import collections
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from autopsy.domain.model import IntakeReport

#: PE-loadable extensions the portrait treats as executables (the "what runs" candidates).
_PE_EXTS = frozenset({".exe", ".dll", ".ocx"})
#: Imported DLL basename -> the runtime it implies (the tell-tale dependency signal).
_RUNTIME_IMPORT_HINTS: dict[str, str] = {
    "unityplayer.dll": "Unity",
    "mono-2.0-bdwgc.dll": "Mono",
    "qtmlclient.dll": "QuickTime",
    "sdl.dll": "SDL",
    "sdl2.dll": "SDL2",
    "openal32.dll": "OpenAL",
    "mscoree.dll": ".NET-CLR",
    "python27.dll": "Python2.7",
    "python3.dll": "Python3",
    "iml32.dll": "Director",
    "dirapi.dll": "Director",
    "d3d11.dll": "Direct3D",
    "opengl32.dll": "OpenGL",
}
#: Prioritise these over a flood of stock lib DLLs so the diagnostic binaries survive the cap.
_AUTHORED_HINTS = ("assembly-csharp", "firstpass")  # Unity's fixed name for compiled user scripts
_DIAGNOSTIC_HINTS = ("player", "crash", "mono-2.0", "launcher", "game")
_INSTALLER_HINTS = ("setup", "install", "_installer")
_SUBSYSTEM = {2: "gui", 3: "console"}  # PE IMAGE_SUBSYSTEM: 2=WINDOWS_GUI, 3=WINDOWS_CUI


@dataclass(frozen=True, slots=True)
class ExeJist:
    """The per-executable "jist" — everything the judge reads about one runnable binary."""

    path: str  # workspace-relative POSIX path
    kind: str  # "exe" | "dll"
    arch: str  # "native" | ".NET"
    subsystem: str  # "gui" | "console" | "?"
    size_kb: int | None
    imports_runtime: list[str]  # tell-tale runtime hints from the import table
    version: dict[str, str]  # VERSIONINFO (CompanyName/ProductName/FileDescription/...)
    has_data_sibling: bool  # a matching ``<stem>_Data/`` dir (the Unity player signature)
    name_says_installer: bool


@dataclass(frozen=True, slots=True)
class EntryCandidate:
    """One thing the judge says a user launches. ``role``: primary | installed-together | helper |
    installer-is-work (multiple entries are native — a cross-platform or multi-variant work)."""

    path: str
    role: str
    reason: str


@dataclass(frozen=True, slots=True)
class BundleVerdict:
    """The orient judge's PROPOSAL over a :class:`BundlePortrait` — entry point(s) + the work-vs-
    commodity partition + confidence + the researcher gate. Never a destructive command: the phase
    applies it (keeps the anchor, summarises commodity) and, when ``need_researcher``, asks."""

    entry_points: list[EntryCandidate] = field(default_factory=list)
    work_members: list[str] = field(default_factory=list)
    commodity_members: list[str] = field(default_factory=list)
    commodity_summary: str = ""
    confidence: str = "low"  # high | medium | low
    need_researcher: bool = False
    question: str = ""
    reasoning: str = ""


@dataclass(frozen=True, slots=True)
class BundlePortrait:
    """Tree histogram + prioritised executable jists — the whole compact picture handed to the judge."""

    root: str
    total_files: int
    tree: list[str]  # per-dir "path/  (N files: .ext:n, ...)" lines
    executables: list[ExeJist] = field(default_factory=list)

    def render(self) -> str:
        """A compact text block for the judge prompt (tree + one JSON-ish line per executable)."""
        lines = [f"root={self.root}  total_files={self.total_files}", "tree:"]
        lines += [f"  {t}" for t in self.tree]
        lines.append(f"executables ({len(self.executables)}):")
        for e in self.executables:
            lines.append(
                f"  {e.path} | {e.kind}/{e.arch} {e.subsystem} {e.size_kb}kb "
                f"| runtime={e.imports_runtime} data_sibling={e.has_data_sibling} "
                f"installer={e.name_says_installer} | version={e.version}"
            )
        return "\n".join(lines)


def _index_by_basename(kb: IntakeReport, kind: str) -> dict[str, dict[str, object]]:
    """Latest ``kind`` finding detail per basename (``binary_parse`` keys ``detail['from']`` by name)."""
    out: dict[str, dict[str, object]] = {}
    for f in kb.findings:
        if f.kind == kind and isinstance(f.detail, dict) and f.detail.get("format") == "pe":
            name = str(f.detail.get("from") or PurePosixPath(f.target_path or "").name)
            if name:
                out[name] = f.detail
    return out


def _prio(path: str) -> int:
    n = PurePosixPath(path).name.lower()
    if path.lower().endswith(".exe"):
        return 0
    if any(h in n for h in _AUTHORED_HINTS):
        return 1
    if any(h in n for h in _DIAGNOSTIC_HINTS):
        return 2
    return 3


def build_bundle_portrait(
    kb: IntakeReport, members: list[str], *, max_exes: int = 30, max_tree: int = 120
) -> BundlePortrait:
    """Project the static-1 findings + member list into a :class:`BundlePortrait` (pure, no I/O)."""
    tool = _index_by_basename(kb, "toolchain")
    deps = _index_by_basename(kb, "dependency")
    dir_dirs = {PurePosixPath(m).parent.as_posix() for m in members}  # for the _Data-sibling check

    hist: dict[str, collections.Counter[str]] = {}
    exe_members: list[str] = []
    for m in members:
        p = PurePosixPath(m)
        hist.setdefault(p.parent.as_posix() or ".", collections.Counter())[
            p.suffix.lower() or "<none>"
        ] += 1
        if p.suffix.lower() in _PE_EXTS:
            exe_members.append(m)

    tree = []
    for d in sorted(hist):
        top = ", ".join(f"{ext}:{n}" for ext, n in hist[d].most_common(6))
        tree.append(f"{d}/  ({sum(hist[d].values())} files: {top})")

    exes: list[ExeJist] = []
    for m in sorted(exe_members, key=lambda x: (_prio(x), len(PurePosixPath(x).parts), x))[
        :max_exes
    ]:
        p = PurePosixPath(m)
        td = tool.get(p.name, {})
        dd = deps.get(p.name, {})
        ver = td.get("version")
        version = {str(k): str(v) for k, v in ver.items()} if isinstance(ver, dict) else {}
        needs_raw = dd.get("needs")
        needs = [str(x).lower() for x in needs_raw] if isinstance(needs_raw, list) else []
        runtimes = sorted({_RUNTIME_IMPORT_HINTS[n] for n in needs if n in _RUNTIME_IMPORT_HINTS})
        size = td.get("size")
        sub = td.get("subsystem")
        # _Data sibling: a member dir named "<stem>_Data" beside this exe (the Unity player tell).
        sibling = f"{p.parent.as_posix()}/{p.stem}_Data".lstrip("/")
        has_data = any(d == sibling or d.startswith(sibling + "/") for d in dir_dirs)
        exes.append(
            ExeJist(
                path=m,
                kind="dll" if (td.get("is_dll") or p.suffix.lower() == ".dll") else "exe",
                arch=".NET" if td.get("is_dotnet") else "native",
                subsystem=_SUBSYSTEM.get(sub if isinstance(sub, int) else -1, "?"),
                size_kb=round(size / 1024) if isinstance(size, int) else None,
                imports_runtime=runtimes,
                version=version,
                has_data_sibling=has_data,
                name_says_installer=any(h in p.name.lower() for h in _INSTALLER_HINTS),
            )
        )

    root = PurePosixPath(members[0]).parts[0] if members else ""
    return BundlePortrait(
        root=root, total_files=len(members), tree=tree[:max_tree], executables=exes
    )
