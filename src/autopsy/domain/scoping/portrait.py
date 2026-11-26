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

#: Loadable extensions the portrait treats as executables (the "what runs" candidates). Windows
#: names its binaries by extension; Unix does not — a Mac app's actual program is
#: ``Foo.app/Contents/MacOS/Foo``, with no suffix at all. So extension is only ONE of the two ways
#: a member qualifies here; the other is a binary finding under its name (see ``_binary_names``).
_PE_EXTS = frozenset({".exe", ".dll", ".ocx", ".dylib", ".so", ".bundle"})
#: Binary formats ``binary_parse`` reports. All three are "something that runs" for this purpose.
_BINARY_FORMATS = frozenset({"pe", "elf", "macho"})
#: Inside a macOS application bundle this directory holds the program the Finder launches.
_APP_EXEC_DIR = "Contents/MacOS"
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
    fmt: str  # "pe" | "macho" | "elf" | "?" — which platform's binary this is
    subsystem: str  # "gui" | "console" | "?" (a Windows notion; "?" off Windows)
    size_kb: int | None
    imports_runtime: list[str]  # tell-tale runtime hints from the import table
    version: dict[str, str]  # VERSIONINFO (CompanyName/ProductName/FileDescription/...)
    has_data_sibling: bool  # a matching ``<stem>_Data/`` dir (the Unity player signature)
    in_app_bundle: str  # the enclosing ``Foo.app`` if this sits in its Contents/MacOS, else ""
    name_says_installer: bool
    #: What this binary calls ITSELF when that disagrees with what the work is called — the
    #: VERSIONINFO ProductName / OriginalFilename, surfaced only on a mismatch (a work whose only
    #: executable reports a third product name is either built on a shared engine or renamed at
    #: build time, and those partition the bundle differently). Empty when it agrees, or when there
    #: is nothing to compare — no VERSIONINFO, which is every non-Windows binary.
    self_identifies_as: str = ""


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
    #: The name the work was DELIVERED under (the archive filename) — what a VERSIONINFO product
    #: name is compared against. Without it in the prompt there was nothing to disagree WITH: the
    #: judge had only the top-level directory, and returned high confidence straight past an
    #: identity mismatch it had no way to see (measured on a real bundle).
    delivered_as: str = ""
    executables: list[ExeJist] = field(default_factory=list)

    def render(self) -> str:
        """A compact text block for the judge prompt (tree + one JSON-ish line per executable)."""
        lines = [f"root={self.root}  total_files={self.total_files}"]
        if self.delivered_as:
            lines.append(f"delivered as: {self.delivered_as}")
        lines.append("tree:")
        lines += [f"  {t}" for t in self.tree]
        lines.append(f"executables ({len(self.executables)}):")
        for e in self.executables:
            lines.append(
                f"  {e.path} | {e.fmt} {e.kind}/{e.arch} {e.subsystem} {e.size_kb}kb "
                f"| runtime={e.imports_runtime} data_sibling={e.has_data_sibling} "
                f"app_bundle={e.in_app_bundle or '-'} installer={e.name_says_installer} "
                + (
                    f"| SELF-IDENTIFIES AS {e.self_identifies_as!r} (≠ delivery) "
                    if e.self_identifies_as
                    else "| "
                )
                + f"version={e.version}"
            )
        return "\n".join(lines)


def _index_by_basename(kb: IntakeReport, kind: str) -> dict[str, dict[str, object]]:
    """Latest ``kind`` finding detail per basename (``binary_parse`` keys ``detail['from']`` by name).

    Every binary format, not only PE: a Mach-O or ELF member is just as much "a thing that runs",
    and filtering to PE here is what made a Mac work invisible to the judge."""
    out: dict[str, dict[str, object]] = {}
    for f in kb.findings:
        if (
            f.kind == kind
            and isinstance(f.detail, dict)
            and f.detail.get("format") in _BINARY_FORMATS
        ):
            name = str(f.detail.get("from") or PurePosixPath(f.target_path or "").name)
            if name:
                out[name] = f.detail
    return out


def _binary_names(kb: IntakeReport) -> set[str]:
    """Basenames ``binary_parse`` actually recognised as a binary, whatever the extension.

    This is how an extension-less Unix executable gets into the portrait at all: the static tool
    read its magic bytes and said so, which is better evidence than any filename convention."""
    names: set[str] = set()
    for f in kb.findings:
        if isinstance(f.detail, dict) and f.detail.get("format") in _BINARY_FORMATS:
            name = str(f.detail.get("from") or PurePosixPath(f.target_path or "").name)
            if name:
                names.add(name)
    return names


#: VERSIONINFO fields that state what a binary claims to BE (as opposed to who wrote it).
_IDENTITY_KEYS = ("ProductName", "OriginalFilename", "InternalName")


def _norm_name(text: str) -> str:
    """A name reduced to comparable letters+digits: lowercase, no extension, no punctuation."""
    stem = PurePosixPath(text.strip()).stem if "." in text else text
    return "".join(ch for ch in stem.lower() if ch.isalnum())


def _self_identity_mismatch(version: dict[str, str], *names: str) -> str:
    """What the binary calls itself, IF that disagrees with every name the delivery goes by.

    A pure comparison, not a classification: it reports the disagreement and says nothing about what
    the disagreement means. What it means matters a great deal — a delivery whose executables report
    a third product name is either running on a shared authoring engine (the exe is commodity and
    the work is the data beside it) or is the studio's own program renamed at build time (the exe IS
    the work) — and only someone who knows the practice can settle it. So the deterministic layer
    states the fact and the judge decides whether to ask, which is the division this phase is built
    on.

    Matched by containment either way after normalisation, so a product name that merely carries a
    trailing "Application" or an ".EXE" does not read as a mismatch against a delivery of the same
    name.
    """
    known = {_norm_name(n) for n in names if n}
    known.discard("")
    if not known:
        return ""
    for key in _IDENTITY_KEYS:
        claimed = (version.get(key) or "").strip()
        if not claimed:
            continue
        c = _norm_name(claimed)
        if c and not any(c in k or k in c for k in known):
            return claimed
    return ""


#: Extensions that name a LIBRARY rather than a program — loaded by something else, never launched.
_LIB_EXTS = frozenset({".dll", ".dylib", ".so", ".ocx", ".bundle"})


def _is_program(member: str) -> bool:
    """Whether this member is a thing a user launches, rather than a library something loads."""
    return PurePosixPath(member).suffix.lower() not in _LIB_EXTS


def _app_bundle_of(member: str) -> str:
    """The enclosing ``Foo.app`` when ``member`` is the program inside its ``Contents/MacOS``.

    macOS's own convention, and the Mac counterpart of the ``*_Data`` sibling: it says "this exact
    file is what the Finder launches", which is the entry-point question. Everything else in the
    bundle — Frameworks, Resources, PlugIns — is support around it."""
    parent = PurePosixPath(member).parent.as_posix()
    if not parent.endswith(_APP_EXEC_DIR):
        return ""
    app = parent[: -(len(_APP_EXEC_DIR) + 1)]
    return app if app.endswith(".app") else ""


def _prio(path: str) -> int:
    n = PurePosixPath(path).name.lower()
    if path.lower().endswith(".exe") or _app_bundle_of(path):
        return 0  # the launchable thing on either platform — never let stock libs evict it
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
    parsed = _binary_names(kb)  # what the static tool actually recognised as a binary
    dir_dirs = {PurePosixPath(m).parent.as_posix() for m in members}  # for the _Data-sibling check

    hist: dict[str, collections.Counter[str]] = {}
    exe_members: list[str] = []
    for m in members:
        p = PurePosixPath(m)
        hist.setdefault(p.parent.as_posix() or ".", collections.Counter())[
            p.suffix.lower() or "<none>"
        ] += 1
        # Two ways in: a loadable extension (how Windows names its binaries), or the static tool
        # having parsed this basename as a real binary (how a suffix-less Unix executable — the
        # program inside a .app — gets seen at all).
        if p.suffix.lower() in _PE_EXTS or p.name in parsed:
            exe_members.append(m)

    tree = []
    for d in sorted(hist):
        top = ", ".join(f"{ext}:{n}" for ext, n in hist[d].most_common(6))
        tree.append(f"{d}/  ({sum(hist[d].values())} files: {top})")

    # PROGRAM DENSITY as the first tiebreak within a priority tier: how many *launchable* binaries
    # share this one's directory. A bundled operating environment keeps its programs together in
    # bulk — a Wine prefix ships a whole `windows/system32`, a Mono runtime a whole `lib/mono/4.5` —
    # while a work's own launcher sits alone in its folder. Measured, not named: a list of known
    # runtime directory names is set-fitting and goes stale on the first bundle that ships something
    # not on it. Without this the cap on a Wineskin-wrapped work fills with notepad.exe /
    # regedit.exe / arp.exe and the judge never sees the authored binary (measured on a real
    # 7,582-member bundle).
    #
    # LIBRARIES are excluded from the count deliberately: a Director projector ships its runtime
    # DLLs in its own folder (Dirapi.dll, Iml32.dll, Proj.dll beside Projector.exe), which is the
    # normal shape of that thing. Counting them made the artwork's own directory look as dense as a
    # system folder and sank it to the bottom of the list — also measured, on the same bundle.
    program_density: collections.Counter[str] = collections.Counter(
        PurePosixPath(m).parent.as_posix() for m in exe_members if _is_program(m)
    )

    def _rank(m: str) -> tuple[int, int, int, str]:
        parent = PurePosixPath(m).parent.as_posix()
        return (_prio(m), program_density[parent], len(PurePosixPath(m).parts), m)

    delivered = kb.source.filename or ""
    root_dir = PurePosixPath(members[0]).parts[0] if members else ""
    exes: list[ExeJist] = []
    for m in sorted(exe_members, key=_rank)[:max_exes]:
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
        fmt = str(td.get("format") or dd.get("format") or "?")
        exes.append(
            ExeJist(
                path=m,
                kind="dll"
                if (td.get("is_dll") or p.suffix.lower() in (".dll", ".dylib", ".so"))
                else "exe",
                arch=".NET" if td.get("is_dotnet") else "native",
                fmt=fmt,
                subsystem=_SUBSYSTEM.get(sub if isinstance(sub, int) else -1, "?"),
                size_kb=round(size / 1024) if isinstance(size, int) else None,
                imports_runtime=runtimes,
                version=version,
                has_data_sibling=has_data,
                in_app_bundle=_app_bundle_of(m),
                name_says_installer=any(h in p.name.lower() for h in _INSTALLER_HINTS),
                # compared against BOTH the delivered archive name and the top-level directory —
                # either can carry the work's name, and disagreeing with only one of them is normal
                self_identifies_as=_self_identity_mismatch(version, delivered, root_dir, p.stem),
            )
        )

    return BundlePortrait(
        root=root_dir,
        total_files=len(members),
        tree=tree[:max_tree],
        delivered_as=kb.source.filename or "",
        executables=exes,
    )
