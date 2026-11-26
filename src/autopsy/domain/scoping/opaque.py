"""Deterministic detection of OPAQUE dependency subtrees — vendored runtimes and large bundled
content trees that must NOT be graphed member-by-member.

A born-digital work often ships its whole runtime beside the artwork: a Java-bundled work bundles the entire
*Mac OS Runtime For Java* (2513 files), a Processing export bundles ``core.jar`` + JOGL, a modern app
bundles ``node_modules``. Graphing every member of such a subtree explodes the run graph into
thousands of nodes — and mis-resolves the entry point INTO the runtime (a *SunSphere* demo applet,
not the artwork). This module finds those subtrees so the pipeline can collapse each to ONE opaque
node before the graph is built (and, later, so the researcher can confirm the scoping).

Doctrine (autopsy: extract generic signals, never set-fit to one artwork): the heuristics read only
STRUCTURAL signals — path markers, a directory's member density, and runtime-layout fingerprints.
A subtree is split into two confidence classes:

  * ``auto=True`` — a VENDORED RUNTIME that is never the artwork (a JRE/JDK layout, ``node_modules``,
    ``site-packages``, Mac MRJ). The pipeline collapses it without asking.
  * ``auto=False`` — an AMBIGUOUS large tree (a ``*_archive`` web dump that *might be* the work).
    Flagged + recorded, but NOT auto-excluded — that is a human call (the preflight scope gate).

Pure + stdlib-only (lives in ``domain/``): a function of the member-path list, trivially testable.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

#: Path SEGMENTS that are ALWAYS a vendored dependency tree, never the artwork (auto-opaque). Kept
#: deliberately to names that a work would never plausibly use for its OWN folders — generic names
#: (``vendor``/``deps``/``lib``/``dist``/``build``/``packages``/``target``/``platforms``/``data``)
#: are EXCLUDED and left to the density gate + specialist, because for some works the built bundle /
#: vendored folder / archived site IS the delivered work (per the multi-ecosystem survey 2026-07-21).
_RUNTIME_SEGMENTS: frozenset[str] = frozenset(
    {
        # JS / Node
        "node_modules",
        "bower_components",
        "jspm_packages",
        "web_modules",
        ".pnpm",
        ".yarn",
        "swiftshader",
        "app.asar.unpacked",
        "_metadata",
        # Python
        "site-packages",
        "dist-packages",
        "__pycache__",
        "conda-meta",
        # Ruby / Perl / Lua
        "lua_modules",
        "luarocks",
        "perl5",
        # JVM build caches
        ".m2",
        ".gradle",
        "modules-2",
        "jmods",
        # .NET
        ".nuget",
        # multimedia runtimes / engines
        "monobleedingedge",
        "xtras",
        "qtsystem",
        "qtjava",
        # native vendored-source conventions
        "third_party",
        "3rdparty",
        "thirdparty",
        "extern",
        ".cargo",
    }
)

#: Case-insensitive SEGMENT substrings that mark a bundled runtime/tooling root (auto-opaque). The
#: root is the path up to and including the matching segment. Distinctive multi-word / versioned /
#: dot-prefixed names only (a bare word here would eat an artwork folder).
_RUNTIME_MARKERS: tuple[str, ...] = (
    # JVM
    "mac os runtime for java",
    "java runtime environment",
    "mrj libraries",
    "mrjclasses",
    # Python packaging / embeds
    ".dist-info",
    ".egg-info",
    ".egg-link",
    "._pth",
    "_mei",
    # Tcl/Tk stdlib
    "tcl8.",
    "tk8.",
    "tcl9.",
    "tk9.",
    # .NET / Windows
    "winsxs",
    "$pluginsdir",
    "gac_msil",
    "gac_32",
    "gac_64",
    # macOS / Electron bundles
    ".framework",
    ".dsym",
    "electron framework",
    "nwjs framework",
    # multimedia players
    "shockwave player",
    "director player",
    "flash player",
    # classic Mac OS
    "system folder",
)

#: Files that, present directly under a directory ``D``, fingerprint ``D`` as a self-contained
#: runtime/SDK/installer root (auto-opaque). Matched CASE-INSENSITIVELY (Windows/Mac casing varies).
#: This is the strongest, lowest-false-positive seam — it fires only when the LAYOUT proves a root.
#: (Lowercase here; the matcher lowercases member paths.)
_RUNTIME_FINGERPRINTS: tuple[str, ...] = (
    # JRE / JDK
    "bin/java",
    "bin/java.exe",
    "bin/javaw.exe",
    "bin/javac",
    "bin/javac.exe",
    "lib/rt.jar",
    "lib/jrt-fs.jar",
    "lib/modules",
    "lib/tools.jar",
    "lib/charsets.jar",
    "lib/jvm.cfg",
    "lib/security/cacerts",
    "lib/jli/libjli.so",
    "lib/libjli.dylib",
    "bin/server/jvm.dll",
    "lib/server/libjvm.so",
    "lib/amd64/server/libjvm.so",
    "contents/home/bin/java",
    "contents/home/lib/libjli.dylib",
    # JVM-language SDKs + Maven marker
    "bin/kotlinc",
    "bin/scala",
    "bin/groovy",
    "bin/clojure",
    "bin/jython",
    "_remote.repositories",
    "_maven.repositories",
    # Python venv / embed / conda / PyInstaller
    "pyvenv.cfg",
    "bin/python",
    "bin/python3",
    "bin/activate",
    "scripts/python.exe",
    "scripts/activate.bat",
    "base_library.zip",
    "_internal/base_library.zip",
    "conda-meta/history",
    "bin/conda",
    # Ruby / Perl / PHP / Lua / Tcl
    "bin/ruby",
    "bin/gem",
    "bin/bundle",
    ".bundle/config",
    "vendor/autoload.php",
    "vendor/composer/installed.json",
    "bin/perl",
    "bin/tclsh",
    "bin/wish",
    "lib/tcl8.6/init.tcl",
    "lib/tk8.6/tk.tcl",
    # .NET private host + Mono
    "dotnet.exe",
    "bin/mono.exe",
    "bin/mono",
    # Windows installers / DirectX redist
    "dxsetup.exe",
    "data1.hdr",
    "setup.inx",
    "issetup.dll",
    # Electron / Chromium runtime
    "icudtl.dat",
    "snapshot_blob.bin",
    "v8_context_snapshot.bin",
    "resources.pak",
    "chrome_100_percent.pak",
    "locales/en-us.pak",
    "licenses.chromium.html",
    "vk_swiftshader.dll",
    # multimedia players (fire only in a dedicated player subdir; the wrapper guard refuses the root)
    "qtmlclient.dll",
    "quicktime.qts",
    "iml32.dll",
    "dirapi.dll",
)

#: Directory-name SUFFIXES the UNPACKER appends when it extracts a self-extracting INSTALLER
#: EXECUTABLE (``<name>.exe.unpacked``). The unpacker creates a ``.unpacked`` dir from a bare ``.exe``
#: / ``.msi`` ONLY when the file's magic matched a known installer (NSIS/InstallShield/Inno/Wise/VISE)
#: — a plain projector ``.exe`` is run, never unpacked. So such a dir IS a bundled runtime installer /
#: redistributable (a Shockwave/DirectX/QuickTime player installer a conservator saved BESIDE the
#: artwork), never the work itself. Auto-opaque so the entry-point resolver never elects a stub inside
#: it — the wrapped-director fix: entry resolved to ``SWDNLD.EXE`` in a bundled ``Shockwave_Installer_Full…exe.unpacked``
#: while the real artwork (``Wrapper.app`` / ``Projector.exe``) sat beside it. The bundle WRAPPER is still
#: exempt (a work delivered AS a single self-installing ``.exe`` is not dropped — see ``wrappers``).
_INSTALLER_UNPACK_SUFFIXES: tuple[str, ...] = (".exe.unpacked", ".msi.unpacked")

#: SEGMENTS that mark an AMBIGUOUS archived-content tree (a net-artwork's mirror could BE the work →
#: needs the specialist / human, never auto).
_ARCHIVE_MARKERS: tuple[str, ...] = (
    "_archive",
    "_files",
    "wget-mirror",
    "hts-cache",
    "httrack",
    "web.archive.org",
    "warc",
)

#: Density gate: a single directory holding at least this FRACTION of all members AND at least this
#: many files is a candidate opaque subtree (generalises the preflight installer-share heuristic).
_DENSITY_FRAC: float = 0.40
_DENSITY_MIN_FILES: int = 200

#: Extensions the code-semantics probe can PARSE — a local copy of ``reason.codesem.parse.LANG_BY_EXT``
#: + ``reason.routing._SERVER_SCRIPT_EXTS`` (kept local to avoid a domain→reason import cycle). A dense
#: subtree carrying at least ``_ARTWORK_SOURCE_MIN_FILES`` of these is the artwork's OWN CODE, not a
#: vendored dependency, so the density gate never offers it for collapse (see below).
_ARTWORK_SOURCE_EXTS: frozenset[str] = frozenset(
    {
        ".php",
        ".php3",
        ".php4",
        ".php5",
        ".phtml",
        ".inc",
        ".sh",
        ".bash",
        ".command",
        ".js",
        ".mjs",
        ".py",
        ".rb",
        ".pl",
        ".cgi",
    }
)
_ARTWORK_SOURCE_MIN_FILES: int = 5
#: AUTHORED DOCUMENTS by extension — a Director movie/cast, a Flash movie, a HyperStudio stack: the
#: work's own decompilable content, never a vendored dependency's. Counted with the source above, so
#: a dense dir holding the work's movies is not offered for collapse either (a Director disc keeps
#: every movie the projector navigates to in one content folder). Extension-less Mac documents are
#: caught by content in the scoping phase's veto (``domain.phases.scope``).
AUTHORED_DOC_EXTS: frozenset[str] = frozenset(
    {".dir", ".dxr", ".dcr", ".cst", ".cxt", ".cct", ".swf", ".stk"}
)


@dataclass(frozen=True)
class OpaqueSubtree:
    """One subtree the graph should treat as a single opaque dependency node.

    ``root`` is a workspace-relative POSIX directory; ``auto`` gates whether the pipeline collapses it
    without a human confirm (True = a vendored runtime that is never the artwork).
    """

    root: str
    kind: str  # "vendored-runtime" | "installer" | "web-archive" | "dense-subtree"
    label: str
    member_count: int
    reason: str
    auto: bool


#: Opaque kinds that are the WORK's own delivery, not a third-party runtime: an installer that
#: installs the work's own program, and the files a classic-Mac disc ships for the guest's System
#: Folder ("To Your System Folder"). Collapsed like any opaque subtree, never "Install runtime".
WORK_INSTALLER = "work-installer"
SYSTEM_ADDITIONS = "system-additions"
WORK_PROVIDED_KINDS = frozenset({WORK_INSTALLER, SYSTEM_ADDITIONS})

#: Program members whose name, found both inside an installer and outside it, show the installer
#: installs the work's own program (a screen saver, an application).
_PROGRAM_EXTS = frozenset({".exe", ".scr", ".dll", ".ocx", ".cpl", ".app", ".saver"})


def _name_key(name: str) -> str:
    """A file name as an installer stores it: case, separators and an extraction's ``_1`` suffix
    differ (``Some_Saver.scr_1`` vs ``Some Saver.scr``)."""
    return re.sub(r"[^a-z0-9.]", "", re.sub(r"_\d+$", "", name.lower()))


def shared_programs(inside: list[str], outside: list[str]) -> list[str]:
    """Programs among ``inside`` (an installer's members) that the work also ships among
    ``outside`` under the same name, sorted."""
    names = {
        _name_key(PurePosixPath(m).name)
        for m in outside
        if PurePosixPath(m).suffix.lower() in _PROGRAM_EXTS
    }
    return sorted(
        m
        for m in inside
        if _name_key(PurePosixPath(m).name) in names
        and PurePosixPath(re.sub(r"_\d+$", "", m)).suffix.lower() in _PROGRAM_EXTS
    )


def work_installer_programs(root: str, members: list[str]) -> list[str]:
    """Programs inside the installer subtree ``root`` that the work also ships outside it (same
    name); ``[]`` when the installer brings only programs of its own."""
    pre = root.rstrip("/") + "/"
    return shared_programs(
        [m for m in members if m.startswith(pre)], [m for m in members if not m.startswith(pre)]
    )


def subtree_items(root: str, members: list[str]) -> list[str]:
    """The top-level item names under ``root`` (AppleDouble sidecars and the folder ``Icon`` file
    left out), sorted."""
    pre = root.rstrip("/") + "/"
    names = {m[len(pre) :].split("/", 1)[0] for m in members if m.startswith(pre)}
    return sorted(
        n for n in names if not n.startswith("._") and n.strip() not in ("Icon", "Icon\r")
    )


def work_provided_kind(root: str, members: list[str]) -> str | None:
    """:data:`WORK_INSTALLER` / :data:`SYSTEM_ADDITIONS` when the opaque subtree ``root`` is the
    work's own delivery, else ``None``.

    A folder named for the System Folder ("To Your System Folder", "Add to System Folder") that is
    not itself a System Folder (no ``System`` + ``Finder``) holds what the disc asks the visitor to
    copy into the guest's System Folder: system additions the work ships. An installer subtree that
    contains a program the work also ships outside it installs the work itself."""
    name = PurePosixPath(root).name.strip().lower()
    pre = root.rstrip("/") + "/"
    if "system folder" in name:
        inside = {PurePosixPath(m[len(pre) :]).as_posix() for m in members if m.startswith(pre)}
        if not {"System", "Finder"} <= inside:
            return SYSTEM_ADDITIONS
    if name.endswith(_INSTALLER_UNPACK_SUFFIXES) and work_installer_programs(root, members):
        return WORK_INSTALLER
    return None


def _members_under(root: str, members: list[str]) -> int:
    prefix = root + "/"
    return sum(1 for m in members if m == root or m.startswith(prefix))


def _collapse(roots: dict[str, tuple[str, bool]]) -> dict[str, tuple[str, bool]]:
    """Keep the OUTERMOST of nested roots — EXCEPT keep an ``auto`` (vendored-runtime) root even when
    it nests under a NON-auto root, so a bundled runtime inside an un-confirmed tree is still
    excluded. Processes shortest paths first (ancestors before descendants)."""
    kept: dict[str, tuple[str, bool]] = {}
    for r in sorted(roots):
        parent = next((o for o in kept if r.startswith(o + "/")), None)
        if parent is not None and not (roots[r][1] and not kept[parent][1]):
            continue  # nested under a same-or-stronger-confidence root → subsumed
        kept[r] = roots[r]
    return kept


def _artwork_source_count(root: str, members: list[str]) -> int:
    """Members under ``root`` that are the artwork's OWN analyzable source (a language the
    code-semantics probe parses) or an authored document (``AUTHORED_DOC_EXTS``), excluding
    generated/minified files. Presence of real source is the
    'code, not a lib' signal — an absolute count (not a fraction) so a code backend diluted by cached
    scraped assets/logs still reads as code."""
    pre = root + "/"
    n = 0
    for m in members:
        if not m.startswith(pre):
            continue
        if m.lower().endswith(_GENERATED_SUFFIXES):
            continue
        if PurePosixPath(m).name.startswith("._"):
            continue  # an AppleDouble sidecar carries its data fork's name, not the content
        if PurePosixPath(m).suffix.lower() in _ARTWORK_SOURCE_EXTS | AUTHORED_DOC_EXTS:
            n += 1
    return n


def detect_opaque_subtrees(members: list[str], *, total: int | None = None) -> list[OpaqueSubtree]:
    """Detect opaque dependency subtrees among ``members`` (workspace-relative POSIX paths).

    ``total`` is the density denominator (defaults to ``len(members)``). Returns the subtrees largest
    first; nested detections are collapsed to the outermost root. Deterministic + order-independent.
    """
    total = total if total is not None else len(members)
    if total == 0:
        return []
    member_set = set(members)
    # Every ANCESTOR directory of every member (a fingerprint / dense tree can sit any level up).
    all_dirs: set[str] = set()
    for m in members:
        for parent in PurePosixPath(m).parents:
            s = str(parent)
            if s != ".":
                all_dirs.add(s)

    # The bundle WRAPPERS — every directory that holds ALL of the work (a zip's sole top folder, a
    # submitted disc image's ``X.iso.unpacked/`` and the volume folder inside it) — are never
    # collapsed for being dense or holding a runtime somewhere inside: that would exclude the artwork
    # itself. A runtime inside them is scoped via its own child dir instead. The container file sitting beside its own ``X.unpacked`` extraction
    # does not count against "all": it IS the work, extracted.
    content = [m for m in members if f"{m}.unpacked" not in all_dirs] or members
    common = posixpath.commonpath(content) if all("/" in m for m in content) else ""
    if common in member_set:  # a single member: its folder, not the file itself
        common = posixpath.dirname(common)
    wrappers = {common, *(str(p) for p in PurePosixPath(common).parents)} - {"", "."}

    # 1. RUNTIME-EVIDENCE dirs — a marker SEGMENT (node_modules / MRJ / …) or a JRE fingerprint;
    #    plus INSTALLER dirs — the unpacker's ``*.exe.unpacked`` extraction of a self-extracting
    #    installer executable (a bundled player/redistributable, never the artwork).
    runtime_dirs: set[str] = set()
    installer_dirs: set[str] = set()
    archive_dirs: set[str] = set()
    for m in members:
        segs = m.split("/")
        for i, seg in enumerate(segs[:-1]):
            low = seg.lower()
            if low.endswith(_INSTALLER_UNPACK_SUFFIXES):
                installer_dirs.add("/".join(segs[: i + 1]))
            elif low in _RUNTIME_SEGMENTS or any(mark in low for mark in _RUNTIME_MARKERS):
                runtime_dirs.add("/".join(segs[: i + 1]))
            elif any(mark in low for mark in _ARCHIVE_MARKERS):
                archive_dirs.add("/".join(segs[: i + 1]))
    member_set_low = {m.lower() for m in member_set}  # fingerprints match case-insensitively
    for d in all_dirs:
        dl = d.lower()
        if any(f"{dl}/{fp}" in member_set_low for fp in _RUNTIME_FINGERPRINTS):
            runtime_dirs.add(d)

    # 2. assemble candidate roots: kind + auto. An unpacked-installer root is auto-opaque UNLESS it is
    #    the sole bundle wrapper (a work delivered AS one self-installing .exe must not be dropped).
    roots: dict[str, tuple[str, bool]] = {}
    for d in installer_dirs - wrappers:
        roots[d] = ("installer", True)
    for d in runtime_dirs:  # a NAMED runtime dir collapses even when it is all there is
        roots.setdefault(d, ("vendored-runtime", True))
    for d in archive_dirs:
        roots.setdefault(d, ("web-archive", False))
    # 3. DENSITY — a dir dominating the bundle (but not the wrapper). A dense dir that CONTAINS
    # runtime evidence IS a bundled-runtime tree (auto); a merely-dense tree could be the artwork
    # (a web-archive) → flagged non-auto, left for a human. This is what catches ``MRJ Install``
    # (2513/2514 files, holds the MRJ runtime) without collapsing the whole outer work wrapper.
    for d in all_dirs:
        if d in wrappers or d in roots:
            continue
        count = _members_under(d, members)
        if count >= _DENSITY_MIN_FILES and count >= _DENSITY_FRAC * total:
            holds_runtime = any(rd == d or rd.startswith(d + "/") for rd in runtime_dirs)
            if holds_runtime:
                roots[d] = ("vendored-runtime", True)
            elif _artwork_source_count(d, members) >= _ARTWORK_SOURCE_MIN_FILES:
                # A dense dir carrying the artwork's OWN analyzable source (php/sh/js/py the
                # code-semantics probe reads) is ARTWORK CODE, not a vendored dependency — never a
                # collapse candidate. The LLM scoping specialist otherwise non-deterministically
                # judged the artwork's PHP backend "opaque" and collapsed it, STARVING code-semantics
                # of the dispatcher/RFI/scrape (job-2690bf6326a8: 0 findings vs 173 on an identical
                # bundle). Genuine vendored runtimes/installers are caught above by their markers.
                # Same for a dense dir of the work's Director movies / stacks: the specialist
                # collapsed a disc's content folder (every movie the projector navigates to).
                continue
            else:
                roots[d] = ("dense-subtree", False)

    out: list[OpaqueSubtree] = []
    for root, (kind, auto) in _collapse(roots).items():
        kind = work_provided_kind(root, members) or kind
        count = _members_under(root, members)
        frac = count / total if total else 0.0
        label = PurePosixPath(root).name or root
        reason = f"{kind}: '{label}' holds {count} of {total} member(s) ({frac:.0%})"
        out.append(OpaqueSubtree(root, kind, label, count, reason, auto))
    return sorted(out, key=lambda s: s.member_count, reverse=True)


#: Linguist (github-linguist ``generated.rb``) machine-generated/minified per-FILE signals — a file
#: that is NOT the artist's hand (a shipped minified lib, a transpiled bundle, a lockfile, a compiler
#: stub). Distinct from the SUBTREE scoping above: this tags one file, used to skip it from the LLM
#: quick-pass + de-prioritise it in the graph. Reuses Linguist's thresholds rather than inventing.
_LINGUIST_LOCKFILES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lockb",
        "composer.lock",
        "cargo.lock",
        "poetry.lock",
        "pipfile.lock",
        "gemfile.lock",
        "go.sum",
        "flake.lock",
        "gopkg.lock",
    }
)
_GENERATED_SUFFIXES: tuple[str, ...] = (
    ".min.js",
    ".min.css",
    "-min.js",
    "-min.css",
    ".map",
    ".pb.go",
    ".designer.cs",
)
#: github-linguist's minified threshold: mean line length above this ⇒ minified ⇒ generated.
_MINIFIED_AVG_LINE = 110


def is_generated_file(rel: str, sample: bytes = b"") -> bool:
    """Linguist-style machine-GENERATED/minified detection (github-linguist ``generated.rb``): a
    minified JS/CSS (mean line length > 110), a source-map / lockfile by name, or a ``DO NOT EDIT`` /
    ``Generated by`` / ``@generated`` banner in the head. ``sample`` is the file's leading bytes (the
    content checks are skipped when empty). Not the artist's hand → skip it from the LLM classify."""
    low = rel.lower()
    name = low.rsplit("/", 1)[-1]
    if name in _LINGUIST_LOCKFILES or low.endswith(_GENERATED_SUFFIXES):
        return True
    if sample:
        head = sample[:2048].decode("utf-8", "replace")
        low_head = head.lower()
        if any(
            m in low_head
            for m in ("do not edit", "generated by ", "@generated", "sourcemappingurl=")
        ):
            return True
        if low.endswith((".js", ".css")):
            lines = head.splitlines() or [head]
            if sum(len(line) for line in lines) / max(1, len(lines)) > _MINIFIED_AVG_LINE:
                return True
    return False


def is_under_opaque(member: str, subtrees: list[OpaqueSubtree]) -> str | None:
    """Return the opaque root ``member`` falls under (only ``auto`` subtrees), else ``None``."""
    for s in subtrees:
        if s.auto and (member == s.root or member.startswith(s.root + "/")):
            return s.root
    return None


# ── the scoping SPECIALIST seam (deterministic EXTRACTS candidates + evidence; the agent JUDGES) ──


@dataclass(frozen=True)
class ScopeCandidate:
    """A candidate opaque subtree handed to the scoping specialist to judge — the deterministic
    detector's structural EVIDENCE, with NO baked-in verdict (the ``auto`` heuristic is only the
    no-LLM fallback). ``kind_guess`` is the detector's structural guess; ``samples`` are a spread of
    member paths (relative to ``root``) so the agent can recognise a runtime/installer/vendored tree
    generically instead of from a hardcoded name list."""

    root: str
    kind_guess: str
    member_count: int
    total_members: int
    density: float
    samples: list[str]
    #: Deterministic reference/authorship FACTS about the subtree (who references its members, how
    #: much of the work's authored content it holds) — the specialist judges WITH them; a fact that
    #: vetoes the collapse is applied by the scoping phase regardless of the verdict.
    facts: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScopeVerdict:
    """The specialist's per-subtree judgement (parsed from the LLM inside the reason adapter)."""

    root: str
    opaque: bool
    kind: str
    confidence: str  # "high" | "medium" | "low"
    reason: str


def subtree_evidence(members: list[str], root: str, *, sample: int = 12) -> list[str]:
    """A spread sample of member paths under ``root`` (relative to it) — evidence for the specialist.
    Evenly strided over the sorted list so the breadth of the tree shows, not just the first N."""
    prefix = root + "/"
    under = sorted(m[len(prefix) :] for m in members if m.startswith(prefix))
    if len(under) <= sample:
        return under
    stride = len(under) / sample
    return [under[int(i * stride)] for i in range(sample)]


def build_candidates(members: list[str], *, total: int | None = None) -> list[ScopeCandidate]:
    """Detect candidate subtrees and attach evidence — the specialist's input (a superset of the
    ``auto`` ones: also the ambiguous dense/web-archive trees the agent should judge)."""
    total = total if total is not None else len(members)
    out: list[ScopeCandidate] = []
    for s in detect_opaque_subtrees(members, total=total):
        out.append(
            ScopeCandidate(
                root=s.root,
                kind_guess=s.kind,
                member_count=s.member_count,
                total_members=total,
                density=(s.member_count / total if total else 0.0),
                samples=subtree_evidence(members, s.root),
            )
        )
    return out


#: Separators around a file REFERENCE inside an extracted string (a Lingo ``":Files:x.DIR"``, an HTML
#: ``href="a/b.html"``). Path separators and spaces stay inside the piece: classic-Mac names carry
#: spaces, and the path is what tells two same-named files apart.
_REF_SPLIT = re.compile(r"[\x00-\x1f\"'`<>|=()\[\]{},;]+")
_PATH_SEP = re.compile(r"[:/\\]+")


def name_tokens(text: str) -> set[str]:
    """Lower-cased file references in ``text``: ``parent/name`` when the reference carries a path
    (its last two segments — a Mac volume name or ``..`` in front never resolves on the delivered
    copy), else the bare ``name``."""
    out = set()
    for piece in _REF_SPLIT.split(text):
        segs = [
            s
            for s in (x.strip().lower() for x in _PATH_SEP.split(piece))
            if s not in ("", ".", "..")
        ]
        if segs and len(segs[-1]) >= 3:
            out.add("/".join(segs[-2:]))
    return out


def referenced_members(root: str, members: list[str], tokens: set[str]) -> list[str]:
    """Members under ``root`` that ``tokens`` (from :func:`name_tokens`) reference — by name or by
    name without extension (Lingo's ``go to movie "x"``). A reference with a path must match the
    member's parent folder too; a BARE name counts only when no member outside ``root`` carries it
    (else it is not proof the reference points inside). AppleDouble sidecars are skipped."""
    prefix = root + "/"

    def keys(m: str) -> tuple[str, str, str]:
        parts = m.lower().split("/")
        return parts[-2] if len(parts) > 1 else "", parts[-1], posixpath.splitext(parts[-1])[0]

    outside = {k for m in members if not m.startswith(prefix) for k in keys(m)[1:]}
    out = []
    for m in members:
        if not m.startswith(prefix) or PurePosixPath(m).name.startswith("._"):
            continue
        parent, name, stem = keys(m)
        by_path = f"{parent}/{name}" in tokens or f"{parent}/{stem}" in tokens
        bare = name in tokens or (len(stem) >= 3 and stem in tokens)
        if by_path or (bare and not {name, stem} & outside):
            out.append(m)
    return out
