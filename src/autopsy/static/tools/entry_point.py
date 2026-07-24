"""Static tool: ``entry_point`` — THE deterministic, AUTHORITATIVE entry-point resolver.

DESIGN §3 / Part B #2: **deterministic OWNS the entry point.** A header/manifest parse wins;
the LLM is a fallback + intent-disambiguator only, and a contradicting header is a HARD override.
This tool is the machine-readable half of that rule — it reads the launch file from the most
authoritative source available and stamps the result with ``Authority.DETERMINISTIC`` whenever it
comes from a real manifest/header, ``Authority.LLM_FALLBACK`` only when nothing better than a
top-level/largest-executable *guess* exists (so the LLM is genuinely eligible to step in).

Precedence (highest authority first — DESIGN §4 ``entry_point`` row):
  1. ``autorun.inf``  ``open=`` / ``shellexecute=``           (Windows CD-ROM autostart)
  2. PE ``AddressOfEntryPoint`` (via ``pefile``)              (the launcher is a Windows binary)
  3. ELF ``e_entry``                                          (a Linux/Unix executable)
  4. JAR ``Main-Class`` in ``META-INF/MANIFEST.MF``           (a Java application)
  5. ``package.json`` ``main``                                (a Node/Electron app)
  6. ``.desktop`` ``Exec=``                                   (a Linux desktop launcher)
  7. fallback: the top-level / largest executable             (a heuristic GUESS — llm-fallback)

The tool walks the unpacked workspace (the ``unpack`` tool's ``<archive>.unpacked/`` dir if it
exists, else ``target`` treated as the workspace root) and emits exactly ONE ``entry-point``
``Finding`` carrying the resolved ``EntryPoint`` in ``detail['entry_point']`` (the domain folds it
into ``IntakeReport.entry_point``; see how ``phase1_static`` / ``_apply_entry_point`` consume it).
``layer = Layer.GUEST`` — the entry point is the guest-layer launch question (DESIGN §1B).

Parse, never execute (DESIGN §2.2 / §4): every source here is read as bytes/text; the artwork and
its installers are NEVER run.
"""

from __future__ import annotations

import configparser
import contextvars
import json
import zipfile
from pathlib import Path
from typing import Literal

from autopsy.domain.graph import is_cruft_member
from autopsy.domain.model import (
    Authority,
    Confidence,
    EntryPoint,
    Finding,
    IntakeReport,
    Layer,
)
from autopsy.domain.scoping import is_vendored_artifact
from autopsy.static.registry import register_tool

_TOOL = "entry_point (header/manifest parse)"

#: Executable extensions used by the last-resort largest-executable heuristic.
_EXEC_EXTS = (".exe", ".app", ".bat", ".cmd", ".com", ".jar", ".sh", ".bin", ".run")

# PE / ELF magic bytes (we never need a full parse just to recognise the format).
_PE_MAGIC = b"MZ"
_ELF_MAGIC = b"\x7fELF"

# Director / Flash content magic + extensions (a bare movie/cast IS the entry when no projector
# .exe/.app wraps it — those are caught earlier by _from_pe/_from_mac_app).
_DIRECTOR_MAGIC = (b"RIFX", b"XFIR")
_DIRECTOR_EXTS = (".dcr", ".dxr", ".dir", ".cxt", ".cst")
_FLASH_MAGIC = (b"FWS", b"CWS", b"ZWS")


def _workspace_root(target: str) -> Path:
    """Resolve the directory to scan.

    ``target`` may be the archive path (so the unpacked tree lives next to it as
    ``<name>.unpacked/``, matching the ``unpack`` tool) or already a directory.
    """
    p = Path(target)
    if p.is_dir():
        return p
    unpacked = p.parent / f"{p.name}.unpacked"
    if unpacked.is_dir():
        return unpacked
    return p.parent if p.parent.exists() else p


def _rel(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


#: Roots the entry-point search must NOT descend into — the bundle's OPAQUE dependency subtrees (a
#: bundled runtime/installer). Set per-call by ``entry_point`` so a demo applet INSIDE a bundled JRE
#: (a Java-bundled work's ``SunSphereMRJ.jar`` in the MRJ tree) is never elected as the artwork's entry. A
#: ContextVar keeps the single ``_files`` choke point the ONE place this is enforced, so every
#: resolver honours it without threading the exclusion through each signature.
_EXCLUDE_ROOTS: contextvars.ContextVar[tuple[str, ...]] = contextvars.ContextVar(
    "entry_point_exclude_roots", default=()
)


def _under_excluded(rel: str) -> bool:
    roots = _EXCLUDE_ROOTS.get()
    # A file whose OWN ``.unpacked`` extraction is an excluded installer subtree is that installer's
    # SOURCE executable — the same redistributable, never the artwork. Exclude it too, so the resolver
    # doesn't elect the raw ``Shockwave_Installer_Full….exe`` once its ``.exe.unpacked/`` tree is opaque
    # (the wrapped-director installer-trap: excluding the tree alone left the .exe beside it electable).
    if (rel + ".unpacked") in roots:
        return True
    return any(rel == r or rel.startswith(r + "/") for r in roots)


def _files(root: Path, pred=None) -> list[Path]:
    """All non-cruft, non-OPAQUE-subtree files under ``root``, shallowest-first.

    Filters through :func:`autopsy.domain.graph.is_cruft_member` — the SAME filter the member scan
    uses — so OS junk and our own ``analysis/`` output (persisted decompile trees, a prior run's
    report.html) never become entry-point candidates; and through ``_EXCLUDE_ROOTS`` so a file inside
    a bundled-runtime/installer subtree (``autopsy.domain.scoping``) is never a candidate either.
    """
    return sorted(
        (
            f
            for f in root.rglob("*")
            if f.is_file()
            and not is_cruft_member(rel := _rel(root, f))
            and not _under_excluded(rel)
            and not is_vendored_artifact(rel)
            and (pred is None or pred(f))
        ),
        key=lambda f: (len(f.relative_to(root).parts), f.as_posix().lower()),
    )


def _find_one(root: Path, name: str) -> Path | None:
    """First file named ``name`` (case-insensitive), shallowest-first."""
    matches = _files(root, lambda f: f.name.lower() == name.lower())
    return matches[0] if matches else None


# ---------------------------------------------------------------------------
# Per-source resolvers — each returns an EntryPoint or None (deterministic only)
# ---------------------------------------------------------------------------


def _from_autorun_inf(root: Path) -> EntryPoint | None:
    """``autorun.inf`` ``open=`` / ``shellexecute=`` — Windows CD-ROM autostart (highest authority)."""
    inf = _find_one(root, "autorun.inf")
    if inf is None:
        return None
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    try:
        parser.read_string(inf.read_text(encoding="utf-8", errors="replace"))
    except (configparser.Error, OSError):
        return None
    for section in parser.sections():
        if section.lower() != "autorun":
            continue
        for key in ("open", "shellexecute"):
            if parser.has_option(section, key):
                raw = parser.get(section, key).strip().strip('"')
                if not raw:
                    continue
                launch = raw.split()[0]  # drop trailing CLI args
                return EntryPoint(
                    path=launch.replace("\\", "/"),
                    kind="windows-autorun",
                    authority=Authority.DETERMINISTIC,
                    evidence=f"autorun.inf [{section}] {key}={raw}",
                    confidence=Confidence.HIGH,
                )
    return None


def _from_pe(root: Path) -> EntryPoint | None:
    """First PE binary with a valid ``AddressOfEntryPoint`` (via ``pefile``)."""
    try:
        import pefile  # declared dependency
    except ImportError:
        return None

    from autopsy.static.tools.unpack import installer_kind

    def _pe_entry(cand: Path, *, installer: bool) -> EntryPoint | None:
        try:
            if cand.read_bytes()[:2] != _PE_MAGIC:
                return None
            pe = pefile.PE(str(cand), fast_load=True)
        except (OSError, pefile.PEFormatError):
            return None
        try:
            aoe = pe.OPTIONAL_HEADER.AddressOfEntryPoint
            subsystem = getattr(pe, "OPTIONAL_HEADER", None)
            subval = subsystem.Subsystem if subsystem is not None else None
        finally:
            pe.close()
        kind = "windows-gui" if subval == 2 else "windows-exe"  # subsystem 2=GUI, 3=console
        note = " (self-installing — no plain projector present)" if installer else ""
        return EntryPoint(
            path=_rel(root, cand),
            kind=kind,
            authority=Authority.DETERMINISTIC,
            evidence=f"PE AddressOfEntryPoint=0x{aoe:x}; subsystem={subval}{note}",
            confidence=Confidence.HIGH,
        )

    # TWO passes: a NON-installer PE (a plain projector .exe) wins over a bundled RUNTIME installer
    # sitting next to the artwork (a bundled Director projector: the projector .exe beats Shockwave_Installer_Full.exe). But
    # an installer is NOT excluded per se — some artworks ship AS a self-installing package (a
    # Python-packed installer IS the work), so if the only launchable PE is an installer, keep it.
    candidates = list(_files(root, lambda f: f.suffix.lower() == ".exe"))
    deferred_installers: list[Path] = []
    for cand in candidates:
        if installer_kind(cand) is not None:
            deferred_installers.append(cand)
            continue
        ep = _pe_entry(cand, installer=False)
        if ep is not None:
            return ep
    for cand in deferred_installers:  # only reached when NO plain projector exists
        ep = _pe_entry(cand, installer=True)
        if ep is not None:
            return ep
    return None


def _from_elf(root: Path) -> EntryPoint | None:
    """First ELF executable with a non-zero ``e_entry`` (parsed from the header directly)."""
    for cand in _files(root):
        try:
            data = cand.read_bytes()[:32]
        except OSError:
            continue
        if data[:4] != _ELF_MAGIC or len(data) < 32:
            continue
        is_64 = data[4] == 2  # EI_CLASS: 1=32-bit, 2=64-bit
        little = data[5] == 1  # EI_DATA: 1=LE, 2=BE
        e_type = int.from_bytes(data[16:18], "little" if little else "big")
        # e_entry: 8 bytes @ 0x18 (ELF64) / 4 bytes @ 0x18 (ELF32).
        order: Literal["little", "big"] = "little" if little else "big"
        e_entry = (
            int.from_bytes(data[24:32], order) if is_64 else int.from_bytes(data[24:28], order)
        )
        if e_entry == 0:
            continue
        # e_type 2 = ET_EXEC, 3 = ET_DYN (PIE executables); both are launchable.
        kind = "elf-executable" if e_type == 2 else "elf-pie" if e_type == 3 else "elf"
        return EntryPoint(
            path=_rel(root, cand),
            kind=kind,
            authority=Authority.DETERMINISTIC,
            evidence=f"ELF e_entry=0x{e_entry:x} (e_type={e_type})",
            confidence=Confidence.HIGH,
        )
    return None


def _from_jar(root: Path) -> EntryPoint | None:
    """JAR ``Main-Class`` from ``META-INF/MANIFEST.MF``."""
    for cand in _files(root, lambda f: f.suffix.lower() == ".jar"):
        try:
            with zipfile.ZipFile(cand) as zf:
                manifest = zf.read("META-INF/MANIFEST.MF").decode("utf-8", errors="replace")
        except (zipfile.BadZipFile, KeyError, OSError):
            continue
        main_class = _manifest_main_class(manifest)
        if main_class:
            return EntryPoint(
                path=_rel(root, cand),
                kind="jar",
                authority=Authority.DETERMINISTIC,
                evidence=f"META-INF/MANIFEST.MF Main-Class: {main_class}",
                confidence=Confidence.HIGH,
            )
    return None


def _manifest_main_class(manifest: str) -> str | None:
    """Parse ``Main-Class:`` from a JAR manifest, honouring 72-byte continuation lines."""
    logical: list[str] = []
    for line in manifest.splitlines():
        if line.startswith(" ") and logical:
            logical[-1] += line[1:]  # continuation
        else:
            logical.append(line)
    for line in logical:
        if line.lower().startswith("main-class:"):
            value = line.split(":", 1)[1].strip()
            if value:
                return value
    return None


def _from_package_json(root: Path) -> EntryPoint | None:
    """``package.json`` ``main`` field (Node / Electron)."""
    pkg = _find_one(root, "package.json")
    if pkg is None:
        return None
    try:
        data = json.loads(pkg.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return None
    if not isinstance(data, dict):
        return None
    main = data.get("main")
    if not isinstance(main, str) or not main.strip():
        return None
    base = pkg.parent
    main_path = (base / main).resolve()
    rel = _rel(root, main_path) if main_path.exists() else f"{_rel(root, base)}/{main}".lstrip("/")
    return EntryPoint(
        path=rel,
        kind="node-package",
        authority=Authority.DETERMINISTIC,
        evidence=f"package.json main={main!r}",
        confidence=Confidence.HIGH,
    )


def _from_desktop(root: Path) -> EntryPoint | None:
    """``.desktop`` ``Exec=`` launcher (Linux)."""
    for cand in _files(root, lambda f: f.suffix.lower() == ".desktop"):
        parser = configparser.ConfigParser(strict=False, interpolation=None)
        try:
            parser.read_string(cand.read_text(encoding="utf-8", errors="replace"))
        except (configparser.Error, OSError):
            continue
        for section in parser.sections():
            if parser.has_option(section, "Exec"):
                raw = parser.get(section, "Exec").strip()
                if not raw:
                    continue
                # Drop field codes (%f %u …) and CLI args; keep the program token.
                program = raw.split()[0]
                return EntryPoint(
                    path=program,
                    kind="desktop-exec",
                    authority=Authority.DETERMINISTIC,
                    evidence=f".desktop [{section}] Exec={raw}",
                    confidence=Confidence.HIGH,
                )
    return None


def _from_mac_app(root: Path) -> EntryPoint | None:
    """A classic-Mac APPLICATION (or HyperCard stack) resolved from its resource fork.

    A Mac work has no PE/ELF/JAR header — its "entry point" is the application file whose resource
    fork carries a ``type APPL`` (a HyperCard stack is ``STAK``/creator ``WILD``). After ``unar``,
    the fork lands as an AppleDouble ``._name`` sidecar or a ``name.rsrc`` companion (Linux has no
    HFS), so we parse those carriers (via ``mac_resource.carrier_verdict`` — one parser, no dup) and
    point the entry at the DATA-FORK file the launcher actually runs. Deterministic + authoritative:
    a resource-fork type code is as definitive as a PE header for what this work is.
    """
    from autopsy.static.tools.mac_resource import carrier_verdict

    # Only the fork carriers unar/MacBinary produce — cheap to scan, avoids _analyze-ing every file.
    carriers = _files(
        root, lambda f: f.suffix.lower() in (".rsrc", ".bin") or f.name.startswith("._")
    )
    for carrier in carriers:
        verdict = carrier_verdict(str(carrier))
        if not verdict or verdict.get("kind") not in ("application", "hypercard"):
            continue
        # Map the carrier back to the DATA-FORK file the Mac OS launches.
        if carrier.name.startswith("._"):
            data_fork = carrier.with_name(carrier.name[2:])  # AppleDouble ._foo -> foo
        elif carrier.suffix.lower() == ".rsrc":
            data_fork = carrier.with_suffix("")  # foo.rsrc -> foo
        else:
            data_fork = carrier  # AppleSingle / MacBinary hold both forks in one file
        launch = data_fork if data_fork.is_file() else carrier
        kind = "hypercard-stack" if verdict["kind"] == "hypercard" else "classic-mac-app"
        arch = verdict.get("arch", "unknown")
        return EntryPoint(
            path=_rel(root, launch),
            kind=kind,
            authority=Authority.DETERMINISTIC,
            evidence=(
                f"classic-Mac resource fork ({carrier.name}): type={verdict.get('type_code')}, "
                f"creator={verdict.get('creator_code')}, arch={arch}"
            ),
            confidence=Confidence.HIGH,
        )
    return None


def _has_web_host(root: Path) -> bool:
    """Whether the bundle is WEB-FRONTED — a shallow ``index.*`` HTML or an HTML frameset. In such a
    work the Flash/Director movies are EMBEDDED ASSETS of a page, not the entry; the HTML is the entry
    (``_from_web_index`` resolves it). Without this, a bundled ``.swf`` audio/asset (e.g. eden.garden's
    ``auriea.swf``, one of 16 Flash sound files) wrongly wins over ``index.html`` — stranding the whole
    frameset→JS→plugin graph as orphans because reachability roots at an asset that references nothing.
    """
    for f in _files(root, lambda p: p.suffix.lower() in (".html", ".htm", ".xhtml")):
        if f.stem.lower() == "index":
            return True
        try:
            if "<frameset" in f.read_text(encoding="utf-8", errors="replace")[:8000].lower():
                return True
        except OSError:
            continue
    return False


def _from_director_flash(root: Path) -> EntryPoint | None:
    """A Director movie/cast or a Flash movie as the entry (magic-confirmed) — for a bare-movie work
    with no projector ``.exe``/``.app`` (those are caught earlier by _from_pe/_from_mac_app) AND no web
    page hosting it (a web-fronted work embeds the movie as an asset — the HTML is the entry)."""
    if _has_web_host(root):
        return None  # web-fronted: the movie is an embedded asset, defer to _from_web_index
    cands = _files(root, lambda f: f.suffix.lower() in _DIRECTOR_EXTS or f.suffix.lower() == ".swf")
    for f in cands:
        try:
            head = f.open("rb").read(4)
        except OSError:
            continue
        ext = f.suffix.lower()
        if ext == ".swf" or head[:3] in _FLASH_MAGIC:
            kind, rt = "flash-movie", "Flash"
        elif ext in _DIRECTOR_EXTS or head in _DIRECTOR_MAGIC:
            kind, rt = "director-movie", "Director"
        else:
            continue
        return EntryPoint(
            path=_rel(root, f),
            kind=kind,
            authority=Authority.DETERMINISTIC,
            evidence=f"{rt} content file ({f.name}); no projector .exe/.app wraps it",
            confidence=Confidence.HIGH,
        )
    return None


def _from_browser_extension(root: Path) -> EntryPoint | None:
    """A browser extension: an ``.xpi``/``.crx`` package, or an unpacked ``manifest.json``
    (WebExtension) / ``install.rdf`` (legacy XUL). package.json ran earlier, so a bare
    ``manifest.json`` here is an extension manifest, not npm."""
    for ext in (".xpi", ".crx"):
        f = next(iter(_files(root, lambda p, e=ext: p.suffix.lower() == e)), None)
        if f is not None:
            return EntryPoint(
                path=_rel(root, f),
                kind="browser-extension",
                authority=Authority.DETERMINISTIC,
                evidence=f"browser-extension package {f.name}",
                confidence=Confidence.HIGH,
            )
    for name in ("manifest.json", "install.rdf"):
        f = _find_one(root, name)
        if f is None:
            continue
        try:
            txt = f.read_text(encoding="utf-8", errors="replace")[:8000]
        except OSError:
            continue
        if any(
            k in txt for k in ("manifest_version", "browser_specific_settings", "targetApplication")
        ):
            return EntryPoint(
                path=_rel(root, f),
                kind="browser-extension",
                authority=Authority.DETERMINISTIC,
                evidence=f"extension manifest {f.name}",
                confidence=Confidence.HIGH,
            )
    return None


def _from_web_index(root: Path) -> EntryPoint | None:
    """A web work: the shallowest ``index.*`` (else any) HTML — the applet/object host or the page
    a period browser opens. MEDIUM: which HTML is 'the' entry is a judgement, not a header fact."""
    htmls = sorted(
        _files(root, lambda f: f.suffix.lower() in (".html", ".htm", ".xhtml")),
        key=lambda f: (
            len(f.relative_to(root).parts),
            0 if f.stem.lower() == "index" else 1,
            f.as_posix().lower(),
        ),
    )
    if not htmls:
        return None
    f = htmls[0]
    try:
        low = f.read_text(encoding="utf-8", errors="replace")[:8000].lower()
    except OSError:
        low = ""
    kind = "web-applet-host" if "<applet" in low else "web-page"
    return EntryPoint(
        path=_rel(root, f),
        kind=kind,
        authority=Authority.DETERMINISTIC,
        evidence=f"top-level HTML entry ({f.name})",
        confidence=Confidence.MEDIUM,
    )


def _fallback_largest_executable(root: Path) -> EntryPoint | None:
    """Last resort: the top-level / largest executable — a HEURISTIC GUESS, not authoritative.

    Stamped ``Authority.LLM_FALLBACK`` so the LLM is genuinely eligible to override it (the
    deterministic-owns rule only protects header/manifest results, never this guess).
    """
    execs: list[Path] = []
    for f in _files(root):
        try:
            executable_bit = bool(f.stat().st_mode & 0o111)
        except OSError:
            executable_bit = False
        if f.suffix.lower() in _EXEC_EXTS or executable_bit:
            execs.append(f)
    if not execs:
        return None
    # Prefer the shallowest, then the largest, as the most-likely launcher.
    best = sorted(
        execs,
        key=lambda f: (len(f.relative_to(root).parts), -f.stat().st_size, f.as_posix().lower()),
    )[0]
    return EntryPoint(
        path=_rel(root, best),
        kind="executable-guess",
        authority=Authority.LLM_FALLBACK,
        evidence=(
            f"no manifest/header found; heuristic top-level/largest executable "
            f"({best.stat().st_size} bytes) — LLM may override"
        ),
        confidence=Confidence.LOW,
    )


#: Deterministic resolvers, in precedence order (DESIGN §4 entry_point row).
_RESOLVERS = (
    _from_autorun_inf,
    _from_pe,
    _from_elf,
    _from_jar,
    _from_package_json,
    _from_desktop,
    _from_mac_app,
    _from_director_flash,
    _from_browser_extension,
    _from_web_index,
)


def _opaque_exclude_roots(context: IntakeReport, root: Path) -> tuple[str, ...]:
    """The opaque dependency subtree roots the entry-point search must skip. Prefer the scoping
    phase's RESOLVED set (``context.opaque_subtrees``); before that phase runs (this tool is
    static-1, ahead of the scoping specialist), fall back to the deterministic auto detection so a
    bundled runtime is excluded up front — the fix for electing a demo applet inside a JRE."""
    resolved = tuple(r.root for r in getattr(context, "opaque_subtrees", None) or () if r.opaque)
    if resolved:
        return resolved
    from autopsy.domain.scoping import detect_opaque_subtrees

    members = [
        rel
        for f in root.rglob("*")
        if f.is_file() and not is_cruft_member(rel := _rel(root, f))
    ]
    return tuple(s.root for s in detect_opaque_subtrees(members) if s.auto)


@register_tool(
    name="entry_point",
    phases=(1,),
    description="Authoritative deterministic entry-point resolver (header/manifest parse).",
)
def entry_point(target: str, context: IntakeReport) -> list[Finding]:
    """Resolve THE entry point from machine-readable sources, in precedence order (DESIGN §3).

    Emits exactly one ``entry-point`` ``Finding`` whose ``detail['entry_point']`` is the resolved
    :class:`~autopsy.domain.model.EntryPoint` (serialized), ready for the domain to fold into
    ``IntakeReport.entry_point``. Returns ``[]`` only when the workspace holds nothing launchable.
    """
    root = _workspace_root(target)
    if not root.exists():
        return []

    token = _EXCLUDE_ROOTS.set(_opaque_exclude_roots(context, root))
    try:
        ep: EntryPoint | None = None
        for resolver in _RESOLVERS:
            ep = resolver(root)
            if ep is not None:
                break
        if ep is None:
            ep = _fallback_largest_executable(root)
    finally:
        _EXCLUDE_ROOTS.reset(token)
    if ep is None:
        return []

    return [
        Finding(
            kind="entry-point",
            layer=Layer.GUEST,
            summary=f"entry point = {ep.path} ({ep.kind}, {ep.authority})",
            detail={
                "entry_point": ep.model_dump(),
                "path": ep.path,
                "kind": ep.kind,
                "authority": ep.authority.value,
            },
            evidence=ep.evidence,
            source_tool=_TOOL,
            confidence=ep.confidence,
            target_path=ep.path,
        )
    ]
