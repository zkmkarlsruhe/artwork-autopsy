"""Static tool: ``detect_runtime`` — format/extension -> required legacy runtime (DESIGN §4 / §3A).

Pure-Python implementation of the playbook's **"Format -> runtime matching"** strategy
(DESIGN §3A): given a member's extension (and magic-byte sniff where cheap), name the legacy
runtime the work needs so the runbook installs the *runtime*, not the art (env-first; §1A).

Each detected runtime becomes a GUEST-layer ``Finding`` (DESIGN §1B guest layer: runtime + how
it launches): a ``runtime`` dependency finding plus a ``runtime-suggestion`` finding naming the
runtime + a candidate re-implementation engine (Ruffle/DirPlayer/Cosmo...) for "supply-the-engine".

Pure Python, no binary — uses the already-gathered ``context`` (prior findings / structure) plus
the target's own extension/magic, so it never degrades.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

#: extension -> (runtime label, candidate engine / note). DESIGN §3A playbook.
_EXT_RUNTIME: dict[str, tuple[str, str]] = {
    ".dcr": (
        "Macromedia Director / Shockwave",
        "DirPlayer (re-implementation) or Shockwave plugin",
    ),
    ".dir": ("Macromedia Director / Shockwave", "DirPlayer or Director Player"),
    ".dxr": ("Macromedia Director / Shockwave (protected)", "DirPlayer or Shockwave plugin"),
    ".cst": ("Macromedia Director cast", "DirPlayer or Director Player"),
    ".cxt": ("Macromedia Director cast (protected)", "DirPlayer or Director Player"),
    ".swf": ("Adobe/Macromedia Flash", "Ruffle (re-implementation) or Flash Player projector"),
    ".fla": ("Adobe Flash source", "Flash authoring / Animate"),
    ".a7r": ("Macromedia Authorware", "Authorware runtime / RunA7R"),
    ".a7p": ("Macromedia Authorware (packaged)", "Authorware runtime"),
    ".aam": ("Macromedia Authorware map", "Authorware runtime"),
    ".wrl": ("VRML / Cosmo", "Cosmo Player or FreeWRL / view3dscene"),
    ".wrz": ("VRML (gzipped) / Cosmo", "Cosmo Player or FreeWRL / view3dscene"),
    ".x3d": ("X3D (VRML successor)", "FreeWRL / view3dscene"),
    ".mov": ("Apple QuickTime", "QuickTime 7 runtime"),
    ".qt": ("Apple QuickTime", "QuickTime 7 runtime"),
    # NB: .sit/.hqx (StuffIt/BinHex) are ARCHIVE CARRIERS, not runtimes — ``unpack`` expands them
    # (unar) and ``mac_resource`` reads the inner fork -> the real classic_mac runtime. Mapping them
    # here would surface "StuffIt archive" as a *required runtime* in the runbook/suggestions (wrong:
    # the conservator doesn't install StuffIt to RUN the art). Detection of the Mac runtime comes from
    # the unpacked contents, not the wrapper. So they are deliberately NOT in this runtime table.
    ".hc": ("HyperCard stack", "HyperCard / classic Mac OS / Stacksmith"),
    ".jar": ("Java (JVM)", "JRE / OpenJDK"),
    ".class": ("Java (JVM)", "JRE / OpenJDK"),
    ".xpi": (
        "Firefox/Mozilla extension",
        "period Firefox (XUL/overlay) or modern Firefox (WebExtension)",
    ),
    ".safariextz": (
        "Safari extension (legacy .safariextz)",
        "period Safari in a period macOS VM (legacy .safariextz removed in Safari 13)",
    ),
    ".unity3d": ("Unity Web Player", "Unity Web Player (deprecated) or repacked build"),
    ".prc": ("Palm OS resource", "Palm OS emulator (POSE)"),
}

#: magic bytes -> (runtime label, engine note). Used when extension is uninformative.
_MAGIC_RUNTIME: tuple[tuple[bytes, str, str], ...] = (
    (b"FWS", "Adobe/Macromedia Flash (uncompressed SWF)", "Ruffle or Flash projector"),
    (b"CWS", "Adobe/Macromedia Flash (zlib SWF)", "Ruffle or Flash projector"),
    (b"ZWS", "Adobe/Macromedia Flash (LZMA SWF)", "Ruffle or Flash projector"),
    (b"XFIR", "Macromedia Director (little-endian)", "DirPlayer"),
    (b"RIFX", "Macromedia Director (big-endian)", "DirPlayer"),
    (b"\xca\xfe\xba\xbe", "Java class (JVM)", "JRE / OpenJDK"),
    (b"#VRML", "VRML / Cosmo", "Cosmo Player or FreeWRL"),
    (b"moov", "Apple QuickTime", "QuickTime 7 runtime"),
)


#: QuickTime top-level atom types that appear at offset 4 of the first box (size(4) + type(4)).
_QT_ATOMS = (b"moov", b"ftyp", b"mdat", b"wide", b"free", b"skip", b"pnot")
#: Legacy QuickTime codec FourCCs that imply the QuickTime runtime even via a generic muxer
#: (QDM2/QDMC = QDesign Music; SVQ1/SVQ3/cvid = Sorenson/Cinepak; rle/rpza = Apple legacy video).
_QT_CODECS = (b"QDM2", b"QDMC", b"SVQ1", b"SVQ3", b"cvid", b"rpza", b"rle ", b"qdm2", b"qdmc")
#: How far to scan the QuickTime ``moov`` header for a legacy-codec FourCC (codecs live in stsd).
_QT_SCAN = 256 * 1024
#: How far to scan a PE for an embedded Director RIFX/XFIR movie (the projector-bundle signal).
_PROJECTOR_SCAN = 4 * 1024 * 1024


def _sniff_magic(target: str) -> tuple[str, str] | None:
    """Magic-byte sniff: SWF/Director/Java magic at offset 0, then a QuickTime box header.

    Reads a small head for the cheap signatures, then (only for an MPEG-4/QuickTime box header)
    a bounded window to look for a legacy codec FourCC (QDM2/Sorenson) so a ``.mov`` with a generic
    container still resolves to the QuickTime runtime.
    """
    try:
        head = Path(target).read_bytes()[:16]
    except OSError:
        return None
    for sig, label, engine in _MAGIC_RUNTIME:
        if sig == b"moov":
            # QuickTime/MP4: box-size(4) + atom-type(4). Confirm it's QuickTime (legacy codec)
            # rather than a modern MP4 where possible.
            if head[4:8] in _QT_ATOMS:
                return _quicktime_hit(target, label, engine)
        elif head.startswith(sig):
            return label, engine
    return None


def _quicktime_hit(target: str, label: str, engine: str) -> tuple[str, str]:
    """Refine a QuickTime box hit: if a legacy QT codec FourCC is present, say so in the label."""
    try:
        window = Path(target).read_bytes()[:_QT_SCAN]
    except OSError:
        return label, engine
    if any(c in window for c in _QT_CODECS):
        return "Apple QuickTime (legacy codec: QDesign/Sorenson)", engine
    return label, engine


def _detect_director_projector(target: str) -> tuple[str, str] | None:
    """A Windows PE that BUNDLES a Director movie (RIFX/XFIR + ``MV93``) is a Director projector.

    Director "projector" executables embed the Shockwave/Director runtime + the movie as a resource;
    the bundle is recognisable by the ``RIFX``/``XFIR`` movie magic plus the ``MV93`` (Director MX)
    or ``39VM`` codec tag inside the PE. This names the real runtime (Director), not just "a native
    exe", for a bundled projector like a Director projector ``.exe``.
    """
    try:
        head = Path(target).read_bytes()[:2]
    except OSError:
        return None
    if head[:2] != b"MZ":  # not a PE/DOS executable
        return None
    try:
        blob = Path(target).read_bytes()[:_PROJECTOR_SCAN]
    except OSError:
        return None
    has_movie = b"RIFX" in blob or b"XFIR" in blob
    has_director = b"MV93" in blob or b"39VM" in blob or b"Macromedia Director" in blob
    if has_movie and has_director:
        return (
            "Macromedia Director / Shockwave (bundled projector)",
            "DirPlayer (re-implementation) or Director Player",
        )
    return None


def _detect_jar_runtime(target: str) -> tuple[str, str] | None:
    """A ``.jar``/zip carrying ``META-INF/MANIFEST.MF`` (esp. with a ``Main-Class``) needs the JVM."""
    try:
        if not zipfile.is_zipfile(target):
            return None
        with zipfile.ZipFile(target) as zf:
            names = set(zf.namelist())
            if "META-INF/MANIFEST.MF" not in names:
                if not any(n.endswith(".class") for n in names):
                    return None
                return "Java (JVM)", "JRE / OpenJDK"
            manifest = zf.read("META-INF/MANIFEST.MF").decode("latin-1", "replace")
    except (OSError, zipfile.BadZipFile, KeyError):
        return None
    if "Main-Class:" in manifest:
        return "Java (JVM, executable JAR)", "JRE / OpenJDK"
    return "Java (JVM)", "JRE / OpenJDK"


def _detect_by_content(target: str, ext: str) -> tuple[str, str] | None:
    """Content-aware detection: Director projector / JAR manifest / QuickTime codec / SWF / etc.

    Returns a (runtime, engine) refinement/addition, or ``None`` to fall back to the extension hit.
    Routed by extension where that narrows the work (an ``.exe`` is only worth the projector scan;
    a ``.jar`` only the manifest read) and a generic magic sniff otherwise.
    """
    # A bundled Director projector exe -> Director (not just "a native exe").
    if ext in (".exe", ".com", ""):
        proj = _detect_director_projector(target)
        if proj is not None:
            return proj
    # A JAR/zip with a manifest (Main-Class) or .class members -> the JVM.
    if ext in (".jar", ".zip", ".war", ".ear", ""):
        jar = _detect_jar_runtime(target)
        if jar is not None:
            return jar
    # Generic head/box magic (SWF, Director RIFX/XFIR data file, CAFEBABE, QuickTime + codec).
    return _sniff_magic(target)


def _detect_html_applet(target: str) -> tuple[str, str] | None:
    """An HTML page embedding a Java applet implies the JVM runtime (DESIGN §3A)."""
    if Path(target).suffix.lower() not in (".html", ".htm"):
        return None
    try:
        text = Path(target).read_text(errors="replace")[:_HTML_SCAN]
    except OSError:
        return None
    low = text.lower()
    if "<applet" in low or 'type="application/x-java-applet"' in low:
        return "Java applet (JVM)", "JRE / OpenJDK + applet host (CheerpJ for modern browsers)"
    return None


_HTML_SCAN = 256 * 1024


#: Extra extensions the CONTENT checks need (a Director projector is an .exe; a JAR may be .zip/.war).
_CONTENT_EXTS = (".exe", ".com", ".zip", ".war", ".ear")


@register_tool(
    name="detect_runtime",
    phases=(1, 3),
    handles_ext=tuple(_EXT_RUNTIME) + _CONTENT_EXTS,
    description="Map format/extension -> required legacy runtime (Director/Flash/VRML/JVM/QuickTime...).",
)
def detect_runtime(target: str, context: IntakeReport) -> list[Finding]:
    """Detect the legacy runtime ``target`` requires and emit guest-layer runtime findings.

    Resolution order: extension table -> magic-byte sniff (with QuickTime-codec / Director-projector
    / JAR-manifest content checks) -> HTML-applet check. On a hit, emits a ``runtime`` dependency
    finding and a ``runtime-suggestion`` finding (the candidate engine, for the supply-the-engine
    playbook move). Pure Python — never degrades.

    Content checks are RICHER than the bare extension, so they REFINE an extension hit when they
    fire (a ``.mov`` is "QuickTime", but a legacy-codec ``.mov`` is "QuickTime (QDesign/Sorenson)";
    a ``.jar`` is "Java", but an executable JAR says so) and they ADD detection where the extension
    is silent (a Director projector ``.exe``; a manifest-only JAR).
    """
    ext = Path(target).suffix.lower()
    hit = _EXT_RUNTIME.get(ext)
    basis = f"extension {ext}" if hit else ""

    # Content-aware refinements/additions (magic bytes beat a bare extension — DESIGN §4).
    content = _detect_by_content(target, ext)
    if content is not None:
        hit, basis = content, "magic bytes"

    if hit is None:
        applet = _detect_html_applet(target)
        if applet is not None:
            hit, basis = applet, "HTML <applet> tag"

    if hit is None:
        return []

    runtime, engine = hit
    return [
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary=f"required runtime: {runtime}",
            detail={"runtime": runtime, "basis": basis, "status": "open"},
            evidence=f"detect_runtime matched {basis} -> {runtime}",
            source_tool="detect_runtime (python)",
            confidence=Confidence.HIGH if basis == "magic bytes" else Confidence.MEDIUM,
            target_path=target,
        ),
        Finding(
            kind="runtime-suggestion",
            layer=Layer.GUEST,
            summary=f"supply the engine: {engine}",
            detail={"runtime": runtime, "suggested_engine": engine},
            evidence=f"format->runtime playbook (DESIGN §3A) for {runtime}",
            source_tool="detect_runtime (python)",
            confidence=Confidence.MEDIUM,
            target_path=target,
        ),
    ]
