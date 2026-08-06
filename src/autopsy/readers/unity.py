"""The ``UnityDeepReader`` — runtime-routed deep-read for Unity builds (Win/Mac/Linux/WebGL).

A Unity work is not a single file but a BUNDLE: a player (``.exe`` / ``.app`` / ``.x86_64`` / a WebGL
``Build/``) plus a ``*_Data/`` directory carrying the engine's SerializedFiles
(``globalgamemanagers``, ``*.assets``, ``level*``) and either the **Mono** managed assemblies
(``Managed/Assembly-CSharp.dll`` + ``UnityEngine.dll`` …) or the **IL2CPP** pair
(``GameAssembly.dll`` + ``il2cpp_data/Metadata/global-metadata.dat``). Ghidra gives nothing useful on
the SerializedFiles, and the launcher ``.exe`` is a thin bootstrapper — the identity-defining facts
live in the DATA layout.

Like :class:`~autopsy.readers.java.JavaDeepReader` and :class:`~autopsy.readers.flash.FlashDeepReader`
this is a TWO-TIER reader:

  * an ALWAYS-ON pure-Python pass that locates the Unity data layout and reports the deterministic
    facts — the **Unity version** (parsed from a SerializedFile / UnityFS bundle header, mapped to an
    era + player VM), the **scripting backend** (Mono vs IL2CPP — identity-defining for recovery:
    Mono → decompilable C# via ilspycmd/dnSpy; IL2CPP → a global-metadata dump, much harder), the
    **platform**, and a pointer to ``Assembly-CSharp.dll`` so the managed member ALSO flows to the
    .NET reader; and
  * an OPTIONAL deep tier that runs **AssetRipper** (or an il2cpp/AssetStudio-class exporter) in a
    docker SIDE-CAR to export assets/scripts and scan them for endpoints/URLs/scenes. When the
    side-car is unset/absent it DEGRADES to a flagged note (the existing graceful-degradation
    contract). ``available`` reflects the side-car tier only — the pure-Python detection runs
    regardless.

Lives in ``reason/`` and imports NO ``pydantic_ai`` (charter rule #1). NEVER raises into the
deterministic pipeline: every parse/subprocess is bounded + guarded (charter guard).
"""

from __future__ import annotations

import contextlib
import logging
import re
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.phases.causal import record_decompile_results
from autopsy.readers import net_probe
from autopsy.readers._analysis_root import analysis_root, read_tree_text
from autopsy.readers._sidecar_client import decompile, sidecar_availability

_log = logging.getLogger(__name__)

#: Bounded read of a SerializedFile / bundle header — the Unity version lives in the first bytes.
_HEADER_READ = 4096
#: Cap on the header window a version-string regex fallback scans (bounded, hostile-input safe).
_VER_SCAN_CAP = 512
#: SerializedFile format versions are small integers; anything outside this band is not a header.
_MAX_SANE_FORMAT = 100
#: How deep to walk up from a routed member looking for the ``*_Data`` dir (bounded).
_MAX_ANCESTORS = 8

#: A Unity version string: ``major.minor.patch{a|b|f|p|c}revision`` — e.g. ``2019.4.1f1``,
#: ``5.6.3p1``, ``6000.0.23f1``. Anchored/​searched over the bounded header window only.
_UNITY_VER_RE = re.compile(rb"([0-9]{1,4})\.([0-9]{1,2})\.([0-9]{1,3})([a-z])([0-9]{1,3})")

#: UnityFS / legacy asset-bundle signatures (the compressed asset containers + WebGL ``.data``).
_BUNDLE_SIGS = (b"UnityFS\x00", b"UnityWeb\x00", b"UnityRaw\x00", b"UnityArchive\x00")

#: URL scan over exported scripts/scenes (AssetRipper output) — endpoints become dead-link Findings.
_URL_RE = re.compile(r"\b(?:https?|ftp|rtmp|ws|wss)://[^\s\"'<>)\]]+", re.IGNORECASE)

_SIDECAR_TIMEOUT_S = 600.0  # AssetRipper export of a full game can be slow — cap generously.
_EXPORT_SCAN_CAP = 8 * 1024 * 1024  # bytes of exported source/scene text scanned for URLs.


# ---------------------------------------------------------------------------
# Unity version parsing (pure Python, bounded)
# ---------------------------------------------------------------------------


def _read_cstr(data: bytes, off: int, cap: int = 64) -> str:
    """Read a NUL-terminated ASCII string at ``off`` (bounded to ``cap`` bytes)."""
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, off + cap)
    if end == -1:
        return ""
    return data[off:end].decode("ascii", "replace")


def _looks_like_unity_version(s: str) -> bool:
    return bool(s) and _UNITY_VER_RE.match(s.encode("ascii", "replace")) is not None


def _version_from_scan(data: bytes) -> str | None:
    """Bounded regex fallback: find the first Unity-version-shaped token in the header window."""
    m = _UNITY_VER_RE.search(data[:_VER_SCAN_CAP])
    return m.group().decode("ascii", "replace") if m else None


def parse_serializedfile(data: bytes) -> tuple[int | None, str | None]:
    """Parse a Unity SerializedFile header (``globalgamemanagers`` / ``*.assets`` / ``level*``).

    The SerializedFile header is BIG-endian: ``metadata_size u32 @0``, ``file_size u32 @4``,
    ``format_version u32 @8``, ``data_offset u32 @12``. For format ≥9 the endianness byte + 3 reserved
    bytes sit @16 and the NUL-terminated unity-version string starts @20; for format ≥22 the header
    grows (64-bit size fields) and the string moves to @48. Returns ``(format_version, unity_version)``
    — falling back to a bounded regex scan when the structured offset misses (version drift).
    """
    if len(data) < 20:
        return None, None
    fmt = int.from_bytes(data[8:12], "big")
    if fmt <= 0 or fmt > _MAX_SANE_FORMAT:
        return None, None  # not a SerializedFile header
    ver: str | None = None
    if 9 <= fmt < 22:
        ver = _read_cstr(data, 20)
    elif fmt >= 22:
        ver = _read_cstr(data, 48)
    if not _looks_like_unity_version(ver or ""):
        ver = _version_from_scan(data)  # structured offset missed → bounded scan
    return fmt, (ver if _looks_like_unity_version(ver or "") else None)


def parse_bundle(data: bytes) -> tuple[int | None, str | None]:
    """Parse a UnityFS / legacy asset-bundle header for its engine version.

    ``UnityFS`` layout: 8-byte signature, ``format u32`` (BE), then two NUL-terminated strings — the
    generation (``5.x.x``) and the exact engine revision (``2019.4.1f1``). Returns
    ``(format_version, unity_version)`` preferring the concrete revision.
    """
    sig = next((s for s in _BUNDLE_SIGS if data.startswith(s)), None)
    if sig is None:
        return None, None
    off = len(sig)
    fmt = int.from_bytes(data[off : off + 4], "big") if len(data) >= off + 4 else None
    off += 4
    generation = _read_cstr(data, off)
    off += len(generation) + 1
    revision = _read_cstr(data, off)
    for cand in (revision, generation):
        if _looks_like_unity_version(cand):
            return fmt, cand
    return fmt, _version_from_scan(data)


def _era_for_version(ver: str) -> str:
    """Map a Unity version → release era + period player VM (a hard obsolescence fact)."""
    m = _UNITY_VER_RE.match(ver.encode("ascii", "replace"))
    if m is None:
        return "unknown Unity era"
    major = int(m.group(1))
    if major >= 6000:
        return "Unity 6 (2024+) — modern; matching Editor/Player, any current OS"
    if major >= 2017:
        # 2017.x .. 2023.x carry the release year as the major.
        return f"Unity {major} ({major} release cycle) — install the matching Editor/Player era"
    if major == 5:
        return "Unity 5.x (2015-2016) — Win7/OSX-era player; Web Player already EOL"
    if major == 4:
        return "Unity 4.x (2012-2015) — legacy; Web Player era (EOL 2016)"
    if major <= 3:
        return f"Unity {major}.x (pre-2012) — very early; period OS + player required"
    return f"Unity {major}.x"


# ---------------------------------------------------------------------------
# Unity data-layout discovery (pure Python, bounded)
# ---------------------------------------------------------------------------


class UnityLayout:
    """The resolved Unity bundle layout around a routed member (data dir + backend + platform)."""

    __slots__ = (
        "assembly_csharp",
        "backend",
        "data_dir",
        "platform",
        "version_source",
        "webgl_dir",
    )

    def __init__(self) -> None:
        self.data_dir: Path | None = None
        self.webgl_dir: Path | None = None
        self.backend: str = "unknown"
        self.platform: str = "unknown"
        self.assembly_csharp: Path | None = None
        self.version_source: Path | None = None


def _find_data_dir(target: Path) -> Path | None:
    """Locate the ``*_Data/`` directory for a routed member (bounded ancestor + sibling walk)."""
    # 1) The member IS inside (or is) a ``*_Data`` tree.
    chain = [target, *list(target.parents)[:_MAX_ANCESTORS]]
    for anc in chain:
        if anc.name.endswith("_Data") and anc.is_dir():
            return anc
    # 2) A macOS ``.app`` bundle → Contents/Resources/Data.
    for anc in chain:
        if anc.suffix == ".app":
            cand = anc / "Contents" / "Resources" / "Data"
            if cand.is_dir():
                return cand
    # 3) A sibling ``<stem>_Data`` next to the player binary, else any ``*_Data`` sibling.
    parent = target.parent
    stem_data = parent / f"{target.stem}_Data"
    if stem_data.is_dir():
        return stem_data
    try:
        for child in sorted(parent.iterdir()):
            if child.is_dir() and child.name.endswith("_Data"):
                return child
    except OSError as exc:
        _log.debug("unity: could not scan %s for a *_Data sibling: %s", parent, exc)
    return None


def _find_webgl_dir(target: Path) -> Path | None:
    """Locate a WebGL ``Build/`` dir (holding ``*.data``/``*.wasm``/``*.loader.js``) around target."""
    chain = [target, target.parent, *list(target.parents)[:_MAX_ANCESTORS]]
    for anc in chain:
        if not anc.is_dir():
            continue
        build = anc if anc.name == "Build" else anc / "Build"
        if build.is_dir() and any(
            build.glob(pat) for pat in ("*.wasm", "*.data", "*.data.unityweb", "*.loader.js")
        ):
            return build
    return None


def _detect_backend(data_dir: Path) -> tuple[str, Path | None]:
    """Mono vs IL2CPP from the data-dir layout → (backend, Assembly-CSharp.dll path if Mono)."""
    metadata = data_dir / "il2cpp_data" / "Metadata" / "global-metadata.dat"
    if metadata.is_file():
        return "il2cpp", None
    managed = data_dir / "Managed"
    csharp = managed / "Assembly-CSharp.dll"
    if csharp.is_file():
        return "mono", csharp
    if managed.is_dir() and any(managed.glob("*.dll")):
        return "mono", (csharp if csharp.exists() else None)
    return "unknown", None


def _detect_platform(target: Path, data_dir: Path | None, webgl_dir: Path | None) -> str:
    """Platform from the surrounding bundle (WebGL build / .app / .x86_64 / UnityPlayer.* sibling)."""
    if webgl_dir is not None:
        return "webgl"
    for anc in [target, *list(target.parents)[:_MAX_ANCESTORS]]:
        if anc.suffix == ".app":
            return "macos"
    parent = data_dir.parent if data_dir is not None else target.parent
    try:
        names = {c.name for c in parent.iterdir()}
    except OSError as exc:
        _log.debug("unity: could not list %s for platform detection: %s", parent, exc)
        names = set()
    if any(n.endswith((".x86_64", ".x86")) for n in names) or "UnityPlayer.so" in names:
        return "linux"
    if "UnityPlayer.dll" in names or target.suffix.lower() == ".exe":
        return "windows"
    if target.suffix.lower() in (".x86_64", ".x86"):
        return "linux"
    return "unknown"


def _read_version_from_data_dir(data_dir: Path) -> tuple[int | None, str | None, Path | None]:
    """Read the Unity version from ``globalgamemanagers`` (preferred) or the first ``*.assets``."""
    candidates: list[Path] = []
    ggm = data_dir / "globalgamemanagers"
    if ggm.is_file():
        candidates.append(ggm)
    with contextlib.suppress(OSError):
        candidates.extend(sorted(data_dir.glob("*.assets"))[:2])
    for cand in candidates:
        try:
            with open(cand, "rb") as fh:
                head = fh.read(_HEADER_READ)
        except OSError as exc:
            _log.debug("unity: could not read version candidate %s: %s", cand.name, exc)
            continue
        fmt, ver = parse_serializedfile(head)
        if ver is not None:
            return fmt, ver, cand
    return None, None, (candidates[0] if candidates else None)


def _version_from_target(target: Path) -> tuple[int | None, str | None, Path | None]:
    """When the routed member IS a SerializedFile / asset bundle, parse its own version."""
    try:
        with open(target, "rb") as fh:
            head = fh.read(_HEADER_READ)
    except OSError as exc:
        _log.debug("unity: could not read member %s for version parse: %s", target.name, exc)
        return None, None, None
    fmt, ver = parse_bundle(head)
    if ver is not None:
        return fmt, ver, target
    fmt, ver = parse_serializedfile(head)
    if ver is not None:
        return fmt, ver, target
    return None, None, None


def _resolve_layout(target: str) -> UnityLayout | None:
    """Resolve the full Unity layout around ``target`` (data dir, backend, platform, version source).

    Returns ``None`` only when NOTHING Unity-shaped can be found around the member (no ``*_Data``, no
    WebGL build, and the member itself is not a Unity SerializedFile/bundle) — the caller degrades.
    """
    p = Path(target)
    layout = UnityLayout()
    layout.webgl_dir = _find_webgl_dir(p)
    layout.data_dir = _find_data_dir(p)
    if layout.data_dir is not None:
        layout.backend, layout.assembly_csharp = _detect_backend(layout.data_dir)
    layout.platform = _detect_platform(p, layout.data_dir, layout.webgl_dir)
    if layout.data_dir is None and layout.webgl_dir is None:
        # Last chance: the member itself is a Unity SerializedFile / asset bundle.
        _, ver, src = _version_from_target(p)
        if ver is None:
            return None
        layout.version_source = src
    return layout


# ---------------------------------------------------------------------------
# The reader
# ---------------------------------------------------------------------------


class UnityDeepReader:
    """Deep-read a Unity bundle → Findings (layout/version/backend + AssetRipper export).

    The layout/version/backend facts are pure-Python and ALWAYS produced. AssetRipper runs in the
    configured side-car via an HTTP POST (``_sidecar_client.decompile``) — the client tars the bundle
    ROOT directory, the server expands it, runs AssetRipper and returns the export tree. No docker
    exec, no shared mount. When the URL is unset/unreachable the reader still returns the deterministic
    facts and flags the missing export — it NEVER raises into the pipeline (charter guard).
    """

    def __init__(self, url: str | None) -> None:
        self._url = url

    @property
    def available(self) -> bool:
        """Whether the AssetRipper side-car URL is configured. The layout/version/backend half runs
        regardless; ``available`` reflects the DEEP (AssetRipper) half so the pipeline's accounting
        is honest (mirrors java.py)."""
        return bool(self._url)

    @property
    def availability(self) -> tuple[bool, str]:
        """``(available?, reason)`` for the AssetRipper side-car (the router's per-runtime map)."""
        return sidecar_availability(self._url)

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        avail, why = self.availability
        _log.info(
            "unity deep-read on %s (side-car %s: %s)",
            Path(target).name,
            "available" if avail else "unavailable",
            why,
        )
        findings: list[Finding] = []
        layout: UnityLayout | None = None
        try:
            layout = _resolve_layout(target)
        except Exception as exc:  # a hostile path/tree must not crash the loop
            _log.warning("unity layout discovery failed for %s: %s", Path(target).name, exc)
            findings.append(_flag(target, f"Unity layout discovery failed: {exc}"))
        if layout is None:
            _log.warning(
                "unity: no data layout found around %s (no *_Data/ or Build/)", Path(target).name
            )
            findings.append(
                _flag(target, "no Unity data layout found around the member (no *_Data/ or Build/)")
            )
        else:
            try:
                findings += _layout_findings(target, layout)
            except Exception as exc:  # a corrupt header must not crash the loop
                _log.warning("unity fact extraction failed for %s: %s", Path(target).name, exc)
                findings.append(_flag(target, f"Unity fact extraction failed: {exc}"))

        if self.available and layout is not None:
            try:
                findings += await self._sidecar_findings(target, layout)
            except Exception as exc:  # side-car unreachable — DEGRADE, never crash
                _log.warning("unity side-car unreachable for %s: %s", Path(target).name, exc)
                findings.append(_flag(target, f"side-car unreachable: {exc}"))
        else:
            _log.warning(
                "unity side-car export deferred for %s (side-car %s, layout %s)",
                Path(target).name,
                "available" if self.available else "absent",
                "found" if layout is not None else "missing",
            )
            findings.append(
                _flag(
                    target,
                    "AssetRipper asset/script export deferred — no Unity deep-read side-car "
                    "(set sidecars.unity_deep_read_url)",
                )
            )
        record_decompile_results(kb, findings)
        _log.info("unity deep-read on %s produced %d finding(s)", Path(target).name, len(findings))
        return findings

    async def _sidecar_findings(self, target: str, layout: UnityLayout) -> list[Finding]:
        """POST the bundle ROOT to the side-car (as a tar) → AssetRipper runs there → the export tree
        comes back as a tar the client extracts into ``analysis/unity/<artifact>/export/`` (cleared
        first), harvested HOST-side. No docker exec, no shared mount.
        """
        assert self._url is not None
        # Export the whole bundle root (the dir holding the player + *_Data), so AssetRipper sees the
        # managed assemblies / il2cpp metadata alongside the SerializedFiles.
        root = layout.data_dir.parent if layout.data_dir is not None else Path(target).parent
        if layout.webgl_dir is not None:
            root = layout.webgl_dir.parent
        outdir = analysis_root(target, "unity") / "export"
        res = await decompile(
            self._url, str(root), "unity", outdir=outdir, timeout=_SIDECAR_TIMEOUT_S + 60.0
        )
        src, exported = read_tree_text(
            outdir, ("*.cs", "*.unity", "*.asset", "*.json", "*.txt"), _EXPORT_SCAN_CAP
        )
        return [
            *_export_to_findings(target, src, str(outdir), exported),
            *_authored_findings(target, res.meta, "unity-deep-read"),
        ]


# ---------------------------------------------------------------------------
# Pure-Python fact assembly
# ---------------------------------------------------------------------------


def _layout_findings(target: str, layout: UnityLayout) -> list[Finding]:
    """The always-on facts: version + backend + platform + the .NET pointer for Assembly-CSharp."""
    name = Path(target).name
    findings: list[Finding] = []

    # -- Unity version (from the data dir's globalgamemanagers/*.assets, or the member itself) --
    fmt: int | None = None
    ver: str | None = None
    ver_src: Path | None = layout.version_source
    if layout.data_dir is not None:
        fmt, ver, ver_src = _read_version_from_data_dir(layout.data_dir)
    if ver is None and layout.version_source is not None:
        fmt, ver, ver_src = _version_from_target(layout.version_source)

    era = _era_for_version(ver) if ver else "Unity version not parsed (header absent/compressed)"
    findings.append(
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary=(
                f"{name}: Unity build ({layout.platform}, {layout.backend} backend"
                + (f", v{ver}" if ver else "")
                + ")"
            ),
            detail={
                "module_id": "unity",
                "runtime": "unity",
                "unity_version": ver,
                "serializedfile_format": fmt,
                "scripting_backend": layout.backend,
                "platform": layout.platform,
                "era": era,
                "data_dir": str(layout.data_dir) if layout.data_dir else None,
                "webgl_dir": str(layout.webgl_dir) if layout.webgl_dir else None,
                "version_source": str(ver_src) if ver_src else None,
                "deep_reader": "AssetRipper / il2cpp dumper",
                "via": "unity-data-layout",
            },
            evidence=(
                f"Unity data layout: {ver_src.name if ver_src else 'no version file'}"
                + (f" → v{ver}" if ver else "")
            ),
            source_tool="unity-deep-read (data-layout)",
            confidence=Confidence.HIGH if ver else Confidence.MEDIUM,
            target_path=target,
        )
    )

    # -- Scripting backend as a dependency fact (identity-defining for recovery) --
    findings.append(_backend_finding(target, layout))

    # -- Surface Assembly-CSharp.dll so the managed member ALSO flows to the .NET reader --
    if layout.backend == "mono" and layout.assembly_csharp is not None:
        cs = layout.assembly_csharp
        findings.append(
            Finding(
                kind="runtime",
                layer=Layer.GUEST,
                summary=f"{cs.name}: Unity Mono game code — route to the .NET reader (IL → C#)",
                detail={
                    "module_id": "dotnet",
                    "runtime": "dotnet",
                    "from": name,
                    "assembly": str(cs),
                    "note": "Assembly-CSharp.dll carries the game's C# — decompile with "
                    "ilspycmd/dnSpy (the Unity Mono scripting backend is standard .NET IL)",
                    "via": "unity-mono-scripts",
                },
                evidence="Unity Mono backend → Managed/Assembly-CSharp.dll (a .NET assembly)",
                source_tool="unity-deep-read (data-layout)",
                confidence=Confidence.HIGH,
                target_path=str(cs),
            )
        )

    return findings


def _backend_finding(target: str, layout: UnityLayout) -> Finding:
    name = Path(target).name
    if layout.backend == "il2cpp":
        detail_note = (
            "IL2CPP: C# was AOT-compiled to native (GameAssembly.dll / libil2cpp) — no managed "
            "assemblies to decompile; recovery needs an il2cpp dumper over "
            "il2cpp_data/Metadata/global-metadata.dat (Il2CppDumper / Il2CppInspector) + Ghidra on "
            "the native GameAssembly. Much harder than Mono."
        )
        needs = ["GameAssembly.dll or libil2cpp.so", "il2cpp_data/Metadata/global-metadata.dat"]
    elif layout.backend == "mono":
        detail_note = (
            "Mono: game code is standard .NET IL in Managed/Assembly-CSharp.dll — cleanly "
            "decompilable to C# (ilspycmd/dnSpy); the Mono runtime ships in the build (MonoBleedingEdge)."
        )
        needs = ["Managed/Assembly-CSharp.dll", "Mono runtime (bundled MonoBleedingEdge)"]
    else:
        detail_note = "scripting backend not determined (no Managed/ nor il2cpp_data/ found)"
        needs = []
    return Finding(
        kind="dependency",
        layer=Layer.GUEST,
        summary=f"{name}: Unity scripting backend = {layout.backend}",
        detail={
            "from": name,
            "scripting_backend": layout.backend,
            "needs": needs,
            "recovery": detail_note,
            "via": "unity-backend",
        },
        evidence="Unity data-dir layout (Managed/ vs il2cpp_data/)",
        source_tool="unity-deep-read (data-layout)",
        confidence=Confidence.HIGH if layout.backend != "unknown" else Confidence.LOW,
        target_path=target,
    )


def _export_to_findings(target: str, src: str, outdir: str, exported: int = 0) -> list[Finding]:
    """AssetRipper-exported scripts/scenes → endpoint (URL) Findings + an export pointer.

    ``outdir`` is the HOST path of the persisted export tree (``analysis/unity/<artifact>/
    export/``) — the analyst greps/reads it there after the session.
    """
    name = Path(target).name
    # Consistency: hand the exported C# scripts to the shared net_probe (Unity scripts are C#) so the
    # LLM judge opines on Unity net-call code blocks like every other reader.
    _nb = net_probe.net_blocks_finding(
        target, "dotnet", src, source_tool="unity-deep-read (AssetRipper)"
    )
    findings: list[Finding] = [
        *([_nb] if _nb is not None else []),
        Finding(
            kind="decompile",
            layer=Layer.GUEST,
            summary=f"{name}: AssetRipper → {exported} exported file(s) in {Path(outdir).name}/",
            detail={
                "from": name,
                "tool": "AssetRipper",
                "outdir": outdir,
                "exported_files": exported,
                "scanned_bytes": len(src),
                "status": "ok" if src else "empty",
                "via": "assetripper",
            },
            evidence=f"AssetRipper asset/script export persisted to {outdir}",
            source_tool="unity-deep-read (AssetRipper)",
            confidence=Confidence.HIGH if src else Confidence.LOW,
            target_path=target,
        ),
    ]
    if not src:
        return findings
    urls = sorted({u for u in _URL_RE.findall(src) if len(u) > len("http://")})
    for url in urls:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"endpoint in {name} (AssetRipper export): {url}",
                detail={
                    "url": url,
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive",
                    "via": "assetripper",
                },
                evidence="AssetRipper-exported script/scene URL scan",
                source_tool="unity-deep-read (AssetRipper)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    return findings


def _authored_findings(target: str, meta: dict, source_tool: str) -> list[Finding]:
    """Fold the side-car's ``authored`` format-metadata (UTF-8 already) into ``artist-note`` Findings —
    a verbatim map, no per-format logic (the extraction lives in the side-car). Rendered by the
    report's artist-hand section + the behaviour-map annotation lift."""
    out: list[Finding] = []
    for item in meta.get("authored") or []:
        text = str(item.get("text", "")).strip()
        if not text:
            continue
        out.append(
            Finding(
                kind="artist-note",
                layer=Layer.GUEST,
                summary=f"{item.get('kind', 'note')}: {text[:120]}",
                detail={
                    "note_kind": item.get("kind"),
                    "text": text,
                    "member": item.get("member"),
                },
                evidence="side-car format metadata (authored layer)",
                source_tool=source_tool,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
    return out


def _flag(target: str, reason: str) -> Finding:
    return Finding(
        kind="re-deep-read",
        layer=Layer.GUEST,
        summary=f"unity deep-read note for {Path(target).name}: {reason}",
        detail={
            "target": Path(target).name,
            "status": "flagged",
            "runtime": "unity",
            "deep_reader": "AssetRipper / il2cpp dumper",
            "reason": reason,
        },
        evidence="unity-deep-read (degraded)",
        source_tool="unity-deep-read (degraded)",
        confidence=Confidence.LOW,
        target_path=target,
    )


def build_unity_deep_reader(url: str | None) -> UnityDeepReader:
    """Build the Unity deep-reader bound to the configured side-car URL (or none)."""
    return UnityDeepReader(url)


__all__ = [
    "UnityDeepReader",
    "UnityLayout",
    "build_unity_deep_reader",
    "parse_bundle",
    "parse_serializedfile",
]
