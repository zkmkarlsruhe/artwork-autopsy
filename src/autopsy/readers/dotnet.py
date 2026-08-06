"""The ``DotNetDeepReader`` — runtime-routed deep-read for .NET / CLR managed PEs.

A managed ``.exe``/``.dll`` is STILL a PE (Ghidra can disassemble the tiny native stub), but the real
"code" is CLR bytecode (IL) behind the PE's COM+ data directory — so the right decompile is the .NET
toolchain (**ilspycmd**, ILSpy's CLI: IL → C#), not Ghidra. As with :class:`JavaDeepReader`, the
highest-value layer is DETERMINISTIC — no decompiler, no execution:

  * **IMAGE_COR20_HEADER** (the PE COM+ / CLI header via data-directory 14) → confirms the file is
    managed + carries the metadata pointer.
  * **metadata root** (``BSJB`` signature) version string → the CLR/runtime era (``v2.0.50727`` =
    .NET 2/3.5, ``v4.0.30319`` = .NET 4.x) — a hard obsolescence fact that pins the base VM.
  * **AssemblyRef table** (``#~`` metadata stream, names resolved against ``#Strings``) → the
    referenced assemblies (WinForms / WPF / XNA / MonoGame / SharpDX / OpenTK / System.Net …) — the
    GUI / graphics / networking capability surface (like ``java.py``'s framework table).
  * **TargetFramework** attribute (raw metadata scan) → the exact framework moniker if present.
  * **entry-point token + PE subsystem** → GUI-vs-console + whether it is an executable.

All of the above is pure ``struct``/stdlib and ALWAYS runs. The IL→C# decompile (ilspycmd) is a
heavyweight tool that lives in a deep-read SIDE-CAR; the reader shells INTO it via ``docker exec``
over the shared workspace, PERSISTS the recovered C# source tree under the drive's
``analysis/dotnet/<artifact>/src/`` (never /tmp — the analyst greps/reads it there) and, when the
container is unset/absent, degrades that half to a flagged note — the deterministic CLR-era +
AssemblyRef facts survive regardless (the existing contract).

Lives in ``reason/`` and imports NO ``pydantic_ai`` (charter rule #1).
"""

from __future__ import annotations

import logging
import re
import struct
from pathlib import Path
from typing import cast

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.phases.causal import record_decompile_results
from autopsy.readers import net_probe
from autopsy.readers._analysis_root import analysis_root, read_tree_text
from autopsy.readers._sidecar_client import decompile, sidecar_availability

_log = logging.getLogger(__name__)

_SIDECAR_TIMEOUT_S = 240.0
_MAX_FILE_READ = 96 * 1024 * 1024  # bounded whole-file read (a managed bundle can be large)
_MAX_DECOMPILE_SCAN = 16 * 1024 * 1024  # cap on ilspycmd C# output scanned for endpoints/APIs

#: The PE data-directory index of the CLI/COM+ header (IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR).
_COM_DESCRIPTOR_DIR = 14
#: The metadata root magic (little-endian ``0x424A5342`` = "BSJB").
_BSJB = b"BSJB"

#: CLR metadata version string → the .NET runtime era / base-VM pin. Prefix match, longest first.
_CLR_ERA: tuple[tuple[str, str], ...] = (
    ("v1.0.3705", ".NET Framework 1.0 (2002) — Windows XP era"),
    ("v1.1.4322", ".NET Framework 1.1 (2003) — Windows XP era"),
    ("v2.0.50727", ".NET Framework 2.0 / 3.0 / 3.5 (2005-2008) — Windows XP/Vista era"),
    ("v4.0.30319", ".NET Framework 4.x (2010-2019) — Windows 7+ era"),
)

#: Managed framework table (mirrors java.py's): AssemblyRef name prefix → the framework it implies +
#: its capability / obsolescence note. ORDER MATTERS — most-specific prefix first.
_FRAMEWORK_TABLE: tuple[tuple[str, dict[str, str]], ...] = (
    (
        "PresentationFramework",
        {
            "framework": "WPF (Windows Presentation Foundation)",
            "capability": "gui",
            "note": "WPF GUI — DirectX-backed XAML rendering; DPI scaling + font metrics drift across "
            "framework versions and modern high-DPI displays.",
        },
    ),
    (
        "PresentationCore",
        {
            "framework": "WPF (Windows Presentation Foundation)",
            "capability": "gui",
            "note": "WPF core — DirectX-backed vector rendering; pin the period .NET Framework.",
        },
    ),
    (
        "WindowsBase",
        {
            "framework": "WPF (WindowsBase)",
            "capability": "gui",
            "note": "WPF WindowsBase support assembly.",
        },
    ),
    (
        "System.Windows.Forms",
        {
            "framework": "Windows Forms (WinForms)",
            "capability": "gui",
            "note": "WinForms GUI — GDI+ widget toolkit; DPI scaling drift on modern high-DPI displays.",
        },
    ),
    (
        "System.Drawing",
        {
            "framework": "GDI+ (System.Drawing)",
            "capability": "graphics",
            "note": "GDI+ 2D graphics — System.Drawing is Windows-only on modern .NET.",
        },
    ),
    (
        "Microsoft.Xna.Framework",
        {
            "framework": "XNA Framework",
            "capability": "graphics",
            "note": "XNA (games/graphics) — Microsoft XNA is DISCONTINUED (last 4.0 refresh 2010); "
            "needs the XNA redistributable + DirectX 9 in a period Windows VM.",
        },
    ),
    (
        "MonoGame.Framework",
        {
            "framework": "MonoGame",
            "capability": "graphics",
            "note": "MonoGame (open XNA reimplementation) — bundle the matching native GL/DirectX libs.",
        },
    ),
    (
        "SharpDX",
        {
            "framework": "SharpDX (DirectX)",
            "capability": "graphics",
            "note": "SharpDX DirectX bindings — SharpDX is ABANDONED (2019); needs the DirectX runtime.",
        },
    ),
    (
        "SlimDX",
        {
            "framework": "SlimDX (DirectX)",
            "capability": "graphics",
            "note": "SlimDX DirectX bindings — dead project; needs the SlimDX runtime + DirectX.",
        },
    ),
    (
        "OpenTK",
        {
            "framework": "OpenTK (OpenGL/OpenAL)",
            "capability": "graphics",
            "note": "OpenTK OpenGL/OpenAL bindings — bundle the platform-matching native GL libs.",
        },
    ),
    (
        "Tao.",
        {
            "framework": "Tao Framework (OpenGL/SDL)",
            "capability": "graphics",
            "note": "Tao Framework OpenGL/SDL bindings — dead project; needs the native SDL/GL libs.",
        },
    ),
    (
        "System.Net.Http",
        {
            "framework": "System.Net.Http (HttpClient)",
            "capability": "network",
            "note": "HTTP client at runtime — expect live/dead endpoints (capture/replay via wbc-proxy).",
        },
    ),
    (
        "System.Net",
        {
            "framework": "System.Net (sockets/HTTP)",
            "capability": "network",
            "note": "network I/O at runtime — expect live/dead endpoints (capture/replay via wbc-proxy).",
        },
    ),
    (
        "System.Web",
        {
            "framework": "System.Web (ASP.NET / WebClient)",
            "capability": "network",
            "note": "web stack at runtime — expect live/dead endpoints.",
        },
    ),
)

#: TargetFramework monikers scanned for in the raw metadata region (SerString of the attribute blob).
_TARGET_FRAMEWORK_RE = re.compile(
    rb"\.NET(?:Framework|CoreApp|Standard|),Version=v[0-9][0-9.]*", re.IGNORECASE
)

#: URL + interesting-API scanners for the ilspycmd C# output (recon, not exhaustive).
_URL_RE = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s\"'<>)\]]+", re.IGNORECASE)
_NET_API_RE = re.compile(
    r"\b(?:HttpClient|WebClient|WebRequest|HttpWebRequest|TcpClient|UdpClient|Socket|"
    r"DownloadString|DownloadFile|OpenRead|Process\.Start)\b"
)


def _match_framework(name: str) -> dict[str, str] | None:
    """First managed framework whose AssemblyRef-name prefix ``name`` falls under (specific first)."""
    for prefix, spec in _FRAMEWORK_TABLE:
        if name == prefix or name.startswith(prefix):
            return spec
    return None


class DotNetDeepReader:
    """Deep-read a .NET managed PE → Findings (CLI/metadata facts + ilspycmd IL→C# decompile).

    The CLI-header + metadata (CLR era, AssemblyRef, TargetFramework) facts are pure-Python and
    ALWAYS produced. ``ilspycmd`` runs in the configured side-car container via ``docker exec``; when
    that container is unset/absent the reader still returns the deterministic facts and flags the
    missing decompile — it NEVER raises into the deterministic pipeline (charter guard).
    """

    def __init__(self, url: str | None) -> None:
        self._url = url

    @property
    def available(self) -> bool:
        """Whether the ilspycmd side-car URL is configured.

        The metadata half runs regardless; ``available`` reflects the DEEP (ilspycmd) half so the
        pipeline's "via side-car vs flagged-note" accounting is honest (mirrors JavaDeepReader).
        """
        return bool(self._url)

    @property
    def availability(self) -> tuple[bool, str]:
        """``(available?, reason)`` for the ilspycmd side-car (the router's per-runtime map)."""
        return sidecar_availability(self._url)

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        avail, why = self.availability
        _log.info(
            "dotnet deep-read on %s (side-car %s: %s)",
            Path(target).name,
            "available" if avail else "unavailable",
            why,
        )
        findings: list[Finding] = []
        try:
            findings += _managed_pe_findings(target)
        except Exception as exc:  # a malformed PE/metadata must not crash the loop
            _log.warning("dotnet CLI/metadata parse failed for %s: %s", Path(target).name, exc)
            findings.append(_flag(target, f"CLI/metadata parse failed: {exc}"))
        if self.available:
            try:
                findings += await self._ilspycmd_findings(target)
            except Exception as exc:  # side-car unreachable — DEGRADE, never crash
                _log.warning("dotnet side-car unreachable for %s: %s", Path(target).name, exc)
                findings.append(_flag(target, f"side-car unreachable: {exc}"))
        else:
            _log.warning(
                "dotnet side-car absent for %s — ilspycmd IL→C# decompile deferred (%s)",
                Path(target).name,
                why,
            )
            findings.append(
                _flag(
                    target,
                    "ilspycmd (IL → C#) decompile deferred — no .NET deep-read side-car "
                    "(set sidecars.dotnet_deep_read_url)",
                )
            )
        record_decompile_results(kb, findings)
        _log.info("dotnet deep-read on %s produced %d finding(s)", Path(target).name, len(findings))
        return findings

    async def _ilspycmd_findings(self, target: str) -> list[Finding]:
        """POST the assembly to the ilspycmd side-car → PERSISTED C# source tree → Findings.

        The side-car runs ``ilspycmd`` and returns the recovered C# tree as a tar; the client
        extracts it into ``analysis/dotnet/<artifact>/src/`` (cleared first), harvested HOST-side
        (bounded) and scanned for URLs + network/process APIs. No shared mount, no ``docker exec`` —
        the harvest is unchanged and works from a bare CLI.
        """
        assert self._url is not None
        srcdir = analysis_root(target, "dotnet") / "src"
        res = await decompile(
            self._url, target, "dotnet", outdir=srcdir, timeout=_SIDECAR_TIMEOUT_S + 60.0
        )
        src, cs_files = read_tree_text(srcdir, ("*.cs",), _MAX_DECOMPILE_SCAN)

        # C# BEHAVIOURS + causal ENDPOINTS are lifted centrally by the pipeline's ``_causal_phase`` over
        # the persisted ``.cs`` tree (``detail['outdir']`` = srcdir), after all decompilers finish — one
        # query-first codesem pass per decompiled tree, not inline here.
        return [
            _decompile_finding(target, srcdir, cs_files, src),
            *_csharp_to_findings(target, src),
            *_authored_findings(target, res.meta, "dotnet-deep-read"),
        ]


# ---------------------------------------------------------------------------
# Pure-Python half — PE CLI header + CLR metadata (no decompiler, always runs)
# ---------------------------------------------------------------------------


class _PE:
    """A minimal, bounded PE view: data directories + section table for RVA→offset mapping."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.sections: list[tuple[int, int, int, int]] = []  # (vaddr, vsize, raw_ptr, raw_size)
        self.data_dirs: list[tuple[int, int]] = []  # (rva, size)
        self._parse()

    def _parse(self) -> None:
        d = self.data
        if len(d) < 0x40 or d[:2] != b"MZ":
            raise ValueError("not a PE (no MZ)")
        e_lfanew = struct.unpack_from("<I", d, 0x3C)[0]
        if e_lfanew + 24 > len(d) or d[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError("not a PE (no PE signature)")
        coff = e_lfanew + 4
        num_sections = struct.unpack_from("<H", d, coff + 2)[0]
        size_opt = struct.unpack_from("<H", d, coff + 16)[0]
        opt = coff + 20
        if opt + 2 > len(d):
            raise ValueError("truncated optional header")
        magic = struct.unpack_from("<H", d, opt)[0]
        if magic == 0x10B:  # PE32
            num_dirs_off, dirs_off = opt + 92, opt + 96
        elif magic == 0x20B:  # PE32+
            num_dirs_off, dirs_off = opt + 108, opt + 112
        else:
            raise ValueError(f"unknown optional-header magic 0x{magic:x}")
        self.subsystem = struct.unpack_from("<H", d, opt + 68)[0]
        num_dirs = struct.unpack_from("<I", d, num_dirs_off)[0]
        for i in range(min(num_dirs, 16)):
            off = dirs_off + i * 8
            if off + 8 > len(d):
                break
            self.data_dirs.append(struct.unpack_from("<II", d, off))
        sec_start = opt + size_opt
        for i in range(num_sections):
            off = sec_start + i * 40
            if off + 40 > len(d):
                break
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", d, off + 8)
            self.sections.append((vaddr, vsize, raw_ptr, raw_size))

    def rva_to_offset(self, rva: int) -> int | None:
        for vaddr, vsize, raw_ptr, raw_size in self.sections:
            span = max(vsize, raw_size)
            if vaddr <= rva < vaddr + span:
                off = rva - vaddr + raw_ptr
                return off if 0 <= off < len(self.data) else None
        return None


def _managed_pe_findings(target: str) -> list[Finding]:
    """Parse the PE CLI header + CLR metadata → runtime/dependency Findings (pure Python)."""
    try:
        with open(target, "rb") as fh:
            data = fh.read(_MAX_FILE_READ)
    except OSError as exc:
        _log.warning("dotnet: could not read %s: %s", Path(target).name, exc)
        return []
    if len(data) < 0x40 or data[:2] != b"MZ":
        return []  # not a PE at all — nothing for this reader

    try:
        pe = _PE(data)
    except ValueError as exc:
        _log.debug("dotnet: %s is not a parseable PE (%s)", Path(target).name, exc)
        return []  # a malformed / non-PE MZ stub — not this reader's target
    if len(pe.data_dirs) <= _COM_DESCRIPTOR_DIR:
        return []
    cor_rva, cor_size = pe.data_dirs[_COM_DESCRIPTOR_DIR]
    if cor_rva == 0 or cor_size == 0:
        return []  # a native PE, not managed — Ghidra's job, not ours

    name = Path(target).name
    findings: list[Finding] = []

    cor_off = pe.rva_to_offset(cor_rva)
    if cor_off is None or cor_off + 72 > len(data):
        _log.warning(
            "dotnet: CLI header (dir-14) RVA unmapped for %s — managed flag only", Path(target).name
        )
        findings.append(_flag(target, "CLI header (dir-14) RVA unmapped — managed flag only"))
        return findings

    # IMAGE_COR20_HEADER: cb, MajorRuntimeVersion, MinorRuntimeVersion, MetaData(rva,size), Flags,
    # EntryPointToken, ...
    major_rt, minor_rt = struct.unpack_from("<HH", data, cor_off + 4)
    meta_rva, meta_size = struct.unpack_from("<II", data, cor_off + 8)
    cor_flags, entry_token = struct.unpack_from("<II", data, cor_off + 16)

    meta = _parse_metadata(pe, meta_rva, meta_size)
    clr_version = cast("str | None", meta.get("version")) if meta else None

    era = _era_for(clr_version) if clr_version else None
    subsystem = (
        "GUI" if pe.subsystem == 2 else "console" if pe.subsystem == 3 else str(pe.subsystem)
    )
    is_exe = target.lower().endswith(".exe") or (entry_token != 0 and (cor_flags & 0x10) == 0)

    findings.append(
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary=(
                f"{name}: managed .NET PE — CLR {clr_version or f'v{major_rt}.{minor_rt}'}"
                + (f" ({era})" if era else "")
            ),
            detail={
                "from": name,
                "module_id": "dotnet",
                "format": "managed-pe",
                "clr_version": clr_version or f"v{major_rt}.{minor_rt}",
                "clr_era": era,
                "cor20_runtime_version": f"{major_rt}.{minor_rt}",
                "entry_point_token": f"0x{entry_token:08x}" if entry_token else None,
                "subsystem": subsystem,
                "kind": "exe" if is_exe else "dll",
                "il_only": bool(cor_flags & 0x01),
                "via": "cli-header+metadata",
            },
            evidence="PE data-directory 14 (COM_DESCRIPTOR) → IMAGE_COR20_HEADER + BSJB metadata root",
            source_tool="dotnet-deep-read (cli-header)",
            confidence=Confidence.HIGH,
            target_path=target,
        )
    )

    # TargetFramework moniker (raw metadata scan — deterministic, no attribute decode needed).
    if meta and meta.get("target_framework"):
        tfm = str(meta["target_framework"])
        findings.append(
            Finding(
                kind="toolchain",
                layer=Layer.GUEST,
                summary=f"{name}: TargetFramework {tfm}",
                detail={"from": name, "target_framework": tfm, "via": "metadata-scan"},
                evidence="TargetFrameworkAttribute moniker in metadata",
                source_tool="dotnet-deep-read (metadata)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )

    # AssemblyRef names → dependency Findings + a media-art framework table (like java.py).
    asm_refs = cast("list[str]", meta.get("assembly_refs", [])) if meta else []
    if asm_refs:
        findings.append(
            Finding(
                kind="dependency",
                layer=Layer.GUEST,
                summary=f"{name}: {len(asm_refs)} referenced assembly(ies) (AssemblyRef)",
                detail={
                    "from": name,
                    "needs": sorted(asm_refs),
                    "format": "managed-pe",
                    "via": "assemblyref",
                },
                evidence="CLR #~ AssemblyRef table (names resolved against #Strings)",
                source_tool="dotnet-deep-read (metadata)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
        findings += _framework_findings(target, asm_refs)

    return findings


def _framework_findings(target: str, asm_refs: list[str]) -> list[Finding]:
    """Map AssemblyRef names → per-framework dependency + capability/obsolescence Findings."""
    name = Path(target).name
    matched: dict[str, dict[str, str]] = {}  # framework name → spec
    refs_by_fw: dict[str, list[str]] = {}
    for ref in sorted(set(asm_refs)):
        spec = _match_framework(ref)
        if spec is None:
            continue
        fname = spec["framework"]
        matched.setdefault(fname, spec)
        refs_by_fw.setdefault(fname, []).append(ref)
    out: list[Finding] = []
    for fname, spec in matched.items():
        cap = spec.get("capability", "")
        layer = Layer.NETWORK if cap == "network" else Layer.GUEST
        out.append(
            Finding(
                kind="dependency",
                layer=layer,
                summary=f"{name}: uses {fname} (media-art framework, {cap})",
                detail={
                    "from": name,
                    "framework": fname,
                    "capability": cap,
                    "needs": [fname],
                    "assembly_refs": refs_by_fw.get(fname, []),
                    "note": spec.get("note", ""),
                    "format": "managed-pe",
                    "via": "assemblyref-framework",
                },
                evidence=spec.get("note", f"{fname} AssemblyRef"),
                source_tool="dotnet-deep-read (framework-table)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    return out


def _era_for(version: str) -> str | None:
    for prefix, era in _CLR_ERA:
        if version.startswith(prefix):
            return era
    if version.startswith("v1."):
        return ".NET Framework 1.x (2002-2003)"
    if version.startswith("v2."):
        return ".NET Framework 2.0-3.5 era"
    if version.startswith("v4."):
        return ".NET Framework 4.x era"
    return None


def _parse_metadata(pe: _PE, meta_rva: int, meta_size: int) -> dict[str, object] | None:
    """Parse the BSJB metadata root: version string, streams, and the AssemblyRef table names."""
    root = pe.rva_to_offset(meta_rva)
    if root is None:
        return None
    d = pe.data
    if root + 20 > len(d) or d[root : root + 4] != _BSJB:
        return None
    ver_len = struct.unpack_from("<I", d, root + 12)[0]
    if ver_len > 512 or root + 16 + ver_len > len(d):
        return None
    version = d[root + 16 : root + 16 + ver_len].split(b"\x00", 1)[0].decode("latin-1", "replace")

    # Stream headers begin after: version string + Flags(2) + Streams(2).
    p = root + 16 + ver_len
    if p + 4 > len(d):
        return {"version": version}
    num_streams = struct.unpack_from("<H", d, p + 2)[0]
    p += 4
    streams: dict[str, tuple[int, int]] = {}  # name → (offset-from-root, size)
    for _ in range(min(num_streams, 16)):
        if p + 8 > len(d):
            break
        s_off, s_size = struct.unpack_from("<II", d, p)
        p += 8
        end = d.find(b"\x00", p)
        if end == -1:
            break
        sname = d[p:end].decode("latin-1", "replace")
        streams[sname] = (s_off, s_size)
        # Stream-header name is padded to the next 4-byte boundary (incl. its terminator).
        name_len = end - p + 1
        p += (name_len + 3) & ~3

    out: dict[str, object] = {"version": version}

    # TargetFramework moniker — scan the whole metadata region (the SerString lives in #Blob).
    meta_end = min(root + meta_size, len(d)) if meta_size else min(root + (1 << 20), len(d))
    m = _TARGET_FRAMEWORK_RE.search(d, root, meta_end)
    if m:
        out["target_framework"] = m.group().decode("latin-1", "replace")

    tbl = streams.get("#~") or streams.get("#-")
    strings = streams.get("#Strings")
    if tbl and strings:
        try:
            refs = _assembly_refs(d, root, tbl, strings)
            if refs:
                out["assembly_refs"] = refs
        except Exception as exc:  # a malformed table stream must not sink the version/TFM facts
            _log.warning(
                "dotnet: AssemblyRef table parse failed (%s) — version/TFM facts kept", exc
            )
    return out


# ECMA-335 II.22 table row schemas for tables 0x00..0x23 (enough to reach AssemblyRef).
# Column codes: "H"=2, "I"=4, "B2"=2 (byte+pad), constants; ("S"/"G"/"BL")=heap index;
# ("T", id)=simple table index; ("C", group)=coded index.
_TABLE_SCHEMA: dict[int, tuple[object, ...]] = {
    0x00: ("H", "S", "G", "G", "G"),
    0x01: (("C", "ResolutionScope"), "S", "S"),
    0x02: ("I", "S", "S", ("C", "TypeDefOrRef"), ("T", 0x04), ("T", 0x06)),
    0x03: (("T", 0x04),),
    0x04: ("H", "S", "BL"),
    0x05: (("T", 0x06),),
    0x06: ("I", "H", "H", "S", "BL", ("T", 0x08)),
    0x07: (("T", 0x08),),
    0x08: ("H", "H", "S"),
    0x09: (("T", 0x02), ("C", "TypeDefOrRef")),
    0x0A: (("C", "MemberRefParent"), "S", "BL"),
    0x0B: ("H", ("C", "HasConstant"), "BL"),
    0x0C: (("C", "HasCustomAttribute"), ("C", "CustomAttributeType"), "BL"),
    0x0D: (("C", "HasFieldMarshall"), "BL"),
    0x0E: ("H", ("C", "HasDeclSecurity"), "BL"),
    0x0F: ("H", "I", ("T", 0x02)),
    0x10: ("I", ("T", 0x04)),
    0x11: ("BL",),
    0x12: (("T", 0x02), ("T", 0x14)),
    0x13: (("T", 0x14),),
    0x14: ("H", "S", ("C", "TypeDefOrRef")),
    0x15: (("T", 0x02), ("T", 0x17)),
    0x16: (("T", 0x17),),
    0x17: ("H", "S", "BL"),
    0x18: ("H", ("T", 0x06), ("C", "HasSemantics")),
    0x19: (("T", 0x02), ("C", "MethodDefOrRef"), ("C", "MethodDefOrRef")),
    0x1A: ("S",),
    0x1B: ("BL",),
    0x1C: ("H", ("C", "MemberForwarded"), "S", ("T", 0x1A)),
    0x1D: ("I", ("T", 0x04)),
    0x1E: ("I", "I"),
    0x1F: ("I",),
    0x20: ("I", "H", "H", "H", "H", "I", "BL", "S", "S"),
    0x21: ("I",),
    0x22: ("I", "I", "I"),
    0x23: ("H", "H", "H", "H", "I", "BL", "S", "S", "BL"),
}

# Coded-index groups: name → (member table ids, tag-bit count).
_CODED_INDEX: dict[str, tuple[tuple[int, ...], int]] = {
    "TypeDefOrRef": ((0x02, 0x01, 0x1B), 2),
    "HasConstant": ((0x04, 0x08, 0x17), 2),
    "HasCustomAttribute": (
        (
            0x06,
            0x04,
            0x01,
            0x02,
            0x08,
            0x09,
            0x0A,
            0x00,
            0x0E,
            0x17,
            0x14,
            0x11,
            0x1A,
            0x1B,
            0x20,
            0x23,
            0x26,
            0x27,
            0x28,
            0x2A,
            0x2B,
            0x2C,
        ),
        5,
    ),
    "HasFieldMarshall": ((0x04, 0x08), 1),
    "HasDeclSecurity": ((0x02, 0x06, 0x20), 2),
    "MemberRefParent": ((0x02, 0x01, 0x1A, 0x06, 0x1B), 3),
    "HasSemantics": ((0x14, 0x17), 1),
    "MethodDefOrRef": ((0x06, 0x0A), 1),
    "MemberForwarded": ((0x04, 0x06), 1),
    "Implementation": ((0x26, 0x23, 0x27), 2),
    "CustomAttributeType": ((0x06, 0x0A), 3),
    "ResolutionScope": ((0x00, 0x1A, 0x23, 0x01), 2),
    "TypeOrMethodDef": ((0x02, 0x06), 1),
}


def _assembly_refs(
    data: bytes, root: int, tbl: tuple[int, int], strings: tuple[int, int]
) -> list[str]:
    """Walk the ``#~`` tables stream to the AssemblyRef table and resolve its Name column strings."""
    base = root + tbl[0]
    if base + 24 > len(data):
        return []
    heap_sizes = data[base + 6]
    str_isize = 4 if heap_sizes & 0x01 else 2
    guid_isize = 4 if heap_sizes & 0x02 else 2
    blob_isize = 4 if heap_sizes & 0x04 else 2
    valid = struct.unpack_from("<Q", data, base + 8)[0]
    present = [i for i in range(64) if valid & (1 << i)]

    p = base + 24
    rows: dict[int, int] = {}
    for tid in present:
        if p + 4 > len(data):
            return []
        rows[tid] = struct.unpack_from("<I", data, p)[0]
        p += 4
    # ``p`` now points at the first table's rows.

    def _table_index_size(tid: int) -> int:
        return 4 if rows.get(tid, 0) >= (1 << 16) else 2

    def _coded_index_size(group: str) -> int:
        tables, bits = _CODED_INDEX[group]
        max_rows = max((rows.get(t, 0) for t in tables), default=0)
        return 2 if max_rows < (1 << (16 - bits)) else 4

    def _col_size(col: object) -> int:
        if col == "H" or col == "B2":
            return 2
        if col == "I":
            return 4
        if col == "S":
            return str_isize
        if col == "G":
            return guid_isize
        if col == "BL":
            return blob_isize
        if isinstance(col, tuple):
            kind, arg = col
            if kind == "T":
                return _table_index_size(arg)
            if kind == "C":
                return _coded_index_size(arg)
        raise ValueError(f"unknown column code {col!r}")

    def _row_size(tid: int) -> int:
        schema = _TABLE_SCHEMA.get(tid)
        if schema is None:
            raise ValueError(f"no schema for table 0x{tid:x}")
        return sum(_col_size(c) for c in schema)

    # Skip every present table with a lower id, then land on AssemblyRef (0x23).
    for tid in present:
        if tid < 0x23:
            p += rows[tid] * _row_size(tid)
        elif tid == 0x23:
            break
        else:
            return []  # AssemblyRef not present
    if 0x23 not in rows:
        return []

    schema = _TABLE_SCHEMA[0x23]
    name_col_off = sum(_col_size(c) for c in schema[:6])  # up to (but excluding) the Name column
    row_size = _row_size(0x23)
    str_base = root + strings[0]
    names: list[str] = []
    for i in range(rows[0x23]):
        row = p + i * row_size
        if row + name_col_off + str_isize > len(data):
            break
        sidx = (
            struct.unpack_from("<I", data, row + name_col_off)[0]
            if str_isize == 4
            else struct.unpack_from("<H", data, row + name_col_off)[0]
        )
        names.append(_read_string(data, str_base, sidx))
    return [n for n in names if n]


def _read_string(data: bytes, str_base: int, index: int) -> str:
    """Read a null-terminated UTF-8 string from the #Strings heap at ``index``."""
    off = str_base + index
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off)
    if end == -1:
        end = len(data)
    return data[off:end].decode("utf-8", "replace")


# ---------------------------------------------------------------------------
# ilspycmd-decompiled C# → Findings (side-car half)
# ---------------------------------------------------------------------------


def _decompile_finding(target: str, srcdir: Path, cs_files: int, src: str) -> Finding:
    """The ilspycmd decompile outcome + persisted-tree pointer (mirrors java's per-tool Finding)."""
    name = Path(target).name
    ok = cs_files > 0 and bool(src.strip())
    return Finding(
        kind="decompile",
        layer=Layer.GUEST,
        summary=f"{name}: ilspycmd → {cs_files} .cs file(s) in {srcdir.name}/",
        detail={
            "from": name,
            "tool": "ilspycmd",
            "outdir": str(srcdir),
            "cs_files": cs_files,
            "status": "ok" if ok else "empty",
            "via": "ilspycmd",
        },
        evidence=f"ilspycmd decompile persisted to {srcdir}",
        source_tool="dotnet-deep-read (ilspycmd)",
        confidence=Confidence.HIGH if ok else Confidence.LOW,
        target_path=target,
    )


def _csharp_to_findings(target: str, src: str) -> list[Finding]:
    """ilspycmd-decompiled C# source → endpoint (URL) + network/API Findings."""
    if not src:
        return []
    name = Path(target).name
    findings: list[Finding] = []
    # Consistency: hand the decompiled C# to the shared net_probe so the LLM judge (opine_network)
    # opines on the .NET net-call code blocks, exactly like the other readers.
    nb = net_probe.net_blocks_finding(
        target, "dotnet", src, source_tool="dotnet-deep-read (ilspycmd)"
    )
    if nb is not None:
        findings.append(nb)
    urls = sorted({u for u in _URL_RE.findall(src) if len(u) > len("http://")})
    net_api = bool(_NET_API_RE.search(src))
    for url in urls:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"endpoint in {name} (ilspycmd/C#): {url}",
                detail={
                    "url": url,
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive",
                    "via": "ilspycmd",
                },
                evidence="ilspycmd decompiled C#",
                source_tool="dotnet-deep-read (ilspycmd)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    if net_api and not urls:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=(
                    f"{name}: network/process API call(s) present "
                    "(HttpClient/WebClient/Socket/Process.Start) — endpoint(s) computed at runtime"
                ),
                detail={
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive",
                    "via": "ilspycmd",
                },
                evidence="ilspycmd decompiled C# (network/process API calls)",
                source_tool="dotnet-deep-read (ilspycmd)",
                confidence=Confidence.MEDIUM,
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
        summary=f"dotnet deep-read note for {Path(target).name}: {reason}",
        detail={
            "target": Path(target).name,
            "status": "flagged",
            "runtime": "dotnet",
            "deep_reader": "ilspycmd (IL → C#)",
            "reason": reason,
        },
        evidence="dotnet-deep-read (degraded)",
        source_tool="dotnet-deep-read (degraded)",
        confidence=Confidence.LOW,
        target_path=target,
    )


def build_dotnet_deep_reader(url: str | None) -> DotNetDeepReader:
    """Build the .NET deep-reader bound to the configured side-car URL (or none)."""
    return DotNetDeepReader(url)


__all__ = ["DotNetDeepReader", "build_dotnet_deep_reader"]
