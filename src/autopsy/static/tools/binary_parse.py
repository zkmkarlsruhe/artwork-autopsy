"""Static tool: ``binary_parse`` — PARSE-ONLY inspection of executables (DESIGN §4).

Reads a binary's imports / exports / linked libraries / compiler-or-linker hints and emits them
as ``dependency`` ``Finding`` objects that feed the **guest-layer dependency graph** (DESIGN §6.1
``layers.guest.dependency_graph``). ``layer = Layer.GUEST`` — a binary's libraries are the
guest-layer "what must be present to launch" question (DESIGN §1B).

PARSE, NEVER EXECUTE (DESIGN §2.2 / §4): we read the PE/ELF/Mach-O structure with ``LIEF`` (declared
dep). We NEVER run the artwork, its installers, or ``ldd`` (which invokes the loader). Dependencies
come from the import tables / ``DT_NEEDED`` entries only.

  - PE   (``LIEF``): imported DLLs + functions, exported names, linker version + ``Subsystem`` /
           ``is_dotnet`` (CLR data-directory 14) hints.
  - ELF/Mach-O/other (``LIEF``): linked libraries (``DT_NEEDED`` sonames), imported + exported
           symbols. If LIEF is not installed, parsing is skipped gracefully (the ``entry_point``
           tool still reads ``e_entry`` from the raw ELF header without LIEF).

The dependency Findings carry the depending member as ``detail['from']`` and the required libs as
``detail['needs']`` — exactly the shape ``Dependency`` (the guest-layer graph edge) consumes.
"""

from __future__ import annotations

import contextlib
from pathlib import Path

from autopsy.domain.macho import macho_kind
from autopsy.domain.model import (
    Confidence,
    Finding,
    IntakeReport,
    Layer,
)
from autopsy.static.registry import register_tool
from autopsy.static.tools._capped_read import read_capped

#: Bytes ``_classify`` needs to recognise a container — a FAT Mach-O needs its ``nfat_arch`` word
#: (bytes 4-8) to tell it from a Java class with the same 0xCAFEBABE magic.
_MAGIC_BYTES = 8

_PE_MAGIC = b"MZ"
_ELF_MAGIC = b"\x7fELF"
#: Content-dispatch prefixes: a Mac OS X bundle executable (Contents/MacOS/<name>) has no extension.
#: The FAT prefixes also match Java classes; ``_classify`` (``macho_kind``) rejects those.
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",  # 32-bit BE
    b"\xfe\xed\xfa\xcf",  # 64-bit BE
    b"\xce\xfa\xed\xfe",  # 32-bit LE
    b"\xcf\xfa\xed\xfe",  # 64-bit LE
    b"\xca\xfe\xba\xbe",  # fat/universal
    b"\xca\xfe\xba\xbf",  # fat/universal, 64-bit offsets
)

#: Mach-O ``cputype`` (LIEF enum name) → the arch label the readers share (mac_resource says ``ppc``).
_MACHO_CPU = {
    "POWERPC": "ppc",
    "POWERPC64": "ppc64",
    "X86": "i386",
    "X86_64": "x86_64",
    "ARM": "arm",
    "ARM64": "arm64",
}


# ---------------------------------------------------------------------------
# PE — LIEF (declared dependency; always parsed)
# ---------------------------------------------------------------------------

#: VERSIONINFO string-table keys worth surfacing — the human-readable identity of a PE (a self-
#: describing "Unity playback engine" / "Unity Crash Handler" / vendor name). The commodity-vs-work
#: judge reads these as the strongest signal: a stock runtime DLL names its vendor (Unity/Mono/
#: Newtonsoft), an authored assembly does not.
_VERSION_KEYS = (
    "CompanyName",
    "ProductName",
    "FileDescription",
    "OriginalFilename",
    "LegalCopyright",
)


def _version_strings(pe: object) -> dict[str, str]:
    """VERSIONINFO string values by a version-agnostic UTF-16LE scan of the ``.rsrc`` section (LIEF
    1.0 dropped the old ``resources_manager.version`` API — it returns an empty list). Bounded to the
    resource section content already parsed by LIEF (no extra file read). Parse-never-execute."""
    try:
        section = pe.get_section(".rsrc")  # type: ignore[attr-defined]
        data = bytes(section.content) if section is not None else b""
    except Exception:
        return {}
    out: dict[str, str] = {}
    for key in _VERSION_KEYS:
        kb = key.encode("utf-16-le")
        i = data.find(kb)
        while i >= 0 and i % 2:  # UTF-16LE alignment: a match at an ODD byte offset is coincidental
            i = data.find(kb, i + 1)
        if i < 0:
            continue
        j = i + len(kb)
        # Skip the key's null terminator + at most one WORD of 32-bit alignment padding — NOT
        # unbounded: an EMPTY value (wValueLength=0) would otherwise skip into the next String struct
        # and read the FOLLOWING field's key as this value.
        pad = 0
        while j < len(data) - 2 and data[j : j + 2] == b"\x00\x00" and pad < 2:
            j += 2
            pad += 1
        end = j
        while end < len(data) - 2 and data[end : end + 2] != b"\x00\x00":
            end += 2
        val = data[j:end].decode("utf-16-le", "ignore").strip()
        if val and val.isprintable() and len(val) < 200 and val not in _VERSION_KEYS:
            out[key] = val
    return out


def _parse_pe(path: Path, rel: str) -> list[Finding]:
    """Imports / exports / linker + subsystem hints for a PE binary (parse-only, via LIEF)."""
    try:
        import lief  # declared dependency
    except ImportError:
        return []
    lief.logging.disable()  # LIEF's per-parse stderr warnings are noise here
    try:
        pe = lief.PE.parse(str(path))
    except Exception:  # LIEF raises a variety of parse errors on a malformed PE
        return []
    if pe is None:
        return []

    findings: list[Finding] = []
    # Import table: {DLL name -> [named imported functions]} (ordinal-only imports carry no name).
    imports: dict[str, list[str]] = {}
    for entry in getattr(pe, "imports", []) or []:
        dll = str(getattr(entry, "name", "") or "")
        funcs = [str(imp.name) for imp in getattr(entry, "entries", []) or [] if imp.name]
        imports[dll] = funcs

    exports = [str(fn.name) for fn in getattr(pe, "exported_functions", []) or [] if fn.name]

    opt = getattr(pe, "optional_header", None)
    subsystem = int(opt.subsystem) if opt is not None else None
    linker = f"{opt.major_linker_version}.{opt.minor_linker_version}" if opt is not None else None
    # COM descriptor / CLR runtime header (data directory index 14) present → a managed .NET PE.
    dirs = list(getattr(pe, "data_directories", []) or [])
    is_dotnet = bool(len(dirs) > 14 and getattr(dirs[14], "rva", 0))
    machine = int(pe.header.machine) if getattr(pe, "header", None) is not None else None
    is_dll = False
    if getattr(pe, "header", None) is not None:
        with contextlib.suppress(Exception):
            is_dll = bool(pe.header.has_characteristic(lief.PE.Header.CHARACTERISTICS.DLL))
    version = _version_strings(pe)
    try:
        size = path.stat().st_size
    except OSError:
        size = None

    if imports:
        findings.append(
            Finding(
                kind="dependency",
                layer=Layer.GUEST,
                summary=f"{rel}: imports {len(imports)} DLL(s)",
                detail={
                    "from": rel,
                    "needs": sorted(imports),
                    "imports": {k: v for k, v in sorted(imports.items())},
                    "format": "pe",
                },
                evidence=f"PE import table: {', '.join(sorted(imports))}",
                source_tool="lief",
                confidence=Confidence.HIGH,
                target_path=rel,
            )
        )
    if exports:
        findings.append(
            Finding(
                kind="exports",
                layer=Layer.GUEST,
                summary=f"{rel}: exports {len(exports)} symbol(s)",
                detail={"from": rel, "exports": sorted(exports), "format": "pe"},
                evidence=f"PE export table ({len(exports)} symbols)",
                source_tool="lief",
                confidence=Confidence.HIGH,
                target_path=rel,
            )
        )
    findings.append(
        Finding(
            kind="toolchain",
            layer=Layer.GUEST,
            summary=f"{rel}: PE binary (linker {linker}, subsystem {subsystem})",
            detail={
                "from": rel,
                "format": "pe",
                "linker_version": linker,
                "subsystem": subsystem,
                "machine": machine,
                "is_dotnet": is_dotnet,
                "is_dll": is_dll,
                "size": size,
                "version": version,  # VERSIONINFO string table (may be {}); the identity signal
            },
            evidence=f"PE OPTIONAL_HEADER: linker={linker}, subsystem={subsystem}, dotnet={is_dotnet}",
            source_tool="lief",
            confidence=Confidence.HIGH,
            target_path=rel,
        )
    )
    return findings


# ---------------------------------------------------------------------------
# ELF / Mach-O — LIEF (optional; skipped gracefully when not importable)
# ---------------------------------------------------------------------------


def _elf_is_shared(binary: object) -> bool:
    """Whether an ELF is a shared object rather than a program. Read off the header by NAME so a
    LIEF version bump that renames the enum path degrades to False instead of raising."""
    header = getattr(binary, "header", None)
    return "DYN" in str(getattr(header, "file_type", "")).upper()


def _version(raw: object) -> str | None:
    """LIEF's ``[major, minor, patch]`` → ``'10.4'`` (``None`` for an absent/zero version)."""
    parts = [int(x) for x in raw] if isinstance(raw, list) else []
    if not any(parts):
        return None
    while len(parts) > 2 and parts[-1] == 0:
        parts.pop()
    return ".".join(str(x) for x in parts)


def _macho_slices(fat: object) -> list[dict[str, object]]:
    """One row per architecture slice: cpu, Mach-O file type, and the minimum OS its load commands
    declare (LC_VERSION_MIN_MACOSX, else LC_BUILD_VERSION ``minos``). The CPU alone never fixes the OS
    (a ppc slice is OS X 10.0-10.5, not Mac OS 9), so the minimum is reported per slice."""
    rows: list[dict[str, object]] = []
    for b in fat:  # type: ignore[attr-defined]
        cpu = str(b.header.cpu_type).rsplit(".", 1)[-1]
        min_os = None
        if b.has_version_min:
            min_os = _version(b.version_min.version)
        elif b.has_build_version:
            min_os = _version(b.build_version.minos)
        rows.append(
            {
                "cpu": _MACHO_CPU.get(cpu, cpu.lower()),
                "file_type": str(b.header.file_type).rsplit(".", 1)[-1].lower(),
                "min_os": min_os,
            }
        )
    return rows


def _parse_with_lief(path: Path, rel: str, fmt_hint: str = "") -> list[Finding]:
    """Linked libraries + imported/exported symbols via LIEF (ELF/Mach-O), parse-only."""
    try:
        import lief  # optional dependency
    except ImportError:
        return []
    slices: list[dict[str, object]] = []
    try:
        if fmt_hint == "macho":
            # MachO.parse keeps EVERY slice of a universal binary; lief.parse would pick one.
            fat = lief.MachO.parse(str(path))
            binary = fat.at(0) if fat is not None and fat.size else None
            slices = _macho_slices(fat) if binary is not None else []
        else:
            binary = lief.parse(str(path))
    except Exception:  # LIEF raises a variety of parse errors
        return []
    if binary is None:
        return []

    # DT_NEEDED sonames (ELF) / linked dylibs (Mach-O) — the dependency closure.
    # A Mach-O library is a LOAD_DYLIB command whose str() is the whole multi-line command dump;
    # its ``name`` is the install path (an ELF library is already the soname string).
    libraries = [
        getattr(lib, "name", None) or str(lib) for lib in getattr(binary, "libraries", []) or []
    ]
    fmt = type(binary).__module__.split(".")[-1].lower() or "binary"

    findings: list[Finding] = []
    if libraries:
        findings.append(
            Finding(
                kind="dependency",
                layer=Layer.GUEST,
                summary=f"{rel}: links {len(libraries)} library(ies)",
                detail={
                    "from": rel,
                    "needs": sorted(str(lib) for lib in libraries),
                    "format": fmt,
                },
                evidence=f"DT_NEEDED / linked libraries: {', '.join(str(lib) for lib in libraries)}",
                source_tool="lief",
                confidence=Confidence.HIGH,
                target_path=rel,
            )
        )

    # The same identity row the PE branch emits, so the bundle portrait (and anything else keyed on
    # `toolchain`) can see a Mach-O / ELF executable at all. Without it a Mac work is INVISIBLE to
    # the orientation judge: the portrait finds no executables, the "single/clear entry" gate fires,
    # and the judgment that was proven on a Mac+Windows bundle never runs. There is no VERSIONINFO
    # off Windows — the identity signals here are the format, the size, and whether it is a loadable
    # library rather than a program.
    try:
        size = path.stat().st_size
    except OSError:
        size = None
    is_lib = fmt == "elf" and _elf_is_shared(binary)
    detail: dict[str, object] = {}
    if fmt == "macho":
        is_lib = bool(getattr(binary, "has_dylib_id", False)) or path.suffix.lower() in (
            ".dylib",
            ".so",
        )
        # The host chapter's ``arch`` (every slice) + the per-slice minimum OS the base-VM pick reads.
        detail = {
            "path": str(
                path
            ),  # member path: the bundle manifest + the entry match on it, not the name
            "arch": "/".join(dict.fromkeys(str(s["cpu"]) for s in slices)),
            "slices": slices,
            "file_type": slices[0]["file_type"] if slices else None,
        }
    findings.append(
        Finding(
            kind="toolchain",
            layer=Layer.GUEST,
            summary=f"{rel}: {fmt.upper()} binary",
            detail={
                "from": rel,
                "format": fmt,
                "size": size,
                "is_dll": is_lib,  # same key the PE branch uses — one shape for every format
                "is_dotnet": False,
                "subsystem": None,  # a Windows-only notion
                "version": {},  # VERSIONINFO is Windows-only; identity comes from the tree here
                **detail,
            },
            evidence=f"LIEF {fmt} header (library={is_lib}, {size} bytes)",
            source_tool="lief",
            confidence=Confidence.HIGH,
            target_path=rel,
        )
    )

    imported = [getattr(sym, "name", "") for sym in getattr(binary, "imported_functions", []) or []]
    imported = [n for n in imported if n]
    exported = [getattr(sym, "name", "") for sym in getattr(binary, "exported_functions", []) or []]
    exported = [n for n in exported if n]
    if imported or exported:
        findings.append(
            Finding(
                kind="exports",
                layer=Layer.GUEST,
                summary=f"{rel}: {len(imported)} imported / {len(exported)} exported symbol(s)",
                detail={
                    "from": rel,
                    "imported": sorted(imported),
                    "exports": sorted(exported),
                    "format": fmt,
                },
                evidence=f"LIEF symbol tables (imported={len(imported)}, exported={len(exported)})",
                source_tool="lief",
                confidence=Confidence.HIGH,
                target_path=rel,
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------


def _classify(path: Path) -> str | None:
    """Recognise the binary format from magic bytes (cheap, no parse).

    Reads exactly ``_MAGIC_BYTES``, not the file: this runs on every ``.bin``/``.exe``-shaped member
    of an untrusted bundle, and slurping a multi-GB one to look at four bytes is how the runner OOMs.
    """
    try:
        head = read_capped(path, _MAGIC_BYTES)
    except OSError:
        return None
    if head[:2] == _PE_MAGIC:
        return "pe"
    if head[:4] == _ELF_MAGIC:
        return "elf"
    if macho_kind(head):
        return "macho"
    return None


@register_tool(
    name="binary_parse",
    phases=(1, 3),
    handles_ext=(".exe", ".dll", ".so", ".dylib", ".ocx", ".sys", ".bin", ".scr"),
    handles_magic=_MACHO_MAGICS,
    description="Parse-only PE/ELF/Mach-O inspection: imports/exports/libs/toolchain hints.",
)
def binary_parse(target: str, context: IntakeReport) -> list[Finding]:
    """Parse ``target`` (an executable) and return its dependency / export / toolchain Findings.

    NEVER executes anything (DESIGN §2.2). PE and ELF/Mach-O both via ``LIEF`` when importable
    (skipped gracefully otherwise). Returns ``[]`` for a non-binary or unparseable file.
    """
    path = Path(target)
    if not path.is_file():
        return []
    fmt = _classify(path)
    if fmt == "pe":
        return _parse_pe(path, path.name)
    if fmt in ("elf", "macho"):
        return _parse_with_lief(path, path.name, fmt)
    return []
