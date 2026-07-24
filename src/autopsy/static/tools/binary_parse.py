"""Static tool: ``binary_parse`` — PARSE-ONLY inspection of executables (DESIGN §4).

Reads a binary's imports / exports / linked libraries / compiler-or-linker hints and emits them
as ``dependency`` ``Finding`` objects that feed the **guest-layer dependency graph** (DESIGN §6.1
``layers.guest.dependency_graph``). ``layer = Layer.GUEST`` — a binary's libraries are the
guest-layer "what must be present to launch" question (DESIGN §1B).

PARSE, NEVER EXECUTE (DESIGN §2.2 / §4): we read the PE/ELF structure with ``pefile`` (declared
dep) and, when importable, ``LIEF``. We NEVER run the artwork, its installers, or ``ldd`` (which
invokes the loader). Dependencies come from the import tables / ``DT_NEEDED`` entries only.

  - PE   (``pefile``, always available): imported DLLs + functions, exported names, linker version
           + ``Subsystem`` / ``is_dotnet`` hints.
  - ELF/Mach-O/other (``LIEF``, optional): linked libraries (``DT_NEEDED`` sonames), imported +
           exported symbols. If LIEF is not installed, ELF parsing is skipped gracefully (the
           ``entry_point`` tool still reads ``e_entry`` from the raw header without LIEF).

The dependency Findings carry the depending member as ``detail['from']`` and the required libs as
``detail['needs']`` — exactly the shape ``Dependency`` (the guest-layer graph edge) consumes.
"""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.model import (
    Confidence,
    Finding,
    IntakeReport,
    Layer,
)
from autopsy.static.registry import register_tool

_PE_MAGIC = b"MZ"
_ELF_MAGIC = b"\x7fELF"
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",  # 32-bit BE
    b"\xfe\xed\xfa\xcf",  # 64-bit BE
    b"\xce\xfa\xed\xfe",  # 32-bit LE
    b"\xcf\xfa\xed\xfe",  # 64-bit LE
    b"\xca\xfe\xba\xbe",  # fat/universal
)


# ---------------------------------------------------------------------------
# PE — pefile (declared dependency; always parsed)
# ---------------------------------------------------------------------------


def _parse_pe(path: Path, rel: str) -> list[Finding]:
    """Imports / exports / linker + subsystem hints for a PE binary (parse-only)."""
    try:
        import pefile  # declared dependency
    except ImportError:
        return []
    try:
        pe = pefile.PE(str(path), fast_load=False)
    except (pefile.PEFormatError, OSError):
        return []

    findings: list[Finding] = []
    try:
        imports: dict[str, list[str]] = {}
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = (entry.dll or b"").decode("ascii", errors="replace")
            funcs = [
                imp.name.decode("ascii", errors="replace")
                for imp in entry.imports
                if imp.name is not None
            ]
            imports[dll] = funcs

        exports = [
            exp.name.decode("ascii", errors="replace")
            for exp in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) or []
            if getattr(exp, "name", None)
        ]

        opt = getattr(pe, "OPTIONAL_HEADER", None)
        subsystem = opt.Subsystem if opt is not None else None
        linker = f"{opt.MajorLinkerVersion}.{opt.MinorLinkerVersion}" if opt is not None else None
        is_dotnet = bool(
            opt is not None
            and len(opt.DATA_DIRECTORY) > 14
            and opt.DATA_DIRECTORY[14].VirtualAddress  # COM descriptor dir = .NET
        )
        machine = getattr(getattr(pe, "FILE_HEADER", None), "Machine", None)
    finally:
        pe.close()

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
                source_tool="pefile",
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
                source_tool="pefile",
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
            },
            evidence=f"PE OPTIONAL_HEADER: linker={linker}, subsystem={subsystem}, dotnet={is_dotnet}",
            source_tool="pefile",
            confidence=Confidence.HIGH,
            target_path=rel,
        )
    )
    return findings


# ---------------------------------------------------------------------------
# ELF / Mach-O — LIEF (optional; skipped gracefully when not importable)
# ---------------------------------------------------------------------------


def _parse_with_lief(path: Path, rel: str) -> list[Finding]:
    """Linked libraries + imported/exported symbols via LIEF (ELF/Mach-O), parse-only."""
    try:
        import lief  # optional dependency
    except ImportError:
        return []
    try:
        binary = lief.parse(str(path))
    except Exception:  # LIEF raises a variety of parse errors
        return []
    if binary is None:
        return []

    # DT_NEEDED sonames (ELF) / linked dylibs (Mach-O) — the dependency closure.
    libraries = list(getattr(binary, "libraries", []) or [])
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
    """Recognise the binary format from magic bytes (cheap, no parse)."""
    try:
        head = path.read_bytes()[:4]
    except OSError:
        return None
    if head[:2] == _PE_MAGIC:
        return "pe"
    if head[:4] == _ELF_MAGIC:
        return "elf"
    if head in _MACHO_MAGICS:
        return "macho"
    return None


@register_tool(
    name="binary_parse",
    phases=(1, 3),
    handles_ext=(".exe", ".dll", ".so", ".dylib", ".ocx", ".sys", ".bin"),
    description="Parse-only PE/ELF/Mach-O inspection: imports/exports/libs/toolchain hints.",
)
def binary_parse(target: str, context: IntakeReport) -> list[Finding]:
    """Parse ``target`` (an executable) and return its dependency / export / toolchain Findings.

    NEVER executes anything (DESIGN §2.2). PE via ``pefile`` (always); ELF/Mach-O via ``LIEF`` when
    importable (skipped gracefully otherwise). Returns ``[]`` for a non-binary or unparseable file.
    """
    path = Path(target)
    if not path.is_file():
        return []
    fmt = _classify(path)
    if fmt == "pe":
        return _parse_pe(path, path.name)
    if fmt in ("elf", "macho"):
        return _parse_with_lief(path, path.name)
    return []
