"""Synthesis: project the built RunGraph back into the manifest fields (STRUCTURAL_LOOP.md step 5).

Populates ``layers`` (guest deps/runtime/entry, host arch/.NET + base-VM class, network endpoints),
the ``verdict``/``work_kind``, and seeds/dedups ``fidelity_risks`` — the runtime/base-VM
recommendation logic. Framework-free (``domain/`` charter).
"""

from __future__ import annotations

import re
from pathlib import Path

from autopsy.domain.commodity_endpoints import classify as classify_commodity_endpoint
from autopsy.domain.graph._common import _under_any
from autopsy.domain.model import (
    Dependency,
    FidelityRisk,
    IntakeReport,
    Layer,
    NetworkEndpoint,
)
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph
from autopsy.domain.scoping import is_library_artifact_name


def _needs_unresolved(graph: RunGraph, dst: str) -> bool:
    """Whether the needed lib node ``dst`` was classified UNRESOLVED at build time (see
    :func:`autopsy.domain.graph.edges._dependency_resolution`). A missing node is treated as
    unresolved (defensive)."""
    node = graph.get(dst)
    return node is None or node.detail.get("resolution") == "unresolved"


def project(kb: IntakeReport) -> None:
    """Project ``kb.run_graph`` into the currently-empty manifest fields (DESIGN §6.1). MUTATES kb.

    Populates:
      * ``layers.guest.dependency_graph`` <- ``imports`` + ``reads`` edges;
      * ``layers.guest.runtime``          <- ``runtime`` nodes;
      * ``layers.guest.entry_point``      <- the entry node;
      * ``layers.network.endpoints``      <- ``network`` nodes;
      * ``layers.host.*``                 <- PE/toolchain facts (arch, .NET);
      * ``suggestions`` inputs (runtime nodes feed ``build_suggestions``);
      * ``verdict`` / ``work_kind``       <- a concise deterministic synthesis;
      * dedups ``fidelity_risks``.

    Idempotent: rebuilds the projected fields from the graph each call (so re-projecting after a
    round does not duplicate edges/endpoints).
    """
    graph = kb.run_graph

    # -- guest: entry point + dependency graph (imports + reads) --
    if kb.entry_point is not None:
        kb.layers.guest.entry_point = kb.entry_point.path

    deps: list[Dependency] = []
    by_src: dict[str, list[str]] = {}
    reads_by_src: dict[str, list[str]] = {}
    for e in graph.edges:
        if e.relation is EdgeRelation.IMPORTS:
            by_src.setdefault(e.src, []).append(e.dst)
        elif e.relation is EdgeRelation.READS:
            reads_by_src.setdefault(e.src, []).append(e.dst)
    for src, needs in sorted(by_src.items()):
        # A dependency is CLOSED only when every needed lib actually resolves (bundled / a known
        # runtime / an OS-provided system DLL). An UNKNOWN lib that is none of those is unaccounted
        # for -> the dep stays OPEN, so the done-gate's graph_closed check is no longer vacuous.
        unresolved = any(_needs_unresolved(graph, dst) for dst in needs)
        deps.append(
            Dependency(
                from_=src,
                needs=sorted(needs),
                status="open" if unresolved else "closed",
                evidence="PE/ELF imports (binary_parse)",
            )
        )
    for src, reads in sorted(reads_by_src.items()):
        deps.append(
            Dependency(
                from_=src,
                needs=sorted(reads),
                status="closed",
                evidence="reads referenced member (cross-reference)",
            )
        )
    kb.layers.guest.dependency_graph = deps

    # -- guest: runtime list from runtime nodes + runtime-dispatch findings --
    # RUNTIME-role graph nodes come from PE-import signals (qtmlclient.dll -> QuickTime, jvm.dll ->
    # Java, …). But the format/extension/magic-byte runtimes named by ``runtime-dispatch`` (Director
    # from a .dir/RIFX, Java from a .jar/MANIFEST, QuickTime from a .mov/moov) never link to a PE
    # import, so they must be folded in here too — otherwise a Director projector or a Java+
    # QuickTime bundle reports an EMPTY runtime list (FIX 1).
    # REQUIRES-GATE (commodity subtraction). Two structural exclusions, both generic:
    #  (a) a runtime evidenced from a member INSIDE a wrapper/opaque subtree is provided BY the
    #      wrapper (Wine's Mono/.NET, GStreamer, Firefox inside a Wineskin .app) — it is already
    #      represented by the wrapper's single opaque runtime node, not the artwork's own engine.
    #      The wrapper's OWN opaque node (detail['opaque']) is kept.
    #  (b) a runtime whose name is itself a bundled LIBRARY artifact filename (``antlr-2.7.7.jar``)
    #      is a dependency shipped WITH the work — present, not an engine to provision.
    _opaque_roots = [r.root for r in kb.opaque_subtrees if r.opaque]
    runtimes = {
        canon_runtime(str(n.detail.get("runtime") or n.label))
        for n in graph.nodes
        if n.role is NodeRole.RUNTIME
        and (bool(n.detail.get("opaque")) or not _under_any(n.id, _opaque_roots))
    }
    runtimes |= _runtimes_from_findings(kb, _opaque_roots)
    runtimes = {r for r in runtimes if not is_library_artifact_name(r)}
    kb.layers.guest.runtime = sorted(runtimes)

    # -- host: arch / .NET from PE toolchain findings (guest-binary facts inform the host pick) --
    _project_host(kb)

    # -- host: refine the base-VM class from the runtime/host nodes (e.g. Windows + OpenGL -> XP) --
    _project_base_vm(kb)

    # -- network: endpoints from network nodes + endpoint-shaped findings --
    # project() rebuilds this layer from scratch on EVERY call (once deterministically, then again
    # after each analyst session). Two per-endpoint annotations therefore have to be re-applied here
    # or they are silently lost on the re-projection that follows the analyst loop:
    #   * the advisory identity ``hint`` (LLM-derived, can't be recomputed in pure domain) — carried
    #     forward from the prior layer by url;
    #   * the deterministic ``commodity`` demotion note — re-stamped below.
    # This was the endpoint-demotion miss: ``_commodity_endpoint_phase`` stamped the pre-analyst
    # layer, then the analyst loop's ``project(kb)`` wiped it, so OS-update/PKI/telemetry endpoints
    # (download.macromedia.com, swscan.apple.com, …) reached the report un-demoted.
    prior_hint = {e.url: e.hint for e in kb.layers.network.endpoints if getattr(e, "hint", "")}
    endpoints: list[NetworkEndpoint] = []
    for n in graph.network_nodes():
        endpoints.append(
            NetworkEndpoint(
                url=n.id,
                status=str(n.detail.get("status") or "likely-dead"),
                handling="proxy/serve-from-archive",
            )
        )
    # Judged endpoint findings (the investigator's dead-links, runtime-known phone-homes) carry
    # URLs the graph's content-mining never sees — constructed-at-runtime or catalog-known
    # endpoints have no verbatim string inside any member (live run).
    seen_urls = {e.url for e in endpoints}
    for f in kb.findings:
        if f.layer is not Layer.NETWORK or f.kind != "dead-link":
            continue
        url = str(f.detail.get("url") or "").strip()
        if not url or url in seen_urls:
            continue
        seen_urls.add(url)
        origin = str(f.detail.get("origin") or "")
        if f.detail.get("constructed"):
            origin = (origin + " constructed-at-runtime").strip()
        endpoints.append(
            NetworkEndpoint(
                url=url,
                status=str(f.detail.get("status") or "likely-dead"),
                handling=str(f.detail.get("handling") or "proxy/serve-from-archive"),
                origin=origin,
                # Carry the transport contract through instead of dropping it (the raw-socket-transport miss):
                # rvmc reads transport/target_date/wildcard_dns/clean_content off the manifest.
                transport=str(f.detail.get("transport") or ""),
                target_date=str(f.detail.get("target_date") or ""),
                wildcard_dns=bool(f.detail.get("wildcard_dns")),
                clean_content=bool(f.detail.get("clean_content")),
            )
        )
    # Re-apply the per-endpoint annotations that survive re-projection: deterministic commodity
    # demotion (corpus-independent) + the carried-forward advisory hint. DEMOTE never delete — the
    # endpoint stays in the layer; the report/scope-gate read ``commodity`` to discount it.
    for ep in endpoints:
        if not getattr(ep, "commodity", ""):
            note = classify_commodity_endpoint(ep.url)
            if note:
                ep.commodity = note
        if not getattr(ep, "hint", "") and ep.url in prior_hint:
            ep.hint = prior_hint[ep.url]
    kb.layers.network.endpoints = endpoints

    # -- verdict / work_kind: concise deterministic synthesis --
    _project_verdict(kb)

    # -- fidelity risks: seed deterministic heuristics + the runtime-module fidelity_notes, dedup --
    _seed_deterministic_fidelity_risks(kb)
    _seed_catalog_fidelity_risks(kb)
    kb.fidelity_risks = _dedup_fidelity(kb)


#: Substring (lowercased) in a ``runtime-dispatch`` label -> the canonical runtime name surfaced in
#: ``layers.guest.runtime``. First match wins; an unmatched label is passed through verbatim.
_RUNTIME_CANON: tuple[tuple[str, str], ...] = (
    ("director", "Director/Shockwave"),
    ("shockwave", "Director/Shockwave"),
    ("authorware", "Authorware"),
    ("flash", "Flash"),
    ("quicktime", "QuickTime"),
    ("java", "Java"),
    ("vrml", "VRML/Cosmo"),
    ("cosmo", "VRML/Cosmo"),
    ("x3d", "X3D"),
    ("unity", "Unity Web Player"),
    # "Classic Mac OS" must precede "hypercard": the classic_mac module's label is
    # "Classic Mac OS (forks / HyperCard / carriers)", so a bare "hypercard" substring match would
    # mislabel EVERY classic-Mac work (a PPC APPL application, not a stack) as "HyperCard". A genuine
    # HyperCard stack (.hc → "HyperCard stack", no "mac os" substring) still canonicalizes below.
    ("classic mac", "Classic Mac OS"),
    ("mac os", "Classic Mac OS"),
    ("hypercard", "HyperCard"),
    ("palm os", "Palm OS"),
    (".net", ".NET Framework"),
)


def canon_runtime(label: str) -> str:
    """Map a runtime label OR module_id to its canonical short runtime name — the ONE canonicaliser
    shared by the projection and the behavior-map lift, so a runtime never splits into several
    ``depends-on`` nodes ("director" / "Macromedia/Adobe Director & Shockwave" / "classic_mac" /
    "Classic Mac OS (forks / HyperCard / carriers)" all collapse). Underscores are treated as spaces
    so a module_id (``classic_mac``) matches the same needle as its display name. Unmatched → verbatim.
    """
    low = label.lower().replace("_", " ")
    for needle, canon in _RUNTIME_CANON:
        if needle in low:
            return canon
    return label


#: Backwards-compatible private alias (older call sites).
_canon_runtime = canon_runtime


def _runtimes_from_findings(kb: IntakeReport, opaque_roots: list[str] | None = None) -> set[str]:
    """Canonical runtime names from ``runtime-dispatch`` ``runtime`` findings (extension/magic/applet).

    These are the legacy-art runtimes that are named by FORMAT, not by a PE import — Director
    (.dir/RIFX), Java (.jar/MANIFEST/CAFEBABE), QuickTime (.mov/moov), Flash, Authorware, VRML —
    so they never appear as a RUNTIME graph node and would otherwise be lost (FIX 1).

    ``opaque_roots`` (requires-gate): a runtime finding whose source member sits inside a wrapper/
    opaque subtree is the wrapper's internal engine (provided by the wrapper), not the artwork's —
    skip it so a Wineskin prefix's Mono/GStreamer/Firefox don't inflate the "requiring …" list.
    """
    roots = opaque_roots or []
    out: set[str] = set()
    for f in kb.findings:
        if f.kind != "runtime":
            continue
        if f.target_path and _under_any(f.target_path, roots):
            continue
        label = str(f.detail.get("runtime") or "")
        if label:
            out.add(_canon_runtime(label))
    return out


def _project_host(kb: IntakeReport) -> None:
    host = kb.layers.host
    is_pe = False
    is_dotnet = False
    machine: object = None
    for f in kb.findings:
        if f.kind == "toolchain" and f.detail.get("format") == "pe":
            is_pe = True
            is_dotnet = is_dotnet or bool(f.detail.get("is_dotnet"))
            machine = f.detail.get("machine") or machine
    if is_pe:
        if host.base_os is None:
            host.base_os = "windows"
        if host.arch is None:
            # PE machine 0x14c = i386, 0x8664 = x64.
            if machine in (0x14C, 332):
                host.arch = "x86"
            elif machine in (0x8664, 34404):
                host.arch = "x64"
    if is_dotnet and ".NET Framework" not in kb.layers.guest.runtime:
        kb.layers.guest.runtime = sorted({*kb.layers.guest.runtime, ".NET Framework"})
    if host.arch is None:
        host.arch = _arch_from_findings(kb)
    if host.resolution is None:
        host.resolution, host.display = _display_from_findings(kb)


def _arch_from_findings(kb: IntakeReport) -> str | None:
    """The processor architecture the READERS already established, PE or not.

    The PE branch above only knows x86/x64, so a work for any other machine reported
    ``Arch: unknown`` in the host chapter while every one of its findings carried the answer:
    ``mac_resource`` decides 68k vs ppc from the CODE/cfrg resource types, ``amiga_hunk`` reports
    m68k. Several architectures in one bundle is a FACT about the work (a two-machine installation
    is Mac 68k plus Amiga m68k), so they are all named rather than a majority picked.
    """
    seen: dict[str, int] = {}
    for f in kb.findings:
        arch = f.detail.get("arch")
        if isinstance(arch, str) and arch and arch != "unknown":
            seen[arch] = seen.get(arch, 0) + 1
    if not seen:
        return None
    # m68k and 68k are the same processor under two reader vocabularies — say it once.
    if "m68k" in seen and "68k" in seen:
        seen["68k"] += seen.pop("m68k")
    return ", ".join(sorted(seen, key=lambda a: (-seen[a], a)))


def _display_from_findings(kb: IntakeReport) -> tuple[str | None, str | None]:
    """``(resolution, display)`` from the image findings — the geometry the work was made for.

    Identity-defining rather than decorative: the same frames at the wrong geometry or without
    interlace are a different work, and a revival has to reproduce the mode. Taken from the DOMINANT
    geometry across the bundle's images (an artwork's own frames outnumber stray icons), with the
    display note carried from whatever mode flags the reader reported (Amiga CAMG: hires/lace/HAM).
    """
    geometries: dict[tuple[int, int], int] = {}
    modes: dict[tuple[int, int], list[str]] = {}
    for f in kb.findings:
        w, h = f.detail.get("width"), f.detail.get("height")
        if not isinstance(w, int) or not isinstance(h, int) or w < 16 or h < 16:
            continue
        key = (w, h)
        geometries[key] = geometries.get(key, 0) + 1
        found = f.detail.get("display_modes")
        if isinstance(found, list) and found and key not in modes:
            modes[key] = [str(m) for m in found]
    if not geometries:
        return None, None
    top = max(geometries, key=lambda k: (geometries[k], k[0] * k[1]))
    resolution = f"{top[0]}x{top[1]}"
    if geometries[top] > 1:
        resolution += f" ({geometries[top]} images)"
    display = "+".join(modes[top]) if top in modes else None
    return resolution, display


def _imported_dlls(kb: IntakeReport) -> set[str]:
    """All DLL/library names (lowercased basenames) imported by the work's binaries."""
    dlls: set[str] = set()
    for f in kb.findings:
        if f.kind != "dependency":
            continue
        needs = f.detail.get("needs")
        if isinstance(needs, list):
            dlls.update(Path(str(n)).name.lower() for n in needs)
    return dlls


def _imported_functions(kb: IntakeReport) -> set[str]:
    """All imported function names (lowercased) across the work's PE binaries (from binary_parse)."""
    funcs: set[str] = set()
    for f in kb.findings:
        imports = f.detail.get("imports")
        if isinstance(imports, dict):
            for fn_list in imports.values():
                if isinstance(fn_list, list):
                    funcs.update(str(fn).lower() for fn in fn_list)
    return funcs


#: Runtime module id → PLATFORM family (the axis the MODULE owns; the ERA comes from metadata). A
#: browser/plugin runtime replays in a period (or modern) browser; a native/engine runtime replays
#: on a period Windows; classic-Mac/HyperCard on Mac; DOS in DOSBox. Kept separate from the era so
#: ``platform x year`` composes the base VM (DESIGN §9.1 — the conservator's period prior).
_MODULE_FAMILY: dict[str, str] = {
    "modern_web": "browser",
    "web_html": "browser",
    "firefox_extension": "browser",
    "flash": "browser",
    "pulse3d": "browser",
    "vrml_x3d": "browser",
    "quicktime": "browser",
    "java": "browser",  # applet/web-era default; a bare desktop JAR falls through to the era bands
    "safari_extension": "osx",
    "native_pe": "windows",
    "dotnet": "windows",
    "director": "windows",
    "authorware": "windows",
    "scummvm_engine": "windows",
    "unity": "windows",
    "dos": "dos",
    "classic_mac": "mac",
    "hypercard": "mac",
}

#: When a work spans families (e.g. a browser+Safari extension), the era is banded off the PRIMARY
#: (most-modern-capable) family; the composition conflict flag already records the multi-target nature.
_FAMILY_PRIORITY: tuple[str, ...] = ("browser", "windows", "osx", "mac", "dos")


def _platform_family(kb: IntakeReport) -> str | None:
    """The PLATFORM family across the dispatched runtime modules (era-agnostic), or None."""
    fams = {
        _MODULE_FAMILY[mid]
        for f in kb.findings
        if f.kind == "runtime"
        and isinstance((mid := str(f.detail.get("module_id") or "")), str)
        and mid in _MODULE_FAMILY
    }
    for fam in _FAMILY_PRIORITY:
        if fam in fams:
            return fam
    return None


def _context_year(kb: IntakeReport) -> int | None:
    """The conservator's period prior: the earliest 4-digit year in the HUMAN ``year`` finding.

    Accepts a bare year, a range ('2011-2012'), or free text ('c. 2010'); the EARLIEST year is the
    authoring era. Returns None when no year context was supplied.
    """
    for f in kb.findings:
        if f.kind != "year":
            continue
        raw = str(f.detail.get("year") or f.summary or "")
        years = [int(y) for y in re.findall(r"(?:19|20)\d{2}", raw)]
        if years:
            return min(years)
    return None


def _era_base_vm(family: str, year: int) -> str | None:
    """Combine PLATFORM family x ERA (year) → a base-VM class. The period prior, made concrete."""
    if family == "dos":
        return "dosbox"
    if family in ("mac", "osx"):
        return "mac-os-9" if year < 2001 else "osx-legacy"
    if family == "browser":
        # A period browser replays on its era's desktop OS; only a contemporary work wants modern.
        if year >= 2017:
            return "modern-browser"
        if year >= 2009:
            return "windows-7"
        if year >= 2001:
            return "windows-xp"
        return "windows-98"
    if family == "windows":
        if year < 1996:
            return "windows-3.1"
        if year < 2001:
            return "windows-98"
        if year <= 2008:
            return "windows-xp"
        return "windows-7"
    return None


def _project_base_vm(kb: IntakeReport) -> None:
    """Refine ``layers.host.base_os`` into a base-VM CLASS from the runtime/host nodes (DESIGN §6.3).

    A bare ``windows`` from the PE header is sharpened to a concrete base-VM class using the
    deterministic runtime evidence — e.g. Windows + OpenGL/DirectX-era graphics (a classic
    late-90s/2000s native GL artwork) -> ``windows-xp`` (the Win-XP-class base VM rvmc would pick).
    Only refines a generic/empty value; a HUMAN-supplied or already-specific ``base_os`` is kept.
    """
    host = kb.layers.host
    # A specific pick (already a class, e.g. 'windows-xp', or a human prior) is left untouched.
    if host.base_os and host.base_os not in ("windows", "windows-nt"):
        return

    # PERIOD METADATA drives the ERA (DESIGN §9.1). The runtime module knows the PLATFORM (browser /
    # Windows / Mac / DOS); the conservator usually knows the YEAR from the artwork description — and
    # that period, NOT the module's era_os_hint default, decides which VM the work runs in. A 2011
    # Chrome extension is a period-2011 browser, not "modern". The human year beats the catalog era
    # default here; an explicit human base_os (the guard above) still outranks the year.
    year = _context_year(kb)
    if year is not None:
        family = _platform_family(kb)
        era_pick = _era_base_vm(family, year) if family else None
        if era_pick is not None:
            host.base_os = era_pick
            host.base_vm_rationale = (
                f"conservator year {year} + {family} platform → {era_pick} "
                "(period metadata beats the module era default; DESIGN §9.1)"
            )
            return

    # When the PE header gave no base_os (e.g. a Java/QuickTime/Director bundle with no own PE), take
    # the most-specific base_vm the runtime-module dispatcher computed from its era_os_hint — so a
    # Director/QuickTime/Java work still gets a concrete base-VM class (catalog-driven, no LLM).
    if host.base_os is None:
        catalog_pick = _catalog_base_vm(kb)
        if catalog_pick is not None:
            host.base_os = catalog_pick
            host.base_vm_rationale = _catalog_base_vm_rationale(kb, catalog_pick)
        return

    dlls = _imported_dlls(kb)
    runtimes = {r.lower() for r in kb.layers.guest.runtime}
    gl = "opengl32.dll" in dlls or any("opengl" in r for r in runtimes)
    directx = any(d.startswith("d3d") or d == "ddraw.dll" for d in dlls) or any(
        "directx" in r or "directdraw" in r for r in runtimes
    )
    director_flash = any(
        k in r for r in runtimes for k in ("director", "shockwave", "flash", "quicktime")
    )
    if gl or directx or director_flash:
        # Native GL/DirectX or Director/Flash-era Windows work -> the Win-XP-class base VM.
        host.base_os = "windows-xp"
        host.base_vm_rationale = (
            "Windows + "
            + ", ".join(
                t
                for t, on in (
                    ("OpenGL", gl),
                    ("DirectX/DirectDraw", directx),
                    ("Director/Flash/QuickTime-era runtime", director_flash),
                )
                if on
            )
            + " -> Win-XP-class base VM (peak compatibility for the era)"
        )
        return

    # No graphics-era DLL/runtime sharpened the bare ``windows`` (e.g. LIEF couldn't read the
    # import table of a packed/corrupt PE, or it degraded) — fall back to the concrete base-VM class
    # the runtime-module dispatcher already computed from each module's ``era_os_hint`` (native_pe ->
    # windows-xp). This keeps base_vm populated end-to-end even when the DLL evidence is unavailable,
    # so a Windows work never silently reports a bare ``windows`` when the catalog knows the class.
    catalog_pick = _catalog_base_vm(kb)
    if catalog_pick is not None:
        host.base_os = catalog_pick
        host.base_vm_rationale = _catalog_base_vm_rationale(kb, catalog_pick)


def _catalog_base_vm_rationale(kb: IntakeReport, pick: str) -> str:
    """The rationale line for a catalog-driven base-VM pick — names the platform evidence when the
    pick came from the classic-Mac override rather than a module's era default."""
    if pick.startswith("mac"):
        mac_evidence = _classic_mac_evidence(kb)
        if mac_evidence is not None:
            return (
                f"classic-Mac platform evidence ({mac_evidence}) → {pick} "
                "(platform overrides the runtime module's era_os_hint default)"
            )
    return f"runtime-module era_os_hint → {pick} (supply-the-engine base VM)"


#: Base-VM specificity rank (latest/most-specific wins) — mirrors the dispatcher's composition rule.
_BASE_VM_RANK: dict[str, int] = {
    "dosbox": 1,
    "windows-3.1": 1,
    "mac-os-9": 2,
    "windows-98": 2,
    # Linux/emulator host (scripts, console ROMs) — a distinct platform, ranked modestly so a
    # co-firing Windows-native artwork wins in a mixed bundle; sole contributor still resolves here.
    "linux-debian": 2,
    "windows-xp": 3,
    "windows-7": 4,
    # MODERN tier — a modern web / Electron work (modern_web → modern-browser) or a legacy Safari
    # extension (safari_extension → osx-legacy, period OS X, NOT classic Mac) outranks the period
    # Windows defaults, so a co-firing web_html hub can't drag it back to windows-xp.
    "osx-legacy": 5,
    "modern-browser": 6,
}


#: A generic (OS-agnostic) catalog ``base_vm`` → the concrete replay base VM a deterministic run
#: should still suggest. The JVM / Flash / VRML are OS-agnostic by design (catalog ``any`` /
#: ``any-browser``), so when NOTHING more specific co-occurs the projection must NOT collapse to
#: None (the P0 regression: a pure-Java work reported ``base_vm = None``). The Win-XP-class VM is
#: the dominant period replay host for desktop JREs / browser-plugin runtimes of this art's era.
_GENERIC_BASE_VM_FALLBACK: dict[str, str] = {
    "any": "windows-xp",  # desktop JRE era — the JRE-era base for a Java-bundled work's launcher.jar
    "any-browser": "windows-xp",  # period browser + plug-in (Flash/applet/VRML) replay host
}


def _catalog_base_vm(kb: IntakeReport) -> str | None:
    """The most-specific ``base_vm`` across the dispatcher's ``runtime`` findings (DESIGN §6.3).

    Each runtime Finding carries ``detail.base_vm`` from its catalog ``era_os_hint``. A concrete
    class is preferred and the latest-required wins (Java+QuickTime → windows-xp; native_pe XP +
    dotnet Win7 → windows-7). When the ONLY picks are generic/OS-agnostic (``any``/``any-browser``,
    e.g. a pure-Java or pure-Flash work) we DO NOT return None — that was the P0 regression that left
    ``suggestions.base_vm`` empty for a pure-Java work. Instead a generic pick resolves to its concrete
    period replay base (the JRE-era / browser-era Win-XP-class VM) so every dispatched runtime lands
    a base VM.
    """
    concrete: list[str] = []
    generic: list[str] = []
    for f in kb.findings:
        if f.kind != "runtime":
            continue
        bv = f.detail.get("base_vm")
        if not (isinstance(bv, str) and bv):
            continue
        if bv in _GENERIC_BASE_VM_FALLBACK:
            generic.append(_GENERIC_BASE_VM_FALLBACK[bv])
        else:
            concrete.append(bv)
    # PLATFORM overrides ERA (live run): a module's ``era_os_hint`` default is a
    # per-runtime era guess (director → windows-xp), but the CARRIER evidence knows the platform.
    # When the bundle carries classic-Mac evidence (resource forks / Mac wrappers / 68k-PPC
    # binaries / STAK stacks), the mac-era base wins over any Windows-default era hint — otherwise
    # a Mac-projector Director work is suggested a Windows XP VM it never ran on.
    mac_evidence = _classic_mac_evidence(kb)
    if mac_evidence is not None:
        mac_picks = [p for p in concrete if p.startswith("mac")]
        return max(mac_picks, key=lambda p: _BASE_VM_RANK.get(p, 0)) if mac_picks else _MAC_ERA_BASE
    picks = concrete or generic
    if not picks:
        return None
    return max(picks, key=lambda p: _BASE_VM_RANK.get(p, 0))


#: The classic-Mac-era replay base VM (SheepShaver/QEMU class — catalog ``classic_mac``/
#: ``hypercard`` ``era_os_hint.base_vm``).
_MAC_ERA_BASE = "mac-os-9"

#: Classic-Mac CARRIER labels as emitted by the deterministic parsers (``mac_resource`` /
#: the hypercard deep reader): a wrapper/fork format only a classic-Mac work ships in.
_MAC_CARRIER_LABELS = frozenset({"appledouble", "applesingle", "macbinary", "binhex", "rsrc"})

#: Classic-Mac CPU architectures (``mac_resource`` ``detail.arch``).
_MAC_ARCHES = frozenset({"68k", "ppc"})


def _classic_mac_evidence(kb: IntakeReport) -> str | None:
    """Deterministic evidence that the work is a classic-Mac PLATFORM work — or ``None``.

    Evidence-driven and runtime-agnostic (works for a Director Mac projector, a HyperCard stack, a
    bare fork carrier — never keyed to one module): structure-level ``fork_carriers``,
    ``fork-carrier`` findings, a finding whose ``detail.carrier``/``detail.arch`` names a mac
    wrapper or 68k/PPC binary, or any dispatched runtime whose own catalog ``base_vm`` is mac-era.
    Returns a short evidence string (for the base-VM rationale) when the signal exists.

    Modern-macOS ZIP artefacts (``__MACOSX/`` sidecars, empty-resource-fork ``._`` files — flagged
    ``detail.macosx_cruft`` by ``unpack``) are NOT classic-Mac evidence: a work zipped on any modern
    Mac carries them regardless of platform, so counting them forced a spurious mac-os-9 base VM.
    """
    genuine_structure = [p for p in kb.structure.fork_carriers if "__MACOSX" not in Path(p).parts]
    if genuine_structure:
        return f"{len(genuine_structure)} resource-fork carrier(s) in structure"
    for f in kb.findings:
        if f.kind == "fork-carrier":
            if f.detail.get("macosx_cruft"):
                continue  # modern-zip sidecar, not a classic-Mac resource fork
            return f"fork-carrier finding: {f.summary[:100]}"
        carrier = str(f.detail.get("carrier") or "").lower()
        if carrier in _MAC_CARRIER_LABELS:
            return f"classic-Mac carrier '{carrier}' ({f.source_tool})"
        arch = str(f.detail.get("arch") or "").lower()
        if arch in _MAC_ARCHES:
            return f"classic-Mac {arch} binary ({f.source_tool})"
        if f.kind == "runtime" and str(f.detail.get("base_vm") or "").startswith("mac"):
            return f"mac-era runtime module '{f.detail.get('module_id')}'"
    return None


def _seed_deterministic_fidelity_risks(kb: IntakeReport) -> None:
    """Seed ``fidelity_risks`` where a DETERMINISTIC heuristic clearly applies (DESIGN §6.1 / §3A).

    So identity-defining risks exist even in ``--no-llm`` mode (the static rounds are the verifier):
      * full-screen OpenGL/DirectX  -> CRT-vs-LCD display risk (host) — an LCD flattens the look;
      * WINMM ``timeGetTime`` + a GUI loop -> timing/frame-rate risk (guest) — modern HW runs too
        fast (the documented Flanagan ``[phage]`` failure mode).
    Idempotent: ``project`` dedups by (layer, property), so re-seeding each round never duplicates.
    """
    dlls = _imported_dlls(kb)
    funcs = _imported_functions(kb)
    runtimes = {r.lower() for r in kb.layers.guest.runtime}
    ep = kb.entry_point
    ep_name = Path(ep.path).name.lower() if ep is not None else ""
    is_gui = ep is not None and "gui" in ep.kind
    gl = "opengl32.dll" in dlls or any("opengl" in r for r in runtimes)
    directx = any(d.startswith("d3d") or d == "ddraw.dll" for d in dlls)
    full_screen = "full_screen" in ep_name or "fullscreen" in ep_name

    # Display risk: full-screen GL/DirectX rendering was designed for a CRT; LCD flattens it.
    if (gl or directx) and (full_screen or is_gui):
        kb.fidelity_risks.append(
            FidelityRisk(
                layer=Layer.HOST,
                property="display (CRT vs LCD)",
                note=(
                    "full-screen "
                    + ("OpenGL" if gl else "DirectX")
                    + " rendering was designed for a CRT; an LCD flattens the intended look"
                ),
                evidence=(
                    f"imports {'opengl32.dll' if gl else 'd3d/ddraw'}"
                    + (f"; entry point {ep_name} (full-screen)" if full_screen else "")
                ),
            )
        )

    # Timing risk: WINMM timeGetTime + a GUI loop -> playback speed is identity-defining.
    has_winmm = "winmm.dll" in dlls
    has_timing_fn = any("timegettime" in fn or "timebeginperiod" in fn for fn in funcs)
    if (has_winmm or has_timing_fn) and is_gui:
        kb.fidelity_risks.append(
            FidelityRisk(
                layer=Layer.GUEST,
                property="frame-rate/timing",
                note=(
                    "WINMM high-resolution timer drives a GUI loop; playback speed is "
                    "identity-defining — modern HW may run it too fast (cf. Flanagan [phage])"
                ),
                evidence="imports WINMM.dll"
                + (" (timeGetTime/timeBeginPeriod)" if has_timing_fn else ""),
            )
        )


def _seed_catalog_fidelity_risks(kb: IntakeReport) -> None:
    """Fold the dispatcher's ``fidelity_risk`` Findings (from module ``fidelity_notes``) into the
    manifest's ``fidelity_risks`` (DESIGN §6.1). Idempotent: ``project`` dedups by (layer, property).
    """
    for f in kb.findings:
        if f.kind != "fidelity_risk":
            continue
        risk = str(f.detail.get("risk") or f.summary)
        prop = str(f.detail.get("property") or risk)[:80]
        kb.fidelity_risks.append(
            FidelityRisk(
                layer=f.layer,
                property=prop,
                note=risk,
                evidence=f.evidence,
            )
        )


#: Entry-kind → work_kind: the broadened controlled conservation vocabulary (2026-07-23). Keyed on the
#: deterministic entry-point ``kind`` (see the entry_point resolvers). The native branch below splits
#: further on whether a runtime must be provisioned. Keep in sync with the resolvers' emitted kinds.
_WORK_KIND: dict[str, str] = {
    "browser-extension": "browser-extension",
    "flash-movie": "flash-interactive",
    "director-movie": "director-shockwave",
    "hypercard-stack": "hypercard-stack",
    "classic-mac-app": "classic-mac-application",
    "jar": "java-application",
    "web-applet-host": "java-applet",
    "web-page": "web/interactive",
    "node-package": "web/interactive",
    "html": "web/interactive",
}
#: Entry kinds that are a launchable NATIVE binary (or a launcher pointing at one): mapped to
#: ``native-executable`` when self-contained, ``runtime-dependent-application`` when a runtime bundles.
_NATIVE_ENTRY_KINDS: tuple[str, ...] = (
    "windows-gui",
    "windows-exe",
    "windows-autorun",
    "desktop-exec",
    "executable-guess",
)


def _work_kind_for(kind: str, runtimes: list[str]) -> str:
    """Broadened controlled work_kind from the entry-point ``kind`` (+ whether a runtime is bundled).
    Generic taxonomy, not set-fit to one work: an unmapped kind falls to ``interactive-multimedia``."""
    mapped = _WORK_KIND.get(kind)
    if mapped is not None:
        return mapped
    if kind in _NATIVE_ENTRY_KINDS or kind.startswith("elf") or "windows" in kind or "exe" in kind:
        return "runtime-dependent-application" if runtimes else "native-executable"
    return "interactive-multimedia"


def _project_verdict(kb: IntakeReport) -> None:
    ep = kb.entry_point
    runtimes = kb.layers.guest.runtime
    n_net = len(kb.layers.network.endpoints)
    if ep is None:
        if not kb.verdict:
            kb.verdict = "Unresolved bundle — no deterministic entry point found"
        return
    kind = ep.kind
    rt = f" requiring {', '.join(runtimes)}" if runtimes else ""
    net = f"; reaches {n_net} network endpoint(s)" if n_net else ""
    kb.verdict = f"{kind} launched by {Path(ep.path).name}{rt}{net}".strip()
    if not kb.work_kind:
        kb.work_kind = _work_kind_for(kind, runtimes)


def _dedup_fidelity(kb: IntakeReport) -> list:  # type: ignore[type-arg]
    seen: set[tuple[Layer, str]] = set()
    out = []
    for fr in kb.fidelity_risks:
        key = (fr.layer, fr.property)
        if key in seen:
            continue
        seen.add(key)
        out.append(fr)
    return out
