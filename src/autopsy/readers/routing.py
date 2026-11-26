"""The ``RoutingDeepReader`` — a runtime-routed binary/bundle deep-reader (analysis-arsenal §1).

Today ``domain/pipeline.py::_deep_read_phase`` hands every OWN binary node to the single
``GhidraDeepReader``. But Ghidra is for **native PE/ELF/Mach-O only** — our real artworks are
**Director (.dir)** and **Java (.jar)**, whose right "decompile" is runtime-SPECIFIC (ProjectorRays
for Lingo, JADX for Java bytecode). This adapter generalises the one ``DeepReader`` *port* into "the
binary/bundle deep-read port, dispatched by runtime": it owns a ``{runtime → sub-reader}`` table and
delegates a node to the deep-reader its module's analysis_plan names.

P0 ships the NATIVE path wired to the existing ``GhidraDeepReader`` and a **clean seam** for the
P1 runtime decompilers: every non-native sub-reader is a :class:`FlaggedNoteReader` that degrades to
a single flagged note today (exactly like ``GhidraDeepReader`` when its side-car is absent) and is
the drop-in slot where ProjectorRays (Director) / JADX (Java) / JPEXS (Flash) / ilspycmd (.NET) land
in P1. Same ``DeepReader`` port; the graceful-degradation + system-lib-refusal contracts are kept.

Lives in ``reason/`` (the RE/MCP layer) and imports NO ``pydantic_ai`` (charter rule #1).
"""

from __future__ import annotations

import logging
import re
from pathlib import Path, PurePosixPath

from autopsy.config import Settings
from autopsy.domain.macho import macho_kind
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.ports import DeepReader
from autopsy.readers import net_probe
from autopsy.readers.amiga import build_amiga_deep_reader
from autopsy.readers.content_scan import build_content_scan_deep_reader
from autopsy.readers.director import build_director_deep_reader
from autopsy.readers.dotnet import build_dotnet_deep_reader
from autopsy.readers.flash import build_flash_deep_reader
from autopsy.readers.ghidra import GhidraDeepReader, NullDeepReader, build_deep_reader
from autopsy.readers.hypercard import build_hypercard_deep_reader, looks_like_hypercard_stack
from autopsy.readers.hyperstudio import (
    build_hyperstudio_deep_reader,
    looks_like_hyperstudio_stack,
)
from autopsy.readers.java import build_java_deep_reader
from autopsy.readers.source_code import build_source_code_deep_reader
from autopsy.readers.unity import build_unity_deep_reader
from autopsy.static.tools.director_cast import looks_like_director_container

_log = logging.getLogger(__name__)

#: Lone surrogates from Shift-JIS/classic-Mac member names crash model_dump_json downstream — scrub
#: any filename that reaches a Finding to strict UTF-8.
_SURROGATE = re.compile(r"[\ud800-\udfff]")

#: Runtime-module id → the analysis_plan's primary decompiler (the P1 plug-in point). The id comes
#: from the dispatcher's ``runtime`` Finding (``detail.module_id``); the entry names the right tool
#: so the flagged note is precise about WHICH decompiler P1 must wire here.
_RUNTIME_TOOL: dict[str, str] = {
    "director": "ProjectorRays (Lingo decompile; .dcr/.dxr → .dir)",
    "flash": "JPEXS FFDec (ActionScript decompile + asset export)",
    "java": "JADX / CFR (bytecode → Java source) + MANIFEST/jdeps",
    "unity": "AssetRipper / il2cpp dumper (asset+script export; Unity version + Mono/IL2CPP backend)",
    "dotnet": "ilspycmd (IL → C#)",
    "scummvm_engine": "ScummVM --detect (engine fingerprint)",
    "hypercard": "pure-Python STAK parser (HyperTalk scripts + XCMD/XFCN + net capability)",
    "hyperstudio": "pure-Python stack walk (cards, buttons, file references, action text)",
    "authorware": "no open decompiler — VM-only (flag)",
    "modern_web": "webcrack/de-webpack + js-beautify + source-map extract + retire.js (CRX/webpack unbundle)",
    "pulse3d": "no open decompiler — HARD VM-only (Pulse Player 5.2 + period IE in a Win-XP VM)",
}

#: Native PE/ELF/Mach-O modules whose correct deep-reader IS Ghidra (analysis-arsenal §2).
_NATIVE_MODULES = frozenset({"native_pe", "dos", "macosx_native"})

#: Imperative-source extensions — ALWAYS routed to code-semantics (server_script), never
#: hijacked by a web_html/flash module tag a mixed bundle assigns to a .php/.sh. That tag makes
#: _runtime_id_for divert the file to the generic content scan (whose strings were already
#: folded), so the code-semantics pass added 0 — the dispatcher-missed bug.
#:
#: Client-side web source (.html/.js family) is FORCED here too — the code-semantics phase reads its
#: behaviour (network calls, wired interactions, rendered content) via the JS/HTML analyzers + the
#: causal seam walk, and must reach codesem RELIABLY even when a dispatcher tags a member (a webpack
#: bundle → modern_web). The unbundler still owns the CONTAINER (.crx) — that is not a source ext; a
#: bare .js/.html member is code-semantics' job. The deep-read phase never binary-deep-reads a source
#: ext (see _routes_to_deep_reader), so forcing here does not steal a member from a real decompiler.
_SERVER_SCRIPT_EXTS = frozenset(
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
        # interpreted-script languages now read by codesem query-first analyzers (lang/{python,perl,
        # ruby,lua,tcl,awk,powershell}.py) — behaviours (network/exec/fork/input/file-io) + the causal
        # endpoint pass. They
        # supersede the regex ``static/tools/script_behavior`` for these langs (which no longer claims
        # them), so route them to code-semantics like .php/.sh.
        ".py",
        ".pl",
        ".pm",
        ".rb",
        ".lua",
        ".tcl",
        ".awk",
        ".ps1",
        ".html",
        ".htm",
        ".xhtml",
        ".js",
        ".mjs",
        ".cjs",
        ".jsx",
    }
)

#: Leading magic of the executable formats Ghidra actually handles — used to keep an UNTAGGED
#: (runtime_id None) native binary on the Ghidra path, while everything else falls to content-scan.
#: Mach-O (thin + FAT) is recognised by ``macho_kind`` so a Java class never passes as universal.
_NATIVE_MAGIC = (
    b"MZ",  # PE / DOS
    b"\x7fELF",  # ELF
)


def _is_native_binary(target: str) -> bool:
    """True if ``target`` starts with a PE/ELF/Mach-O magic (a Ghidra-appropriate native binary)."""
    try:
        with open(target, "rb") as fh:
            head = fh.read(8)
    except OSError:
        return False
    return any(head.startswith(m) for m in _NATIVE_MAGIC) or bool(macho_kind(head))


#: Extension → fallback runtime id when the KB carries no module finding for a node (defence).
_EXT_RUNTIME: dict[str, str] = {
    ".php": "server_script",
    ".php3": "server_script",
    ".php4": "server_script",
    ".php5": "server_script",
    ".phtml": "server_script",
    ".inc": "server_script",
    ".sh": "server_script",
    ".bash": "server_script",
    ".command": "server_script",
    ".py": "server_script",
    ".pl": "server_script",
    ".pm": "server_script",
    ".rb": "server_script",
    ".lua": "server_script",
    ".tcl": "server_script",
    ".awk": "server_script",
    ".ps1": "server_script",
    # NB: the .html/.js family is force-routed to server_script via _SERVER_SCRIPT_EXTS (checked
    # ahead of this fallback), so it needs no entry here.
    ".dir": "director",
    ".dcr": "director",
    ".dxr": "director",
    ".cst": "director",
    ".cxt": "director",
    ".swf": "flash",
    ".jar": "java",
    ".class": "java",
    ".exe": "native_pe",
    ".dll": "native_pe",
    ".scr": "native_pe",
    ".crx": "modern_web",
    ".pwc": "pulse3d",
    ".pws": "pulse3d",
    # HyperCard stacks usually have NO extension (STAK magic + module id are the real levers); the
    # rare explicit ones are covered here as a defensive fallback.
    ".stak": "hypercard",
    ".hc": "hypercard",
    ".stk": "hyperstudio",
    ".unity3d": "unity",
    ".assetbundle": "unity",
    ".unityweb": "unity",
}


class FlaggedNoteReader:
    """A sub-reader that degrades to ONE flagged note — the P1 decompiler plug-in slot.

    Identical contract to ``GhidraDeepReader`` with no side-car: it never executes the artwork and
    never crashes; it records WHICH runtime-specific decompiler should run here in P1 (ProjectorRays,
    JADX, …) so the runbook flags the gap precisely. Replace one of these with a real sub-reader and
    the router picks it up — no pipeline change.
    """

    def __init__(self, runtime_id: str, tool: str) -> None:
        self._runtime_id = runtime_id
        self._tool = tool

    @property
    def available(self) -> bool:
        return False

    @property
    def availability(self) -> tuple[bool, str]:
        """``(available?, reason)`` — the P1 seam is by definition unavailable, precisely so."""
        return False, f"decompiler not wired (needs {self._tool})"

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        return [
            Finding(
                kind="re-deep-read",
                layer=Layer.GUEST,
                summary=(
                    f"runtime deep-read DEFERRED for {Path(target).name}: "
                    f"needs {self._tool} (P1 seam)"
                ),
                detail={
                    "target": Path(target).name,
                    "status": "flagged",
                    "runtime": self._runtime_id,
                    "deep_reader": self._tool,
                    "reason": "runtime-specific decompiler not yet wired (P1)",
                },
                evidence=f"RoutingDeepReader routed {self._runtime_id} → {self._tool}",
                source_tool="routing-deep-read (P1 seam)",
                confidence=Confidence.LOW,
                target_path=target,
            )
        ]


class RoutingDeepReader:
    """Route a node to the deep-reader its module's analysis_plan names (analysis-arsenal §1).

    NATIVE (PE/ELF/Mach-O) → the injected ``GhidraDeepReader``/``NullDeepReader``. ``director`` →
    :class:`~autopsy.readers.director.DirectorDeepReader` (ProjectorRays), ``java`` →
    :class:`~autopsy.readers.java.JavaDeepReader` (MANIFEST/jdeps/JADX) — the REAL P1 runtime
    decompilers. Any runtime WITHOUT a wired sub-reader (flash/dotnet/…) still falls back to its
    :class:`FlaggedNoteReader` seam. Each sub-reader degrades independently (its side-car may be
    absent), so the deterministic pipeline stays green either way. ``available`` reflects the NATIVE
    reader (the existing port semantics — Ghidra is the common case).
    """

    def __init__(
        self,
        native: GhidraDeepReader | NullDeepReader,
        *,
        subreaders: dict[str, DeepReader] | None = None,
        content: DeepReader | None = None,
    ) -> None:
        self._native = native
        # Real runtime-specific sub-readers (P1) take precedence over the flagged-note seam.
        self._sub: dict[str, DeepReader] = dict(subreaders or {})
        # GENERIC fallback: any artifact without a specialized decompiler still gets a strings/
        # fingerprint content pass (URLs, toolchain, refs) — never a bare "needs tool X" note.
        self._content: DeepReader = content or build_content_scan_deep_reader()
        # Flagged-note seams are retained ONLY for the runtimes the content scan can't improve on;
        # in practice the content scan subsumes them (it fingerprints + names the decompiler), so the
        # generic reader is the fallback and these are unused unless explicitly routed.
        self._flagged: dict[str, FlaggedNoteReader] = {
            rid: FlaggedNoteReader(rid, tool)
            for rid, tool in _RUNTIME_TOOL.items()
            if rid not in self._sub
        }
        _log.info(
            "routing deep-reader built — availability: %s",
            {k: ("up" if ok else "down", why) for k, (ok, why) in self.availability().items()},
        )

    @property
    def available(self) -> bool:
        """Whether the NATIVE deep-reader (Ghidra) is configured — the existing port semantics.

        DELIBERATELY NOT a per-runtime verdict: the pipeline's "via side-car vs flagged-note"
        accounting keys on the common (native/Ghidra) case. For the runtime-resolved picture —
        which sub-reader is actually usable for a given member, and WHY one is not — use
        :meth:`availability` (the map) + :meth:`route_runtime` (the member's key into it).
        """
        return self._native.available

    def availability(self) -> dict[str, tuple[bool, str]]:
        """Per-runtime availability map: ``{runtime-key: (available?, reason)}``.

        Keys are ``"native"`` (Ghidra), ``"content"`` (the generic fallback), every wired
        sub-reader's runtime id, and the flagged-note seams for runtimes with no wired reader.
        The reason string is actionable (``"container not configured"`` / ``"docker missing"`` /
        ``"decompiler not wired (needs …)"``) — the analyst's ``deep_read`` tool surfaces it as
        a structured "unavailable: <reason>" result instead of a silent degrade.
        """
        out: dict[str, tuple[bool, str]] = {
            "native": _availability_of(self._native),
            "content": _availability_of(self._content),
        }
        for rid, sub in self._sub.items():
            out[rid] = _availability_of(sub)
        for rid, seam in self._flagged.items():
            out.setdefault(rid, _availability_of(seam))
        return out

    def reanchor_reference(self, f: Finding, copy_target: str) -> Finding | None:
        """Ask the sub-reader that resolves ``f`` by context to re-resolve it for a byte-identical
        copy (``domain.phases.deepread``); ``None`` = copy it as-is."""
        for sub in self._sub.values():
            hook = getattr(sub, "reanchor_reference", None)
            out = hook(f, copy_target) if hook is not None else None
            if isinstance(out, Finding):
                return out
        return None

    def route_runtime(self, target: str, kb: IntakeReport) -> str:
        """The :meth:`availability` key ``target`` routes to (``native``/``<runtime-id>``/``content``)."""
        key, _ = self._route(_runtime_id_for(kb, target), target, kb)
        return key

    def _route(
        self, runtime_id: str | None, target: str, kb: IntakeReport
    ) -> tuple[str, DeepReader]:
        """Pick ``(availability-key, sub-reader)`` for ``runtime_id`` (native → Ghidra, real P1
        reader, else the generic content fallback)."""
        # Server-side source is ALWAYS code-semantics: a .php/.sh is source no matter what module
        # tag the dispatcher stamped on it, so it must not fall through to the generic content scan.
        if (
            PurePosixPath(target).suffix.lower() in _SERVER_SCRIPT_EXTS
            and "server_script" in self._sub
        ):
            return "server_script", self._sub["server_script"]
        if runtime_id is None:
            runtime_id = _EXT_RUNTIME.get(PurePosixPath(target).suffix.lower())
        # A Director movie is recognised by its content, not its name or the carrier's tag: on a
        # classic-Mac disc a movie with a resource fork carries ``mac_resource``'s ``classic_mac``
        # runtime finding (the FORK, not the content), and one named without ``.dir`` has no
        # extension route — both fell to the generic string scan (27 of 493 movies on one disc).
        if (
            "director" in self._sub
            and runtime_id not in self._sub
            and runtime_id not in _NATIVE_MODULES
            and looks_like_director_container(target)
        ):
            return "director", self._sub["director"]
        # PROJECTOR fallback: a Director/Flash/Authorware projector IS a PE, so a bare ``.exe`` (the
        # entry/projector) detects as native_pe — but if the bundle is a Director/Flash work, the
        # right deep-reader for that projector is ProjectorRays/ffdec, not Ghidra. When a specific
        # projector-host runtime fired ANYWHERE in the bundle, route the projector ``.exe`` to it.
        if runtime_id in _NATIVE_MODULES and PurePosixPath(target).suffix.lower() == ".exe":
            projector = _bundle_projector_runtime(kb)
            if projector is not None:
                runtime_id = projector
        # MANAGED .NET reroute: a .NET PE (a Unity build's authored ``Assembly-CSharp.dll``, a
        # managed ``.exe``) detects as native_pe by extension but its right deep-reader is the IL/.NET
        # decompiler (ilspycmd), NOT Ghidra — Ghidra times out (300s) on managed IL and yields nothing.
        # binary_parse already flags it (``is_dotnet``, CLR data-directory 14); consult that byte
        # signal before sending it to the native reader.
        if (
            runtime_id in _NATIVE_MODULES
            and PurePosixPath(target).suffix.lower() in (".dll", ".exe")
            and "dotnet" in self._sub
            and _is_dotnet_pe(kb, target)
        ):
            runtime_id = "dotnet"
        if runtime_id in _NATIVE_MODULES:
            return "native", self._native
        real = self._sub.get(runtime_id) if runtime_id is not None else None
        if real is not None:
            assert runtime_id is not None  # _sub keys are runtime ids
            return runtime_id, real
        # GENERAL HyperCard detection: a stack routinely has NO extension and (its logic living in
        # the DATA fork) carries no PE/ELF magic, so an untagged stack would otherwise fall to the
        # generic content scan. When the STAK block magic is present (after carrier unwrap) and a
        # hypercard sub-reader is wired, route there on the magic alone.
        hc = self._sub.get("hypercard")
        if (
            hc is not None
            and runtime_id not in _NATIVE_MODULES
            and looks_like_hypercard_stack(target)
        ):
            return "hypercard", hc
        # Same for HyperStudio: extension-less on a Mac disc, recognised by its header shape.
        hs = self._sub.get("hyperstudio")
        if (
            hs is not None
            and runtime_id not in _NATIVE_MODULES
            and looks_like_hyperstudio_stack(target)
        ):
            return "hyperstudio", hs
        # No specialized reader. A genuine native binary (PE/ELF/Mach-O magic) still belongs to
        # Ghidra even when untagged; EVERYTHING else — a Mac PEF data fork, an unknown blob, a
        # runtime with no wired decompiler — gets the GENERIC content scan so it is ALWAYS inspected
        # (strings/URLs/toolchain), never dropped to a bare flag note. This is the "always understand
        # what's inside an unknown" fallback.
        if runtime_id is None and _is_native_binary(target):
            return "native", self._native
        return "content", self._content

    async def causal_scan(
        self, sources: list[tuple[str, str, str, str, str, str]]
    ) -> list[Finding]:
        """Invocation-causality over a SOURCE INVENTORY — original members + decompiled outputs. Each
        source is ``(abspath, member_id, source_kind, decompiled_from, runtime, tool)``; each file is
        read and run through the seam-first pass (``codesem.facade.causal_source``) with provenance
        stamped on the findings. This is the ONE causal invocation (the domain calls it once, after
        decompile). Degrades per-file; never raises into the pipeline (charter guard)."""
        from autopsy.readers.codesem.facade import causal_source

        cap = 4 * 1024 * 1024  # a source member over 4 MiB is not hand-written art code
        out: list[Finding] = []
        for abspath, member_id, kind, dfrom, runtime, tool in sources:
            try:
                with open(abspath, "rb") as fh:
                    data = fh.read(cap)
            except OSError:
                continue
            try:
                out.extend(
                    causal_source(
                        member_id,
                        data,
                        source_kind=kind,
                        decompiled_from=dfrom,
                        decompiled_runtime=runtime,
                        decompiled_tool=tool,
                    )
                )
            except Exception as exc:  # one file must not sink the pass
                _log.debug("causal_scan failed on %s: %s", abspath, exc)
        return out

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        """Deep-read ``target`` via the right sub-reader, then run the shared net_probe hunt over the
        sub-reader's PERSISTED decompiled output.

        The protocol-indicator + block-lift pass (``net_probe.net_blocks_finding``) that every reader
        runs over its OWN corpus, but which nothing ran over the DECOMPILED OUTPUT once it landed on
        disk. That output is where an afterburned/compressed member's real strings live (a Director-
        projector work's seed host is in the reconstructed ``.dir``, not the raw ``.dcr``). No URL validation, no
        assembly: net_probe lifts the code/text block around each protocol indicator and the agent
        reconstructs the endpoint — including URLs a work builds across multiple passes.
        """
        runtime_id = _runtime_id_for(kb, target)
        key, reader = self._route(runtime_id, target, kb)
        _log.debug(
            "routing %s: runtime-id %r → reader key %r (%s)",
            Path(target).name,
            runtime_id,
            key,
            type(reader).__name__,
        )
        findings = await reader.deep_read_binary(target, kb)
        # When the NATIVE side-car is down, a recognized PE/ELF/Mach-O would otherwise get ONLY the
        # flagged "needs side-car" note — LESS than an untagged blob, which always gets the generic
        # content scan (strings/URLs/toolchain). Run that scan too so the binary's endpoints are
        # never lost to a dead side-car. No double-read when native is up (reader.available) or when
        # the route already picked content.
        if key == "native" and not self._native.available:
            findings += await self._content.deep_read_binary(target, kb)
        extra = _net_probe_persisted_output(target, findings)
        if extra is not None:
            findings.append(extra)
        return findings


_PERSISTED_READ_CAP = 32 * 1024 * 1024  # bounded read of the decompiled corpus


def _net_probe_persisted_output(target: str, existing: list[Finding]) -> Finding | None:
    """Enumerate EVERY network-indicator site across the sub-reader's persisted decompiled output and
    hand the agent a COMPLETE, MANDATORY review list — the conservation MUST: to restore a broken
    artwork we have to know everything it reaches on the internet, so a missed endpoint is a failure.

    The deterministic layer does NOT interpret (no URL extraction, no validation, no assembly): it only
    COUNTS indicators per file (``net_probe.count_indicators``) — the complete inventory of where to
    look, uncapped — and a fair, deduped sample of context blocks for orientation. The agent is then
    MANDATED to read every indicator site in every listed file and resolve what the work reaches,
    including fancy DNS / obfuscated / multi-pass-constructed endpoints. Best-effort; never raises.
    """
    roots = {
        p
        for f in existing
        for key in ("outdir", "report_path", "source_root")
        if isinstance((p := f.detail.get(key)), str) and p
    }
    if not roots:
        return None
    # Deterministic order, single files (a reader's report) before trees, and bounded by BYTES only.
    # ``roots`` is a set, so its order followed the per-process string hash; with a 400-FILE cap, a
    # 5,972-file decompiled tree listed first used the whole cap and the report holding all 738
    # indicator sites was never read — the MANDATORY review finding vanished in some runs only.
    files: list[Path] = []
    for r in sorted(roots, key=lambda r: (not Path(r).is_file(), r)):
        rp = Path(r)
        if rp.is_file():
            files.append(rp)
        elif rp.is_dir():
            files.extend(x for x in sorted(rp.rglob("*")) if x.is_file())
    files = list(dict.fromkeys(files))
    sources: list[tuple[str, str]] = []
    total = 0
    for src in files:
        if total >= _PERSISTED_READ_CAP:
            break
        try:
            data = src.read_bytes()
        except OSError:
            continue
        sources.append((src.name, data.decode("latin-1", "replace")))
        total += len(data)
    unread = len(files) - len(sources)
    # COMPLETE per-file indicator inventory (uncapped — the MUST-review list). Filenames are scrubbed
    # to strict UTF-8: classic-Mac/Shift-JIS member names carry surrogate bytes that otherwise crash
    # model_dump_json downstream (behavior map / manifest serialization).
    inventory: dict[str, int] = {}
    grand_total = 0
    for name, text in sources:
        count, _ = net_probe.count_indicators(text, "")
        if count:
            key = _SURROGATE.sub("�", name.rsplit("/", 1)[-1])
            inventory[key] = inventory.get(key, 0) + count
            grand_total += count
    if not inventory:
        return None
    # ONE compact line per DISTINCT indicator — the matched literal IN the prompt (the agent sees
    # every URL/net-op directly, incl. .dir seed URLs, and read_slices the file only if it wants
    # more code context). Uncapped-ish; deduped so .ls/.lasm/embedded copies collapse.
    lines = net_probe.indicator_lines(sources, "")
    tgt = Path(target).name
    file_list = ", ".join(f"{n} ({c})" for n, c in sorted(inventory.items(), key=lambda kv: -kv[1]))
    return Finding(
        kind="dependency",
        layer=Layer.NETWORK,
        summary=(
            f"{tgt}: {grand_total} network-indicator site(s) across {len(inventory)} decompiled "
            f"file(s) — MANDATORY endpoint review"
        ),
        detail={
            "signal": "capability",
            "reaches_network": True,
            "mandate": (
                "MUST inventory every internet endpoint this work reaches — a missed one means it "
                "cannot be restored. Examine EVERY indicator site in EVERY file below (grep '://' + "
                "net-ops in text files; read_slice binary files like a Director .dir). False positives "
                "are expected and fine. Resolve literal, constructed-at-runtime, and obfuscated/DNS "
                "endpoints alike; flag any you cannot resolve as a RESTORATION BLOCKER."
            ),
            "indicator_files": inventory,  # COMPLETE: file -> indicator count (the review list)
            "indicator_total": grand_total,
            # ONE line per distinct indicator: {source, offset, line} — the literal is IN the prompt;
            # the agent read_slices the source only for surrounding code context if it wants.
            "indicator_lines": lines,
            "needs_llm_opinion": True,
            "note": f"network indicators in: {file_list}",
            # A corpus over the byte cap is inventoried in part — said, never implied complete.
            **({"files_unread": unread, "read_cap_bytes": _PERSISTED_READ_CAP} if unread else {}),
        },
        evidence="net_probe complete per-file indicator inventory over the persisted decompiled output",
        source_tool="deep-read (persisted-output net_probe)",
        confidence=Confidence.MEDIUM,
        target_path=target,
    )


def _availability_of(reader: DeepReader) -> tuple[bool, str]:
    """``(available?, reason)`` for one sub-reader — uses its ``availability`` property when it has
    one, else falls back to the bare ``available`` bool (protocol minimum)."""
    a = getattr(reader, "availability", None)
    if isinstance(a, tuple) and len(a) == 2:
        return bool(a[0]), str(a[1])
    ok = bool(getattr(reader, "available", False))
    return ok, ("available" if ok else "unavailable")


def _is_dotnet_pe(kb: IntakeReport, target: str) -> bool:
    """Whether ``binary_parse`` flagged ``target`` a MANAGED .NET PE (its ``toolchain`` finding's
    ``is_dotnet`` — CLR data-directory 14). The deterministic byte signal the .NET reroute keys on."""
    name = Path(target).name.lower()
    for f in kb.findings:
        if (
            f.kind != "toolchain"
            or not isinstance(f.detail, dict)
            or f.detail.get("format") != "pe"
        ):
            continue
        tp = f.target_path or ""
        if (tp.endswith(target) or Path(tp).name.lower() == name) and f.detail.get("is_dotnet"):
            return True
    return False


def _runtime_id_for(kb: IntakeReport, target: str) -> str | None:
    """The runtime-module id the dispatcher assigned to ``target`` (from its ``runtime`` Finding)."""
    name = Path(target).name.lower()
    for f in kb.findings:
        if f.kind != "runtime":
            continue
        tp = f.target_path or ""
        if tp and (tp.endswith(target) or Path(tp).name.lower() == name):
            mid = f.detail.get("module_id")
            if isinstance(mid, str):
                return mid
    return None


#: Runtimes whose engine PACKAGES content into a native ``.exe`` projector/launcher — the launcher
#: itself is a PE (so it detects as native_pe), but its right deep-reader is the runtime's tool.
#: Director + Flash project to a standalone projector; Authorware ships a packaged runtime EXE; a
#: Unity Windows build's ``.exe`` is a thin launcher beside a ``*_Data/`` bundle (route it to the
#: Unity reader, which keys off the DATA layout, not Ghidra).
_PROJECTOR_RUNTIMES = ("director", "flash", "authorware", "unity")


def _bundle_projector_runtime(kb: IntakeReport) -> str | None:
    """A projector-host runtime (director/flash/…) that fired ANYWHERE in the bundle, if any.

    The dispatcher detects Director from the ``.dir``/RIFX casts (the projector ``.exe`` itself often
    carries no detectable marker), so a bundled Director projector ``.exe`` has no own runtime
    finding — but the bundle DID load the director module. This lets the router send that projector
    to ProjectorRays instead of Ghidra (Ghidra produces nothing useful on a packaged projector).
    """
    seen: set[str] = set()
    for f in kb.findings:
        if f.kind != "runtime":
            continue
        mid = f.detail.get("module_id")
        if isinstance(mid, str):
            seen.add(mid)
    for rid in _PROJECTOR_RUNTIMES:
        if rid in seen:
            return rid
    return None


def build_routing_deep_reader(
    native: GhidraDeepReader | NullDeepReader,
    *,
    subreaders: dict[str, DeepReader] | None = None,
) -> RoutingDeepReader:
    """Wrap the native (Ghidra) deep-reader in the runtime router (the deep-read entry point).

    ``subreaders`` injects the REAL P1 runtime decompilers ({runtime_id → reader}); when omitted the
    router is native + flagged-note seams only (the P0 shape, kept for tests).
    """
    return RoutingDeepReader(native, subreaders=subreaders)


def build_routing_deep_reader_from_settings(settings: Settings) -> RoutingDeepReader:
    """Build the FULL P1 router from settings: Ghidra (native) + Director + Java sub-readers.

    Each sub-reader is bound to its side-car (container name in ``SidecarSettings``) and degrades to
    a flagged note when that side-car is absent — so this is safe to wire unconditionally.
    """
    native = build_deep_reader(settings)
    subreaders: dict[str, DeepReader] = {
        "java": build_java_deep_reader(settings.sidecars.java_deep_read_url),
        "director": build_director_deep_reader(settings.sidecars.director_deep_read_url),
        "flash": build_flash_deep_reader(settings.sidecars.flash_deep_read_url),
        "dotnet": build_dotnet_deep_reader(settings.sidecars.dotnet_deep_read_url),
        # HyperCard is pure-Python (no side-car) — safe to wire unconditionally.
        "hypercard": build_hypercard_deep_reader(),
        "hyperstudio": build_hyperstudio_deep_reader(),
        "unity": build_unity_deep_reader(settings.sidecars.unity_deep_read_url),
        # AmigaDOS m68k — rides the SAME pyghidra-mcp side-car as the native path (it wraps the
        # relocated HUNK image in an m68k ELF Ghidra can load), so it needs no side-car of its own.
        "amiga": build_amiga_deep_reader(settings),
        # imperative-source (PHP/shell/…) — pure-python code-semantics, no side-car.
        "server_script": build_source_code_deep_reader(),
    }
    return RoutingDeepReader(
        native, subreaders=subreaders, content=build_content_scan_deep_reader()
    )


__all__ = [
    "FlaggedNoteReader",
    "RoutingDeepReader",
    "build_routing_deep_reader",
    "build_routing_deep_reader_from_settings",
]
