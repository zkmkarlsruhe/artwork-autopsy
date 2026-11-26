"""The ``RuntimeModule`` protocol + its concrete catalog-driven materialisation.

A runtime is an EXPERT MODULE, not a passive catalog row (``runtime-modules-design.md`` §1): each
bundles DETECTION + a runtime-specific ANALYSIS PLAN + an ordered ENV RECIPE + the modern RE-RUNNER
+ identity-defining FIDELITY notes + the runtime's known (dead) network ENDPOINTS.

The engine code is GENERIC; the per-runtime behaviour is DATA (the catalog). One
:class:`CatalogModule` class materialises every entry — it reads the entry's detection signals
(extensions / magic bytes / container / embedded strings) and runs the layered ladder in
``matches``; the five payload fields ride along verbatim as data the dispatcher composes.

Pure pydantic + the framework-free ``domain.model.Layer``/``Confidence`` vocabulary — this module
imports NO yaml (the loader does) and NO LLM framework.
"""

from __future__ import annotations

import re
import zipfile
import zlib
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from autopsy.domain.macho import FAT_MAGICS, macho_kind
from autopsy.domain.model import Confidence, Layer
from autopsy.domain.scoping import is_vendored_artifact

# ---------------------------------------------------------------------------
# Detection signals (the catalog's per-module recognition DATA)
# ---------------------------------------------------------------------------


class MagicSig(BaseModel):
    """One magic-byte signature from a catalog entry's ``magic_bytes`` list."""

    model_config = ConfigDict(frozen=True)

    offset: int = 0
    hex: str = ""
    ascii: str = ""
    note: str = ""

    def as_bytes(self) -> bytes | None:
        """The signature's literal bytes (from ``hex`` if parseable, else the ``ascii`` text).

        Returns ``None`` for catalog entries whose ``hex`` is a placeholder like ``(text)`` /
        ``(gzip)`` — those are matched by the ASCII text or handled by a container parser instead.
        """
        cleaned = self.hex.replace(" ", "")
        if (
            cleaned
            and all(c in "0123456789abcdefABCDEF" for c in cleaned)
            and len(cleaned) % 2 == 0
        ):
            try:
                return bytes.fromhex(cleaned)
            except ValueError:
                return None
        # Some entries carry only an ASCII literal (e.g. "#VRML V2.0 utf8", "<!DOCTYPE html").
        text = self.ascii.strip()
        if text and not text.startswith("("):
            return text.encode("latin-1", "replace")
        return None


#: Discriminator SHAPES scanned out of a ``plugin_embeds`` ``tag`` → the byte tokens to look for in
#: a page (``_enumerate_embeds`` is now catalog-driven; a new composing embed needs only a catalog
#: row whose ``tag`` carries a token of one of these shapes — no code edit). Deliberately SPECIFIC:
#: the bare ``<embed>``/``<object>`` tags are too generic (many plugins share them), so only the
#: java-specific ``<applet`` and the ES-module ``<script type="module"`` tags are matched as tags.
_EMBED_TOKEN_RE = re.compile(
    r"[a-z0-9.+_-]+/[a-z0-9.+*_-]+"  # MIME types (application/x-shockwave-flash, model/vrml, x-pulse)
    r"|clsid:[0-9a-f]+"  # ActiveX CLSID discriminator prefix (quicktime/pulse)
    r"|<applet"  # the Java applet tag (specific to java)
    r'|<script type="module"'  # ES-module kiosk marker (modern_web)
    r"|swflash\.cab|pulse3d\.com|puppeteer"  # named vendor/tool discriminators
    r"|\.pwc|\.pws|\.crx"  # pulse3d / chrome-extension file tokens
)


class PluginEmbed(BaseModel):
    """One ``<applet>``/``<embed>``/``<object>`` signature → the module it composes (web_html).

    ``tag`` is the human embed description AND the machine source: :attr:`tokens` are the
    discriminator strings scanned out of it, :attr:`module_id` is parsed from ``loads``. Both are
    catalog DATA (no hardcoded token→id map) so a new composing embed is a pure catalog edit.
    """

    model_config = ConfigDict(frozen=True)

    tag: str = ""
    loads: str = Field(
        default="", description="Module id(s) this embed pulls in, e.g. 'java module'."
    )

    @property
    def module_id(self) -> str:
        """The composed module's catalog id, parsed from ``loads`` ('java module' → 'java')."""
        first = self.loads.strip().split()
        if not first:
            return ""
        # 'pulse3d module (VM-only)' → 'pulse3d'; legacy 'pulse3d/cult3d' → 'pulse3d'.
        return first[0].rstrip(",").split("/")[0]

    @property
    def tokens(self) -> tuple[str, ...]:
        """The (lowercased) discriminator byte tokens to scan a page for, parsed from ``tag``."""
        return tuple(dict.fromkeys(_EMBED_TOKEN_RE.findall(self.tag.lower())))


# ---------------------------------------------------------------------------
# A detection match (the output of RuntimeModule.matches)
# ---------------------------------------------------------------------------


class Match(BaseModel):
    """The result of ``RuntimeModule.matches`` for one member (``runtime-modules-design.md`` §1).

    ``layer_fired`` + ``confidence`` are exactly the layered ladder: container/magic = HIGH,
    extension-only = MEDIUM, fallback = LOW (``runtime-detection-design.md`` §2).
    """

    model_config = ConfigDict(frozen=True)

    module_id: str
    layer_fired: str = Field(description="ladder layer: 'extension'|'magic'|'container'|'string'.")
    confidence: Confidence
    evidence: str
    target_path: str = ""
    #: For web_html: the embed tags it enumerated → module ids the dispatcher must ALSO load.
    composes: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# The RuntimeModule protocol (the contract the dispatcher depends on)
# ---------------------------------------------------------------------------


@runtime_checkable
class RuntimeModule(Protocol):
    """One runtime expert (``runtime-modules-design.md`` §1). The dispatcher reads its data fields and
    calls ``matches``; it never needs per-module code — behaviour is the catalog DATA.
    """

    id: str
    name: str
    aliases: list[str]
    layer: Layer

    def matches(self, member: str, head: bytes, ctx: object) -> Match | None:
        """Fire if ``member`` is this runtime. Pure, deterministic, parse-never-execute."""
        ...


# ---------------------------------------------------------------------------
# The concrete catalog-driven module
# ---------------------------------------------------------------------------

#: Director container codec 4ccs at offset 8 (BE form). In XFIR (LE on-disk) each 4cc is reversed.
_DIRECTOR_CODECS_BE = (b"MV93", b"MC95", b"FGDM", b"FGDC", b"APPL")
#: How far to scan a PE for an embedded Director/Flash projector signature.
_PROJECTOR_SCAN = 4 * 1024 * 1024
#: How far to scan an HTML member for plugin embeds (``web_html`` composition). An ``<embed>``/
#: ``<object>``/``<applet>`` tag routinely sits far below the shared 64 KiB detection head — deep in
#: a long frameset/DHTML page, or written by an inline ``<script>`` — so the COMPOSITION enumeration
#: (which pulls each embed's runtime module into the merged runbook) must read the whole member, not
#: just the head. Bounded so a pathological page can never blow memory.
_EMBED_SCAN = 2 * 1024 * 1024

#: Modules whose magic is the bare ``MZ`` byte pair — disambiguated by a PE container parse so a
#: single MZ file never fires all three (``runtime-detection-design.md`` §2 LAYER 3 PE branch).
_MZ_MODULES = frozenset({"native_pe", "dotnet", "dos"})

#: DEFINITIVE single markers that alone prove a packaged projector/runtime EXE (no corroboration
#: needed) — the projector-movie codec wrappers + the named runtime EXEs (``embedded_strings``).
_DEFINITIVE_MARKERS: dict[str, tuple[str, ...]] = {
    "director": ("Director Player", "IML32.DLL", "DIRAPI.DLL"),
    "flash": ("Adobe Flash Player", "Macromedia Flash Player"),
    "authorware": ("runa7w32.exe", "runa6w32.exe", "runa5w32.exe", "Macromedia Authorware"),
    # A Unity player .exe / UnityPlayer.dll links the engine by name — the definitive projector marker
    # for a packaged Unity build (the launcher is otherwise a generic PE).
    "unity": ("UnityPlayer.dll", "UnityCrashHandler64.exe", "UnityCrashHandler32.exe"),
}


#: Container bytes (lowercased) a module's NON-definitive string markers need beside them inside a
#: PE: a Director projector carries its movie (RIFX/XFIR); an empty tuple = never from strings in a PE
#: (a classic-Mac stack or application is no Windows executable; ``STAK``/``WILD`` are its Finder
#: codes, not text inside a DLL).
#: Evidence prefix of a match decided by several NON-definitive marker words (not a definitive one).
CORROBORATED_MARKERS = "projector markers"

_MARKER_STRUCTURE: dict[str, tuple[bytes, ...]] = {
    "director": (b"rifx", b"xfir"),
    "classic_mac": (),
}


class CatalogModule(BaseModel):
    """A :class:`RuntimeModule` materialised from one ``runtime-catalog.yaml`` entry.

    The detection signals (``extensions``/``magic_bytes``/``container``/``embedded_strings``) drive
    ``matches`` via the layered ladder; the five payload fields (``analysis_plan``/``env_recipe``/
    ``re_runner``/``fidelity_notes``/``known_endpoints``) are carried verbatim for the dispatcher to
    compose. ``era_os_hint`` → ``base_vm`` feeds the base-VM projection.
    """

    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    aliases: list[str] = Field(default_factory=list)
    layer: Layer = Layer.GUEST
    extensions: list[str] = Field(default_factory=list)
    magic_bytes: list[MagicSig] = Field(default_factory=list)
    confidence: Confidence = Confidence.MEDIUM
    base_vm: str | None = None
    era_os_hint: dict[str, object] = Field(default_factory=dict)
    analysis_plan: list[dict[str, object]] = Field(default_factory=list)
    env_recipe: list[dict[str, object]] = Field(default_factory=list)
    re_runner: dict[str, object] = Field(default_factory=dict)
    fidelity_notes: list[dict[str, object]] = Field(default_factory=list)
    known_endpoints: list[dict[str, object]] = Field(default_factory=list)
    notes: str = ""
    #: OPTIONAL free-text hints for the agentic investigator (agentic-investigation-design.md):
    #: where this runtime's meaning lives (script formats, config conventions, network idioms) —
    #: GENERIC per-runtime knowledge, NEVER artwork-specific. Injected into the analyst session's
    #: deterministic leads when the runtime was detected. Empty = no hints.
    investigation_hints: str = ""
    #: Strings that pin a runtime even inside a generic container (projector EXE markers etc.).
    embedded_markers: tuple[str, ...] = ()
    #: TEXT-content markers (lowercased): a runtime with no fixed magic/ext (e.g. modern_web) fires
    #: when one of these appears in a text member (package.json + puppeteer dep, manifest.json's
    #: ``manifest_version``, a kiosk JS). Scanned only on non-binary members — a container/string
    #: detection path consistent with how other modules detect (``runtime-modules-design.md`` §2).
    content_markers: tuple[str, ...] = ()
    #: Member-name suffixes the content markers are read in (lowercased; empty = any text member).
    #: A runtime whose marker vocabulary is ordinary words or call shapes (``interaction ``,
    #: ``vol(``, ``global page``) is only evidenced by them inside ITS OWN file types — the same
    #: words in a browser extension's JavaScript are no runtime (2026-10-07: four extensions
    #: dispatched a 3-D art language from ``'interaction '`` / ``'vol('``).
    content_markers_in: tuple[str, ...] = ()
    #: How many DISTINCT content markers must co-occur in one member (default 1). For vocabularies
    #: whose single keys also live in unrelated JSON (``"appversion"``).
    content_markers_min: int = 1
    #: web_html only: the plugin-embed table (tag → module id) for composition.
    plugin_embeds: list[PluginEmbed] = Field(default_factory=list)
    #: A MAGIC-DEFINED runtime whose extensions collide with common non-runtime files (a console ROM's
    #: ``.md`` = Sega Mega Drive AND Markdown; ``.bin`` = raw ROM AND any blob). For these, an
    #: extension hit ALONE is not a decision — the identity is only real with a magic/container/string
    #: signal to corroborate it (iNES ``NES\x1a`` @0, ``SEGA`` @0x100). Mirrors the MZ family's
    #: "extension-only is meaningless, confirm via the header" rule (``matches`` LAYER 1). Default off:
    #: most runtimes (Director ``.dcr``, Flash ``.swf``) are legitimately extension-detectable.
    require_magic: bool = False
    #: Classic-Mac Finder (type, creator) pairs that identify this runtime's files. On an unpacked
    #: HFS volume the FinderInfo rides in the member's AppleDouble ``._name`` sidecar, so the pair is
    #: read from there and the match lands on the DATA-fork member. Exact, case-sensitive OSTypes:
    #: HyperStudio ``Stak``/``HSTU`` and HyperCard ``STAK``/``WILD`` differ only in case. Either code
    #: may be an ``fnmatch`` pattern (``PJ??`` = every Director projector generation, ``*`` = any).
    finder_info: tuple[tuple[str, str], ...] = ()

    # -- the modern engine for the runbook (re_runner.modern[0] or original[0]) --

    @property
    def suggested_engine(self) -> str:
        """The headline re-runner engine for the supply-the-engine suggestion."""
        for key in ("modern", "original"):
            seq = self.re_runner.get(key)
            if isinstance(seq, list) and seq:
                return str(seq[0])
        return "needs-human"

    # -- detection (the layered ladder, ``runtime-detection-design.md`` §2) --

    def matches(self, member: str, head: bytes, ctx: object) -> Match | None:
        """Run the layered ladder for THIS module over one member. Highest layer that fires wins.

        ``head`` is a bounded prefix of the member's bytes (the caller reads it once and shares it
        across all modules — detection never re-reads the whole tree). ``ctx`` is the accumulated
        ``IntakeReport`` (unused by the generic ladder but part of the protocol for richer modules).
        """
        suffix = PurePosixPath(member).suffix.lower()
        ext_hit = suffix in self.extensions

        # LAYER 2/3 — the MZ family (native_pe / dotnet / dos) is DEFINED by an MZ + e_lfanew header,
        # so a member that does not start with ``MZ`` can never be one of them. Gate the whole family
        # on the MZ magic BEFORE the generic magic layer runs: their catalog NE/LE/PE signatures carry
        # an ``at: e_lfanew`` qualifier that ``MagicSig`` does not model, so ``_magic_layer`` would
        # otherwise evaluate them at offset 0 and false-fire — e.g. an iNES ROM (``NES\x1a`` =
        # ``4E 45 53 1A``) begins with ``4E 45`` (``"NE"``) and would spuriously match the 16-bit-NE
        # native_pe signature. When MZ IS present, disambiguate via the PE container parse so a bare
        # MZ never fires all three (read e_lfanew → PE/NE/LE; data-dir-14 → .NET).
        if self.id in _MZ_MODULES:
            if head[:2] != b"MZ":
                return (
                    None  # not an MZ image → cannot be native_pe/dotnet/dos (no offset-0 fallback)
                )
            mz = self._mz_layer(member, head)
            if mz is not None:
                return mz
            return None  # an MZ that isn't OUR flavour → don't fall through to ext/marker

        # LAYER 2b FINDER METADATA — the type/creator a Mac FS recorded for this exact file.
        finder = self._finder_layer(member)
        if finder is not None:
            return Match(
                module_id=self.id,
                layer_fired="magic",
                confidence=Confidence.HIGH,
                evidence=finder,
                target_path=member,
            )

        # A PowerPC/fat Director projector's data fork starts with a ``PJnn`` tag + an offset to its
        # RIFX/XFIR container (the PEF code sits between) — no magic at 0, so the director_cast gate
        # (tag + offset + container codec confirmed) decides it; one gate, shared with the carver.
        if self.id == "director" and (head[:2] == b"PJ" or head[2:4] == b"JP"):
            from autopsy.static.tools.director_cast import mac_projector_container

            off = mac_projector_container(Path(member), head)
            if off is not None:
                return Match(
                    module_id=self.id,
                    layer_fired="container",
                    confidence=Confidence.HIGH,
                    evidence=f"Mac projector {head[:4].decode('latin-1')} tag → RIFX/XFIR "
                    f"container @{off} → director",
                    target_path=member,
                )

        # A HyperStudio stack has no fixed magic string — its header is a SHAPE (card count, card
        # size, a resource-chain pointer that must land on a 4cc inside the file), so it is checked
        # structurally by the format reader rather than as a byte signature.
        if self.id == "hyperstudio":
            from autopsy.readers.hyperstudio import looks_like_hyperstudio_stack, stack_header

            if stack_header(head) is not None and looks_like_hyperstudio_stack(member):
                return Match(
                    module_id=self.id,
                    layer_fired="container",
                    confidence=Confidence.HIGH,
                    evidence="HyperStudio stack header + resource-chain pointer → hyperstudio",
                    target_path=member,
                )

        # LAYER 3 CONTAINER + LAYER 2 MAGIC — strongest, decided from bytes.
        magic = self._magic_layer(member, head)
        if magic is not None:
            layer_fired, evidence, composes = magic
            return Match(
                module_id=self.id,
                layer_fired=layer_fired,
                confidence=Confidence.HIGH,
                evidence=evidence,
                target_path=member,
                composes=composes,
            )

        # LAYER 4 CONTENT-STRING — a runtime with NO fixed magic/extension (e.g. modern_web) whose
        # signal is a token inside a TEXT member: package.json + a puppeteer/playwright dep, a
        # manifest.json ``manifest_version``, a kiosk JS. Non-binary only (a NUL in the head means a
        # compiled file, not JSON/JS) so a bundled binary never trips it. This is what lets a pure
        # kiosk / package.json+puppeteer bundle (the CYF 11-work fleet) be detected without an .crx.
        if self.content_markers and (
            not self.content_markers_in or member.lower().endswith(self.content_markers_in)
        ):
            content = self._content_layer(head)
            if content is not None:
                return Match(
                    module_id=self.id,
                    layer_fired="string",
                    confidence=Confidence.HIGH,
                    evidence=content,
                    target_path=member,
                )

        # LAYER 4 EMBEDDED-STRING — a PACKAGED projector/runtime EXE. Gated to actual PE files and
        # to a STRONG marker set (a single generic string like 'Xtras' is not enough), so a Director
        # cast (.dir) or a JVM crash log never trips the projector heuristic.
        # A MANAGED (.NET/Mono) assembly is never a packaged projector: a Unity/.NET library's string
        # table holds words like 'Lingo' / 'STAK' (2026-10-07: a Unity build dispatched Director and
        # classic_mac from UnityEngine.dll / System.dll). Neither is a version-named vendored library.
        if (
            self.embedded_markers
            and head[:2] == b"MZ"
            and pe_class(head) != "pe.net"
            and not is_vendored_artifact(member)
        ):
            marker = self._marker_layer(member, head)
            if marker is not None:
                return Match(
                    module_id=self.id,
                    layer_fired="string",
                    confidence=Confidence.HIGH,
                    evidence=marker,
                    target_path=member,
                )

        # LAYER 1 EXTENSION — weak alone, a candidate to be confirmed (MEDIUM). The MZ family
        # (native_pe/dotnet/dos) share ``.exe``, so an extension-only hit there is meaningless —
        # they MUST confirm via the container parse above (so a Windows ``.bat`` launcher / a shared
        # ``.exe`` never spuriously loads the DOS module). ``require_magic`` modules opt into the SAME
        # rule: a magic-defined runtime with collision-prone extensions (console ROM ``.md``/``.bin``)
        # never fires on the extension alone — the magic/container/string layers above are its only
        # decision. So a Markdown ``RESEARCHER-NOTES.md`` is not a Sega Mega Drive ROM.
        # An AppleDouble ``._name`` sidecar inherits its data fork's extension but holds only Finder
        # metadata + the resource fork — it is the carrier module's (magic) member, never evidence
        # for the runtime the extension names (``._Home.stk`` is not a second HyperStudio stack).
        sidecar = PurePosixPath(member).name.startswith("._") and head[:4] == b"\x00\x05\x16\x07"
        if (
            ext_hit
            and self.id not in _MZ_MODULES
            and not self.require_magic
            and not sidecar
            and not self._magic_refuted(member, head)
        ):
            return Match(
                module_id=self.id,
                layer_fired="extension",
                confidence=Confidence.MEDIUM,
                evidence=f"extension {suffix} ∈ {self.id} catalog extensions",
                target_path=member,
            )
        return None

    # -- the MZ family (native_pe / dotnet / dos) ---------------------------

    def _mz_layer(self, member: str, head: bytes) -> Match | None:
        """Disambiguate an MZ file into exactly ONE of native_pe / dotnet / dos / (Director proj).

        Reads e_lfanew (u32 @0x3C) → PE/NE/LE; for PE reads data-dir-14 (CLR) → .NET. A Director
        projector PE (an APPL/LPPA embedded movie + Director DLLs) is recognised by native_pe's
        marker scan elsewhere; here we only resolve the MZ-flavour collision.
        """
        cls = pe_class(head)
        is_mine = (
            # 16-bit NE (Win 3.x) is a native Windows binary Ghidra can load — the honest general
            # catch. NOT dos: an NE app needs Win3.x, not DOSBox, so the dos module is the wrong
            # runtime. Without this an NE .exe matches nothing and falls to _fallback.
            (self.id == "native_pe" and cls in ("pe", "ne"))
            or (self.id == "dotnet" and cls == "pe.net")
            or (self.id == "dos" and cls in ("dos", "dos-ext"))
        )
        if not is_mine:
            return None
        layer = "container" if cls in ("pe", "pe.net") else "magic"
        return Match(
            module_id=self.id,
            layer_fired=layer,
            confidence=Confidence.HIGH,
            evidence=f"MZ → {cls} → {self.id}",
            target_path=member,
        )

    # -- layer helpers ------------------------------------------------------

    def _finder_layer(self, member: str) -> str | None:
        """Evidence when the member's AppleDouble ``._name`` sidecar carries one of ``finder_info``."""
        if not self.finder_info:
            return None
        p = PurePosixPath(member)
        if p.name.startswith("._"):
            return None  # the sidecar itself — the match belongs to the data fork beside it
        codes = _finder_codes(str(p.with_name("._" + p.name)))
        if codes is None or not any(
            fnmatchcase(codes[0], t) and fnmatchcase(codes[1], c) for t, c in self.finder_info
        ):
            return None
        return f"Finder type/creator {codes[0]}/{codes[1]} (AppleDouble ._{p.name}) → {self.id}"

    def _magic_layer(self, member: str, head: bytes) -> tuple[str, str, tuple[str, ...]] | None:
        """Magic-byte + container match. Returns (layer_fired, evidence, composes) or None."""
        for sig in self.magic_bytes:
            want = sig.as_bytes()
            if want is None:
                continue
            window = head[sig.offset : sig.offset + len(want)]
            if window == want:
                # A GENERIC-container magic (java = ZIP ``PK``, vrml_x3d = gzip ``1F 8B``) must be
                # CONFIRMED by content — a bare ``.zip``/``.tgz`` otherwise false-fires the runtime at
                # HIGH (an .xpi zip → java, an npm .tgz → vrml). If unconfirmed, SKIP this signature
                # (fall through to the extension / None layers) instead of firing on the raw magic.
                if not self._magic_confirmed(member, head, sig):
                    continue
                # Director / web_html / Java may need a container refinement on top of the magic.
                refined = self._container_refine(member, head, sig)
                if refined is not None:
                    return refined
                return ("magic", f"magic {sig.ascii or sig.hex} @{sig.offset} → {self.id}", ())
        # web_html: the page may not literally start with <!DOCTYPE — sniff the head text.
        if self.id == "web_html" and _looks_like_html(head):
            embeds = _enumerate_embeds(_embed_scan_text(member, head), self.plugin_embeds)
            return ("container", "HTML page (sniffed <html>/frameset)", embeds)
        return None

    def _container_refine(
        self, member: str, head: bytes, sig: MagicSig
    ) -> tuple[str, str, tuple[str, ...]] | None:
        """Container-layer refinement for modules whose magic is a generic container."""
        if self.id == "director":
            codec = _director_codec(head)
            if codec is not None:
                return ("container", f"Director RIFX/XFIR offset-8 codec {codec} → director", ())
            # RIFX/XFIR with no readable codec is still a Director container.
            return ("magic", f"Director container magic {sig.ascii} → director", ())
        if self.id == "web_html":
            embeds = _enumerate_embeds(_embed_scan_text(member, head), self.plugin_embeds)
            return ("container", "HTML page (DOCTYPE/<html>)", embeds)
        return None

    def _magic_refuted(self, member: str, head: bytes) -> bool:
        """The member carries one of this module's GENERIC-container magics but the content check
        says it is not this runtime (a ``.jar`` that is a zip of browser chrome, no class files):
        the bytes contradict the extension, so the extension is no evidence either."""
        for sig in self.magic_bytes:
            want = sig.as_bytes()
            if (
                want is not None
                and head[sig.offset : sig.offset + len(want)] == want
                and not self._magic_confirmed(member, head, sig)
            ):
                return True
        return False

    def _magic_confirmed(self, member: str, head: bytes, sig: MagicSig) -> bool:
        """Whether a GENERIC-container magic is really THIS runtime (else a bare archive false-fires).

        Only the container magics are gated; every other (definitive) magic confirms unconditionally.
          * java, ZIP ``PK 03 04`` → a JAR carries ``META-INF/MANIFEST.MF`` or ``.class`` members
            (their names live in the ZIP local headers, visible in the shared head). A plain ``.zip``
            / ``.xpi`` / ``.crx`` has neither → not java.
          * vrml_x3d, gzip ``1F 8B`` → a ``.wrz`` is gzip-compressed VRML whose plaintext head starts
            ``#VRML`` / ``#X3D``. A random ``.tgz`` / ``.gz`` / gzipped-XML (.dia) does not → not VRML.
          * classic_mac, AppleDouble/AppleSingle → the header declares a non-empty resource fork.
          * amiga → a valid HUNK_HEADER / an Amiga IFF FORM type / a DOS boot block flag byte.
        """
        want = sig.as_bytes()
        if self.id == "amiga":
            # Four bytes are no Amiga evidence on their own: ``FORM`` opens every IFF (AIFF audio on
            # a Mac disc), ``00 00 03 F3`` is any big-endian 1011. The HUNK header, the FORM type, the
            # boot-block flag byte decide.
            from autopsy.static.tools.amiga import is_amiga_head

            return is_amiga_head(head)
        if self.id == "classic_mac" and want in (b"\x00\x05\x16\x07", b"\x00\x05\x16\x00"):
            # An AppleDouble/AppleSingle carrier is classic-Mac evidence only with a REAL resource
            # fork: FinderInfo alone (type/creator) is written by modern macOS for any file, so an
            # HFS+ disc of OS X content would otherwise read as a Mac OS 9 work.
            from autopsy.static.tools.mac_resource import appledouble_rsrc_len

            return bool(appledouble_rsrc_len(head))
        if want in FAT_MAGICS:
            # 0xCAFEBABE is BOTH a Java class and a Mach-O FAT header: the BE u32 @4 is the class
            # version (minor<<16|major, major >= 45) or nfat_arch (a small count). Each side claims
            # only its own range, so a universal binary is never Java at HIGH (and vice-versa).
            if self.id == "java":
                return len(head) >= 8 and int.from_bytes(head[4:8], "big") >= 45
            return macho_kind(head) == "fat"
        if self.id == "java" and want == b"PK\x03\x04":
            return _jar_holds_java(member, head)
        if self.id == "vrml_x3d" and want == b"\x1f\x8b":
            if PurePosixPath(member).suffix.lower() == ".wrz":
                return True
            dec = _gunzip_prefix(head, 64)
            return dec.startswith(b"#VRML") or dec.startswith(b"#X3D")
        return True

    def _content_layer(self, head: bytes) -> str | None:
        """Text-content marker scan over the shared head (no re-read). Skips binary members.

        Returns the matching-marker evidence, or None. ``content_markers`` are pre-lowercased at
        load; a NUL byte in the head marks a compiled/binary member (not JSON/JS) → never fires.
        """
        if b"\x00" in head[:512]:
            return None
        low = head.lower()
        # A shebang is an interpreter line only as the file's first bytes (anywhere else it is a
        # quotation — a README showing how to run a script).
        hits = []
        for m in self.content_markers:
            b = m.encode("latin-1", "replace")
            if low.startswith(b) if m.startswith("#!") else b in low:
                hits.append(m)
        if not hits or len(hits) < self.content_markers_min:
            return None
        if len(hits) == 1:
            return f"content marker {hits[0]!r} → {self.id}"
        return f"content markers {', '.join(repr(h) for h in hits)} → {self.id}"

    def _marker_layer(self, member: str, head: bytes) -> str | None:
        """Embedded-string layer: a PACKAGED projector/runtime EXE (Director/Flash/Authorware).

        Scans a bounded window of the WHOLE PE (the marker lives deep, not in the head). Requires a
        DEFINITIVE marker (a projector-movie signature / a runtime-EXE name) OR at least TWO
        corroborating strings — a single generic token ('Xtras', 'Macromedia, Inc.') is NOT enough,
        so a Director cast or a Macromedia-stamped asset never trips the projector heuristic.
        """
        blob = _read_blob(member, _PROJECTOR_SCAN).lower()
        if not blob:
            return None
        definitive = _DEFINITIVE_MARKERS.get(self.id, ())
        for marker in definitive:
            if marker.lower().encode("latin-1", "replace") in blob:
                return f"projector marker {marker!r} → {self.id}"
        need = _MARKER_STRUCTURE.get(self.id)
        if need is not None and not any(s in blob for s in need):
            return None  # its words alone are no evidence without the container they come with
        hits = list(
            {
                m.lower(): m
                for m in self.embedded_markers
                if m.lower().encode("latin-1", "replace") in blob
            }
        )  # 'Lingo' and 'lingo' are one marker, not two corroborating ones
        if len(hits) >= 2:
            return f"{CORROBORATED_MARKERS} {hits[:3]} → {self.id}"
        return None


# ---------------------------------------------------------------------------
# Free functions (container parsers + HTML embed enumeration)
# ---------------------------------------------------------------------------


def _jar_holds_java(member: str, head: bytes) -> bool:
    """A ZIP is Java only with Java in it: a ``.class`` member, or a manifest naming a runnable
    entry (``Main-Class`` / a J2ME ``MIDlet-``). A legacy browser extension's ``.jar`` is a zip of
    chrome files (often SIGNED, so it does carry ``META-INF/MANIFEST.MF``) — no Java. Falls back to
    the local-header names in the head when the member cannot be opened as a zip."""
    try:
        with zipfile.ZipFile(member) as zf:
            names = zf.namelist()
            if any(n.lower().endswith(".class") for n in names):
                return True
            mf = next((n for n in names if n.upper() == "META-INF/MANIFEST.MF"), None)
            if mf is None:
                return False
            with zf.open(mf) as fh:
                text = fh.read(65536).lower()
            return b"main-class:" in text or b"midlet-" in text
    except Exception:  # unreadable/corrupt archive (zlib.error, BadZipFile, …): never sink dispatch
        return b".class" in head


def _finder_codes(sidecar: str) -> tuple[str, str] | None:
    """(type, creator) from an AppleDouble sidecar's FinderInfo — ``mac_resource``'s parser."""
    if not Path(sidecar).is_file():
        return None
    from autopsy.static.tools.mac_resource import carrier_verdict  # static.tools self-registers

    verdict = carrier_verdict(sidecar)
    if not verdict or verdict.get("carrier") != "appledouble":
        return None
    t, c = verdict.get("type_code"), verdict.get("creator_code")
    return (t, c) if isinstance(t, str) and isinstance(c, str) else None


def _read_blob(member: str, cap: int) -> bytes:
    try:
        with open(member, "rb") as fh:
            return fh.read(cap)
    except OSError:
        return b""


def _embed_scan_text(member: str, head: bytes) -> bytes:
    """Bytes to enumerate ``web_html`` plugin embeds over — the WHOLE member, not just the head.

    Composition (which embed pulls in which runtime module) must see an ``<embed>``/``<object>``/
    ``<applet>`` that sits below the shared 64 KiB detection head, else a Director/QuickTime/Java
    embed deep in a frameset page is flagged by ``web_probe`` yet never composes its module into the
    merged runbook. Re-reads the member bounded to :data:`_EMBED_SCAN`; on any read failure (or a file
    shorter than the head we already hold) falls back to ``head`` so enumeration never regresses.
    """
    blob = _read_blob(member, _EMBED_SCAN)
    return blob if len(blob) > len(head) else head


def _gunzip_prefix(head: bytes, n: int) -> bytes:
    """Decompress up to ``n`` bytes from the gzip ``head`` (bounded, partial-stream tolerant)."""
    try:
        return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(head, n)
    except (zlib.error, OSError):
        return b""


def _director_codec(head: bytes) -> str | None:
    """Read the Director container codec 4cc at offset 8 (BE form, or XFIR's byte-reversed form)."""
    if len(head) < 12:
        return None
    magic = head[:4]
    cc = head[8:12]
    forms: tuple[bytes, ...]
    if magic == b"RIFX":  # big-endian on-disk: 4cc stored forward
        forms = (cc,)
    elif magic == b"XFIR":  # little-endian on-disk: every 4cc is byte-reversed
        forms = (cc[::-1], cc)
    else:
        return None
    for form in forms:
        if form in _DIRECTOR_CODECS_BE:
            return form.decode("latin-1")
    return None


def pe_class(head: bytes) -> str:
    """Classify an MZ file: 'pe' | 'pe.net' | 'ne' | 'le' | 'dos-ext' | 'dos'.

    Reads e_lfanew (u32 @0x3C) and the magic at that offset (``runtime-catalog.yaml`` native_pe /
    dotnet / dos decision tree). For PE, reads the Optional-Header data-directory 14 (COM_DESCRIPTOR)
    — non-zero ⇒ a managed (.NET/CLR) image. Pure header arithmetic, parse-never-execute.
    """
    if head[:2] != b"MZ" or len(head) < 0x40:
        return "dos"
    e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
    sig = head[e_lfanew : e_lfanew + 4]
    if sig[:2] == b"NE":
        return "ne"
    if sig[:2] in (b"LE", b"LX"):
        return "dos-ext"  # DOS4GW/Pharlap extender → the dos module (DOSBox)
    if sig != b"PE\x00\x00":
        return "dos"  # MZ with no valid PE/NE/LE at e_lfanew → real-mode DOS
    # PE: Optional-Header magic @ e_lfanew+24; data directories follow the fixed OH fields.
    coff = e_lfanew + 4
    oh = coff + 20  # COFF header is 20 bytes
    if len(head) < oh + 2:
        return "pe"
    oh_magic = int.from_bytes(head[oh : oh + 2], "little")
    # data-dir-14 (COM descriptor) offset within the OH: 96 (PE32) / 112 (PE32+) + 14*8.
    dd_base = oh + (96 if oh_magic == 0x10B else 112)
    clr_off = dd_base + 14 * 8
    if len(head) >= clr_off + 8:
        clr_rva = int.from_bytes(head[clr_off : clr_off + 4], "little")
        clr_size = int.from_bytes(head[clr_off + 4 : clr_off + 8], "little")
        if clr_rva and clr_size:
            return "pe.net"
    # Fallback: a managed image always imports exactly mscoree.dll — cheap corroboration.
    if b"mscoree.dll" in head.lower() or b"BSJB" in head:
        return "pe.net"
    return "pe"


def _looks_like_html(head: bytes) -> bool:
    low = head[:2048].lower()
    return b"<html" in low or b"<!doctype html" in low or b"<frameset" in low


#: What makes an HTML page DO something in a browser: script, an event handler, a plugin embed, a
#: frame, a form, a meta-refresh redirect. A page with none of these is a document — text, tables,
#: images, links.
_ACTIVE_HTML_RE = re.compile(
    rb"<(?:script|embed|object|applet|i?frame|form)\b|javascript:|\son[a-z]+\s*="
    rb"|http-equiv\s*=\s*[\"']?refresh",
    re.IGNORECASE,
)


def html_is_active(member: str) -> bool:
    """Whether an HTML member carries active content anywhere in the bounded embed-scan window
    (not just the detection head — a script below 64 KiB still makes the page active)."""
    return bool(_ACTIVE_HTML_RE.search(_read_blob(member, _EMBED_SCAN)))


#: An ``<applet>`` tag that names the code it runs (``code=`` / ``archive=`` / ``object=``).
_APPLET_WITH_CODE = re.compile(rb"<applet\b[^<>]*?\b(?:code|archive|object)\s*=")


def _enumerate_embeds(head: bytes, embeds: list[PluginEmbed]) -> tuple[str, ...]:
    """Enumerate which plugin/applet embeds a page contains → the module ids to ALSO load.

    Drives multi-module composition for the web_html hub: each matched embed pulls in that embed's
    runtime module (Java/Flash/Director/VRML/QuickTime/Pulse3D/modern_web). CATALOG-DRIVEN — the
    token→module map is read from ``embeds`` (web_html's ``plugin_embeds`` table) instead of being
    hardcoded, so a NEW composing embed is a pure catalog row (no code edit here).
    """
    # Normalise HTML attribute quotes (single/double are interchangeable) so a token like
    # <script type="module" matches type='module' too.
    low = head.lower().replace(b"'", b'"')
    out: list[str] = []
    for embed in embeds:
        module_id = embed.module_id
        if not module_id or module_id in out:
            continue
        for token in embed.tokens:
            if token == "<applet":
                # an applet only when the tag NAMES its code: a bare "<APPLET" is a string a parser
                # script matches or prose about applets — subject matter, not an applet that runs
                if _APPLET_WITH_CODE.search(low):
                    out.append(module_id)
                    break
                continue
            if token.replace("'", '"').encode("latin-1", "replace") in low:
                out.append(module_id)
                break
    return tuple(out)


__all__ = [
    "CatalogModule",
    "MagicSig",
    "Match",
    "PluginEmbed",
    "RuntimeModule",
    "html_is_active",
]
