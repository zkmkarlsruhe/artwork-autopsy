"""The ``DirectorDeepReader`` — runtime-routed deep-read for Macromedia Director (analysis-arsenal §2).

This is a Windows Director RIFX/XFIR projector work. Ghidra produces NOTHING useful on a RIFX/XFIR container (a ``.dir``/``.dcr`` is
not a PE); the right "decompile" is **ProjectorRays**, which turns Lingo bytecode back into Lingo
source and surfaces the actual behaviour — ``gotoNetPage``/``getNetText`` endpoints, external-cast
references, on-screen text. Those become ``connects``/``reads`` edges + Findings the conservator can
act on.

ProjectorRays is C++/CMake, so (like the JVM tools) it runs in a deep-read SIDE-CAR; the reader shells
INTO it via ``docker exec`` over the shared workspace, exactly like :class:`JavaDeepReader`. The
decompiled Lingo (``casts/<cast>/<ScriptType> <n> - <name>.ls`` + ``.lasm``) is PERSISTED under the
drive's ``analysis/director/<artifact>/prays/`` — never /tmp — so the conservation record keeps the
recovered source. From that tree the reader derives DETERMINISTIC facts:

  * **script inventory** — every cast member script with its type/number/name (ProjectorRays encodes
    them in the dump filenames) + the ``on <handler>`` event surface per script.
  * **authoring version** (``projectorrays version``) → the Director release that authored the movie
    — a hard era fact that pins the period runtime/OS for the runbook.
  * **cast list** (``--dump-json`` ``MCsL`` chunk) → internal casts + EXTERNAL cast file linkage.
  * **endpoints / net-Lingo / referenced files** regex over the recovered source, plus the shared
    ``net_probe`` hunt whose code blocks the LLM judges (``needs_llm_opinion``).
  * a persisted ``director-report.json`` tying it together for the runbook/rvmc handoff.

A pure-Python RIFX chunk-map fallback always runs (the container forensics dream-sparer would give),
and the afterburner-inflate endpoint scan recovers a compressed cast's own strings without the
side-car — so a Director work yields *some* structural fact even when the side-car is absent; then
the ProjectorRays decompile degrades to a flagged note (the existing graceful-degradation contract).

Lives in ``reason/`` and imports NO ``pydantic_ai`` (charter rule #1).
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import posixpath
import re
import struct
import zlib
from functools import lru_cache
from pathlib import Path
from typing import cast

from autopsy.atomicio import write_text_atomic
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.phases.causal import record_decompile_results
from autopsy.readers import net_probe
from autopsy.readers._analysis_root import analysis_root
from autopsy.readers._sidecar_client import decompile, sidecar_availability
from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.lang.lingo import score_navigation
from autopsy.readers.director_rifx import MovieScore, container_chunks, decode_text, read_movie
from autopsy.static.tools.director_cast import embedded_movie_names
from autopsy.textutil import decode_source, readable_text

_log = logging.getLogger(__name__)

_SIDECAR_TIMEOUT_S = 240.0
_RIFX_SCAN_CAP = 16 * 1024 * 1024
_URL_RE = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s\"'<>)\]]+", re.IGNORECASE)
_NETLINGO_RE = re.compile(
    r"\b(?:gotoNetPage|getNetText|preloadNetThing|netDone|downloadNetThing|netTextResult|netError)\b",
    re.IGNORECASE,
)


def _normalize_decompiled_utf8(prays: Path, codec: str | None = None) -> int:
    """Normalise the decompiled tree to UTF-8 — both NAMES and CONTENT — ONCE, at the ingestion
    boundary, before any reader touches it.

    ProjectorRays preserves a member's ORIGINAL name AND its Lingo source verbatim as raw Shift-JIS /
    MacRoman bytes (a Japanese-Director cast). Those names reach Python as lone ``\\udcXX`` surrogates;
    the ``.ls`` content is legacy-encoded bytes. Both are read INDEPENDENTLY by ~5 subsystems (script
    inventory, causal, codesem tree-sitter, net_probe, the graph builder); several UTF-8-encode with
    ``errors='replace'``, turning the bytes into permanent ``�`` no downstream recovery can undo — and
    a mojibake string literal is invisible to the codesem authored-description query. Rewriting the
    on-disk names + content to real UTF-8 HERE means every reader sees valid UTF-8 — one seam instead
    of a recovery hack (or a lost string) in each.

    ``codec`` is the movie's encoding when its platform fixes it (``director_rifx.text_codec``: a Mac
    movie is Mac Roman unless its text is set in a non-Roman script's font). Guessing — the
    ``utf-8 → cp932 → …`` ladder — is only for an unknown platform: on a Mac Roman movie it read the
    ``…`` byte 0xC9 as the half-width katakana ``ﾉ``, so a marker ``About…`` no longer matched its label.

    Names: bottom-up (a dir renamed only after its children), collision-safe. Content: ``.ls``/``.lasm``
    re-decoded and rewritten only when that changes the bytes (an already-UTF-8 or ASCII file is
    untouched). Never raises; a failure leaves that entry as-is (the prior behaviour). Returns the
    count of entries changed."""
    changed = 0
    # 1) NAMES — deepest first so a dir is renamed only after its children.
    for path in sorted(prays.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        if not any("\ud800" <= c <= "\udfff" for c in path.name):
            continue
        clean = (
            path.name.encode("utf-8", "surrogateescape").decode(codec, "replace")
            if codec
            else readable_text(path.name)
        )
        if clean == path.name or any("\ud800" <= c <= "\udfff" for c in clean):
            continue  # unchanged, or still-surrogate (nothing decoded) — leave it
        target_path = path.with_name(clean)
        if target_path.exists():
            continue
        try:
            path.rename(target_path)
            changed += 1
        except OSError as exc:
            _log.debug("director: could not transcode decompiled name %r: %s", path.name, exc)
    # 2) CONTENT — recovered-source text files, re-encoded to UTF-8 (paths are UTF-8 after step 1).
    for path in prays.rglob("*"):
        if path.suffix.lower() not in (".ls", ".lasm") or not path.is_file():
            continue
        try:
            raw = path.read_bytes()
            try:
                text = raw.decode("utf-8")  # already UTF-8/ASCII (idempotent re-run)
            except UnicodeDecodeError:
                text = decode_text(raw, codec)
            utf8 = text.encode("utf-8")
            if utf8 != raw:
                path.write_bytes(utf8)
                changed += 1
        except OSError as exc:
            _log.debug("director: could not transcode decompiled content %s: %s", path.name, exc)
    return changed


# --- decompiled-source harvest (host side, over the shared mount) -----------------------------
#: ProjectorRays dump filename stem: ``MovieScript 3 - main handlers`` / ``BehaviorScript 94``.
_SCRIPT_STEM_RE = re.compile(
    r"^(?P<type>[A-Za-z]+?Script|Script) (?P<num>\d+)(?: - (?P<name>.*))?$"
)
#: A Lingo handler definition opens with ``on <name>`` at line start.
_HANDLER_RE = re.compile(r"^[ \t]*on[ \t]+([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)
#: ``projectorrays version`` prints e.g. ``Macromedia Director MX 2004 (10.0)`` — but pre-MX
#: releases have NO parenthesised number (``Macromedia Director 8.5#321``), so fall back to the
#: bare ``Director <major>`` word.
_VERSION_MAJOR_RE = re.compile(r"\((\d+)")
_VERSION_WORD_RE = re.compile(r"\bDirector\s+(\d+)", re.IGNORECASE)
_LS_FILE_CAP = 512 * 1024  # bounded per-script read
_LS_TOTAL_CAP = 8 * 1024 * 1024  # bounded total recovered-source scan
_INVENTORY_CAP = 400  # scripts listed in the inventory finding/report
_HANDLERS_PER_SCRIPT_CAP = 40
_HANDLERS_TOTAL_CAP = 200

#: Director authoring major version → era label (deterministic obsolescence fact — pins the period
#: runtime/OS the runbook should install; the analogue of java's ``.class``-major table).
_DIRECTOR_ERA: dict[int, str] = {
    3: "Director 3 (1991, Win 3.1 / 68k Mac era)",
    4: "Director 4 (1994, Win 3.1/95 / classic Mac)",
    5: "Director 5 (1996, Win95 / classic Mac)",
    6: "Director 6 (1997, Win95/NT4 / classic Mac)",
    7: "Director 7 (1998, Win95/98 / classic Mac)",
    8: "Director 8/8.5 (2000-01, Win98/2000)",
    9: "Director MX (2002, Win98SE/2000/XP)",
    10: "Director MX 2004 (2004, Win2000/XP)",
    11: "Director 11 (2008, WinXP/Vista)",
    12: "Director 12 (2013, Win7)",
}

# --- afterburned-cast inflate (pure-Python, no side-car) --------------------------------------
# An afterburned Director cast (codec FGDM/FGDC) stores every resource zlib-compressed, so the
# Lingo string literals — including the ARTWORK'S OWN endpoints — are invisible to a raw string
# scan. Inflating the zlib streams recovers them WITHOUT ProjectorRays: a real conservation win
# (the ProjectorRays side-car only adds the full decompiled control flow on top). This is how the
# work's actual URL (e.g. a computed base host it getNetText's) is surfaced instead of only the
# Director runtime's macromedia.com update boilerplate.
_AFTERBURN_READ_CAP = 32 * 1024 * 1024  # bounded read — a cast can be large/hostile
_AFTERBURN_MAX_STREAMS = 8192  # cap zlib-stream attempts (a 0x78 byte is common in binary)
_AFTERBURN_MAX_OUT = 64 * 1024 * 1024  # cap total inflated bytes held
_ZLIB_MAGIC_RE = re.compile(rb"\x78[\x01\x9c\xda]")
_REF_EXTS = (
    ".dir",
    ".dxr",
    ".dcr",
    ".cst",
    ".cxt",
    ".txt",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".bmp",
    ".aif",
    ".aiff",
    ".wav",
    ".mp3",
    ".mov",
)
_FILE_RE = re.compile(r"\b[\w\-/ ]+\.[A-Za-z0-9]{2,5}\b")

# --- Xtra inventory (pure-Python, no side-car) ------------------------------------------------
# A movie's XTRl chunk declares the Xtras (plugin DLLs, ``.x32``/``.x16``) it needs installed —
# the runbook's install list. The declared-size fields around XTRl are unreliable across versions,
# so the extraction is string-shaped over the (inflated) cast corpus: any ``*.x32``/``*.x16``
# filename in a movie is an Xtra reference either way. Names only — no capability judgment here
# (NetLingo-implies-network etc. is the LLM's/module's call).
_XTRA_FILE_RE = re.compile(r"\b\w[\w \-]{0,62}\.x(?:32|16)\b", re.IGNORECASE)
#: Lingo-source Xtra instantiation: ``new(xtra "FileIO")`` / ``xtra("NetLingo")``.
_XTRA_USE_RE = re.compile(r"\bxtra\s*\(?\s*\"([^\"]{1,64})\"", re.IGNORECASE)
_XTRAS_CAP = 40


class DirectorDeepReader:
    """Deep-read a Director ``.dir``/``.dcr``/projector → Findings (ProjectorRays + RIFX chunk-map).

    The RIFX chunk-map + afterburner endpoint scan (pure Python) always run. ProjectorRays runs in
    the configured side-car via an HTTP POST (``_sidecar_client.decompile``); the returned Lingo tree
    is written under the drive's ``analysis/director/<artifact>/`` and harvested host-side — no shared
    mount, no ``docker exec``, so a bare-CLI run reads the same as the fleet. When the side-car URL is
    unset/unreachable the reader still returns the pure-Python facts and flags the missing Lingo
    decompile — it NEVER raises into the deterministic pipeline (charter guard).
    """

    def __init__(self, url: str | None) -> None:
        self._url = url

    @property
    def available(self) -> bool:
        return bool(self._url)

    @property
    def availability(self) -> tuple[bool, str]:
        """``(available?, reason)`` for the ProjectorRays side-car (the router's per-runtime map)."""
        return sidecar_availability(self._url)

    def reanchor_reference(self, f: Finding, copy_target: str) -> Finding | None:
        """See :func:`reanchor_reference` (the deep-read phase's per-copy re-resolution hook)."""
        return reanchor_reference(f, copy_target)

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        avail, why = self.availability
        _log.info(
            "director deep-read on %s (side-car %s: %s)",
            Path(target).name,
            "available" if avail else "unavailable",
            why,
        )
        # RUN MODE (projector vs Shockwave plugin) from the detectors — conditions the net-transport
        # classification per the generalization guard, so the director reader path never bypasses it.
        run_mode = _director_run_mode(kb)
        findings: list[Finding] = []
        try:
            findings += _rifx_chunkmap_findings(target)
        except Exception as exc:
            _log.warning("director RIFX chunk-map read failed for %s: %s", Path(target).name, exc)
            findings.append(_flag(target, f"RIFX chunk-map read failed: {exc}"))
        # Always-on, pure-Python: recover the artwork's OWN endpoints from an afterburned cast by
        # inflating it — no side-car needed (the win that turns "endpoint computed at runtime" into
        # the real host). Never raises into the pipeline.
        try:
            findings += _cast_endpoint_findings(target, run_mode)
        except Exception as exc:
            _log.warning("director cast endpoint scan failed for %s: %s", Path(target).name, exc)
            findings.append(_flag(target, f"cast endpoint scan failed: {exc}"))
        # Always-on, pure-Python: the movie's declared Xtra plugins (XTRl strings) — the runbook's
        # install list. Never raises into the pipeline.
        try:
            findings += _xtra_findings(target)
        except Exception as exc:
            _log.warning("director xtra scan failed for %s: %s", Path(target).name, exc)
            findings.append(_flag(target, f"xtra scan failed: {exc}"))
        # Always-on, pure-Python: the SCORE (frame labels, tempo) + text-member data references —
        # what ProjectorRays does not dump. The labels feed the Lingo marker-jump resolution below.
        score: MovieScore | None = None
        aliases: dict[str, str] = {}
        try:
            aliases = _carved_aliases(target, _bundle_root(target))
            score = _read_score(target)
            if score is not None:
                findings += _score_findings(target, score, aliases)
        except Exception as exc:
            _log.warning("director score read failed for %s: %s", Path(target).name, exc)
            findings.append(_flag(target, f"score read failed: {exc}"))
        if self.available:
            try:
                findings += await self._sidecar_findings(target, run_mode, score, aliases)
            except Exception as exc:  # side-car unreachable — DEGRADE, never crash
                _log.warning("director side-car unreachable for %s: %s", Path(target).name, exc)
                findings.append(_flag(target, f"side-car unreachable: {exc}"))
        else:
            _log.warning(
                "director side-car absent for %s — ProjectorRays Lingo decompile deferred (%s)",
                Path(target).name,
                why,
            )
            findings.append(
                _flag(
                    target,
                    "ProjectorRays (Lingo decompile) deferred — no Director deep-read side-car "
                    "(set sidecars.director_deep_read_url)",
                )
            )
        record_decompile_results(kb, findings)
        _log.info(
            "director deep-read on %s produced %d finding(s)", Path(target).name, len(findings)
        )
        return findings

    async def _sidecar_findings(
        self,
        target: str,
        run_mode: str = "unknown",
        score: MovieScore | None = None,
        aliases: dict[str, str] | None = None,
    ) -> list[Finding]:
        """ProjectorRays in the side-car → persisted Lingo tree → deterministic facts + Findings.

        POSTs the artifact bytes to the side-car (``_sidecar_client.decompile``), which runs
        ``projectorrays decompile … --dump-scripts --dump-json`` and returns the recovered ``.ls``
        (source) / ``.lasm`` (bytecode asm) per cast member + the JSONified chunks as a tar; the
        client extracts that tree into ``<analysis-root>/prays`` (cleared first). No shared mount, no
        ``docker exec`` — so the harvest (inventory, handlers, MCsL cast list, source scan, report),
        plain host-side pathlib over ``prays``, is byte-for-byte unchanged and works from a bare CLI.
        """
        assert self._url is not None
        root = analysis_root(target, "director")
        prays = root / "prays"
        # client timeout must exceed the side-car's own tool budget so a slow decompile isn't cut
        # client-side first (the side-car kills at _SIDECAR_TIMEOUT_S; give it a margin).
        res = await decompile(
            self._url, target, "director", outdir=prays, timeout=_SIDECAR_TIMEOUT_S + 60.0
        )
        version_line = _version_from_output(res.version)
        decompile_log = res.log

        _normalize_decompiled_utf8(prays, score.text_codec if score is not None else None)
        inventory = _harvest_scripts(prays)
        casts = _harvest_mcsl_casts(prays)
        src = _read_lingo_source(prays)

        findings: list[Finding] = []
        findings.append(_decompile_finding(target, prays, inventory, decompile_log))
        if version_line:
            findings.append(_version_finding(target, version_line))
        if inventory:
            findings.append(_script_inventory_finding(target, inventory, casts))
        findings += _external_cast_findings(target, casts)
        findings += _lingo_source_to_findings(target, src)
        findings += _lingo_navigation_findings(target, prays, score, aliases)
        # The recovered Lingo's BEHAVIOURS (net/score navigation, interaction, external, media) + causal
        # ENDPOINTS are lifted centrally by the pipeline's ``_causal_phase`` over the persisted ``.ls``
        # (``detail['outdir']`` below), AFTER all decompilers finish — one query-first codesem pass for
        # every decompiled tree, not an inline per-tool call. See ``codesem.facade.causal_source``.
        findings += _net_probe_findings(target, src, run_mode)
        _log.info(
            "director ProjectorRays on %s: %d script(s), %d cast(s)",
            Path(target).name,
            len(inventory),
            len(casts),
        )
        try:
            findings.append(_write_report(target, root, version_line, inventory, casts, src))
        except Exception as exc:  # a report-write failure must not crash the loop
            _log.warning("director-report write failed for %s: %s", Path(target).name, exc)
            findings.append(_flag(target, f"director-report write failed: {exc}"))
        return findings


# ---------------------------------------------------------------------------
# Pure-Python RIFX chunk-map (container forensics — always runs)
# ---------------------------------------------------------------------------


def _rifx_chunkmap_findings(target: str) -> list[Finding]:
    """Map the top-level RIFX/XFIR chunk FourCCs (the dream-sparer container view, pure Python)."""
    try:
        with open(target, "rb") as fh:
            data = fh.read(64 * 1024)
    except OSError:
        return []
    if len(data) < 12 or data[:4] not in (b"RIFX", b"XFIR", b"RIFF"):
        return []
    big_endian = data[:4] in (b"RIFX", b"RIFF")
    codec = data[8:12]
    if not big_endian:  # XFIR stores 4ccs byte-reversed
        codec = codec[::-1]
    # Afterburned movie → the top-level walk would only show Fver/Fcdr/ABMP/FGEI wrappers; the
    # PRECISE inventory is the ABMP resource map (tag histogram of the actual chunks).
    if codec in (b"FGDM", b"FGDC"):
        try:
            with open(target, "rb") as fh:
                full = fh.read(_AFTERBURN_READ_CAP)
        except OSError:
            full = data
        chunks = _afterburner_chunks(full)
        if chunks:
            hist: dict[str, int] = {}
            for tag, _, _ in chunks:
                hist[tag.strip() or "?"] = hist.get(tag.strip() or "?", 0) + 1
            return [
                Finding(
                    kind="dependency",
                    layer=Layer.GUEST,
                    summary=(
                        f"{Path(target).name}: afterburned Director movie "
                        f"(codec {codec.decode('latin-1', 'replace')}, "
                        f"{len(chunks)} mapped resource(s))"
                    ),
                    detail={
                        "from": Path(target).name,
                        "format": "rifx-afterburner",
                        "codec": codec.decode("latin-1", "replace"),
                        "chunks": sorted(hist)[:30],
                        "chunk_counts": dict(sorted(hist.items())),
                        "via": "abmp-map",
                    },
                    evidence="Afterburner ABMP resource map (Fver/Fcdr/ABMP/FGEI parse)",
                    source_tool="director-deep-read (abmp-map)",
                    confidence=Confidence.HIGH,
                    target_path=target,
                )
            ]
    # Walk the first handful of sub-chunks for their FourCCs (structure overview, not exhaustive).
    fourccs: list[str] = []
    pos = 12
    order = ">" if big_endian else "<"
    for _ in range(64):
        if pos + 8 > len(data):
            break
        cc = data[pos : pos + 4]
        if not big_endian:
            cc = cc[::-1]
        try:
            size = struct.unpack(order + "I", data[pos + 4 : pos + 8])[0]
        except struct.error:
            break
        tag = cc.decode("latin-1", "replace").strip()
        if tag.isprintable():
            fourccs.append(tag)
        pos += 8 + size + (size & 1)
    distinct = sorted({f for f in fourccs if f})
    return [
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary=f"{Path(target).name}: Director RIFX container (codec {codec.decode('latin-1', 'replace')})",
            detail={
                "from": Path(target).name,
                "format": "rifx",
                "codec": codec.decode("latin-1", "replace"),
                "chunks": distinct[:30],
                "via": "rifx-chunkmap",
            },
            evidence="RIFX/XFIR top-level chunk map",
            source_tool="director-deep-read (rifx-chunkmap)",
            confidence=Confidence.HIGH,
            target_path=target,
        )
    ]


def _read_varint(data: bytes, pos: int) -> tuple[int, int]:
    """The Afterburner varint (7 bits per byte, MSB-first, high bit = continue) → (value, new pos).

    Raises ``ValueError`` on truncation/runaway so the caller can fall back to the heuristic sweep.
    """
    val = 0
    for _ in range(5):  # a 32-bit value needs ≤5 septets — more is a corrupt stream
        if pos >= len(data):
            raise ValueError("varint truncated")
        b = data[pos]
        pos += 1
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            return val, pos
    raise ValueError("varint overlong")


def _fourcc(data: bytes, pos: int, big_endian: bool) -> str:
    cc = data[pos : pos + 4]
    if not big_endian:  # XFIR stores 4ccs byte-reversed
        cc = cc[::-1]
    return cc.decode("latin-1", "replace")


def _afterburner_chunks(data: bytes) -> list[tuple[str, int, bytes]] | None:
    """Parse the Afterburner map (Fver → Fcdr → ABMP → FGEI) → ``[(tag, resource id, bytes), …]``.

    The PRECISE resource map of an afterburned movie (mirrors ProjectorRays
    ``DirectorFile::readAfterburnerMap``): the zlib-compressed ABMP lists every resource
    (id/offset/sizes/tag); entry id 2 is the ILS (initial load segment) — a zlib stream holding the
    small chunks back-to-back (``varint id + raw bytes``); every other entry sits at
    ``FGEI-body + offset``, individually compressed. Returns None when ``data`` is not afterburned
    or the map doesn't parse (caller falls back to the heuristic zlib sweep) — never raises.
    """
    try:
        if len(data) < 12 or data[:4] not in (b"RIFX", b"XFIR"):
            return None
        big_endian = data[:4] == b"RIFX"
        if _fourcc(data, 8, big_endian) not in ("FGDM", "FGDC"):
            return None
        pos = 12
        if _fourcc(data, pos, big_endian) != "Fver":
            return None
        length, pos = _read_varint(data, pos + 4)
        pos += length
        if _fourcc(data, pos, big_endian) != "Fcdr":
            return None
        length, pos = _read_varint(data, pos + 4)
        pos += length  # compression-GUID table — unused; we inflate opportunistically per entry
        if _fourcc(data, pos, big_endian) != "ABMP":
            return None
        length, pos = _read_varint(data, pos + 4)
        abmp_end = pos + length
        _, pos = _read_varint(data, pos)  # map compression type
        uncomp_len, pos = _read_varint(data, pos)
        abmp = zlib.decompressobj().decompress(data[pos:abmp_end], uncomp_len)
        mpos = 0
        _, mpos = _read_varint(abmp, mpos)  # unk1
        _, mpos = _read_varint(abmp, mpos)  # unk2
        res_count, mpos = _read_varint(abmp, mpos)
        entries: dict[int, tuple[str, int, int, int]] = {}
        for _ in range(min(res_count, _AFTERBURN_MAX_STREAMS)):
            res_id, mpos = _read_varint(abmp, mpos)
            offset, mpos = _read_varint(abmp, mpos)
            comp_size, mpos = _read_varint(abmp, mpos)
            uncomp_size, mpos = _read_varint(abmp, mpos)
            _, mpos = _read_varint(abmp, mpos)  # compression-type index
            tag = _fourcc(abmp, mpos, big_endian)
            mpos += 4
            entries[res_id] = (tag, offset, comp_size, uncomp_size)
        if _fourcc(data, abmp_end, big_endian) != "FGEI":
            return None
        _, pos = _read_varint(data, abmp_end + 4)  # FGEI unk1
        ils_body = pos

        chunks: list[tuple[str, int, bytes]] = []
        in_ils: set[int] = set()
        total = 0
        ils = entries.get(2)
        if ils is not None:  # the ILS holds the small chunks back-to-back, one zlib stream
            _, _, ils_comp, ils_uncomp = ils
            blob = zlib.decompressobj().decompress(
                data[ils_body : ils_body + ils_comp], min(ils_uncomp, _AFTERBURN_MAX_OUT)
            )
            bpos = 0
            while bpos < len(blob) and total < _AFTERBURN_MAX_OUT:
                res_id, bpos = _read_varint(blob, bpos)
                info = entries.get(res_id)
                if info is None:
                    break
                tag, _, comp_size, _ = info
                chunks.append((tag, res_id, blob[bpos : bpos + comp_size]))
                in_ils.add(res_id)
                total += comp_size
                bpos += comp_size
        for res_id, (tag, offset, comp_size, _uncomp_size) in entries.items():
            if res_id == 2 or res_id in in_ils or comp_size == 0 or total >= _AFTERBURN_MAX_OUT:
                continue
            raw = data[ils_body + offset : ils_body + offset + comp_size]
            # Entries are individually deflated; non-zlib codecs (sound) stay raw.
            with contextlib.suppress(zlib.error):
                raw = zlib.decompressobj().decompress(raw, _AFTERBURN_MAX_OUT - total)
            chunks.append((tag, res_id, raw))
            total += len(raw)
        return chunks
    except (ValueError, zlib.error, IndexError, struct.error):
        return None


def _inflate_afterburned(data: bytes) -> bytes:
    """Inflate an afterburned cast → the concatenated decompressed bytes (map-parse, sweep fallback).

    Afterburned casts (FGDM/FGDC) zlib-compress each resource, so Lingo string literals (the work's
    endpoints, cast/asset names, handler text) are hidden from a raw scan. The ABMP map parse
    (:func:`_afterburner_chunks`) recovers every resource precisely; when the map doesn't parse we
    fall back to walking each zlib magic, inflating independently (dedup identical streams), capped
    — bounded + never raises either way.
    """
    chunks = _afterburner_chunks(data)
    if chunks is not None:
        return b"\n".join(blob for _, _, blob in chunks)
    out: list[bytes] = []
    seen: set[int] = set()
    total = 0
    for i, m in enumerate(_ZLIB_MAGIC_RE.finditer(data)):
        if i >= _AFTERBURN_MAX_STREAMS or total >= _AFTERBURN_MAX_OUT:
            break
        try:
            blob = zlib.decompressobj().decompress(data[m.start() : m.start() + 4_000_000])
        except zlib.error:
            continue
        if len(blob) <= 16:
            continue
        key = hash(blob[:64])
        if key in seen:
            continue
        seen.add(key)
        out.append(blob)
        total += len(blob)
    return b"\n".join(out)


def _read_cast_corpus(target: str) -> str:
    """The bounded raw + inflated text corpus of a Director cast ('' for non-RIFX / unreadable).

    Cached because the endpoint hunt and the Xtra scan both read it per target within one deep-read
    pass — the afterburner inflate is the expensive part. The cache key includes mtime + size so a
    job RE-RUN that rewrites the same workspace path never serves a stale corpus.
    """
    try:
        stat = Path(target).stat()
    except OSError:
        return ""
    return _read_cast_corpus_cached(target, stat.st_mtime_ns, stat.st_size)


@lru_cache(maxsize=8)
def _read_cast_corpus_cached(target: str, _mtime_ns: int, _size: int) -> str:
    try:
        with Path(target).open("rb") as fh:
            data = fh.read(_AFTERBURN_READ_CAP)
    except OSError:
        return ""
    if len(data) < 12 or data[:4] not in (b"RIFX", b"XFIR", b"RIFF"):
        return ""
    corpus = data + b"\n" + _inflate_afterburned(data)  # raw (plaintext Lingo) + inflated resources
    return corpus.decode("latin-1", "ignore")


def _xtra_findings(target: str) -> list[Finding]:
    """The movie's declared Xtra plugins (``*.x32``/``*.x16`` names) — the runbook install list.

    String-shaped extraction over the cast corpus (XTRl chunk contents surface as filenames);
    dedup case-insensitively, order preserved. Names ONLY — what an Xtra implies (network, file
    I/O, Flash embed) is judged downstream, never hardcoded here.
    """
    text = _read_cast_corpus(target)
    if not text:
        return []
    seen: dict[str, str] = {}
    for m in _XTRA_FILE_RE.findall(text):
        name = m.strip()
        key = name.lower()
        if key not in seen:
            seen[key] = name
    xtras = list(seen.values())[:_XTRAS_CAP]
    if not xtras:
        return []
    name = Path(target).name
    return [
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary=f"{name}: declares {len(xtras)} Xtra plugin(s) (install list for the runbook)",
            detail={
                "from": name,
                "required_xtras": xtras,
                "via": "xtra-scan",
                "note": "Xtra plugin DLLs the period Director/Shockwave runtime must have installed",
            },
            evidence="XTRl/cast strings — *.x32/*.x16 plugin filenames",
            source_tool="director-deep-read (xtra-scan)",
            confidence=Confidence.MEDIUM,
            target_path=target,
        )
    ]


# --- score / text members / navigation targets (pure-Python, no side-car) ---------------------
#: A tempo at or above this is faster than period machines rendered a full Director frame, so the
#: authored pace was set by the CPU, not by the tempo — a faster (emulated) host plays it faster.
_HIGH_TEMPO_FPS = 60
_LABELS_CAP = 400
_TEXT_REFS_CAP = 300  # text members listed per movie in a data-reference finding
_REFS_CAP = 1000
_REF_LINE_MAX = 128  # a field line longer than this is prose, never a member name
_INDEX_FILES_CAP = 200_000
_MOVIE_EXTS = (".dir", ".dxr", ".dcr")
#: The carve marker ``director_cast`` puts in a carved movie's name, and the projector read cap.
_CARVE_MARKER = ".director-cast-"
_PROJECTOR_READ_CAP = 128 * 1024 * 1024


def _read_score(target: str) -> MovieScore | None:
    """The score-level facts of a RIFX/XFIR movie (``None`` when the file is not one).

    Uncompressed movies are mapped via ``imap``/``mmap``; afterburned ones via the ABMP map."""
    try:
        with Path(target).open("rb") as fh:
            data = fh.read(_AFTERBURN_READ_CAP)
    except OSError:
        return None
    if len(data) < 12 or data[:4] not in (b"RIFX", b"XFIR"):
        return None
    chunks = container_chunks(data) or _afterburner_chunks(data) or []
    return read_movie(chunks, data[:4] == b"RIFX") if chunks else None


def _bundle_root(target: str) -> Path:
    """The unpacked-bundle root member ids are relative to: the FIRST ``unpacked``/``*.unpacked``
    path component (a nested disc image keeps its ``<image>.unpacked/`` prefix in the member id, as
    the run graph's node ids do); else the movie's own directory. Symlinks are not followed."""
    p = Path(target).absolute()
    hits = [i for i, part in enumerate(p.parts) if part == "unpacked" or part.endswith(".unpacked")]
    return Path(*p.parts[: hits[0] + 1]) if hits else p.parent


def _bundle_index(root: Path) -> tuple[dict[str, str], dict[str, list[str]]]:
    try:
        mtime = root.stat().st_mtime_ns
    except OSError:
        return {}, {}
    return _bundle_index_cached(str(root), mtime)


@lru_cache(maxsize=4)
def _bundle_index_cached(root: str, _mtime_ns: int) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Case-insensitive file index of the bundle: ``{lower rel path: rel path}`` and
    ``{lower basename: [rel paths]}`` (classic-Mac volumes and Director lookups are case-blind)."""
    by_path: dict[str, str] = {}
    by_name: dict[str, list[str]] = {}
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != "analysis"]
        rel_dir = os.path.relpath(dirpath, root)
        for f in files:
            if f.startswith("._"):
                continue  # AppleDouble sidecar, not a member the movie can name
            rel = f if rel_dir == "." else posixpath.join(Path(rel_dir).as_posix(), f)
            by_path[rel.lower()] = rel
            by_name.setdefault(f.lower(), []).append(rel)
            if len(by_path) >= _INDEX_FILES_CAP:
                return by_path, by_name
    return by_path, by_name


def _resolve_director_ref(
    ref: str,
    ref_dir: str,
    index: tuple[dict[str, str], dict[str, list[str]]],
    *,
    aliases: dict[str, str] | None = None,
    anywhere: bool = True,
    implicit_ext: bool = True,
) -> str | None:
    """A Director movie/file name as the runtime looks it up → the bundle-relative member, or None.

    * ``:Files:x.DIR`` / ``::x`` — a classic-Mac path: a leading colon is relative to the referring
      movie's folder, each further empty component goes one folder up, a non-empty first component is
      a volume name (dropped: the bundle root stands in for the volume).
    * ``a/b`` — a POSIX/Windows relative path, or (on a Mac volume) one file NAME containing ``/``,
      which the HFS unpack stores as ``:``.
    * no extension — Director also tries the movie extensions (``.dir``/``.dxr``/``.dcr``) unless
      ``implicit_ext`` is off (data text: a bare letter must not become ``x.dir``).
    ``aliases`` maps the lowercased original names of movies carved out of the same projector to
    their carved members. With ``anywhere`` it falls back to a basename match anywhere in the bundle
    (the runtime's search-path lookup), preferring the referrer's folder. External URLs and empty
    strings never resolve.
    """
    by_path, by_name = index
    s = ref.strip()
    if not s or len(s) > 255 or "://" in s or s.startswith("@"):
        return None
    cands: list[str] = []
    if ":" in s:
        comps = s.split(":")
        if comps[0]:  # volume-qualified: from the root of the disc image the referrer sits on
            dirs = ref_dir.split("/") if ref_dir else []
            vol = [i for i, d in enumerate(dirs) if d.endswith(".unpacked")]
            parts = dirs[: vol[-1] + 1] if vol else []
        else:
            parts = ref_dir.split("/") if ref_dir else []
        for c in comps[1:-1]:
            if c:
                parts.append(c.replace("/", ":"))
            elif parts:
                parts.pop()
        cands.append("/".join([*parts, comps[-1].replace("/", ":")]))
    else:
        s = s.replace("\\", "/")
        cands.append(posixpath.normpath(posixpath.join(ref_dir, s)))
        if "/" in s:
            cands.append(posixpath.join(ref_dir, s.replace("/", ":")))
    cands = [c.lstrip("/") for c in cands if c and not c.startswith("..")]
    for c in cands:
        variants = [c] + (
            [c + e for e in _MOVIE_EXTS]
            if implicit_ext and not c.lower().endswith(_MOVIE_EXTS)
            else []
        )
        for v in variants:
            hit = by_path.get(v.lower())
            if hit:
                return hit
    for use_aliases in (True, False):
        for c in cands:
            base = posixpath.basename(c)
            names = [base] + (
                [base + e for e in _MOVIE_EXTS]
                if implicit_ext and not base.lower().endswith(_MOVIE_EXTS)
                else []
            )
            for n in names:
                if use_aliases:
                    alias = (aliases or {}).get(n.lower())
                    if alias:
                        return alias
                    continue
                hits = by_name.get(n.lower()) if anywhere else None
                if hits:
                    return min(
                        hits, key=lambda h: (posixpath.dirname(h) != ref_dir, h.count("/"), h)
                    )
    return None


#: RIFX codecs of a MOVIE (uncompressed / afterburned); a cast library (MC95/FGDC) is not a scene.
_MOVIE_CODECS = (b"MV93", b"FGDM")


def _is_movie_member(root: Path, rel: str) -> bool:
    """True if the member is a Director movie (a scene: a reference to it is a NAVIGATES)."""
    try:
        with (root / rel).open("rb") as fh:
            head = fh.read(12)
    except OSError:
        head = b""
    if head[:4] == b"RIFX":  # the codec decides: a carved cast library keeps a .dir name
        return head[8:12] in _MOVIE_CODECS
    if head[:4] == b"XFIR":
        return head[8:12][::-1] in _MOVIE_CODECS
    return rel.lower().endswith(_MOVIE_EXTS)


def _carved_aliases(target: str, root: Path) -> dict[str, str]:
    """``{lowercased original name: member}`` for the movies carved out of the same projector as
    ``target`` — a projector's movies lose their names when carved, but their Lingo navigates by
    them (``go(1, "a.dir")``). Empty unless ``target`` is a carved movie whose projector carries a
    name table."""
    t = Path(target).absolute()
    if _CARVE_MARKER not in t.name:
        return {}
    projector = t.with_name(t.name.split(_CARVE_MARKER, 1)[0])
    try:
        st = projector.stat()
    except OSError:
        return {}
    names = _projector_names(str(projector), st.st_mtime_ns, st.st_size)
    out: dict[str, str] = {}
    for carved, original in names.items():
        base = original.replace("\\", ":").replace("/", ":").rsplit(":", 1)[-1].lower()
        if base:
            out.setdefault(base, _member_rel(str(t.with_name(carved)), root))
    return out


@lru_cache(maxsize=4)
def _projector_names(path: str, _mtime_ns: int, _size: int) -> dict[str, str]:
    try:
        with Path(path).open("rb") as fh:
            data = fh.read(_PROJECTOR_READ_CAP)
    except OSError:
        return {}
    return embedded_movie_names(data, Path(path).name)


def _rel_ref(member: str, ref_dir: str) -> str:
    """A resolved member as a reference RELATIVE to the referrer's folder — so a byte-identical copy
    the deep-read phase re-anchors (``_reanchor``) resolves against its own folder."""
    return posixpath.relpath(member, ref_dir or ".")


def _member_rel(target: str, root: Path) -> str:
    try:
        return Path(target).absolute().relative_to(root).as_posix()
    except ValueError:
        return Path(target).name


def _score_findings(
    target: str, score: MovieScore, aliases: dict[str, str] | None = None
) -> list[Finding]:
    """Score timeline (labels, frame count, tempo) + pacing risk + text-member data references."""
    name = Path(target).name
    findings: list[Finding] = []
    fps_values = sorted({*score.score_fps, *([score.config_fps] if score.config_fps > 0 else [])})
    stage = (
        f", stage {score.stage_width}x{score.stage_height}"
        + (f" at {score.color_depth}-bit" if score.color_depth else "")
        if score.stage_width
        else ""
    )
    if score.labels or score.frame_count or fps_values or score.stage_width:
        findings.append(
            Finding(
                kind="metadata",
                layer=Layer.GUEST,
                summary=(
                    f"{name}: score — {score.frame_count} frame(s), {len(score.labels)} frame "
                    f"label(s), default tempo {score.config_fps or '?'} fps"
                    + (
                        f", score tempo channel sets {', '.join(map(str, sorted(score.score_fps)))} fps"
                        if score.score_fps
                        else ""
                    )
                    + stage
                ),
                detail={
                    "from": name,
                    "frame_count": score.frame_count,
                    "stage_width": score.stage_width,
                    "stage_height": score.stage_height,
                    "color_depth": score.color_depth,
                    "labels": [{"frame": f, "label": lb} for f, lb in score.labels[:_LABELS_CAP]],
                    "label_count": len(score.labels),
                    "default_tempo_fps": score.config_fps,
                    "score_tempo_fps": {str(k): v for k, v in sorted(score.score_fps.items())},
                    "score_tempo_waits": dict(sorted(score.score_waits.items())),
                    "director_file_version": score.director_version,
                    "via": "rifx-score",
                },
                evidence="VWLB frame labels + VWSC tempo channel + VWCF/DRCF frame rate, stage rect "
                "and bit depth",
                source_tool="director-deep-read (rifx-score)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    top = fps_values[-1] if fps_values else 0
    if top >= _HIGH_TEMPO_FPS:
        findings.append(
            Finding(
                kind="fidelity_risk",
                layer=Layer.GUEST,
                summary=(
                    f"{name}: tempo up to {top} fps — at or above what period hardware rendered, so "
                    "the authored pace was set by the CPU; a faster or emulated host plays it faster"
                ),
                detail={
                    "from": name,
                    "behavior": "cpu-paced-tempo",
                    "max_tempo_fps": top,
                    "default_tempo_fps": score.config_fps,
                    "score_tempo_fps": {str(k): v for k, v in sorted(score.score_fps.items())},
                    "threshold_fps": _HIGH_TEMPO_FPS,
                    "via": "rifx-score",
                    "basis": "inferred",  # a declared tempo, not measured playback
                },
                evidence="VWCF/DRCF frame rate + VWSC tempo channel",
                source_tool="director-deep-read (rifx-score)",
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
    findings += _data_reference_findings(target, score, aliases)
    return findings


def _refs_detail(root: Path, ref_dir: str, members: list[str]) -> dict[str, object]:
    """Resolved members → the file-reference ``references`` (relative to the referrer's folder, so a
    re-anchored copy resolves against its own folder) split into ``navigates`` (a Director MOVIE —
    a scene) and ``reads`` (anything else, incl. a cast library carved under a ``.dir`` name: the
    reader's classification overrides the extension in the edge builder)."""
    refs = list(dict.fromkeys(_rel_ref(m, ref_dir) for m in members))[:_REFS_CAP]
    scene = {
        r for r in refs if _is_movie_member(root, posixpath.normpath(posixpath.join(ref_dir, r)))
    }
    return {
        "references": refs,
        "navigates": [r for r in refs if r in scene],
        "reads": [r for r in refs if r not in scene],
    }


def _data_item_hit(
    item: str,
    ref_dir: str,
    index: tuple[dict[str, str], dict[str, list[str]]],
    aliases: dict[str, str] | None,
) -> str | None:
    # numbers/coordinates are data, never a name; a bare word only resolves next to the movie, an
    # extension-bearing name also via the search path; no implicit movie extension on data text
    if len(item) > _REF_LINE_MAX or not any(ch.isalpha() for ch in item):
        return None
    return _resolve_director_ref(
        item, ref_dir, index, aliases=aliases, anywhere="." in item, implicit_ext=False
    )


def _data_reference_findings(
    target: str, score: MovieScore, aliases: dict[str, str] | None = None
) -> list[Finding]:
    """Text/field cast members whose LINES name existing bundle members → reference edges.

    A data-driven work links its movies through field text (a list of node movie names a generic
    handler reads with ``line n of field …``), not through Lingo literals — invisible to any source
    scan. A whole line (or comma-separated item) that resolves to a member, by the same rules the
    Director runtime uses to look up a movie, is a reference; the member is the provenance."""
    if not score.texts:
        return []
    per_member: list[dict[str, object]] = []
    for member, mtype, text in score.texts:
        items = [i.strip() for line in text.split("\n") for i in line.split(",") if i.strip()]
        per_member.append({"member": member, "type": mtype, "names": items})
    out = _data_reference_finding(target, per_member, aliases)
    return [out] if out is not None else []


def _data_reference_finding(
    target: str, per_member: list[dict[str, object]], aliases: dict[str, str] | None
) -> Finding | None:
    """Resolve each text member's candidate ``names`` from ``target``'s place in the bundle. Kept
    separate so a byte-identical copy elsewhere re-resolves the SAME names from ITS place."""
    root = _bundle_root(target)
    index = _bundle_index(root)
    if not index[0]:
        return None
    self_rel = _member_rel(target, root)
    ref_dir = posixpath.dirname(self_rel)
    kept: list[dict[str, object]] = []
    provenance: dict[str, str] = {}
    targets_all: list[str] = []
    for entry in per_member:
        member, mtype = str(entry["member"]), str(entry["type"])
        names: list[str] = []
        targets: list[str] = []
        for item in cast("list[str]", entry["names"]):
            hit = _data_item_hit(item, ref_dir, index, aliases)
            if hit and hit != self_rel and hit not in targets:
                targets.append(hit)
                names.append(item)
        if not targets:
            continue
        label = f'{mtype} member "{member}"' if member else f"{mtype} member"
        kept.append({"member": member, "type": mtype, "names": names, "targets": targets[:50]})
        for t in targets:
            provenance.setdefault(_rel_ref(t, ref_dir), label)
            targets_all.append(t)
        if len(kept) >= _TEXT_REFS_CAP or len(provenance) >= _REFS_CAP:
            break
    if not kept:
        return None
    refs = _refs_detail(root, ref_dir, targets_all)
    name = Path(target).name
    return Finding(
        kind="file-reference",
        layer=Layer.GUEST,
        summary=(
            f"{name}: {len(kept)} text cast member(s) name {len(refs['references'])} bundle "  # type: ignore[arg-type]
            "member(s) (data-driven references)"
        ),
        detail={
            "from": self_rel,
            **refs,
            "provenance": provenance,
            "data_references": kept,
            "via": "data-reference",
        },
        evidence="STXT text of field/text cast members, line-wise resolved against the bundle",
        source_tool="director-deep-read (rifx-score)",
        confidence=Confidence.MEDIUM,
        target_path=target,
    )


def _lingo_navigation_findings(
    target: str, prays: Path, score: MovieScore | None, aliases: dict[str, str] | None = None
) -> list[Finding]:
    """``go``/``play`` targets in the recovered Lingo → resolved movie references + marker jumps
    checked against the movie's frame labels.

    The jumps are located by the codesem Lingo ``score_navigation`` analyzer (tree-sitter, the same
    query the causal pass runs); this only RESOLVES their targets: a movie name by the runtime's
    lookup rules, a marker against ``VWLB``. Unresolved targets are listed, not dropped (a dead
    movie reference or a label that is not in this movie is a fact the analyst judges)."""
    if not P.availability("lingo")[0]:
        return []  # no Lingo grammar: no regex fallback for code (codesem doctrine)
    movies: list[str] = []
    markers: list[str] = []
    total = 0
    for path in sorted(prays.rglob("*.ls")):
        if total >= _LS_TOTAL_CAP:
            break
        try:
            raw = path.read_bytes()[:_LS_FILE_CAP]
        except OSError:
            continue
        total += len(raw)
        parsed = P.parse(raw, "lingo")
        if parsed is None:
            continue
        for fact in score_navigation(parsed, path.name):
            ref = str(fact.detail.get("ref") or "")
            mech = str(fact.detail.get("mechanism") or "")
            if not ref:
                continue
            if mech.endswith("movie") and ref not in movies:
                movies.append(ref)
            elif mech.endswith("marker") and ref not in markers:
                markers.append(ref)
    if not movies and not markers:
        return []
    labels = {lb.lower(): f for f, lb in (score.labels if score else [])}
    markers_detail: dict[str, object] = {
        "marker_targets": {m: labels[m.lower()] for m in markers if m.lower() in labels},
        "unresolved_marker_targets": [m for m in markers if m.lower() not in labels][:200],
        "labels_known": score is not None and bool(score.labels),
    }
    return [_lingo_navigation_finding(target, movies[:_REFS_CAP], markers_detail, aliases)]


def _lingo_navigation_finding(
    target: str,
    movies: list[str],
    markers_detail: dict[str, object],
    aliases: dict[str, str] | None,
) -> Finding:
    """Resolve the movie names from ``target``'s place in the bundle (the marker part depends only
    on the movie's bytes). Kept separate so a byte-identical copy re-resolves from ITS place."""
    root = _bundle_root(target)
    index = _bundle_index(root)
    self_rel = _member_rel(target, root)
    ref_dir = posixpath.dirname(self_rel)
    resolved: dict[str, str] = {}
    unresolved_movies: list[str] = []
    for m in movies:
        hit = _resolve_director_ref(m, ref_dir, index, aliases=aliases) if index[0] else None
        if hit and hit != self_rel:
            resolved[m] = hit
        elif not hit:
            unresolved_movies.append(m)
    hits = cast("dict[str, int]", markers_detail["marker_targets"])
    n_markers = len(hits) + len(cast("list[str]", markers_detail["unresolved_marker_targets"]))
    name = Path(target).name
    return Finding(
        kind="file-reference",
        layer=Layer.GUEST,
        summary=(
            f"{name}: Lingo navigation — {len(resolved)}/{len(movies)} movie target(s) resolved, "
            f"{len(hits)}/{n_markers} marker jump(s) match a frame label"
        ),
        detail={
            "from": self_rel,
            **_refs_detail(root, ref_dir, list(resolved.values())),
            "movie_names": movies,
            "movie_targets": resolved,
            "unresolved_movie_targets": unresolved_movies[:200],
            **markers_detail,
            "via": "lingo-navigation",
        },
        evidence="go/play targets (codesem Lingo score_navigation) resolved against bundle "
        "members and VWLB frame labels",
        source_tool="director-deep-read (ProjectorRays + rifx-score)",
        confidence=Confidence.HIGH,
        target_path=target,
    )


def reanchor_reference(f: Finding, copy_target: str) -> Finding | None:
    """A reference finding of a byte-identical movie RE-RESOLVED for one of its copies — ``None`` when
    ``f`` is not one this reader resolves by context.

    The deep-read phase decompiles identical bytes once and re-anchors the read's references onto
    each copy. A Director name resolves by CONTEXT (the folder, and for a carved movie the projector
    it came out of), so a copy carved from another projector must look its names up again — copying
    the representative's resolved targets would link the copy to the other projector's movies."""
    via = f.detail.get("via")
    if via not in ("lingo-navigation", "data-reference"):
        return None
    aliases = _carved_aliases(copy_target, _bundle_root(copy_target))
    if via == "lingo-navigation":
        keys = ("marker_targets", "unresolved_marker_targets", "labels_known")
        return _lingo_navigation_finding(
            copy_target,
            cast("list[str]", f.detail.get("movie_names") or []),
            {k: f.detail.get(k) for k in keys},
            aliases,
        )
    entries = cast("list[dict[str, object]]", f.detail.get("data_references") or [])
    return _data_reference_finding(copy_target, entries, aliases)


def _cast_endpoint_findings(target: str, run_mode: str = "unknown") -> list[Finding]:
    """Hunt basic network OPERATIONS in a Director cast and lift the surrounding Lingo for the LLM.

    Uses the shared :mod:`autopsy.readers.net_probe` (generic net-primitive patterns, no hostnames) —
    the SAME hunt other readers run for their runtimes. Handles both cast shapes: uncompressed
    ``.dir`` casts hold Lingo in plaintext RIFX chunks (scanned directly); afterburned ``.dcr`` casts
    zlib-compress it (inflated first). Emits ONE neutral ``needs_llm_opinion`` finding carrying the
    net-call code blocks. It makes NO judgment about endpoints — the LLM reads the blocks and pulls
    out the URLs itself (including runtime-constructed ones with no literal to match, and malformed /
    TLD-less strings that still hint at behaviour); we deliberately do NOT regex/validate URLs.
    """
    text = _read_cast_corpus(target)
    if not text:
        return []
    name = Path(target).name
    blocks = net_probe.find_net_call_blocks(text, "lingo", run_mode=run_mode)
    if not blocks:
        return []
    return [
        Finding(
            kind="dependency",
            layer=Layer.NETWORK,
            summary=(
                f"{name}: network-active Director cast — {len(blocks)} net-operation site(s) "
                f"(endpoints need LLM interpretation)"
            ),
            detail={
                "signal": "capability",
                "identified": "Director net access (net-Lingo operations)",
                "reaches_network": True,
                "via": "cast-string-scan",
                "run_mode": run_mode,  # projector→raw_socket / plugin→proxy_aware (the guard)
                # Surrounding Lingo per net-call site — the LLM reads THESE and extracts endpoints
                # itself. No URL regex here (constructed endpoints have no literal; a malformed string
                # can still be a hint).
                "net_call_blocks": blocks,
                "needs_llm_opinion": True,
                "note": "decompile with ProjectorRays for full computed paths + control flow",
            },
            evidence="net_probe hunt (lingo) over Director cast strings (raw + inflated)",
            source_tool="director-deep-read (cast-strings)",
            confidence=Confidence.MEDIUM,
            target_path=target,
        )
    ]


# ---------------------------------------------------------------------------
# ProjectorRays harvest (host side, over the persisted analysis tree)
# ---------------------------------------------------------------------------


def _version_from_output(text: str) -> str:
    """The authoring-release line from ``projectorrays version`` output ('' when unreadable)."""
    for line in reversed([ln.strip() for ln in text.splitlines() if ln.strip()]):
        if "Director" in line:
            return line
    return ""


def _director_era(version_line: str) -> str:
    m = _VERSION_MAJOR_RE.search(version_line) or _VERSION_WORD_RE.search(version_line)
    if not m:
        return ""
    return _DIRECTOR_ERA.get(int(m.group(1)), "")


def _member_key(e: dict[str, object]) -> int:
    """Numeric sort key for a script stem's member number (stored as int or numeric str)."""
    m = e.get("member", 0)
    return int(m) if isinstance(m, int | str) else 0


def _harvest_scripts(prays: Path) -> list[dict[str, object]]:
    """The script inventory from the ``--dump-scripts`` tree (deterministic, host-side).

    ProjectorRays encodes the member metadata in the dump path itself:
    ``<stem>/casts/<castName>/<ScriptType> <num>[ - <name>].ls|.lasm``. ``.ls`` is recovered
    source, ``.lasm`` bytecode assembly; a member with only ``.lasm`` failed source recovery.
    Per-script the ``on <handler>`` event surface is lifted from the source (bounded read).
    """
    stems: dict[tuple[str, str], dict[str, object]] = {}
    for path in sorted(prays.rglob("*")):
        if path.suffix not in (".ls", ".lasm") or not path.is_file():
            continue
        # ``<stem>/casts/<castName>/<script>`` — a stray dump directly under the out dir gets no
        # cast attribution instead of the meaningless out-dir name. INGESTION-POINT surrogate
        # recovery: ProjectorRays writes the member's ORIGINAL name into the dump path, so a
        # Japanese-Director cast folder / script name arrives here surrogate-escaped (Shift-JIS).
        # Recover it to readable text HERE — the single seam where the decompiler's names enter — so
        # every downstream label / summary / node carries clean Japanese, not \udcXX or `…`. The
        # ``source`` PATH stays raw (below) for file re-reads and citation-matching.
        cast = readable_text(path.parent.name) if path.parent != prays else ""
        key = (cast, path.stem)
        entry = stems.setdefault(key, {"cast": cast, "stem": readable_text(path.stem)})
        m = _SCRIPT_STEM_RE.match(path.stem)
        if m:
            entry["script_type"] = m.group("type")
            entry["member"] = int(m.group("num"))
            name = readable_text((m.group("name") or "").strip())
            if name:
                entry["name"] = name
        if path.suffix == ".ls":
            entry["source"] = str(path)  # RAW path — file access + citation-matching
            try:
                text = decode_source(path.read_bytes()[:_LS_FILE_CAP])
            except OSError:
                text = ""
            handlers = list(dict.fromkeys(_HANDLER_RE.findall(text)))
            if handlers:
                entry["handlers"] = handlers[:_HANDLERS_PER_SCRIPT_CAP]
        else:
            entry.setdefault("bytecode_asm", str(path))
    return sorted(
        stems.values(),
        key=lambda e: (str(e.get("cast", "")), _member_key(e), str(e.get("stem", ""))),
    )


def _harvest_mcsl_casts(prays: Path) -> list[dict[str, object]]:
    """Cast list from the ``--dump-json`` ``MCsL`` (Movie Cast List) chunk — incl. EXTERNAL casts.

    The MCsL names every cast the movie mounts; an entry with a non-empty ``filePath`` is an
    external ``.cst``/``.cxt`` the movie needs on disk at runtime — a hard ``reads`` dependency no
    regex over source can prove. ProjectorRays' JSON emitter is imperfect for some chunk types, so
    parse failures degrade to an empty list (never raise).
    """
    casts: list[dict[str, object]] = []
    for path in sorted(prays.glob("*/chunks/MCsL-*.json")):
        try:
            data = json.loads(path.read_text(errors="replace"))
        except (OSError, ValueError):
            continue
        entries = data.get("entries", []) if isinstance(data, dict) else []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            casts.append(
                {
                    "name": str(entry.get("name", "")),
                    "file_path": str(entry.get("filePath", "")),
                    "min_member": entry.get("minMember"),
                    "max_member": entry.get("maxMember"),
                }
            )
    return casts


def _read_lingo_source(prays: Path) -> str:
    """Concatenate the recovered ``.ls`` under the dump tree (bounded) for the source scans."""
    parts: list[str] = []
    total = 0
    for path in sorted(prays.rglob("*.ls")):
        if total >= _LS_TOTAL_CAP:
            break
        try:
            text = path.read_text(errors="replace")[:_LS_FILE_CAP]
        except OSError:
            continue
        parts.append(text)
        total += len(text)
    return "\n".join(parts)[:_LS_TOTAL_CAP]


def _decompile_finding(
    target: str, prays: Path, inventory: list[dict[str, object]], log: str
) -> Finding:
    """The ProjectorRays decompile outcome (mirrors java's per-tool ``decompile`` Finding)."""
    name = Path(target).name
    sources = sum(1 for e in inventory if e.get("source"))
    ok = sources > 0
    detail: dict[str, object] = {
        "from": name,
        "tool": "ProjectorRays",
        "outdir": str(prays),
        "scripts": len(inventory),
        "lingo_sources": sources,
        "status": "ok" if ok else "empty",
        "via": "projectorrays",
    }
    unprotected = sorted(prays.glob("*_decompiled.*"))
    if unprotected:
        detail["unprotected_movie"] = unprotected[0].name
    if not ok and log.strip():
        detail["log_tail"] = log.strip()[-500:]
    return Finding(
        kind="decompile",
        layer=Layer.GUEST,
        summary=f"{name}: ProjectorRays → {sources} Lingo script(s) in {prays.name}/",
        detail=detail,
        evidence=f"ProjectorRays decompile persisted to {prays}",
        source_tool="director-deep-read (ProjectorRays)",
        confidence=Confidence.HIGH if ok else Confidence.LOW,
        target_path=target,
    )


def _version_finding(target: str, version_line: str) -> Finding:
    """The authoring-release era fact (the Director analogue of java's ``.class``-major era)."""
    name = Path(target).name
    era = _director_era(version_line)
    return Finding(
        kind="toolchain",
        layer=Layer.GUEST,
        summary=f"{name}: authored with {version_line}" + (f" — {era}" if era else ""),
        detail={
            "from": name,
            "director_version": version_line,
            "era_hint": era,
            "via": "projectorrays-version",
        },
        evidence="projectorrays version",
        source_tool="director-deep-read (ProjectorRays)",
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _script_inventory_finding(
    target: str, inventory: list[dict[str, object]], casts: list[dict[str, object]]
) -> Finding:
    """The movie's script/event surface — deterministic structure the think model plans from."""
    name = Path(target).name
    handlers: list[str] = []
    for e in inventory:
        for h in cast("list[str]", e.get("handlers", []) or []):
            if h not in handlers:
                handlers.append(h)
    by_type: dict[str, int] = {}
    for e in inventory:
        t = str(e.get("script_type", "Script"))
        by_type[t] = by_type.get(t, 0) + 1
    slim = [
        {k: v for k, v in e.items() if k in ("cast", "script_type", "member", "name", "handlers")}
        for e in inventory[:_INVENTORY_CAP]
    ]
    return Finding(
        kind="dependency",
        layer=Layer.GUEST,
        summary=(
            f"{name}: {len(inventory)} Lingo script(s) "
            f"({', '.join(f'{n} {t}' for t, n in sorted(by_type.items()))}) — "
            f"{len(handlers)} distinct handler(s)"
        ),
        detail={
            "from": name,
            "script_counts": by_type,
            "scripts": slim,
            "handlers": handlers[:_HANDLERS_TOTAL_CAP],
            "casts": [c["name"] for c in casts] or None,
            "via": "projectorrays-scripts",
        },
        evidence="ProjectorRays --dump-scripts tree (script type/number/name per cast member)",
        source_tool="director-deep-read (ProjectorRays)",
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _external_cast_findings(target: str, casts: list[dict[str, object]]) -> list[Finding]:
    """External-cast linkage from the MCsL — each non-empty ``filePath`` is a hard ``reads`` edge."""
    external = [c for c in casts if c.get("file_path")]
    if not external:
        return []
    name = Path(target).name
    return [
        Finding(
            kind="file-reference",
            layer=Layer.GUEST,
            summary=f"{name} mounts {len(external)} external cast file(s) (MCsL)",
            detail={
                "from": name,
                "references": [str(c["file_path"]) for c in external][:50],
                "external_casts": external[:50],
                "via": "mcsl",
            },
            evidence="ProjectorRays --dump-json MCsL chunk (movie cast list)",
            source_tool="director-deep-read (ProjectorRays)",
            confidence=Confidence.HIGH,
            target_path=target,
        )
    ]


def _director_run_mode(kb: IntakeReport) -> str:
    """The Director work's RUN MODE, from the detectors (``director_cast`` projector marker /
    ``runtime-dispatch`` label) — NEVER re-derived from a file extension (the generalization guard).

    A Director *projector* is the standalone run vehicle (raw_socket net Xtras); a bare Shockwave
    ``.dcr``/``.dxr`` with no projector is a browser *plugin* (proxy_aware — the browser mediates).
    So a projector signal WINS if present; otherwise a plugin/browser label decides; else ``unknown``
    (the net-block transport then falls back to the API kind). Reuses ``net_probe.run_mode_from_runtime``
    over the director-family findings only, so a sibling Flash projector can't mislabel a Director work.
    """
    modes: set[str] = set()
    for f in kb.findings:
        # director_cast tags a carved projector explicitly — an unambiguous Director run-mode signal.
        if f.detail.get("kind") == "projector":
            modes.add("projector")
        # the runtime dispatch's director/shockwave label/engine carries the run-mode word (bundled
        # projector / Shockwave plugin). Scope to director-family so a Flash finding can't leak in.
        blob = " ".join(
            str(f.detail.get(k, "")) for k in ("runtime", "suggested_engine", "identified", "basis")
        ).lower()
        if "director" in blob or "shockwave" in blob or "lingo" in blob:
            m = net_probe.run_mode_from_runtime(blob)
            if m != "unknown":
                modes.add(m)
    if "projector" in modes:
        return "projector"
    for hosted in ("plugin", "browser", "applet"):
        if hosted in modes:
            return hosted
    return "unknown"


def _net_probe_findings(target: str, src: str, run_mode: str = "unknown") -> list[Finding]:
    """Neutral ``net_call_blocks`` finding over the DECOMPILED source (runtime ``lingo``).

    Same contract as the cast-string scan, but over clean recovered Lingo — computed endpoint
    expressions survive decompilation intact, so the LLM sees the real construction. Never raises.
    """
    if not src:
        return []
    try:
        blocks = net_probe.find_net_call_blocks(src, "lingo", run_mode=run_mode)
    except Exception as exc:
        _log.warning(
            "director net_probe hunt over decompiled Lingo failed for %s: %s",
            Path(target).name,
            exc,
        )
        return []
    if not blocks:
        return []
    name = Path(target).name
    detail: dict[str, object] = {
        "signal": "capability",
        "identified": "Director net access (net-Lingo operations)",
        "reaches_network": True,
        "via": "lingo-source",
        "run_mode": run_mode,  # projector→raw_socket / plugin→proxy_aware (the generalization guard)
        "net_call_blocks": blocks,  # each block carries a raw_socket/proxy_aware transport hint
        "needs_llm_opinion": True,
    }
    # netError branches in the recovered Lingo are a FETCH-FAILURE diagnostic (4165 = object-not-found
    # / live 429; 4146 = can't-connect), NOT a decode/parse bug — surface them so the analyst reads a
    # dead backend as the cause (the dead-backend retrospective: the transport was IN the decompiled Lingo).
    err_hints = net_probe.net_error_hints(src)
    if err_hints:
        detail["net_error_hints"] = err_hints
    return [
        Finding(
            kind="dependency",
            layer=Layer.NETWORK,
            summary=(
                f"{name}: network-active Lingo — {len(blocks)} net-operation site(s) in "
                f"decompiled source (endpoints need LLM interpretation)"
            ),
            detail=detail,
            evidence="net_probe hunt (lingo) over ProjectorRays-decompiled source",
            source_tool="director-deep-read (net_probe)",
            confidence=Confidence.MEDIUM,
            target_path=target,
        )
    ]


def _lingo_source_to_findings(target: str, src: str) -> list[Finding]:
    """ProjectorRays-decompiled Lingo → endpoint (URL/net-Lingo) + referenced-file Findings."""
    if not src:
        return []
    name = Path(target).name
    findings: list[Finding] = []
    urls = sorted({u for u in _URL_RE.findall(src) if len(u) > len("http://")})
    net_lingo = bool(_NETLINGO_RE.search(src))
    for url in urls:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"endpoint in {name} (ProjectorRays/Lingo): {url}",
                detail={
                    "url": url,
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive",
                    "via": "lingo",
                },
                evidence="ProjectorRays decompiled Lingo",
                source_tool="director-deep-read (ProjectorRays)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    if net_lingo and not urls:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"{name}: net-Lingo handler(s) present (gotoNetPage/getNetText) — endpoint(s) computed at runtime",
                detail={
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive",
                    "via": "lingo",
                },
                evidence="ProjectorRays decompiled Lingo (net handlers)",
                source_tool="director-deep-read (ProjectorRays)",
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
    refs = sorted(
        {
            m.strip()
            for m in _FILE_RE.findall(src)
            if Path(m.strip()).suffix.lower() in _REF_EXTS
            and Path(m.strip()).name.lower() != name.lower()
        }
    )
    if refs:
        findings.append(
            Finding(
                kind="file-reference",
                layer=Layer.GUEST,
                summary=f"{name} references {len(refs)} cast/asset file(s) (ProjectorRays/Lingo)",
                detail={"from": name, "references": refs[:50], "via": "lingo"},
                evidence="ProjectorRays decompiled Lingo",
                source_tool="director-deep-read (ProjectorRays)",
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
    return findings


def _write_report(
    target: str,
    root: Path,
    version_line: str,
    inventory: list[dict[str, object]],
    casts: list[dict[str, object]],
    src: str,
) -> Finding:
    """Write ``analysis/director/<artifact>/director-report.json`` (atomic) + pointer Finding.

    The per-movie deterministic deliverable the runbook/rvmc handoff reads: authoring era, script
    + handler surface, cast linkage, endpoints. Degrades to what the harvest found — written even
    when ProjectorRays produced nothing (then it documents THAT).
    """
    name = Path(target).name
    era = _director_era(version_line)
    urls = sorted({u for u in _URL_RE.findall(src) if len(u) > len("http://")}) if src else []
    handlers: list[str] = []
    for e in inventory:
        for h in cast("list[str]", e.get("handlers", []) or []):
            if h not in handlers:
                handlers.append(h)
    declared_xtras: dict[str, str] = {}
    for m in _XTRA_FILE_RE.findall(_read_cast_corpus(target)):
        declared_xtras.setdefault(m.strip().lower(), m.strip())
    used_xtras = sorted({m for m in _XTRA_USE_RE.findall(src)}) if src else []
    report = {
        "artifact": name,
        "director_version": version_line or None,
        "era_hint": era or None,
        "casts": casts,
        "external_casts": [c for c in casts if c.get("file_path")],
        "script_count": len(inventory),
        "lingo_source_count": sum(1 for e in inventory if e.get("source")),
        "scripts": [
            {k: v for k, v in e.items() if k != "bytecode_asm"} for e in inventory[:_INVENTORY_CAP]
        ],
        "handlers": handlers[:_HANDLERS_TOTAL_CAP],
        "urls": urls,
        "net_lingo_present": bool(_NETLINGO_RE.search(src)) if src else False,
        "xtras": {
            "declared": list(declared_xtras.values())[:_XTRAS_CAP],
            "used_in_source": used_xtras[:_XTRAS_CAP],
        },
        "run_recipe_hints": {
            "authoring_tool": version_line or None,
            "era_os_hint": era or None,
            "xtras_install": list(declared_xtras.values())[:_XTRAS_CAP],
            "note": "install the period Director runtime / Shockwave player matching the authoring "
            "release; external casts must sit at their referenced paths; the listed Xtras must be "
            "present in the runtime's Xtras dir",
        },
        "source_root": str(root / "prays"),
    }
    report_path = root / "director-report.json"
    write_text_atomic(report_path, json.dumps(report, indent=2, sort_keys=True, default=str))
    return Finding(
        kind="artifact",
        layer=Layer.GUEST,
        summary=f"{name}: director-report.json written",
        detail={
            "from": name,
            "report_path": str(report_path),
            "director_version": version_line or None,
            "run_recipe_hints": report["run_recipe_hints"],
            "via": "director-report",
        },
        evidence=f"director-report.json persisted to {report_path}",
        source_tool="director-deep-read (report)",
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _flag(target: str, reason: str) -> Finding:
    return Finding(
        kind="re-deep-read",
        layer=Layer.GUEST,
        summary=f"director deep-read note for {Path(target).name}: {reason}",
        detail={
            "target": Path(target).name,
            "status": "flagged",
            "runtime": "director",
            "deep_reader": "ProjectorRays (Lingo decompile)",
            "reason": reason,
        },
        evidence="director-deep-read (degraded)",
        source_tool="director-deep-read (degraded)",
        confidence=Confidence.LOW,
        target_path=target,
    )


def build_director_deep_reader(url: str | None) -> DirectorDeepReader:
    """Build the Director deep-reader bound to the configured side-car URL (or none)."""
    return DirectorDeepReader(url)


__all__ = ["DirectorDeepReader", "build_director_deep_reader"]
