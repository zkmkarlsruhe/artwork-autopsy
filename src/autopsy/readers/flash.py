"""The ``FlashDeepReader`` — runtime-routed deep-read for Macromedia/Adobe Flash (``.swf``).

A ``.swf`` is not a PE/ELF, so Ghidra gives nothing; the useful decompile is JPEXS **FFDec**, which
turns the tag stream's ActionScript bytecode back into readable AS2/AS3 source and surfaces the
actual runtime behaviour — ``navigateToURL``/``loadMovie``/``getURL``/``URLLoader`` endpoints. Those
become ``dead-link`` Findings the conservator can act on (proxy / stub / serve-from-archive), exactly
like the other deep-readers in this package.

FFDec is a JVM tool, so (like :class:`~autopsy.readers.java.JavaDeepReader` and
:class:`~autopsy.readers.director.DirectorDeepReader`) it runs in a deep-read SIDE-CAR; the reader
shells INTO it via ``docker exec`` over the shared workspace and PERSISTS the exported
ActionScript under the drive's ``analysis/flash/<artifact>/export/`` (never /tmp — the analyst
greps/reads it there). A pure-Python SWF header + tag-stream pass ALWAYS runs first
(signature/version/compression, stage RECT, frame rate/count, AVM1-vs-AVM2, and a raw byte-scan
for URL-like strings + ``.swf``/``.flv`` references), so a Flash work yields *some* structural
fact even when the side-car is absent — then the FFDec decompile degrades to a flagged note (the
existing graceful-degradation contract).

Lives in ``reason/`` and imports NO ``pydantic_ai`` (charter rule #1).
"""

from __future__ import annotations

import logging
import re
import struct
import zlib
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.phases.causal import record_decompile_results
from autopsy.readers import net_probe
from autopsy.readers._analysis_root import analysis_root, read_tree_text
from autopsy.readers._sidecar_client import decompile, sidecar_availability

_log = logging.getLogger(__name__)

_SIDECAR_TIMEOUT_S = 240.0
_MAX_FILE_READ = 64 * 1024 * 1024
_MAX_DECOMPRESSED = 16 * 1024 * 1024
_MAX_TAG_ITER = 200_000

_SIG_COMPRESSION = {b"FWS": "none", b"CWS": "zlib", b"ZWS": "lzma"}

#: SWF tag codes that identify the ActionScript era (SWF spec §2).
_TAG_DO_ACTION = 12
_TAG_DO_ABC_DEPRECATED = 72
_TAG_DO_ABC = 82
_TAG_END = 0

_URL_RE = re.compile(rb"\b(?:https?|rtmp)://[^\s\"'<>)\]\x00]+", re.IGNORECASE)
_MEDIA_REF_RE = re.compile(rb"[\w\-./]{1,200}\.(?:swf|flv)\b", re.IGNORECASE)

_URL_RE_TXT = re.compile(r"\b(?:https?|rtmp)://[^\s\"'<>)\]]+", re.IGNORECASE)
_AS_NET_RE = re.compile(
    r"\b(?:navigateToURL|loadMovie(?:Num)?|getURL|URLLoader|URLRequest)\b", re.IGNORECASE
)


class _BitReader:
    """MSB-first bit reader over ``data`` starting at ``start_byte`` — for the SWF ``RECT`` field."""

    def __init__(self, data: bytes, start_byte: int = 0) -> None:
        self._data = data
        self._byte_pos = start_byte
        self._bit_pos = 0

    def read_bits(self, n: int) -> int:
        value = 0
        for _ in range(n):
            if self._byte_pos >= len(self._data):
                raise ValueError("bit reader ran past end of data")
            byte = self._data[self._byte_pos]
            bit = (byte >> (7 - self._bit_pos)) & 1
            value = (value << 1) | bit
            self._bit_pos += 1
            if self._bit_pos == 8:
                self._bit_pos = 0
                self._byte_pos += 1
        return value

    def read_sbits(self, n: int) -> int:
        if n == 0:
            return 0
        value = self.read_bits(n)
        if value & (1 << (n - 1)):
            value -= 1 << n
        return value

    def align(self) -> int:
        """Skip to the next byte boundary; returns the resulting byte offset."""
        if self._bit_pos:
            self._bit_pos = 0
            self._byte_pos += 1
        return self._byte_pos


class FlashDeepReader:
    """Deep-read a ``.swf`` → Findings (SWF header/tag scan + FFDec ActionScript decompile).

    The header/tag-stream pass (pure Python) always runs. FFDec runs in the configured side-car via
    an HTTP POST (``_sidecar_client.decompile``); when the URL is unset/unreachable the reader still
    returns the structural fact and flags the missing ActionScript decompile — it NEVER raises into
    the deterministic pipeline (charter guard).
    """

    def __init__(self, url: str | None) -> None:
        self._url = url

    @property
    def available(self) -> bool:
        return bool(self._url)

    @property
    def availability(self) -> tuple[bool, str]:
        """``(available?, reason)`` for the FFDec side-car (the router's per-runtime map)."""
        return sidecar_availability(self._url)

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        avail, why = self.availability
        _log.info(
            "flash deep-read on %s (side-car %s: %s)",
            Path(target).name,
            "available" if avail else "unavailable",
            why,
        )
        findings: list[Finding] = []
        try:
            findings += _swf_header_findings(target)
        except Exception as exc:
            _log.warning("flash SWF header/tag scan failed for %s: %s", Path(target).name, exc)
            findings.append(_flag(target, f"SWF header/tag scan failed: {exc}"))
        if self.available:
            try:
                findings += await self._ffdec_findings(target)
            except Exception as exc:  # side-car unreachable — DEGRADE, never crash
                _log.warning("flash side-car unreachable for %s: %s", Path(target).name, exc)
                findings.append(_flag(target, f"side-car unreachable: {exc}"))
        else:
            _log.warning(
                "flash side-car absent for %s — FFDec ActionScript decompile deferred (%s)",
                Path(target).name,
                why,
            )
            findings.append(
                _flag(
                    target,
                    "FFDec (ActionScript decompile) deferred — no Flash deep-read side-car "
                    "(set sidecars.flash_deep_read_url)",
                )
            )
        record_decompile_results(kb, findings)
        _log.info("flash deep-read on %s produced %d finding(s)", Path(target).name, len(findings))
        return findings

    async def _ffdec_findings(self, target: str) -> list[Finding]:
        """POST the SWF to the FFDec side-car → PERSISTED ActionScript tree → Findings.

        The side-car runs ``ffdec -export script`` and returns the recovered ``.as`` tree as a tar;
        the client extracts it into ``analysis/flash/<artifact>/export/`` (cleared first), which is
        harvested HOST-side (bounded) and scanned for URLs and network-API calls. No shared mount, no
        ``docker exec`` — the harvest is unchanged and works from a bare CLI.
        """
        assert self._url is not None
        outdir = analysis_root(target, "flash") / "export"
        res = await decompile(
            self._url, target, "flash", outdir=outdir, timeout=_SIDECAR_TIMEOUT_S + 60.0
        )
        src, as_files = read_tree_text(outdir, ("*.as",), _MAX_DECOMPRESSED)

        # ActionScript BEHAVIOURS + causal ENDPOINTS are lifted centrally by the pipeline's
        # ``_causal_phase`` over the persisted ``.as`` export (``detail['outdir']`` = outdir), after all
        # decompilers finish — one query-first codesem pass per decompiled tree, not inline here.
        return [
            _decompile_finding(target, outdir, as_files, src),
            *_actionscript_to_findings(target, src),
            *_net_probe_findings(
                target,
                src,
                via="actionscript",
                evidence="net_probe hunt (flash) over FFDec ActionScript",
            ),
            *_authored_findings(target, res.meta, "flash-deep-read"),
        ]


# ---------------------------------------------------------------------------
# Pure-Python SWF header + tag-stream scan (always runs)
# ---------------------------------------------------------------------------


def _swf_header_findings(target: str) -> list[Finding]:
    """Parse the SWF signature/version/RECT/frame-rate/frame-count + tag stream (pure Python)."""
    try:
        with open(target, "rb") as fh:
            data = fh.read(_MAX_FILE_READ)
    except OSError:
        return []
    if len(data) < 8 or data[:3] not in _SIG_COMPRESSION:
        return []

    sig = data[:3]
    version = data[3]
    file_length = struct.unpack_from("<I", data, 4)[0]
    compression = _SIG_COMPRESSION[sig]

    if sig == b"ZWS":
        # LZMA body — deep tag parse is optional/skipped (SWF spec §2 LZMA header differs from
        # the plain zlib-deflate CWS body); still yield the header-only fact.
        return [
            _header_finding(
                target, version, compression, file_length, None, None, None, None, "unknown"
            )
        ]

    if sig == b"CWS":
        try:
            body = _zlib_decompress_capped(data[8:], _MAX_DECOMPRESSED)
        except zlib.error as exc:
            _log.warning("flash CWS body zlib-decompress failed for %s: %s", Path(target).name, exc)
            return [
                _header_finding(
                    target, version, compression, file_length, None, None, None, None, "unknown"
                ),
                _flag(target, f"CWS body zlib-decompress failed: {exc}"),
            ]
    else:  # FWS
        body = data[8:]

    try:
        reader = _BitReader(body)
        nbits = reader.read_bits(5)
        xmin = reader.read_sbits(nbits)
        xmax = reader.read_sbits(nbits)
        ymin = reader.read_sbits(nbits)
        ymax = reader.read_sbits(nbits)
        byte_pos = reader.align()
        frame_rate = struct.unpack_from("<H", body, byte_pos)[0] / 256.0
        frame_count = struct.unpack_from("<H", body, byte_pos + 2)[0]
        tags_start = byte_pos + 4
    except (ValueError, struct.error) as exc:
        _log.warning("flash RECT/frame-header parse failed for %s: %s", Path(target).name, exc)
        return [
            _header_finding(
                target, version, compression, file_length, None, None, None, None, "unknown"
            ),
            _flag(target, f"RECT/frame-header parse failed: {exc}"),
        ]

    width_px = (xmax - xmin) / 20.0
    height_px = (ymax - ymin) / 20.0

    tag_codes = _scan_tag_codes(body, tags_start)
    if _TAG_DO_ABC in tag_codes or _TAG_DO_ABC_DEPRECATED in tag_codes:
        avm = "avm2"
    elif _TAG_DO_ACTION in tag_codes:
        avm = "avm1"
    else:
        avm = "unknown"

    findings = [
        _header_finding(
            target,
            version,
            compression,
            file_length,
            width_px,
            height_px,
            frame_rate,
            frame_count,
            avm,
        )
    ]
    findings += _dead_link_findings(target, body)
    # Hunt basic network-operation primitives in the decompressed tag stream (raw SWF strings) — the
    # generic net_probe pass that also runs on FFDec source, so a network-active SWF surfaces its
    # operation sites for the LLM even when no side-car decompile is available.
    findings += _net_probe_findings(
        target,
        body.decode("latin-1", "ignore"),
        via="swf-strings",
        evidence="net_probe hunt (flash) over decompressed SWF tag-stream strings",
    )
    return findings


def _header_finding(
    target: str,
    version: int,
    compression: str,
    file_length: int,
    width_px: float | None,
    height_px: float | None,
    frame_rate: float | None,
    frame_count: int | None,
    avm: str,
) -> Finding:
    name = Path(target).name
    if width_px is not None and height_px is not None and frame_rate is not None:
        dims = f"{width_px:g}x{height_px:g}px @ {frame_rate:.2f}fps, {frame_count} frames, "
    else:
        dims = ""
    return Finding(
        kind="dependency",
        layer=Layer.GUEST,
        summary=f"{name}: SWF v{version} ({compression}), {dims}{avm}",
        detail={
            "from": name,
            "format": "swf",
            "version": version,
            "compression": compression,
            "declared_file_length": file_length,
            "stage_width_px": width_px,
            "stage_height_px": height_px,
            "frame_rate": frame_rate,
            "frame_count": frame_count,
            "avm": avm,
            "via": "swf-header",
        },
        evidence="SWF header + RECT + tag-code scan",
        source_tool="flash-deep-read (swf-header)",
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _zlib_decompress_capped(raw: bytes, cap: int) -> bytes:
    """Zlib-decompress ``raw`` but stop after ``cap`` output bytes (zip-bomb guard)."""
    decompressor = zlib.decompressobj()
    return decompressor.decompress(raw, cap)


def _scan_tag_codes(body: bytes, start: int) -> set[int]:
    """Walk the SWF tag stream from ``start``, collecting the set of tag codes seen."""
    tag_codes: set[int] = set()
    pos = start
    n = len(body)
    for _ in range(_MAX_TAG_ITER):
        if pos + 2 > n:
            break
        tag_and_len = struct.unpack_from("<H", body, pos)[0]
        pos += 2
        tag_code = tag_and_len >> 6
        tag_len = tag_and_len & 0x3F
        if tag_len == 0x3F:
            if pos + 4 > n:
                break
            tag_len = struct.unpack_from("<I", body, pos)[0]
            pos += 4
        tag_codes.add(tag_code)
        if tag_code == _TAG_END:
            break
        pos += tag_len
        if pos > n:
            break
    return tag_codes


def _dead_link_findings(target: str, body: bytes) -> list[Finding]:
    """Raw byte-scan of the decompressed body for URL-like strings + ``.swf``/``.flv`` references."""
    name = Path(target).name
    findings: list[Finding] = []
    urls = sorted({m.decode("latin-1", "replace") for m in _URL_RE.findall(body)})
    for url in urls:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"endpoint in {name} (SWF body scan): {url}",
                detail={
                    "url": url,
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive",
                    "via": "swf-header",
                },
                evidence="SWF decompressed-body byte scan (URL-like strings)",
                source_tool="flash-deep-read (swf-header)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    refs = sorted({m.decode("latin-1", "replace") for m in _MEDIA_REF_RE.findall(body)} - set(urls))
    refs = [r for r in refs if r.lower() != name.lower()]
    if refs:
        # LOCAL sub-movie / video references — the loadMovie/loadMovieNum targets a Flash work composes
        # itself from (a main SWF loading buffalo.swf / dove.swf / …). Emit as a file-reference so the
        # run-graph fold links each to its bundle member: a Flash composition becomes a connected scene
        # graph, not a wall of orphans. The graph fold only links refs that resolve to a real member,
        # so a stray external .swf fragment is ignored; genuinely EXTERNAL .swf URLs are already
        # captured as dead-link above (their full URL is in ``urls``).
        findings.append(
            Finding(
                kind="file-reference",
                layer=Layer.GUEST,
                summary=f"{name} references {len(refs)} movie/asset file(s) (SWF body scan)",
                detail={"from": name, "references": refs, "via": "swf-media-ref"},
                evidence="SWF decompressed-body byte scan (.swf/.flv reference)",
                source_tool="flash-deep-read (swf-header)",
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
    return findings


# ---------------------------------------------------------------------------
# FFDec-decompiled ActionScript -> Findings
# ---------------------------------------------------------------------------


def _decompile_finding(target: str, outdir: Path, as_files: int, src: str) -> Finding:
    """The FFDec export outcome + persisted-tree pointer (mirrors java's per-tool Finding)."""
    name = Path(target).name
    ok = as_files > 0 and bool(src.strip())
    return Finding(
        kind="decompile",
        layer=Layer.GUEST,
        summary=f"{name}: FFDec → {as_files} .as file(s) in {outdir.name}/",
        detail={
            "from": name,
            "tool": "FFDec",
            "outdir": str(outdir),
            "as_files": as_files,
            "status": "ok" if ok else "empty",
            "via": "ffdec",
        },
        evidence=f"FFDec script export persisted to {outdir}",
        source_tool="flash-deep-read (FFDec)",
        confidence=Confidence.HIGH if ok else Confidence.LOW,
        target_path=target,
    )


def _actionscript_to_findings(target: str, src: str) -> list[Finding]:
    """FFDec-decompiled ActionScript source → endpoint (URL/network-API) Findings."""
    if not src:
        return []
    name = Path(target).name
    findings: list[Finding] = []
    urls = sorted({u for u in _URL_RE_TXT.findall(src) if len(u) > len("http://")})
    net_calls = bool(_AS_NET_RE.search(src))
    for url in urls:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"endpoint in {name} (FFDec/ActionScript): {url}",
                detail={
                    "url": url,
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive",
                    "via": "actionscript",
                },
                evidence="FFDec decompiled ActionScript",
                source_tool="flash-deep-read (FFDec)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    if net_calls and not urls:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=(
                    f"{name}: network API call(s) present (navigateToURL/loadMovie/getURL/"
                    "URLLoader) — endpoint(s) computed at runtime"
                ),
                detail={
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive",
                    "via": "actionscript",
                },
                evidence="FFDec decompiled ActionScript (network API calls)",
                source_tool="flash-deep-read (FFDec)",
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
    return findings


def _net_probe_findings(target: str, text: str, *, via: str, evidence: str) -> list[Finding]:
    """Neutral ``net_call_blocks`` finding from the shared net_probe hunt (runtime ``flash``).

    Generic net-operation primitives only (no URL/host regex): the surrounding ActionScript is lifted
    per call site and handed to the LLM, which extracts endpoints itself (including runtime-built ones
    with no literal to match). Never raises — degrades to nothing.
    """
    try:
        blocks = net_probe.find_net_call_blocks(text, "flash")
    except Exception as exc:
        _log.warning("flash net_probe hunt (%s) failed for %s: %s", via, Path(target).name, exc)
        return []
    if not blocks:
        return []
    name = Path(target).name
    return [
        Finding(
            kind="dependency",
            layer=Layer.NETWORK,
            summary=(
                f"{name}: network-active Flash — {len(blocks)} net-operation site(s) "
                f"(endpoints need LLM interpretation)"
            ),
            detail={
                "signal": "capability",
                "identified": "Flash net access (flash.net / URLLoader / Socket / navigateToURL)",
                "reaches_network": True,
                "via": via,
                "net_call_blocks": blocks,
                "needs_llm_opinion": True,
            },
            evidence=evidence,
            source_tool="flash-deep-read (net_probe)",
            confidence=Confidence.MEDIUM,
            target_path=target,
        )
    ]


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
        summary=f"flash deep-read note for {Path(target).name}: {reason}",
        detail={
            "target": Path(target).name,
            "status": "flagged",
            "runtime": "flash",
            "deep_reader": "FFDec (ActionScript decompile)",
            "reason": reason,
        },
        evidence="flash-deep-read (degraded)",
        source_tool="flash-deep-read (degraded)",
        confidence=Confidence.LOW,
        target_path=target,
    )


def build_flash_deep_reader(url: str | None) -> FlashDeepReader:
    """Build the Flash deep-reader bound to the configured side-car URL (or none)."""
    return FlashDeepReader(url)


__all__ = ["FlashDeepReader", "build_flash_deep_reader"]
