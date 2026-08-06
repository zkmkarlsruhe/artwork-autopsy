"""The ``HyperCardDeepReader`` — a PURE-PYTHON deep-read for classic HyperCard stacks.

A HyperCard stack is a classic-Mac work whose logic lives in **HyperTalk** scripts embedded in the
DATA fork. There is no cross-platform open decompiler to shell into (unlike Ghidra/JADX/FFDec), so
the right "decompile" here is to parse the stack binary format OURSELVES — the format is documented in
reverse-engineering write-ups (PierreLorenzi/HyperCardPreview, uliwitness/stackimport, KreativeKorp)
and is stable enough to walk with ``struct``. This turns a HyperCard net.art / CD-ROM work from a
generic "flag it" note into real structure + script + network-capability Findings.

What it extracts (defensively, bounded — stacks can be large or hostile):

  * **STAK block header** (the first block): stack format/version, card count, background count,
    total data-fork size → a ``runtime`` Finding (module_id ``hypercard``).
  * **Block directory**: walk the typed block stream (``STAK``/``MAST``/``LIST``/``PAGE``/``CARD``/
    ``BKGD``/``BMAP``/``STBL``/``FREE``/``TAIL`` …), counting the ``CARD``/``BKGD`` blocks as a
    cross-check on the header.
  * **HyperTalk scripts**: HyperCard stores each object's script as a trailing MacRoman string in its
    ``STAK``/``BKGD``/``CARD`` block. Rather than chase the fragile per-format script offset, we scan
    the printable runs and keep the ones that carry HyperTalk handlers (``on mouseUp`` / ``function
    …``) — version-independent and never fooled by binary noise. Handler names are surfaced.
  * **Capabilities / dependencies**: net.art HyperCard reaches the network via **XCMD/XFCN** external
    commands (``URLDownLoad``, socket/MacTCP/Open-Transport XCMDs, ``open url``, ``tell application
    "Netscape"``). Those become ``capability``/``dependency`` Findings; embedded URLs become
    ``dead-link`` Findings the conservator can proxy/serve-from-archive.

The stack DATA fork may arrive inside a MacBinary / AppleSingle / AppleDouble carrier (or as a raw
data fork on a non-Mac FS with no extension at all), so we reuse ``static.tools.mac_resource``'s
carrier magic/heuristics to unwrap to the raw fork first. Detection is GENERAL — the ``STAK`` magic at
block-header offset 4 after carrier unwrap, NOT the filename.

Pure stdlib ``struct`` — no side-car, ``available`` is always True. Never raises into the
deterministic pipeline (charter guard): every parse is bounded + guarded, a failure degrades to a
flagged note and the pipeline continues. Lives in ``reason/`` and imports NO ``pydantic_ai``
(charter rule #1).
"""

from __future__ import annotations

import json
import logging
import re
import shutil
import struct
from pathlib import Path

from autopsy.atomicio import write_text_atomic
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.phases.causal import record_decompile_results
from autopsy.readers import net_probe
from autopsy.readers._analysis_root import analysis_root
from autopsy.static.tools.mac_resource import (
    _APPLEDOUBLE_MAGIC,
    _APPLESINGLE_MAGIC,
    _looks_like_macbinary,
)

_log = logging.getLogger(__name__)

_SRC = "hypercard-deep-read (python/struct)"

#: Hard read cap — a stack can be large/hostile; bound the whole-file read (same discipline as the
#: other pure-Python readers). 64 MiB comfortably covers even huge multimedia stacks.
_MAX_READ = 64 * 1024 * 1024

#: The generic block header is 16 bytes: u32 size, 4CC type, s32 id, u32 filler(=0).
_BLOCK_HEADER = 16
_STAK_MAGIC = b"STAK"

#: Every classic HyperCard block type (4CC). Used to sanity-check the block walk + report the mix.
_BLOCK_TYPES = frozenset(
    {
        b"STAK",
        b"MAST",
        b"LIST",
        b"PAGE",
        b"CARD",
        b"BKGD",
        b"BMAP",
        b"STBL",
        b"FTBL",
        b"PRNT",
        b"PRST",
        b"PRFT",
        b"FREE",
        b"TAIL",
    }
)

#: STAK-header field offsets (big-endian), from the common 16-byte block header onward
#: (PierreLorenzi/HyperCardPreview StackFormat.md; KreativeKorp HC file-format guide).
_OFF_FORMAT = 0x10  # u32 stack format/version (1-10)
_OFF_TOTAL_SIZE = 0x14  # u32 total data-fork size
_OFF_BKGND_COUNT = 0x24  # u32 number of backgrounds
_OFF_CARD_COUNT = 0x2C  # u32 number of cards
_OFF_PASSWORD_HASH = 0x44  # u32 password hash (0 → no Private-Access password)

#: Sanity caps on the walk / extraction — a corrupt or hostile stack must never spin or OOM.
_MAX_BLOCKS = 500_000
_MAX_SCRIPTS = 5_000
_MAX_SCRIPT_CHARS = 64 * 1024  # per-script cap surfaced into a Finding
_MAX_HANDLERS = 200

#: A printable run in a stack (HyperTalk uses CR (0x0D) as its line separator, not LF).
_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e\x09\x0d\x0a]{12,}")
#: A HyperTalk handler head — the distinctive marker that a printable run IS a script.
_HANDLER_RE = re.compile(r"(?im)(?:^|[\r\n])[ \t]*(on|function)[ \t]+([A-Za-z_][A-Za-z0-9_]*)")
_URL_RE = re.compile(rb"\b(?:https?|ftp|gopher|rtsp)://[^\s\"'<>)\]\x00\r\n]{3,300}", re.IGNORECASE)

#: Known network-capable XCMD/XFCN external commands + HyperTalk net idioms (lowercased needles).
#: net.art HyperCard talked to the net through these externals; their presence is identity-defining.
_NET_XCMDS: tuple[str, ...] = (
    "urldownload",
    "sockets",
    "tcpsocket",
    "tcpstream",
    "mactcp",
    "open transport",
    "ottcp",
    "icetee",
    "geturl",
    "postpage",
    "gethttp",
    "httpd",
    "urlloader",
    "gethostbyname",
    "internet config",
    "netscape",
)
#: HyperTalk source idioms that mean "this stack goes to the network at runtime".
_NET_IDIOMS: tuple[str, ...] = (
    "open url",
    "go to url",
    'tell application "netscape"',
    'tell application "internet',
    "do shell",
)


# ---------------------------------------------------------------------------
# Carrier unwrap → the raw stack DATA fork (reuses mac_resource carrier logic)
# ---------------------------------------------------------------------------


def _apple_data_fork(data: bytes) -> bytes | None:
    """AppleDouble/AppleSingle: return the DATA-fork entry (entryID 1), or ``None`` if absent.

    Header: u32 magic, u32 version, 16-byte filler, u16 entry-count, then
    ``[u32 entryID][u32 offset][u32 length]`` per entry. entryID 1 = data fork (where the STAK lives).
    An AppleDouble ``._file`` sidecar carries only the resource fork, so this returns ``None`` there.
    """
    if len(data) < 26:
        return None
    (num_entries,) = struct.unpack_from(">H", data, 24)
    num_entries = min(num_entries, 64)  # sanity cap (mirrors mac_resource)
    for i in range(num_entries):
        off = 26 + i * 12
        if off + 12 > len(data):
            break
        entry_id, entry_offset, entry_length = struct.unpack_from(">III", data, off)
        if entry_id == 1 and 0 <= entry_offset <= len(data):  # data fork
            return data[entry_offset : entry_offset + entry_length]
    return None


def _macbinary_data_fork(data: bytes) -> bytes | None:
    """MacBinary I/II: the data fork is the 128-byte-header-followed region; length u32 BE @83."""
    if len(data) < 128:
        return None
    (data_len,) = struct.unpack_from(">I", data, 83)
    return data[128 : 128 + data_len]


def _unwrap_to_data_fork(data: bytes) -> tuple[bytes, str]:
    """Unwrap whichever classic-Mac carrier wraps the stack → (data-fork bytes, carrier label).

    Falls back to the bytes as-is (``raw``) when no carrier magic matches — a data fork lifted off an
    HFS volume onto a non-Mac FS is exactly this bare case (often with NO extension).
    """
    try:
        if data[:4] in (_APPLEDOUBLE_MAGIC, _APPLESINGLE_MAGIC):
            carrier = "appledouble" if data[:4] == _APPLEDOUBLE_MAGIC else "applesingle"
            fork = _apple_data_fork(data)
            return (fork if fork else data, carrier)
        if _looks_like_macbinary(data):
            fork = _macbinary_data_fork(data)
            return (fork if fork else data, "macbinary")
    except (struct.error, IndexError) as exc:
        _log.debug("hypercard: carrier unwrap failed (%s) — treating as raw fork", exc)
        return data, "raw"
    return data, "raw"


def _has_stak_magic(fork: bytes) -> bool:
    """True if ``fork`` is (or begins with) a STAK block — the general HyperCard detector."""
    return fork[4:8] == _STAK_MAGIC or _STAK_MAGIC in fork[:16]


def looks_like_hypercard_stack(path: str) -> bool:
    """Cheap, bounded probe: does ``path`` (after carrier unwrap) start with a STAK block?

    Used by the deep-read router to send an UNTAGGED, extension-less stack to this reader on the
    ``STAK`` magic alone — HyperCard stacks routinely have no file extension. Never raises.
    """
    try:
        with open(path, "rb") as fh:
            head = fh.read(128 * 1024)
    except OSError as exc:
        _log.debug("hypercard: STAK probe could not read %s: %s", Path(path).name, exc)
        return False
    if not head:
        return False
    fork, _carrier = _unwrap_to_data_fork(head)
    return _has_stak_magic(fork)


# ---------------------------------------------------------------------------
# STAK header + block-directory walk
# ---------------------------------------------------------------------------


def _version_label(fmt: int) -> str:
    """Map the STAK ``format`` field (1-10) to a HyperCard-version label (obsolescence fact)."""
    if fmt <= 0:
        return "HyperCard (unknown stack format)"
    if fmt <= 7:
        return f"HyperCard 1.x (stack format {fmt})"
    if fmt == 8:
        return "HyperCard 2.0/2.1 (stack format 8)"
    if fmt == 9:
        return "HyperCard 2.2 (stack format 9)"
    return f"HyperCard 2.3/2.4+ (stack format {fmt})"


def _parse_stak_header(fork: bytes) -> dict[str, object]:
    """Parse the STAK block header at offset 0 → format/version, card/bg counts, size, protection.

    Bounded/guarded: a truncated header yields whatever fields fit; the caller never sees a raise.
    """
    hdr: dict[str, object] = {}

    def _u32(off: int) -> int | None:
        if off + 4 > len(fork):
            return None
        return struct.unpack_from(">I", fork, off)[0]

    fmt = _u32(_OFF_FORMAT)
    if fmt is not None:
        hdr["format"] = fmt
        hdr["version_label"] = _version_label(fmt)
    hdr["total_size"] = _u32(_OFF_TOTAL_SIZE)
    hdr["background_count"] = _u32(_OFF_BKGND_COUNT)
    hdr["card_count"] = _u32(_OFF_CARD_COUNT)
    pw = _u32(_OFF_PASSWORD_HASH)
    hdr["password_protected"] = bool(pw)
    return hdr


def _walk_blocks(fork: bytes) -> dict[str, int]:
    """Walk the typed block stream from offset 0 → {4CC: count}. Bounded; tolerant of corruption.

    Each block: u32 size (incl. the 16-byte header) + 4CC type at +4. We stop on an out-of-range
    size, an unknown-and-implausible type, or the iteration cap — returning what we found rather than
    raising (charter guard).
    """
    counts: dict[str, int] = {}
    pos = 0
    n = len(fork)
    for _ in range(_MAX_BLOCKS):
        if pos + _BLOCK_HEADER > n:
            break
        (size,) = struct.unpack_from(">I", fork, pos)
        btype = fork[pos + 4 : pos + 8]
        if btype not in _BLOCK_TYPES:
            break  # ran off the typed stream into non-block data
        key = btype.decode("ascii", "replace")
        counts[key] = counts.get(key, 0) + 1
        if btype == b"TAIL":
            break  # TAIL is the terminator block
        if size < _BLOCK_HEADER or pos + size > n:
            break  # bogus/truncated size — stop cleanly
        pos += size
    return counts


# ---------------------------------------------------------------------------
# HyperTalk script + capability extraction
# ---------------------------------------------------------------------------


def _extract_scripts(fork: bytes) -> list[str]:
    """Extract HyperTalk script texts from the fork by scanning printable runs for handlers.

    HyperCard stores each object's script as a trailing MacRoman string in its block. Chasing the
    exact per-format script offset is fragile across formats 1-10; instead we pull the printable runs
    and keep any that carry a HyperTalk handler head (``on X`` / ``function X``) — version-independent
    and robust to binary noise. Deduped + bounded.
    """
    scripts: list[str] = []
    seen: set[str] = set()
    for m in _PRINTABLE_RUN.finditer(fork):
        run = m.group().decode("mac_roman", "replace")
        if not _HANDLER_RE.search(run):
            continue
        text = run.strip()[:_MAX_SCRIPT_CHARS]
        key = text[:256]
        if key in seen:
            continue
        seen.add(key)
        scripts.append(text)
        if len(scripts) >= _MAX_SCRIPTS:
            break
    return scripts


def _handler_names(scripts: list[str]) -> list[str]:
    """Distinct handler names (``on mouseUp`` → ``mouseUp``) across all scripts, bounded/sorted."""
    names: set[str] = set()
    for s in scripts:
        for _kw, name in _HANDLER_RE.findall(s):
            names.add(name)
            if len(names) >= _MAX_HANDLERS:
                return sorted(names)
    return sorted(names)


def _network_signals(fork: bytes, scripts: list[str]) -> tuple[list[str], bool]:
    """Detect network-capable XCMD/XFCN externals + HyperTalk net idioms.

    Returns (matched XCMD/idiom labels, has_network). Scans the whole fork bytes (XCMD/XFCN names
    also live in the resource fork / are referenced by name in scripts) AND the decoded scripts.
    """
    hay = fork.decode("mac_roman", "replace").lower() + "\n" + "\n".join(scripts).lower()
    matched: list[str] = []
    for needle in _NET_XCMDS:
        if needle in hay:
            matched.append(needle)
    idioms = [idiom for idiom in _NET_IDIOMS if idiom in hay]
    matched += idioms
    return matched, bool(matched)


def _external_commands(full_file: bytes) -> bool:
    """Whether the file carries XCMD/XFCN external-command resources (in its resource fork)."""
    return b"XCMD" in full_file or b"XFCN" in full_file


# ---------------------------------------------------------------------------
# Script persistence (the FULL HyperTalk, on disk — the analyst greps/reads it there)
# ---------------------------------------------------------------------------


def _persist_scripts(target: str, scripts: list[str]) -> Finding:
    """Write EVERY extracted script UNTRUNCATED to ``analysis/hypercard/<artifact>/scripts/``.

    One ``<NNN>-<safe-name>.txt`` per script (named after its first handler) + an ``index.json``
    mapping file → handlers/size — so the analyst can grep/read the full HyperTalk instead of the
    4000-char Finding previews. Stale output from a prior run is cleared first (a rerun must not
    inherit old scripts). Returns the persisted-tree pointer Finding; the caller guards raises.
    """
    name = Path(target).name
    outdir = analysis_root(target, "hypercard") / "scripts"
    shutil.rmtree(outdir, ignore_errors=True)
    outdir.mkdir(parents=True, exist_ok=True)
    index: list[dict[str, object]] = []
    for i, script in enumerate(scripts, 1):
        handlers = _handler_names([script])
        stem = handlers[0] if handlers else "script"
        safe = "".join(c if (c.isalnum() or c in "._-") else "_" for c in stem)[:60] or "script"
        fname = f"{i:03d}-{safe}.txt"
        write_text_atomic(outdir / fname, script + "\n")
        index.append({"file": fname, "handlers": handlers, "chars": len(script)})
    write_text_atomic(outdir / "index.json", json.dumps(index, indent=2))
    return Finding(
        kind="decompile",
        layer=Layer.GUEST,
        summary=f"{name}: {len(scripts)} HyperTalk script(s) persisted to {outdir.name}/",
        detail={
            "from": name,
            "tool": "hypercard-stak-parse",
            "outdir": str(outdir),
            "scripts": len(scripts),
            "index": str(outdir / "index.json"),
            "via": "stak-script-dump",
        },
        evidence=f"full HyperTalk scripts persisted to {outdir} (untruncated, + index.json)",
        source_tool=_SRC,
        confidence=Confidence.HIGH if scripts else Confidence.LOW,
        target_path=target,
    )


# ---------------------------------------------------------------------------
# Finding assembly
# ---------------------------------------------------------------------------


def _stak_findings(target: str, fork: bytes, full_file: bytes, carrier: str) -> list[Finding]:
    name = Path(target).name
    findings: list[Finding] = []

    hdr = _parse_stak_header(fork)
    block_counts = _walk_blocks(fork)
    scripts = _extract_scripts(fork)
    handlers = _handler_names(scripts)
    net_signals, has_network = _network_signals(fork, scripts)
    has_externals = _external_commands(full_file)

    # Consistency: hand the extracted HyperTalk to the shared net_probe so the LLM judge opines on the
    # net-op code blocks (go to url / net XCMDs) like every other reader — pure-Python, always runs.
    _nb = net_probe.net_blocks_finding(
        target, "hypertalk", "\n\n".join(scripts), source_tool="hypercard-deep-read"
    )

    card_count = hdr.get("card_count")
    bg_count = hdr.get("background_count")
    version_label = hdr.get("version_label") or "HyperCard stack"

    # --- behavior-map side output (folded by domain.behavior._fold_detail_maps) ---
    # File-role identity is the MEMBER (``file:<member>``), not ``{kind}:<member>`` — so this component
    # node MERGES with the entry/import lift of the same stak instead of spawning a duplicate. Kind is a
    # promotable attribute (COMPONENT wins), see domain.behavior._file_id.
    comp_id = f"file:{name}"
    nodes: list[dict[str, object]] = [
        {
            "id": comp_id,
            "kind": "component",
            "label": name,
            "summary": f"{version_label} — {card_count} card(s), {len(scripts)} script(s)",
            "layer": "guest",
            "confidence": "high",
        }
    ]
    edges: list[dict[str, object]] = []
    if has_network:
        nodes.append(
            {
                "id": "network-endpoint:hypercard-runtime",
                "kind": "network-endpoint",
                "label": "runtime-computed endpoint",
                "summary": "stack reaches the network via XCMD/XFCN or open-url at runtime",
                "layer": "network",
                "confidence": "medium",
            }
        )
        edges.append(
            {
                "src": comp_id,
                "dst": "network-endpoint:hypercard-runtime",
                "relation": "talks-to",
                "summary": "network-capable HyperTalk / XCMD",
            }
        )

    # 1) The runtime Finding (module_id hypercard) — the primary structural verdict.
    findings.append(
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary=(
                f"{name}: {version_label} — {card_count} card(s), {bg_count} background(s), "
                f"{len(scripts)} HyperTalk script(s)"
            ),
            detail={
                "module_id": "hypercard",
                "carrier": carrier,
                "format": hdr.get("format"),
                "version_label": version_label,
                "card_count": card_count,
                "background_count": bg_count,
                "total_size": hdr.get("total_size"),
                "password_protected": hdr.get("password_protected"),
                "block_counts": block_counts,
                "script_count": len(scripts),
                "handlers": handlers,
                "has_external_commands": has_externals,
                "map": {"nodes": nodes, "edges": edges},
            },
            evidence=(
                f"STAK block header parse; blocks: "
                f"{', '.join(f'{k}x{v}' for k, v in sorted(block_counts.items())) or 'none'}"
            ),
            source_tool=_SRC,
            confidence=Confidence.HIGH,
            target_path=target,
        )
    )

    # 1b) Persist the FULL scripts to analysis/hypercard/<artifact>/scripts/ (untruncated, all of
    # them) — the Finding previews below stay bounded; the disk copy is the analyst's read surface.
    try:
        findings.append(_persist_scripts(target, scripts))
    except Exception as exc:  # a persistence failure must not sink the parse findings
        _log.warning("hypercard script persistence failed for %s: %s", Path(target).name, exc)
        findings.append(_flag(target, f"script persistence failed: {exc}"))

    # 2) Script-text Findings — the actual HyperTalk (bounded count surfaced).
    for i, script in enumerate(scripts[:200]):
        preview = script if len(script) <= 4000 else script[:4000] + "\n… (truncated)"
        s_handlers = _handler_names([script])
        findings.append(
            Finding(
                kind="script",
                layer=Layer.GUEST,
                summary=(
                    f"{name}: HyperTalk script #{i + 1}"
                    + (f" — handler(s): {', '.join(s_handlers[:6])}" if s_handlers else "")
                ),
                detail={
                    "from": name,
                    "language": "HyperTalk",
                    "handlers": s_handlers,
                    "script": preview,
                    "via": "stak-script-scan",
                },
                evidence="printable-run scan of STAK/BKGD/CARD blocks (HyperTalk handler head)",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )

    # 3) External-command dependency (XCMD/XFCN externals the stack needs to run).
    if has_externals or net_signals:
        findings.append(
            Finding(
                kind="dependency",
                layer=Layer.GUEST,
                summary=(
                    f"{name}: needs XCMD/XFCN external command(s)"
                    + (f" — {', '.join(sorted(set(net_signals))[:8])}" if net_signals else "")
                ),
                detail={
                    "from": name,
                    "needs": sorted(set(net_signals)) or ["XCMD/XFCN externals"],
                    "kind": "xcmd-xfcn",
                    "note": "HyperCard externals are code resources in the stack/Home resource fork "
                    "— they must be preserved and are period-specific (no modern equivalent).",
                    "via": "xcmd-scan",
                },
                evidence="XCMD/XFCN resource markers + HyperTalk external-command names",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )

    # 4) Network capability — net.art HyperCard reaches the net via XCMDs / open-url.
    if has_network:
        findings.append(
            Finding(
                kind="capability",
                layer=Layer.NETWORK,
                summary=(
                    f"{name}: network capability at runtime "
                    f"({', '.join(sorted(set(net_signals))[:6])})"
                ),
                detail={
                    "capability": "network",
                    "signals": sorted(set(net_signals)),
                    "status": "endpoints likely dead → proxy/serve-from-archive (wbc)",
                    "via": "xcmd/hypertalk-scan",
                },
                evidence="network-capable XCMD/XFCN or HyperTalk open-url idiom",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )

    # 5) Embedded URLs → dead-link Findings (same handling as the other readers).
    urls = sorted({m.decode("latin-1", "replace") for m in _URL_RE.findall(fork)})
    for url in urls[:100]:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"endpoint in {name} (HyperCard stack scan): {url}",
                detail={
                    "url": url,
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive (wbc)",
                    "via": "stak-url-scan",
                },
                evidence="printable-string URL scan of the stack data fork",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )

    if _nb is not None:
        findings.append(_nb)
    return findings


def _flag(target: str, reason: str) -> Finding:
    return Finding(
        kind="re-deep-read",
        layer=Layer.GUEST,
        summary=f"hypercard deep-read note for {Path(target).name}: {reason}",
        detail={
            "target": Path(target).name,
            "status": "flagged",
            "runtime": "hypercard",
            "deep_reader": "hypercard (pure-python STAK parse)",
            "reason": reason,
        },
        evidence="hypercard-deep-read (degraded)",
        source_tool=f"{_SRC} (degraded)",
        confidence=Confidence.LOW,
        target_path=target,
    )


class HyperCardDeepReader:
    """Deep-read a classic HyperCard stack → structure + HyperTalk + capability Findings.

    Pure-Python (``struct``), no side-car, ``available`` always True (like the content scan). Parses
    the STAK block header, walks the block directory, extracts HyperTalk scripts, and surfaces
    XCMD/XFCN + network capability. Never raises into the deterministic pipeline: a corrupt/hostile
    stack — or a file that turns out not to be a stack — degrades to a flagged note.
    """

    @property
    def available(self) -> bool:
        return True  # pure python, no side-car

    @property
    def availability(self) -> tuple[bool, str]:
        """``(available?, reason)`` — pure-Python, always available (the router's per-runtime map)."""
        return True, "pure-python STAK parser (no side-car)"

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        name = Path(target).name
        _log.info("hypercard deep-read on %s (pure-python STAK parser)", name)
        try:
            with open(target, "rb") as fh:
                data = fh.read(_MAX_READ)
        except OSError as exc:
            _log.warning("hypercard: could not read %s: %s", name, exc)
            return [_flag(target, f"could not read {name}: {exc}")]
        if not data:
            _log.warning("hypercard: %s is empty — nothing to parse", name)
            return []
        try:
            fork, carrier = _unwrap_to_data_fork(data)
            if not _has_stak_magic(fork):
                _log.debug("hypercard: no STAK magic after %s unwrap for %s", carrier, name)
                return [
                    _flag(
                        target,
                        f"no STAK block magic after {carrier} unwrap — not a HyperCard stack "
                        "(or an AppleDouble sidecar carrying only the resource fork)",
                    )
                ]
            findings = _stak_findings(target, fork, data, carrier)
            record_decompile_results(kb, findings)
            _log.info("hypercard deep-read on %s produced %d finding(s)", name, len(findings))
            return findings
        except Exception as exc:  # charter guard — a parse must never crash the pipeline
            _log.warning("hypercard STAK parse failed for %s: %s", name, exc)
            return [_flag(target, f"STAK parse failed: {exc}")]


def build_hypercard_deep_reader() -> HyperCardDeepReader:
    """Build the HyperCard deep reader (no configuration — pure-Python, always available)."""
    return HyperCardDeepReader()


__all__ = [
    "HyperCardDeepReader",
    "build_hypercard_deep_reader",
    "looks_like_hypercard_stack",
]
