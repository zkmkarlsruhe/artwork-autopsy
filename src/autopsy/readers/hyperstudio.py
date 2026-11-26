"""The ``HyperStudioDeepReader`` — a PURE-PYTHON structural read of HyperStudio stacks.

HyperStudio (Roger Wagner Publishing, later Software MacKiev) stacks are classic-Mac/Windows
multimedia documents: cards holding buttons, text, graphics, sounds and QuickTime, wired together by
button actions ("go to stack", "play movie", New Button Actions). On a Mac FS the file is type
``Stak`` / creator ``HSTU``; on Windows (and on every platform per the IANA ``application/hyperstudio``
registration) the extension is ``.stk``. The registration states there is NO published specification;
PRONOM has no entry and no open parser exists. So this reader only claims the layout below, which was
MEASURED on 122 real stacks (HyperStudio 3.x-era stacks plus one stack saved by the 5.x player) — every
structural rule held on all 122:

  * **header** (0x80 bytes, big-endian): ``u32 @0x00`` 0 (1 on 2/122, meaning unknown — recorded raw);
    ``u16 @0x04`` card count (== card blocks walked, 122/122); ``u16 @0x08`` 5 on every measured stack
    (recorded as ``format_word``, not interpreted); ``u16 @0x0A`` above every card id (next card id);
    ``u16 @0x0C`` above every button id (next object id); ``u16,u16 @0x38`` card width/height;
    ``u32 @0x3C`` offset of the resource chain (== end of the card chain, 122/122).
  * **card chain** ``0x80 .. resource chain``: blocks ``[u16 card id][u32 block length]…``; the card
    name is a Pascal string at block offset ``0x20``.
  * **resource chain** ``.. EOF``: entries ``[4cc tag][u16 id][u16][Pascal name @+8]…`` with the data
    length at ``+0x2C`` and the 4-byte-padded length at ``+0x30``, a 0x44-byte entry header, then the
    data. The chain ends exactly at EOF (122/122). Tags seen: ``FntL Icon Snd  Actn WKSp Hlnk``.
  * **file references** (buttons' "go to stack" / play sound / play movie targets): an alias-like
    record ``u32 0, Pascal full Mac path (colon-separated), s16 vRefNum (<0), u32 dirID, Pascal leaf``
    — Pascal strings padded to even length — accepted only when the leaf equals the path's last
    component (3784 references; 224 of 228 distinct leaves named a file present on the measured disc).
  * **buttons**: ``[u16 0x0030][u16 id][rect t,l,b,r]…`` with a Pascal name at ``+0x1C`` inside a
    32-byte zero-padded field. Text/graphic objects are NOT parsed (their records were not resolved).

Extraction only, no judgement — the LLM reads the card/reference inventory and decides what the work
is (which stack is the home, which references matter). Pure stdlib ``struct``; bounded and guarded:
a malformed stack degrades to a flagged note, never a raise into the pipeline.
"""

from __future__ import annotations

import logging
import os
import re
import struct
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer

_log = logging.getLogger(__name__)

_SRC = "hyperstudio-deep-read (python/struct)"

#: Whole-file read cap (the largest measured stack is ~6 MB; 64 MiB bounds a hostile one).
_MAX_READ = 64 * 1024 * 1024
_HEADER = 0x80
_RES_ENTRY = 0x44
_CARD_NAME = 0x20
_BUTTON_TYPE = b"\x00\x30"
_BUTTON_NAME = 0x1C
#: Caps on what is surfaced — a hostile stack must never spin or flood the findings.
_MAX_CARDS = 4096
_MAX_RESOURCES = 4096
_MAX_REFS = 2000
_MAX_NAMES = 300
_MAX_TEXT = 200
_MAX_TEXT_RUN = 8000  # chars per text run surfaced
_MAX_TEXT_TOTAL = 64 * 1024  # chars of action text per stack

_URL_RE = re.compile(rb"\b(?:https?|ftp|rtsp)://[^\s\"'<>)\]\x00\r\n]{3,300}", re.IGNORECASE)
_TEXT_RUN = re.compile(rb"[\x20-\x7e\x0d]{4,}")
#: Resource tags whose data is authored text (HyperLogo action scripts, workspace, hypertext links).
_TEXT_TAGS = frozenset({b"Actn", b"WKSp", b"Hlnk"})


def _u16(b: bytes, off: int) -> int:
    return int(struct.unpack_from(">H", b, off)[0])


def _u32(b: bytes, off: int) -> int:
    return int(struct.unpack_from(">I", b, off)[0])


def _pstr(b: bytes, off: int) -> str | None:
    """A Pascal string at ``off`` (MacRoman), or None when it runs past the buffer."""
    if off >= len(b):
        return None
    n = b[off]
    raw = b[off + 1 : off + 1 + n]
    return raw.decode("mac_roman") if len(raw) == n else None


def stack_header(head: bytes) -> dict[str, int] | None:
    """The header fields when ``head`` (≥ 0x80 bytes of a data fork) has the stack-header shape, else None.

    Shape only — the caller confirms the resource-chain pointer against the real file size
    (:func:`looks_like_hyperstudio_stack`). A HyperCard stack (``STAK`` at offset 4) never passes:
    its offset-4 bytes are not a small card count followed by a zero word.
    """
    if len(head) < _HEADER + 6:
        return None
    lead, cards, zero = _u32(head, 0), _u16(head, 4), _u16(head, 6)
    width, height, res_off = _u16(head, 0x38), _u16(head, 0x3A), _u32(head, 0x3C)
    first_id, first_len = _u16(head, _HEADER), _u32(head, _HEADER + 2)
    if lead > 0xFF or zero != 0 or not 1 <= cards <= 0x7FFF:
        return None
    if not (1 <= width <= 8192 and 1 <= height <= 8192):
        return None
    if first_id == 0 or first_len < _CARD_NAME + 1 or _HEADER + first_len > res_off:
        return None
    return {
        "lead_word": lead,
        "card_count": cards,
        "format_word": _u16(head, 8),
        "next_card_id": _u16(head, 0x0A),
        "next_object_id": _u16(head, 0x0C),
        "card_width": width,
        "card_height": height,
        "resource_chain_offset": res_off,
    }


def looks_like_hyperstudio_stack(path: str) -> bool:
    """Cheap, bounded probe: does ``path`` hold a HyperStudio stack data fork? Never raises.

    Header shape + the resource-chain pointer lands inside the file on a printable 4cc (or exactly at
    EOF for a stack with no resources) — two reads, independent of extension and Finder metadata.
    """
    try:
        with open(path, "rb") as fh:
            hdr = stack_header(fh.read(_HEADER + 6))
            if hdr is None:
                return False
            size = Path(path).stat().st_size
            res_off = hdr["resource_chain_offset"]
            if res_off == size:
                return True
            if res_off + _RES_ENTRY > size:
                return False
            fh.seek(res_off)
            tag = fh.read(4)
    except OSError:
        return False
    return len(tag) == 4 and all(0x20 <= c < 0x7F for c in tag)


def _references(block: bytes) -> list[str]:
    """Colon-separated Mac paths of the alias-like file references inside ``block`` (see module doc)."""
    out: list[str] = []
    for m in re.finditer(rb"\x00\x00\x00\x00(?=[\x03-\xff])", block):
        start = m.end()
        path = _pstr(block, start)
        if path is None or ":" not in path:
            continue
        n = block[start]
        p = start + 1 + n + ((1 + n) & 1)  # Pascal string padded to even length
        if p + 7 > len(block):
            continue
        vref = struct.unpack_from(">h", block, p)[0]
        leaf = _pstr(block, p + 6)
        if vref < 0 and leaf and path.endswith(":" + leaf):
            out.append(path)
    return out


def _buttons(block: bytes) -> list[str]:
    """Names of the button records inside a card block (see module doc)."""
    names: list[str] = []
    for m in re.finditer(re.escape(_BUTTON_TYPE), block):
        p = m.start()
        q = p + _BUTTON_NAME
        if q + 32 > len(block):
            continue
        n = block[q]
        raw = block[q + 1 : q + 1 + n]
        if not 1 <= n <= 31 or any(c < 0x20 or c == 0x7F for c in raw):
            continue
        if any(block[q + 1 + n : q + 32]):
            continue
        top, left, bottom, right = struct.unpack_from(">4h", block, p + 4)
        if top < bottom and left < right:
            names.append(raw.decode("mac_roman"))
    return names


def parse_stack(data: bytes) -> dict[str, object] | None:
    """Walk header → card chain → resource chain → per-block references/buttons. None if not a stack.

    ``chain_ok`` says whether both chains landed exactly where the layout says (card chain on the
    resource-chain offset, resource chain on EOF); when False, what was walked is still returned.
    """
    hdr = stack_header(data)
    if hdr is None:
        return None
    # A pointer past the bytes read (truncated copy, read cap, malformed header) walks what is there
    # but can never report a closed chain.
    res_in_range = hdr["resource_chain_offset"] <= len(data)
    res_off = min(hdr["resource_chain_offset"], len(data))
    cards: list[dict[str, object]] = []
    refs: list[dict[str, str]] = []
    off = _HEADER
    while off + 6 <= res_off and len(cards) < _MAX_CARDS:
        cid, length = _u16(data, off), _u32(data, off + 2)
        if length < 6 or off + length > res_off:
            break
        block = data[off : off + length]
        buttons = _buttons(block)
        card_refs = _references(block)
        cards.append(
            {
                "id": cid,
                "name": _pstr(block, _CARD_NAME) or "",
                "buttons": len(buttons),
                "named_buttons": sorted(set(buttons))[:20],
                "references": len(card_refs),
            }
        )
        refs.extend({"path": r, "where": f"card {cid}"} for r in card_refs)
        off += length
    cards_ok = off == res_off and len(cards) == hdr["card_count"]

    resources: list[dict[str, object]] = []
    texts: list[str] = []
    text_chars = 0
    roff = res_off
    while roff + _RES_ENTRY <= len(data) and len(resources) < _MAX_RESOURCES:
        tag = data[roff : roff + 4]
        if not all(0x20 <= c < 0x7F for c in tag):
            break
        length, padded = _u32(data, roff + 0x2C), _u32(data, roff + 0x30)
        body = data[roff + _RES_ENTRY : roff + _RES_ENTRY + length]
        rid = _u16(data, roff + 4)
        resources.append(
            {
                "tag": tag.decode("ascii"),
                "id": rid,
                "name": _pstr(data, roff + 8) or "",
                "length": length,
            }
        )
        refs.extend(
            {"path": r, "where": f"{tag.decode('ascii')} #{rid}"} for r in _references(body)
        )
        if tag in _TEXT_TAGS:
            for m in _TEXT_RUN.finditer(body):
                if text_chars >= _MAX_TEXT_TOTAL or len(texts) >= _MAX_TEXT:
                    break
                run = m.group()[:_MAX_TEXT_RUN].decode("mac_roman").strip()
                if run and run not in texts:
                    texts.append(run)
                    text_chars += len(run)
        roff += _RES_ENTRY + max(padded, length)
    return {
        "header": hdr,
        "cards": cards,
        "resources": resources,
        "references": refs[:_MAX_REFS],
        "action_text": texts,
        "chain_ok": res_in_range and cards_ok and roff == len(data),
    }


def bundle_root(stack: Path) -> Path:
    """The delivered tree a stack's references may resolve inside: the enclosing ``*.unpacked``
    folder of the pipeline workspace, else the stack's own folder (never the host above it)."""
    return next((p for p in stack.parents if p.name.endswith(".unpacked")), stack.parent)


def _ci_join(base: Path, comps: list[str]) -> Path | None:
    """``base/comps…`` matched component by component, exact first, else case-insensitively (the
    classic Mac file system is case-insensitive; the delivered copy keeps its own spelling).
    A component that is not one plain name (``/``-bearing, ``.``, ``..``) never resolves — the path
    comes from untrusted artwork bytes and must not climb or jump out of ``base``."""
    cur = base
    for comp in comps:
        if "/" in comp or comp in (".", ".."):
            return None
        nxt = cur / comp
        if not nxt.exists():
            try:
                fold = comp.casefold()
                nxt = next(p for p in cur.iterdir() if p.name.casefold() == fold)
            except (OSError, StopIteration):
                return None
        cur = nxt
    return cur if cur.is_file() else None


def resolve_reference(stack: Path, mac_path: str, root: Path | None = None) -> Path | None:
    """The file a stack's Mac-path reference names on THIS copy, or None when it is absent.

    The path carries the authoring volume (``Volume:Folder:Sub:File``); the delivered copy sits under
    another root, so the longest path TAIL that exists under one of the stack's ancestor folders
    INSIDE ``root`` (default :func:`bundle_root`) wins — ``for loop:trigger`` resolves to
    ``for loop/trigger`` and not to a same-named ``trigger`` elsewhere, and nothing outside the
    delivered tree is ever a target."""
    root = root or bundle_root(stack)
    real_root = root.resolve()
    ancestors = [a for a in stack.parents if a == root or root in a.parents]
    comps = [c for c in mac_path.split(":") if c]
    for k in range(1, len(comps)):
        for anc in ancestors:
            hit = _ci_join(anc, comps[k:])
            # a symlink in the delivered tree may still point out of it: check where it LANDS
            if hit is not None and hit.resolve().is_relative_to(real_root):
                return hit
    return None


def _ref_target(stack: Path, mac_path: str) -> tuple[str, bool]:
    """A Mac path → (the POSIX reference the graph fold resolves, whether it names another stack).
    Relative to the stack when the file exists on this copy (exact edge), else ``parent/leaf``
    (basename fallback in the fold)."""
    hit = resolve_reference(stack, mac_path)
    if hit is not None:
        rel = Path(os.path.relpath(hit, stack.parent)).as_posix()
        return rel, looks_like_hyperstudio_stack(str(hit))
    parts = [p for p in mac_path.split(":") if p]
    return "/".join(parts[-2:]), False


def _resource_fork_facts(target: str) -> dict[str, object] | None:
    """Type/creator + resource types from the ``._<name>`` AppleDouble sidecar (one parser: mac_resource)."""
    from autopsy.static.tools.mac_resource import carrier_verdict  # static.tools self-registers

    p = Path(target)
    side = p.with_name("._" + p.name)
    verdict = carrier_verdict(str(side)) if side.is_file() else None
    if not verdict:
        return None
    return {k: verdict.get(k) for k in ("type_code", "creator_code", "arch", "resource_types")}


def _findings(target: str, data: bytes, parsed: dict[str, object]) -> list[Finding]:
    name = Path(target).name
    hdr = parsed["header"]
    cards = parsed["cards"]
    resources = parsed["resources"]
    refs = parsed["references"]
    assert isinstance(hdr, dict) and isinstance(cards, list) and isinstance(resources, list)
    assert isinstance(refs, list)
    button_total = sum(int(c["buttons"]) for c in cards)
    tag_counts: dict[str, int] = {}
    for r in resources:
        tag_counts[str(r["tag"])] = tag_counts.get(str(r["tag"]), 0) + 1
    sounds = [str(r["name"]) for r in resources if r["tag"] == "Snd " and r["name"]]
    button_names = sorted({n for c in cards for n in c["named_buttons"]})[:_MAX_NAMES]
    mac_paths = sorted({str(r["path"]) for r in refs})
    fork = _resource_fork_facts(target)
    chain_ok = bool(parsed["chain_ok"])

    detail: dict[str, object] = {
        "module_id": "hyperstudio",
        **hdr,
        "chain_ok": chain_ok,
        "cards": cards[:_MAX_NAMES],
        "named_cards": [c["name"] for c in cards if c["name"]][:_MAX_NAMES],
        "button_count": button_total,
        "button_names": button_names,
        "resources": tag_counts,
        "embedded_sounds": sounds[:_MAX_NAMES],
        "reference_count": len(refs),
        "parse_confidence": {
            "header+card chain+resource chain": "high (layout measured, chains must land exactly)",
            "file references": "high (leaf must equal the path's last component)",
            "buttons": "medium (record shape measured; text/graphic objects not parsed)",
        },
        "map": {
            "nodes": [
                {
                    "id": f"file:{name}",
                    "kind": "component",
                    "label": name,
                    "summary": f"HyperStudio stack — {len(cards)} card(s), {button_total} button(s)",
                    "layer": "guest",
                    "confidence": "high",
                }
            ],
            "edges": [],
        },
    }
    if fork:
        detail["resource_fork"] = fork
    findings = [
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary=(
                f"{name}: HyperStudio stack — {len(cards)} card(s) "
                f"({hdr['card_width']}x{hdr['card_height']}), {button_total} button(s), "
                f"{len(mac_paths)} referenced file(s), resources "
                + (", ".join(f"{k.strip()}x{v}" for k, v in sorted(tag_counts.items())) or "none")
            ),
            detail=detail,
            evidence=(
                "stack header + card chain + resource chain walk"
                + ("" if chain_ok else " (chains did not close — partial read)")
            ),
            source_tool=_SRC,
            confidence=Confidence.HIGH if chain_ok else Confidence.MEDIUM,
            target_path=target,
        )
    ]
    if mac_paths:
        targets = {_ref_target(Path(target), p) for p in mac_paths}
        findings.append(
            Finding(
                kind="file-reference",
                layer=Layer.GUEST,
                summary=f"{name} references {len(mac_paths)} file(s) (stacks, sounds, movies)",
                detail={
                    "from": target,  # full path: same-named stacks in two folders stay apart
                    "references": sorted({ref for ref, _ in targets}),
                    "navigates": sorted({ref for ref, is_stack in targets if is_stack}),
                    "mac_paths": mac_paths[:_MAX_REFS],
                    "where": refs[:_MAX_NAMES],
                    "via": "hyperstudio-alias",
                },
                evidence="alias-like file-reference records (full Mac path + matching leaf name)",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    texts = parsed["action_text"]
    assert isinstance(texts, list)
    if texts:
        findings.append(
            Finding(
                kind="script",
                layer=Layer.GUEST,
                summary=f"{name}: {len(texts)} text run(s) from action/workspace/hypertext resources",
                detail={
                    "from": name,
                    "language": "HyperStudio action resources (HyperLogo / link text)",
                    "texts": texts,
                    "via": "hyperstudio-resource-text",
                },
                evidence="printable runs inside Actn/WKSp/Hlnk resource-chain entries",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
    for url in sorted({m.decode("latin-1") for m in _URL_RE.findall(data)})[:100]:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"endpoint in {name} (HyperStudio stack scan): {url}",
                detail={
                    "url": url,
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive (wbc)",
                    "via": "hyperstudio-url-scan",
                },
                evidence="printable-string URL scan of the stack data fork",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
    return findings


def _flag(target: str, reason: str) -> Finding:
    return Finding(
        kind="re-deep-read",
        layer=Layer.GUEST,
        summary=f"hyperstudio deep-read note for {Path(target).name}: {reason}",
        detail={
            "target": Path(target).name,
            "status": "flagged",
            "runtime": "hyperstudio",
            "deep_reader": "hyperstudio (pure-python stack walk)",
            "reason": reason,
        },
        evidence="hyperstudio-deep-read (degraded)",
        source_tool=f"{_SRC} (degraded)",
        confidence=Confidence.LOW,
        target_path=target,
    )


class HyperStudioDeepReader:
    """Deep-read a HyperStudio stack → structure + file-reference + action-text Findings.

    Pure-Python, no side-car, always available. Never raises into the pipeline: an unreadable or
    malformed stack — or a file that is not one — degrades to a flagged note.
    """

    @property
    def available(self) -> bool:
        return True

    @property
    def availability(self) -> tuple[bool, str]:
        return True, "pure-python HyperStudio stack walk (no side-car)"

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        name = Path(target).name
        try:
            with open(target, "rb") as fh:
                data = fh.read(_MAX_READ)
        except OSError as exc:
            return [_flag(target, f"could not read {name}: {exc}")]
        try:
            parsed = parse_stack(data)
            if parsed is None:
                return [_flag(target, "no HyperStudio stack header — not a stack data fork")]
            return _findings(target, data, parsed)
        except Exception as exc:  # charter guard — a parse must never crash the pipeline
            _log.warning("hyperstudio parse failed for %s: %s", name, exc)
            return [_flag(target, f"stack parse failed: {exc}")]


def build_hyperstudio_deep_reader() -> HyperStudioDeepReader:
    """Build the HyperStudio deep reader (no configuration — pure-Python, always available)."""
    return HyperStudioDeepReader()


__all__ = [
    "HyperStudioDeepReader",
    "build_hyperstudio_deep_reader",
    "bundle_root",
    "looks_like_hyperstudio_stack",
    "parse_stack",
    "resolve_reference",
    "stack_header",
]
