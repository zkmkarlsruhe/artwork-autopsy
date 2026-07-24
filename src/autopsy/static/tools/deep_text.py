"""Static tool: ``deep_text`` — the TARGETED deep-read of a text/config member (STRUCTURAL_LOOP.md).

This is the "round two" deep tool the run graph points at: where ``scan_strings`` is a broad,
phase-3 printable-run recon over many members, ``deep_text`` reads the FULL content of ONE
important text/config node (a node the graph marked must-read — e.g. a config a binary ``reads``)
and extracts concrete NETWORK-layer endpoints + referenced filenames.

This is what finally catches ``params208.txt``'s ``http://192.168.122.1/?query=`` endpoint: the
graph links ``rec208…exe`` -> ``params208.txt`` (a ``reads`` edge), ranks that node important, and
the deep-read phase runs THIS tool over its full text to surface the endpoint into the network
layer (DESIGN §1B / §6.1 ``layers.network.endpoints``).

DEEP phase only (``phases=(2,)`` — a dedicated deep-read round, NOT the broad static rounds 1/3).
Parse-only: text is read, never executed.
"""

from __future__ import annotations

import re
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.url_hygiene import clean_host, clean_url, is_version_dotted
from autopsy.static.registry import register_tool

#: Read the WHOLE member (deep read), capped only to stay sane on a pathological file.
_MAX_BYTES = 16 * 1024 * 1024
#: Only deep-read members that are plausibly text (the binary deep-read is the Ghidra follow-up).
_TEXT_EXTS = (
    ".txt",
    ".ini",
    ".cfg",
    ".conf",
    ".json",
    ".xml",
    ".yaml",
    ".yml",
    ".params",
    ".properties",
    ".env",
    ".csv",
    ".md",
    ".log",
    ".url",
    ".inf",
)

_URL_RE = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s\"'<>)\]]+", re.IGNORECASE)
_HOST_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|edu|gov|io|de|info|biz|tv|fm|co|me|app|xyz)\b",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/[^\s\"'<>)\]]*)?")
#: A referenced filename inside the text (e.g. another member it points at).
_FILENAME_RE = re.compile(r"\b[\w\-]+\.[A-Za-z0-9]{1,5}\b")


def _looks_like_endpoint_ip(token: str) -> bool:
    """Keep dotted-quads that look like a real endpoint (port/path, or routable octets).

    Rejects dotted-numeric VERSION tokens (``5.12.01.701``) via the shared hygiene (FIX 3).
    """
    if is_version_dotted(token):
        return False
    if "/" in token or ":" in token:
        return True
    parts = token.split(".")
    if len(parts) != 4:
        return False
    try:
        octets = [int(p) for p in parts]
    except ValueError:
        return False
    if any(o > 255 for o in octets):
        return False
    # Drop tiny dotted versions like 1.2.3.4; keep anything with a non-trivial octet (e.g. 192…).
    return any(o > 9 for o in octets)


def _is_text(path: Path) -> bool:
    if path.suffix.lower() in _TEXT_EXTS:
        return True
    try:
        head = path.read_bytes()[:512]
    except OSError:
        return False
    if not head:
        return False
    # Heuristic: mostly printable + few NULs => treat as text.
    printable = sum(1 for b in head if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    return head.count(0) == 0 and printable / len(head) > 0.85


@register_tool(
    name="deep_text",
    phases=(2,),
    description="Deep full-content read of a text/config member: extract URLs/hosts/endpoints + refs.",
)
def deep_text(target: str, context: IntakeReport) -> list[Finding]:
    """Deep-read ``target`` (a text/config member) and extract endpoints + referenced filenames.

    Returns NETWORK-layer ``dead-link`` Findings for every URL / host / IP endpoint (these populate
    ``layers.network.endpoints`` via the synthesis) plus one GUEST-layer ``file-reference`` Finding
    listing the filenames the member points at. Returns ``[]`` for a non-text/unreadable member.
    """
    path = Path(target)
    if not path.is_file() or not _is_text(path):
        return []
    try:
        raw = path.read_bytes()[:_MAX_BYTES]
    except OSError:
        return []
    text = raw.decode("utf-8", errors="replace")
    if not text.strip():
        return []

    rel = path.name
    findings: list[Finding] = []
    seen: set[str] = set()

    # URL hygiene (FIX 3): strip stray leading bytes, validate scheme+authority, drop version
    # tokens / placeholders / garbage — while keeping real endpoints verbatim.
    endpoints: list[str] = [
        c for c in (clean_url(u) for u in _URL_RE.findall(text)) if c is not None
    ]
    for ip in _IPV4_RE.findall(text):
        if _looks_like_endpoint_ip(ip) and not any(ip in u for u in endpoints):
            endpoints.append(ip)
    for raw_host in _HOST_RE.findall(text):
        host = clean_host(raw_host)
        if host is not None and not any(host in u for u in endpoints):
            endpoints.append(host)

    for ep in endpoints:
        if ep in seen:
            continue
        seen.add(ep)
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"endpoint in {rel}: {ep}",
                detail={"url": ep, "status": "likely-dead", "handling": "proxy/serve-from-archive"},
                evidence=f"deep full-content read of {rel}",
                source_tool="deep_text (python)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )

    # Referenced filenames (the graph turns these into reads edges; here as a recorded fact).
    refs = sorted({m for m in _FILENAME_RE.findall(text) if m.lower() != rel.lower()})
    if refs:
        findings.append(
            Finding(
                kind="file-reference",
                layer=Layer.GUEST,
                summary=f"{rel} references {len(refs)} filename(s)",
                detail={"from": rel, "references": refs},
                evidence=f"deep full-content read of {rel}",
                source_tool="deep_text (python)",
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )

    return findings
