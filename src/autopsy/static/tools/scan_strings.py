"""Static tool: ``scan_strings`` — printable-string recon, pure Python (DESIGN §4 / §3A).

A ``strings``-style scan implemented WITHOUT a binary (no ``strings`` subprocess): it pulls
printable runs out of the bytes and regex-mines them for **URLs / hostnames / file paths /
version strings**. The findings map onto two conservation layers (DESIGN §1B):

  * URLs + hostnames -> ``Layer.NETWORK`` ``dead-link`` findings. These ARE the network layer of
    the 3-layer model (DESIGN §1B / §3A "Dead-backend / network dependency"): backends the work
    reaches out to, likely dead — dead-backend CANDIDATES the runbook flags for capture/replay.
    They populate ``layers.network.endpoints`` (NetworkEndpoint) downstream.
  * file paths + version strings -> ``Layer.GUEST`` ``portability-hint`` / ``version-hint``
    findings (DESIGN §4 "embedded ... absolute paths -> portability"; version = a runtime clue).

These are PRESERVATION concerns (portability, dead-link, network-dependency), NOT malware IOCs
(DESIGN §4 note). Parse-only: bytes are read, never executed.
"""

from __future__ import annotations

import re
from pathlib import Path

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.media_payload import media_container_of
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.url_hygiene import HOST_RE, clean_host, clean_url
from autopsy.static.registry import register_tool

#: Minimum run length for a "string" (classic ``strings`` default).
_MIN_RUN = 4
#: Cap bytes read so a huge member can't blow up the scan (recon, not exhaustive).
_MAX_BYTES = 8 * 1024 * 1024

_PRINTABLE = re.compile(rb"[\x20-\x7e]{%d,}" % _MIN_RUN)

# URLs (any scheme) — the strongest network-dependency signal.
_URL_RE = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s\"'<>)\]]+", re.IGNORECASE)
# Bare hostnames / domains (no scheme) — weaker dead-backend candidates.
# Absolute file paths (Windows drive or POSIX) — portability hints. Whitespace-delimited like
# classic ``strings`` recon: a path with internal spaces is inherently ambiguous to delimit from
# surrounding prose, so we stop at whitespace (under-capture beats swallowing the whole line).
_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\s\"'<>|]+|/(?:usr|opt|home|Applications|Library)/[^\s\"'<>|]+)"
)
# Version strings, e.g. "v1.2.3", "version 7.7.9", "1.11.0".
_VERSION_RE = re.compile(r"\b(?:v(?:ersion)?[\s.]*)?\d+\.\d+(?:\.\d+){0,2}\b", re.IGNORECASE)


def _extract_strings(data: bytes) -> list[str]:
    """Pull printable ASCII runs of >= ``_MIN_RUN`` chars from ``data`` (the ``strings`` core)."""
    return [m.group().decode("ascii", "replace") for m in _PRINTABLE.finditer(data)]


def _dedup(items: list[str]) -> list[str]:
    """Order-preserving de-duplication."""
    seen: dict[str, None] = {}
    for it in items:
        seen.setdefault(it, None)
    return list(seen)


@register_tool(
    name="scan_strings",
    phases=(3,),
    description="Pure-Python strings recon: URLs/hostnames (network layer) + paths/versions (guest).",
)
def scan_strings(target: str, context: IntakeReport) -> list[Finding]:
    """Scan ``target`` for printable strings and mine URLs, hostnames, paths and versions.

    URLs + hostnames become NETWORK-layer dead-backend candidates; paths + versions become
    GUEST-layer hints. Pure Python — no ``strings`` binary needed, so it never degrades.
    """
    if media_container_of(target, analysis=STATIC_ANALYSIS):
        return []  # media payload: chance bytes, not strings (see domain.media_payload)
    try:
        data = Path(target).read_bytes()[:_MAX_BYTES]
    except (OSError, ValueError):
        return []

    blob = "\n".join(_extract_strings(data))
    if not blob:
        return []
    binary = b"\x00" in data[:8192]  # byte noise: bare hosts get clean_host's binary checks

    # URL hygiene (FIX 3): strip stray leading bytes, validate scheme+authority, drop version
    # tokens / placeholders / garbage — while keeping real endpoints verbatim.
    urls = _dedup([c for c in (clean_url(u) for u in _URL_RE.findall(blob)) if c is not None])
    # Hostnames not already captured inside a URL, validated (real TLD, not a placeholder).
    hosts = _dedup(
        [
            h
            for raw in HOST_RE.findall(blob)
            if (h := clean_host(raw, binary=binary)) is not None and not any(h in u for u in urls)
        ]
    )
    paths = _dedup(_PATH_RE.findall(blob))
    versions = _dedup(_VERSION_RE.findall(blob))

    findings: list[Finding] = []

    # --- NETWORK layer: URLs + hostnames = dead-backend candidates (DESIGN §1B / §3A) ---
    for url in urls:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"embedded URL (dead-backend candidate): {url}",
                detail={
                    "url": url,
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive",
                },
                evidence=f"printable-string scan of {target}",
                source_tool="scan_strings (python)",
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
    for host in hosts:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"embedded hostname (dead-backend candidate): {host}",
                detail={
                    "url": host,
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive",
                },
                evidence=f"printable-string scan of {target} (bare hostname)",
                source_tool="scan_strings (python)",
                confidence=Confidence.LOW,
                target_path=target,
            )
        )

    # --- GUEST layer: absolute paths = portability hints (DESIGN §4) ---
    if paths:
        findings.append(
            Finding(
                kind="portability-hint",
                layer=Layer.GUEST,
                summary=f"{len(paths)} hard-coded absolute path(s) found",
                detail={"paths": paths},
                evidence=f"printable-string scan of {target}",
                source_tool="scan_strings (python)",
                confidence=Confidence.LOW,
                target_path=target,
            )
        )

    # --- GUEST layer: version strings = runtime clues (DESIGN §4) ---
    if versions:
        findings.append(
            Finding(
                kind="version-hint",
                layer=Layer.GUEST,
                summary=f"{len(versions)} version-like string(s) found",
                detail={"versions": versions},
                evidence=f"printable-string scan of {target}",
                source_tool="scan_strings (python)",
                confidence=Confidence.LOW,
                target_path=target,
            )
        )

    return findings
