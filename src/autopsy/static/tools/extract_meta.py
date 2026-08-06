"""Static tool: ``extract_meta`` — rich metadata via the Apache **Tika** side-car (DESIGN §4).

Tika is JVM-heavy, so it runs as a docker-compose **side-car service**, NOT baked into the slim
worker image (ENGINEERING.md "Container"). This tool reaches it over HTTP: it PUTs the target
file to the Tika service's ``/rmeta/text`` endpoint, which returns recursive metadata + container
introspection (one JSON object per embedded document — Tika walks the archive tree). Each
metadata block becomes an evidence-linked ``Finding`` (``layer=GUEST``).

The side-car URL is read from config — ``settings.sidecars.tika_url`` (NEVER hardcoded). The
service will frequently NOT be running locally, so every HTTP call is guarded with a short
timeout: when Tika is unreachable the tool DEGRADES to an empty result (returns ``[]``) rather
than crashing the pipeline. This mirrors the charter's "degrade gracefully" stance for the
pluggable/optional seams.

Phase 1 + 3 tool (DESIGN §4 "Phase" column). Parse-only — Tika reads bytes, never executes.
"""

from __future__ import annotations

from pathlib import Path

from autopsy.config import get_settings
from autopsy.domain.model import Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools import _sidecar_http

#: Tika recursive-metadata endpoint: rich metadata + container introspection + extracted text.
_RMETA_PATH = "/rmeta/text"
#: Short timeout — the side-car is optional and often down locally; fail fast, degrade to empty.
_TIMEOUT_S = 10.0
#: Tika source-tool label for provenance (DESIGN §6 — every value names the tool that produced it).
_SOURCE_TOOL = "apache-tika (/rmeta/text side-car)"

#: Per-value cap on a stored Tika metadata block. ``/rmeta/text`` returns the member's full extracted
#: text under ``X-TIKA:content`` (hundreds of KB each) plus occasional large fields; storing them
#: verbatim inflated the KB to tens of MB (thousands of findings) and blew the model digest. We keep
#: the metadata but cap every value — the extracted text belongs to the deep-read/grep tools.
_MAX_META_VALUE_CHARS = 2_000

#: Per-target cap on emitted ``metadata`` findings. Tika introspects every embedded member of a
#: container (a jar holds hundreds of ``.class`` files), so one target can emit hundreds of findings —
#: the firehose that saturates the finding cap. Keep the root + a bounded sample; roll the rest into one
#: note. Generous: enough to characterise a real multi-part archive, far below the per-jar blow-up.
_META_PER_TARGET_CAP = 24


def _trim_block(block: dict[str, object]) -> dict[str, object]:
    """Cap every string value of a Tika block to ``_MAX_META_VALUE_CHARS`` (keeps the metadata, drops
    the multi-hundred-KB extracted-text payload). Non-string values pass through unchanged."""
    out: dict[str, object] = {}
    for key, value in block.items():
        if isinstance(value, str) and len(value) > _MAX_META_VALUE_CHARS:
            out[key] = value[:_MAX_META_VALUE_CHARS] + "…(trimmed)"
        else:
            out[key] = value
    return out


def _tika_base_url() -> str | None:
    """The configured Tika side-car base URL (``settings.sidecars.tika_url``), or ``None``."""
    return get_settings().sidecars.tika_url


def _request_rmeta(base_url: str, data: bytes) -> list[dict[str, object]] | None:
    """PUT ``data`` to Tika ``/rmeta/text``; return the parsed JSON list, or ``None`` if unreachable.

    Guarded: any connection/timeout/HTTP/JSON error degrades to ``None`` (the caller emits an
    empty result) — the side-car will often not be running locally.
    """
    url = base_url.rstrip("/") + _RMETA_PATH
    resp = _sidecar_http.put(
        url,
        content=data,
        headers={"Accept": "application/json"},
        timeout=_TIMEOUT_S,
    )
    if resp is None or not resp.ok:  # unreachable side-car or HTTP error -> degrade.
        return None
    payload = resp.json
    if not isinstance(payload, list):
        return None
    return [block for block in payload if isinstance(block, dict)]


def _summary(block: dict[str, object], embedded_path: str) -> str:
    content_type = block.get("Content-Type") or block.get("Content-Type-Override") or "unknown"
    where = embedded_path or "(root)"
    return f"tika metadata for {where}: {content_type}"


@register_tool(
    name="extract_meta",
    phases=(1, 3),
    handles_ext=(),  # Tika sniffs by content; no extension gating (it walks any container).
    handles_mime=(),
    description="Apache Tika side-car: recursive metadata + container introspection over HTTP.",
)
def extract_meta(target: str, context: IntakeReport) -> list[Finding]:
    """Extract rich metadata from ``target`` via the Tika ``/rmeta/text`` side-car.

    Returns one ``metadata`` ``Finding`` per document Tika reports (the root file plus every
    embedded/container member it introspects). DEGRADES to ``[]`` when the side-car URL is not
    configured, the file is unreadable, or the service is unreachable.
    """
    base_url = _tika_base_url()
    if not base_url:
        return []

    path = Path(target)
    try:
        data = path.read_bytes()
    except OSError:
        return []

    blocks = _request_rmeta(base_url, data)
    if not blocks:  # None (unreachable) or [] (no metadata) -> degraded/empty.
        return []

    # Bound the firehose at the source: Tika introspects EVERY embedded member of a container (a jar
    # holds hundreds), so one target can emit hundreds of ``metadata`` findings — the pathology that
    # saturates the finding cap. Keep the root block + a bounded sample of embedded members and roll the
    # rest into ONE note (no silent truncation). Deep-read owns per-member text; identity is java_fingerprint's.
    findings: list[Finding] = []
    kept = blocks[:_META_PER_TARGET_CAP]
    overflow = len(blocks) - len(kept)
    for block in kept:
        embedded_path = str(block.get("X-TIKA:embedded_resource_path", "") or "")
        content_type = str(
            block.get("Content-Type") or block.get("Content-Type-Override") or "unknown"
        )
        findings.append(
            Finding(
                kind="metadata",
                layer=Layer.GUEST,
                summary=_summary(block, embedded_path),
                detail={
                    "embedded_path": embedded_path,
                    "content_type": content_type,
                    # Store a TRIMMED block: /rmeta/text carries the member's full extracted TEXT
                    # (``X-TIKA:content`` — hundreds of KB per member), which bloats the KB to tens of
                    # MB and blows the digest. Metadata findings only need the metadata; the text is
                    # the deep-read tools' job. Cap every value so the KB stays lean.
                    "metadata": _trim_block(block),
                },
                evidence=f"tika /rmeta/text Content-Type={content_type}",
                source_tool=_SOURCE_TOOL,
                target_path=embedded_path or target,
            )
        )
    if overflow > 0:  # roll the un-recorded embedded members into ONE note — no silent truncation.
        findings.append(
            Finding(
                kind="note",
                layer=Layer.GUEST,
                summary=f"tika: {overflow} further embedded member(s) not individually recorded "
                f"(per-target cap {_META_PER_TARGET_CAP})",
                detail={"embedded_members_total": len(blocks), "recorded": len(kept)},
                evidence="tika /rmeta/text (per-target metadata cap)",
                source_tool=_SOURCE_TOOL,
                target_path=target,
            )
        )
    return findings
