"""Static tool: ``source_map`` — recover the original sources a JavaScript build left behind.

A minified bundle is unreadable, but a build that shipped its source map usually shipped the sources
INSIDE it: the ``sourcesContent`` array holds each original file verbatim, byte for byte, next to the
name it had on the author's disk. That is not a decompilation or a reconstruction — it is the
authored code itself, and for a work of net art from the bundler era it is the only place the
artist's own naming, structure and comments survive.

We already noticed the map existed (``web_probe`` flags ``sourceMappingURL``) and then read past it.
This tool writes the contents out under ``analysis/sourcemap/<artifact>/`` so they enter the source
inventory (``phases/causal.py``) like any other recovered source, and reports the map's own
``sources`` list either way — a map WITHOUT ``sourcesContent`` still names the files the work was
built from, which is a fact about its structure even when the code is gone.

Never raises: a truncated or non-JSON map degrades to nothing (an empty list), and a persistence
failure costs the write, never the findings. Bounded: map size, file count and per-file size.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

_log = logging.getLogger(__name__)

_SRC = "source_map (python json reader)"
#: A source map is JSON; a 64 MiB one is not a conservation artefact, it is a build accident.
_MAX_BYTES = 64 * 1024 * 1024
#: Caps on what we persist — recon, not a full checkout.
_MAX_FILES = 2000
_MAX_FILE_BYTES = 4 * 1024 * 1024
#: Path components a bundler emits for third-party code: recovered, but never mistaken for the work.
_VENDOR_MARKERS = ("node_modules/", "bower_components/", "webpack/bootstrap", "/vendor/")


def _is_vendor(name: str) -> bool:
    low = name.replace("\\", "/").lower()
    return any(m in low for m in _VENDOR_MARKERS)


def _safe_relative(name: str, index: int) -> str:
    """A writable relative path for a source-map entry (which may be a URL or contain ``..``)."""
    cleaned = name.replace("\\", "/").split("?", 1)[0]
    for prefix in ("webpack://", "file://", "http://", "https://"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
    parts = [p for p in cleaned.split("/") if p not in ("", ".", "..")]
    return "/".join(parts) if parts else f"source-{index}.js"


@register_tool(
    name="source_map",
    phases=(1, 3),
    handles_ext=(".map",),
    description="Source-map reader: recovers the original sources a bundle shipped in sourcesContent.",
)
def source_map(target: str, context: IntakeReport) -> list[Finding]:
    """Read a ``.map`` -> the sources it names, and persist the ones it carries. Never raises."""
    path = Path(target)
    try:
        if not path.is_file():
            return []
        raw = path.read_bytes()[:_MAX_BYTES]
    except OSError:
        return []
    try:
        doc = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return []
    if not isinstance(doc, dict) or "sources" not in doc:
        return []  # JSON, but not a source map

    name = path.name
    sources = [str(s) for s in (doc.get("sources") or []) if isinstance(s, str)]
    contents = doc.get("sourcesContent")
    contents = contents if isinstance(contents, list) else []
    authored = [s for s in sources if not _is_vendor(s)]

    findings: list[Finding] = [
        Finding(
            kind="content-type",
            layer=Layer.GUEST,
            summary=f"{name}: JavaScript source map — {len(sources)} source file(s), "
            f"{len(authored)} outside vendor trees, "
            f"{'contents embedded' if contents else 'names only (no sourcesContent)'}",
            detail={
                "from": name,
                "container": "source-map",
                "module_id": "modern_web",
                "version": doc.get("version"),
                "file": doc.get("file"),
                "source_count": len(sources),
                "authored_sources": authored[:200],
                "has_contents": bool(contents),
            },
            evidence=f"source map v{doc.get('version', '?')}; {len(sources)} sources",
            source_tool=_SRC,
            confidence=Confidence.HIGH,
            target_path=target,
        )
    ]
    written = _persist_sources(target, sources, contents) if contents else None
    if written:
        outdir, count = written
        findings.append(
            Finding(
                kind="decompile",
                layer=Layer.GUEST,
                summary=f"{name}: recovered {count} original source file(s) from sourcesContent — "
                "the authored code, not a reconstruction",
                detail={
                    "from": name,
                    "outdir": outdir,
                    "runtime": "sourcemap",
                    "tool": "source_map-sourcesContent",
                    "module_id": "modern_web",
                    "note": "verbatim contents the build embedded; vendor trees are recovered too "
                    "but marked by their path",
                },
                evidence=f"sourcesContent carried {count} file(s)",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
        from autopsy.domain.phases.causal import record_decompile_results

        record_decompile_results(context, findings[-1:])
    return findings


def _persist_sources(
    target: str, sources: list[str], contents: list[object]
) -> tuple[str, int] | None:
    """Write each embedded source under ``analysis/sourcemap/<artifact>/``. ``(outdir, count)``."""
    from autopsy.readers._analysis_root import analysis_root

    try:
        outdir = analysis_root(target, "sourcemap")
        outdir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        _log.warning("source_map: cannot create output dir for %s (%s)", target, exc)
        return None
    written = 0
    for i, text in enumerate(contents[:_MAX_FILES]):
        if not isinstance(text, str) or not text:
            continue
        rel = _safe_relative(sources[i] if i < len(sources) else f"source-{i}", i)
        out = outdir / rel
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text[:_MAX_FILE_BYTES], encoding="utf-8")
        except OSError:
            continue  # one unwritable path must not cost the rest
        written += 1
    return (str(outdir), written) if written else None
