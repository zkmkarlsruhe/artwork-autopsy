"""Static tool: ``magika`` — content-type identification via Google's Magika (DESIGN §4).

Uses the installed ``magika`` Python library (https://github.com/google/magika) — a deep-learning
content-type identifier — to characterize a single file. Emits one ``content-type`` ``Finding``
with the predicted label + the model's confidence ``score`` in the evidence/detail, tagged
``Layer.GUEST`` (the what-format/what-runtime question lives at the application layer — DESIGN §1B).

This complements ``siegfried`` (PRONOM byte-signatures): Magika gives an ML second opinion that is
especially useful where PRONOM is blind (no PUID), surfacing a *conflict* rather than silently
resolving it (the FITS lesson — DESIGN §4). ``magika`` is a declared dependency, so this runs in
every deployment (no degraded path needed).

Follows the reference ``unpack`` plugin pattern: a plain callable matching the ``Tool`` port,
self-registering via ``@register_tool``, returning evidence-linked ``Finding`` objects.
Identification is **parse-only** — the model reads bytes, never executes the file (DESIGN §2.2/§4).
"""

from __future__ import annotations

from pathlib import Path

from magika import Magika

from autopsy.domain.model import Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

#: A single process-wide Magika instance (loading the model is the expensive part).
_MAGIKA = Magika()


@register_tool(
    name="magika",
    phases=(1,),
    handles_ext=(),  # content-based — runs over every member, extension-agnostic
    handles_mime=(),
    description="Content-type identification via Google's Magika ML model.",
)
def magika(target: str, context: IntakeReport) -> list[Finding]:
    """Identify the content type of ``target`` with Magika; emit one ``content-type`` Finding.

    The result carries the predicted ``label`` + ``mime_type`` + ``group`` + a confidence
    ``score`` (0..1). A failed identification (``result.ok`` False — e.g. an empty file or a
    directory) yields no finding rather than a fabricated one.
    """
    result = _MAGIKA.identify_path(Path(target))
    if not result.ok:
        return []

    out = result.output
    score = float(result.score)
    version = _MAGIKA.get_module_version()

    return [
        Finding(
            kind="content-type",
            layer=Layer.GUEST,
            summary=f"{Path(target).name}: {out.label} ({out.mime_type}) score={score:.3f}",
            detail={
                "label": out.label,
                "mime_type": out.mime_type,
                "group": out.group,
                "description": out.description,
                "is_text": out.is_text,
                "score": score,
            },
            evidence=f"magika predicted '{out.label}' (mime {out.mime_type}) with score {score:.3f}",
            source_tool=f"magika {version}",
            target_path=target,
        )
    ]
