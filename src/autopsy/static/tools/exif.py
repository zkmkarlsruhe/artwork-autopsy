"""Static tool: ``exif`` — embedded-metadata extraction via ExifTool (DESIGN §4).

Wraps ExifTool (``exiftool -json -G -a``) and emits embedded-metadata ``Finding`` objects. The
creating-application tag is an entry-point clue, so the metadata describes the *application*
layer — every finding is tagged ``Layer.GUEST`` (DESIGN §1B / §6.1 guest layer: runtime, deps,
how it launches).

System-binary tool: it is GUARDED with ``shutil.which`` and DEGRADES gracefully (returns one
``tool-missing`` finding, never raises) when ExifTool is not installed — the slim worker image
ships exiftool, but standalone/dev hosts may not. Binaries are PARSED, never executed
(DESIGN §4): ExifTool only reads file headers.
"""

from __future__ import annotations

import json
import shutil
import subprocess

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

_EXIFTOOL = "exiftool"
# Cap the probe so a pathological file can't hang the worker.
_TOOL_TIMEOUT_S = 60

#: Tags that hint at the creating application / entry point (DESIGN §4 "creating-application").
_CREATOR_TAGS = (
    "CreatorTool",
    "Software",
    "Creator",
    "Producer",
    "Application",
    "HandlerVendorID",
    "Encoder",
)


def _run_exiftool(target: str) -> list[dict[str, object]]:
    """Run ``exiftool -json -G -a`` on ``target``; return the parsed metadata records.

    ``-G`` groups tags as ``Group:Tag``; ``-a`` keeps duplicate tags; ``-json`` is machine output.
    """
    try:
        proc = subprocess.run(
            [_EXIFTOOL, "-json", "-G", "-a", target],
            capture_output=True,
            text=True,
            check=False,
            timeout=_TOOL_TIMEOUT_S,
        )
    except (subprocess.TimeoutExpired, UnicodeDecodeError):
        # a pathological file can hang exiftool or emit non-UTF-8 tag values
        return []
    out = proc.stdout.strip()
    if not out:
        return []
    try:
        parsed = json.loads(out)
    except ValueError:
        # exiftool error text on stdout instead of JSON
        return []
    return parsed if isinstance(parsed, list) else [parsed]


@register_tool(
    name="exif",
    phases=(1, 3),
    description="Extract embedded metadata via ExifTool (guest-layer creating-app clues).",
)
def exif(target: str, context: IntakeReport) -> list[Finding]:
    """Extract embedded metadata from ``target`` and return guest-layer ``Finding`` objects.

    Emits one ``metadata`` finding carrying the full ``Group:Tag`` map, plus one
    ``creating-application`` finding per detected creator tag (a high-value entry-point clue).
    Degrades to a single ``tool-missing`` finding if ExifTool is absent.
    """
    if shutil.which(_EXIFTOOL) is None:
        return [
            Finding(
                kind="tool-missing",
                layer=Layer.GUEST,
                summary="exiftool not installed; embedded-metadata extraction skipped",
                detail={"binary": _EXIFTOOL},
                evidence="shutil.which('exiftool') returned None",
                source_tool="exif (exiftool)",
                confidence=Confidence.LOW,
                target_path=target,
            )
        ]

    records = _run_exiftool(target)
    if not records:
        return []

    tags = {k: v for k, v in records[0].items() if k not in ("SourceFile",)}
    findings: list[Finding] = [
        Finding(
            kind="metadata",
            layer=Layer.GUEST,
            summary=f"embedded metadata: {len(tags)} tag(s) in {target}",
            detail={"tags": tags},
            evidence=f"exiftool -json -G -a read {len(tags)} tag(s)",
            source_tool="exif (exiftool)",
            target_path=target,
        )
    ]

    for group_tag, value in tags.items():
        bare = group_tag.split(":", 1)[-1]
        if bare in _CREATOR_TAGS and value:
            findings.append(
                Finding(
                    kind="creating-application",
                    layer=Layer.GUEST,
                    summary=f"creating application: {group_tag} = {value}",
                    detail={"tag": group_tag, "value": value},
                    evidence=f"exiftool embedded tag {group_tag}",
                    source_tool="exif (exiftool)",
                    confidence=Confidence.MEDIUM,
                    target_path=target,
                )
            )

    return findings
