"""Static tool: ``siegfried`` — PRONOM format identification via the ``sf`` CLI (DESIGN §4).

Wraps **Siegfried** (https://github.com/richardlehane/siegfried), the preservation-canon
PRONOM identifier. Shells out to ``sf -json <target>`` (binaries are *parsed, never executed* —
DESIGN §2.2/§4), parses the JSON, and emits one ``format`` ``Finding`` per identified file:
PUID + format name + the identification *basis* (byte/extension match), tagged
``Layer.GUEST`` (the format/runtime question lives at the application layer — DESIGN §1B).

Follows the reference ``unpack`` plugin pattern exactly: a plain callable matching the ``Tool``
port, self-registering via ``@register_tool``, returning evidence-linked ``Finding`` objects.

DEGRADED-EMPTY when ``sf`` is absent: the tool is guarded with ``shutil.which("sf")`` and returns
``[]`` rather than raising, so a slim deployment without the binary still runs the pipeline (the
static rounds carry the deterministic bulk — DESIGN §3.3 graceful degradation).
"""

from __future__ import annotations

import json
import shutil
import subprocess

from autopsy.domain.model import Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

#: The Siegfried CLI binary name.
_SF_BIN = "sf"


def _sf_version(out: dict[str, object]) -> str:
    """Build a ``source_tool`` string carrying the sf version (DESIGN §6.1 provenance).

    ``sf -json`` reports its own version + the PRONOM signature in the top-level ``siegfried``
    and ``identifiers`` fields; fall back to a bare name if the shape is unexpected.
    """
    ver = out.get("siegfried")
    if isinstance(ver, str) and ver:
        return f"siegfried {ver}"
    return "siegfried"


@register_tool(
    name="siegfried",
    phases=(1,),
    handles_ext=(),  # format-agnostic — runs over every member
    handles_mime=(),
    description="PRONOM format identification via the Siegfried `sf -json` CLI.",
)
def siegfried(target: str, context: IntakeReport) -> list[Finding]:
    """Run ``sf -json <target>`` and emit one ``format`` Finding per identified file.

    ``sf -json`` returns ``{"siegfried": "<ver>", ..., "files": [{"filename", "filesize",
    "matches": [{"ns", "id"(PUID), "format", "version", "mime", "basis", "warning"}]}]}``.
    Each match with a real PUID (``id`` not ``"UNKNOWN"``) becomes one ``format`` finding.

    Guarded by ``shutil.which("sf")`` → returns ``[]`` (degraded) when the binary is absent.
    """
    if shutil.which(_SF_BIN) is None:
        return []

    try:
        proc = subprocess.run(
            [_SF_BIN, "-json", target],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,  # a pathological member must not hang the static round
        )
    except (subprocess.TimeoutExpired, UnicodeDecodeError):
        return []
    if proc.returncode != 0 or not proc.stdout.strip():
        return []

    try:
        out = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []

    source_tool = _sf_version(out)
    findings: list[Finding] = []

    for file_entry in out.get("files", []) or []:
        if not isinstance(file_entry, dict):
            continue
        filename = str(file_entry.get("filename", target))
        for match in file_entry.get("matches", []) or []:
            if not isinstance(match, dict):
                continue
            puid = str(match.get("id", "") or "")
            if not puid or puid.upper() == "UNKNOWN":
                continue  # no PRONOM match → emit nothing (a real fact, not a guess)

            fmt = str(match.get("format", "") or "")
            version = str(match.get("version", "") or "")
            mime = str(match.get("mime", "") or "")
            basis = str(match.get("basis", "") or "")
            warning = str(match.get("warning", "") or "")

            fmt_label = f"{fmt} {version}".strip() if version else fmt
            findings.append(
                Finding(
                    kind="format",
                    layer=Layer.GUEST,
                    summary=f"{filename}: {fmt_label or 'identified'} (PUID {puid})",
                    detail={
                        "puid": puid,
                        "format": fmt,
                        "version": version,
                        "mime": mime,
                        "basis": basis,
                        "warning": warning,
                        "namespace": str(match.get("ns", "") or ""),
                    },
                    evidence=f"siegfried PUID {puid}" + (f"; basis: {basis}" if basis else ""),
                    source_tool=source_tool,
                    target_path=filename,
                )
            )

    return findings
