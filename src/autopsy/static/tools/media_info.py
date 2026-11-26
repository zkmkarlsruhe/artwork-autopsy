"""Static tool: ``media_info`` — codec / container / track characterization (DESIGN §4).

Wraps **MediaInfo** (preferred) or **ffprobe** (fallback) to characterize audio/video/image
tracks: codec, container, duration, w x h, fps, sample rate, bit depth. The output drives two
kinds of guest-layer Finding:

  * ``media`` — one per track, the normalized track facts;
  * ``dependency`` — REQUIRED CODECS flagged as a guest-layer dependency (DESIGN §1B guest layer:
    runtime + deps). A legacy codec (Sorenson, Cinepak, Indeo, RealVideo...) is a runtime that
    rvmc must provision, so it surfaces as a dependency the runbook resolves.

System-binary tool: GUARDED with ``shutil.which`` (tries ``mediainfo`` then ``ffprobe``) and
DEGRADES to a ``tool-missing`` finding when neither is present. Media is PARSED, never executed.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools.quicktime import fork_movie

_MEDIAINFO = "mediainfo"
_FFPROBE = "ffprobe"
# Cap each probe so a malformed/pathological media file can't hang the worker.
_TOOL_TIMEOUT_S = 60


def _run_mediainfo(target: str) -> list[dict[str, object]]:
    """Run ``mediainfo --Output=JSON`` and return normalized per-track dicts."""
    try:
        proc = subprocess.run(
            [_MEDIAINFO, "--Output=JSON", target],
            capture_output=True,
            text=True,
            check=False,
            timeout=_TOOL_TIMEOUT_S,
            # mediainfo decodes the path through the process locale: under C or a locale the host
            # lacks it cannot open a non-ASCII name (a Mac '•' in a file name) and reports nothing.
            env={**os.environ, "LC_ALL": "C.UTF-8"},
        )
    except (subprocess.TimeoutExpired, UnicodeDecodeError):
        # A malformed media file can hang mediainfo or emit non-UTF-8 — degrade to
        # "no tracks" rather than wedging the worker or crashing the tool.
        return []
    out = proc.stdout.strip()
    if not out:
        return []
    try:
        media = json.loads(out).get("media", {})
    except (ValueError, AttributeError):
        # a mediainfo build without JSON support (or an error line on stdout)
        return []
    tracks = media.get("track", []) if isinstance(media, dict) else []
    norm: list[dict[str, object]] = []
    for tr in tracks:
        norm.append(
            {
                "track_type": tr.get("@type"),
                "codec": tr.get("CodecID") or tr.get("Format"),
                "container": tr.get("Format") if tr.get("@type") == "General" else None,
                "duration": tr.get("Duration"),
                "width": tr.get("Width"),
                "height": tr.get("Height"),
                "fps": tr.get("FrameRate"),
                "sample_rate": tr.get("SamplingRate"),
                "bit_depth": tr.get("BitDepth"),
            }
        )
    return norm


def _run_ffprobe(target: str) -> list[dict[str, object]]:
    """Run ``ffprobe`` (JSON) as a fallback and return normalized per-track dicts."""
    try:
        proc = subprocess.run(
            [
                _FFPROBE,
                "-v",
                "quiet",
                "-print_format",
                "json",
                "-show_format",
                "-show_streams",
                target,
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=_TOOL_TIMEOUT_S,
        )
    except (subprocess.TimeoutExpired, UnicodeDecodeError):
        return []
    out = proc.stdout.strip()
    if not out:
        return []
    try:
        data = json.loads(out)
    except ValueError:
        return []
    container = (data.get("format") or {}).get("format_name")
    norm: list[dict[str, object]] = []
    for st in data.get("streams", []):
        norm.append(
            {
                "track_type": st.get("codec_type"),
                "codec": st.get("codec_name"),
                "container": container,
                "duration": st.get("duration"),
                "width": st.get("width"),
                "height": st.get("height"),
                "fps": st.get("r_frame_rate"),
                "sample_rate": st.get("sample_rate"),
                "bit_depth": st.get("bits_per_raw_sample"),
            }
        )
    return norm


def _probe(target: str) -> tuple[list[dict[str, object]], str]:
    """Return ``(tracks, backend_name)`` using mediainfo if present, else ffprobe."""
    if shutil.which(_MEDIAINFO) is not None:
        return _run_mediainfo(target), "mediainfo"
    return _run_ffprobe(target), "ffprobe"


@register_tool(
    name="media_info",
    phases=(1, 3),
    handles_mime=("video/", "audio/", "image/", "application/x-quicktime"),
    description="Characterize media tracks (codec/container) and flag required codecs as guest deps.",
)
def media_info(target: str, context: IntakeReport) -> list[Finding]:
    """Characterize media tracks in ``target``; emit per-track ``media`` findings and a
    ``dependency`` finding flagging the required codecs as a guest-layer runtime dependency.

    Degrades to a single ``tool-missing`` finding if neither mediainfo nor ffprobe is installed.
    """
    if shutil.which(_MEDIAINFO) is None and shutil.which(_FFPROBE) is None:
        return [
            Finding(
                kind="tool-missing",
                layer=Layer.GUEST,
                summary="mediainfo/ffprobe not installed; media characterization skipped",
                detail={"binaries": [_MEDIAINFO, _FFPROBE]},
                evidence="shutil.which found neither mediainfo nor ffprobe",
                source_tool="media_info (mediainfo/ffprobe)",
                confidence=Confidence.LOW,
                target_path=target,
            )
        ]

    tracks, backend = _probe(target)
    via_fork = False
    if not any(t.get("track_type") not in (None, "General") for t in tracks):
        # A classic-Mac movie whose moov is a resource-fork resource probes as an empty/broken file
        # from its data fork alone: probe the merged copy instead, findings stay on the member.
        with fork_movie(target) as movie:
            if movie is not None:
                tracks, backend = _probe(movie)
                via_fork = True
    # A file the prober does not recognise still comes back as one ``General`` track with no codec
    # and no container: "codec=None container=None" for every PICT and text on a disc, which is no
    # fact at all — and was 3,000 findings of one, crowding real track facts out of the budget.
    tracks = [t for t in tracks if t.get("codec") or t.get("container")]
    if not tracks:
        return []

    source_tool = f"media_info ({backend})"
    findings: list[Finding] = []
    codecs: list[str] = []

    for track in tracks:
        ttype = track.get("track_type") or "track"
        codec = track.get("codec")
        if codec and track.get("track_type") not in (None, "General"):
            codecs.append(str(codec))
        findings.append(
            Finding(
                kind="media",
                layer=Layer.GUEST,
                summary=f"{ttype} track: codec={codec} container={track.get('container')}",
                detail={k: v for k, v in track.items() if v is not None}
                | ({"moov_source": "resource fork"} if via_fork else {}),
                evidence=f"{backend} track ({ttype})",
                source_tool=source_tool,
                target_path=target,
            )
        )

    if codecs:
        required = sorted(set(codecs))
        findings.append(
            Finding(
                kind="dependency",
                layer=Layer.GUEST,
                summary=f"required codec(s): {', '.join(required)}",
                detail={"needs": required, "status": "open"},
                evidence=f"{backend} reported codec(s) {required} — runtime must provide them",
                source_tool=source_tool,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )

    return findings
