"""Static tool: ``pe_behavior`` — what a native Windows executable DOES, read from its imports.

``binary_parse`` lists a PE's imported DLLs; ``runtime-dispatch`` names the runtime. Neither says what
the program DOES. A native ``.exe`` has no decompilable script, but its IMPORT TABLE is a strong,
deterministic signal of CAPABILITY: a work that imports ``opengl32.dll`` renders via OpenGL; ``ws2_32.dll``
can reach the network; ``dsound.dll`` can output OR capture audio; ``CreateProcess`` spawns. Linkage
is "can", never "does" — direction/actual use is refined by function names or judged by the LLM.
This tool maps the import
table (+ embedded URL strings) to work-specific ``behavior`` findings — the native sibling of the
source-scanning modules (``web_behavior`` / ``lingo_behavior`` / ``java_behavior``).

PARSE, NEVER EXECUTE: reads the PE import table with ``LIEF`` and scans printable strings. Never
runs the binary, ``ldd``, or the loader (DESIGN §2.2 / §4).
"""

from __future__ import annotations

import re
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

_CAP = 8 * 1024 * 1024  # bytes read for the string/URL scan
_URL = re.compile(rb"(?:https?|ftp|rtsp)://[\x21-\x7e]{4,}")

#: DLL (lower-case) -> (behavior_kind, one-line summary). Matched by substring so ``d3dx9_43`` hits
#: ``d3d``. Function-level refinement (below) sharpens the network + process cases.
_DLL_BEHAVIORS: tuple[tuple[str, str, str], ...] = (
    (
        "ws2_32",
        "network-call",
        "Opens raw network sockets (WinSock) — reaches a host over TCP/UDP.",
    ),
    ("wsock32", "network-call", "Opens raw network sockets (WinSock)."),
    (
        "wininet",
        "network-call",
        "Fetches over HTTP/FTP via WinINet (InternetOpen/HttpSendRequest).",
    ),
    ("winhttp", "network-call", "Fetches over HTTP via WinHTTP."),
    ("urlmon", "network-call", "Downloads a URL to disk (urlmon URLDownloadToFile/URLOpenStream)."),
    ("opengl32", "render", "Renders via OpenGL (2D or 3D is not decided by the import)."),
    ("glu32", "render", "Renders via OpenGL (GLU)."),
    ("glut", "render", "Renders via OpenGL/GLUT."),
    ("d3d", "render", "Renders 3D via Direct3D."),
    ("ddraw", "render", "Renders via DirectDraw (2D/blitting surfaces)."),
    ("dinput", "interaction", "Reads game input via DirectInput (joystick/mouse/keyboard)."),
    ("xinput", "interaction", "Reads gamepad input via XInput."),
    # Direction-neutral on purpose: dsound is DirectSound playback AND DirectSoundCapture,
    # winmm is waveOut AND waveIn — a 1990 installation's report asserted "plays audio" for a work
    # that only CAPTURES the microphone. Linkage says "can", never "does"; the function-level
    # hints below refine direction deterministically when the import names allow it.
    ("dsound", "media-control", "Links DirectSound — audio output and/or capture."),
    ("winmm", "media-control", "Links winmm — audio/MIDI/MCI output and/or waveIn capture."),
    ("openal", "media-control", "Links OpenAL — 3D audio output and/or capture."),
    ("fmod", "media-control", "Links the FMOD audio engine."),
    ("bass", "media-control", "Links the BASS audio engine."),
    ("quartz", "media-control", "Links DirectShow (video/audio playback graphs)."),
    ("msvfw32", "media-control", "Links Video for Windows (AVI)."),
    ("vorbis", "media-control", "Links an Ogg Vorbis codec."),
    ("flash.ocx", "embeds-runtime", "Embeds the Flash Player ActiveX control (hosts a .swf)."),
    ("swflash", "embeds-runtime", "Embeds the Flash Player ActiveX control (hosts a .swf)."),
    ("mshtml", "embeds-runtime", "Embeds Trident (Internet Explorer HTML engine)."),
    ("advapi32", "state", "Reads/writes the Windows registry (config/state)."),
    # Runtime-wrapped executables: the import table shows only the runtime, so the DEEP behaviour
    # (net/GUI/…) is hidden inside it — flag the runtime + that a p-code/IL decompiler is needed.
    (
        "msvbvm",
        "runtime-wrapped",
        "Visual Basic forms GUI app — behaviour lives in VB p-code (needs a VB decompiler for detail).",
    ),
    (
        "mscoree",
        "runtime-wrapped",
        ".NET managed app — behaviour lives in IL (needs a .NET decompiler for detail).",
    ),
    ("mfc", "interaction", "MFC (C++) desktop GUI application."),
)
#: Function names (lower-case) that upgrade a generic import to a NAMED behaviour.
_FUNC_HINTS: tuple[tuple[str, str, str], ...] = (
    ("createprocess", "shells-out", "Spawns a child process (CreateProcess)."),
    ("winexec", "shells-out", "Spawns a program (WinExec)."),
    ("shellexecute", "shells-out", "Launches a file/URL via the shell (ShellExecute)."),
    ("urldownloadtofile", "network-call", "Downloads a URL to disk (URLDownloadToFile)."),
    ("createfile", "file-io", "Reads/writes local files."),
    # Audio DIRECTION, settled by the import names the linkage line can't settle:
    (
        "directsoundcapturecreate",
        "media-control",
        "CAPTURES audio (DirectSoundCapture — microphone/line input).",
    ),
    ("waveinopen", "media-control", "CAPTURES audio (waveIn — microphone/line input)."),
    ("directsoundcreate", "media-control", "Outputs audio (DirectSound playback)."),
    ("waveoutopen", "media-control", "Outputs audio (waveOut playback)."),
    ("playsound", "media-control", "Outputs audio (PlaySound)."),
)


def _imports(path: Path) -> dict[str, list[str]]:
    try:
        import lief
    except ImportError:
        return {}
    lief.logging.disable()  # LIEF's per-parse stderr warnings are noise here
    try:
        pe = lief.PE.parse(str(path))
    except Exception:
        return {}
    if pe is None:
        return {}
    out: dict[str, list[str]] = {}
    for entry in getattr(pe, "imports", []) or []:
        dll = str(getattr(entry, "name", "") or "").lower()
        funcs = [str(imp.name).lower() for imp in getattr(entry, "entries", []) or [] if imp.name]
        out[dll] = funcs
    return out


@register_tool(
    name="pe_behavior",
    phases=(1,),
    handles_ext=(".exe", ".dll", ".scr", ".ocx", ".cpl"),
    description="Map a native PE's import table + URL strings to work-specific behaviour findings.",
)
def pe_behavior(target: str, context: IntakeReport) -> list[Finding]:
    p = Path(target)
    imports = _imports(p)
    if not imports:
        return []
    member = target  # the member path, not its basename (same-named members stay apart)
    all_funcs = {f for funcs in imports.values() for f in funcs}
    findings: list[Finding] = []
    seen: set[str] = set()

    def _b(
        kind_label: str, summary: str, evidence: str, conf: Confidence = Confidence.MEDIUM
    ) -> None:
        if summary in seen:
            return
        seen.add(summary)
        findings.append(
            Finding(
                kind="behavior",
                layer=Layer.GUEST,
                target_path=member,
                confidence=conf,
                source_tool="pe_behavior (PE imports)",
                evidence=evidence,
                summary=summary,
                detail={"behavior_kind": kind_label},
            )
        )

    for dll, funcs in imports.items():
        for needle, kind, summary in _DLL_BEHAVIORS:
            if needle in dll:
                # media-control/network from the import TABLE is linkage, not observed behavior
                # (a bidirectional DLL says nothing about direction; a linked WinSock may never
                # connect) — MEDIUM, and the LLM judges. render stays HIGH: opengl32 has one job.
                _b(
                    kind,
                    summary,
                    f"imports {dll}" + (f" ({', '.join(funcs[:4])})" if funcs else ""),
                    Confidence.HIGH if kind == "render" else Confidence.MEDIUM,
                )
    for needle, kind, summary in _FUNC_HINTS:
        hit = next((f for f in all_funcs if needle in f), None)
        if hit:
            _b(kind, summary, f"imports {hit}", Confidence.HIGH)

    # Embedded URL strings -> concrete reachable hosts.
    try:
        raw = p.read_bytes()[:_CAP]
    except OSError:
        raw = b""
    hosts: set[str] = set()
    for m in _URL.finditer(raw):
        url = m.group().decode("ascii", "replace").rstrip(".,);\"'")
        host = re.sub(r"^[a-z]+://", "", url).split("/")[0]
        if not host or host in hosts:
            continue
        hosts.add(host)
        # A URL STRING in the binary is an embedded literal, not an observed call — engine
        # home pages and vendor credits live here too (anyflo.com). MEDIUM; the LLM judges
        # whether the work actually reaches it.
        _b(
            "network-call",
            f"Embeds URL string {url[:120]}",
            f"URL string in {member}",
            Confidence.MEDIUM,
        )
        findings.append(
            Finding(
                kind="fetch-mechanism",
                layer=Layer.NETWORK,
                target_path=member,
                confidence=Confidence.MEDIUM,
                source_tool="pe_behavior (string scan)",
                evidence=f"URL string in {member}",
                summary=f"Embeds URL string for {host} — whether it is reached needs judgment.",
                detail={
                    "host": host,
                    "tool": "pe_behavior",
                    "via": "strings",
                    "needs_llm_opinion": True,
                },
            )
        )
        if len(hosts) >= 24:
            break

    return findings[:120]
