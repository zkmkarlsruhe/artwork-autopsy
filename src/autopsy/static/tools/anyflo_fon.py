"""Static tool: ``anyflo_fon`` — Anyflo-language source reader (catalog ``anyflo``).

Anyflo is an artist's own real-time 3-D art language/interpreter (anyflo.com, SGI IRIX
1989 → Windows/OpenGL up to 9.x). A work is a plain-text ``.fon`` ("fonction") source the
interpreter loads via ``anyflo.exe env=<dir> lan="entry()"`` — NOT a Windows font, though the
extension collides with one (Windows ``.fon`` fonts are NE/PE binaries; we bail on binary).
A 1990 anyflo installation is the motivating failure: the whole work's behavior lived in one
2194-line ``.fon`` the pipeline filed as a font asset.

Parse-never-execute, same discipline as ``max_patch``:

  * CONTENT-TYPE — is this Anyflo source? Decided by a VOCABULARY score (distinct Anyflo
    builtins present), never by extension alone. The header comment carries author/revision
    ("/* NAME = x.fon */", "1989 (<AUTHOR>) revision ...") — surfaced verbatim.
  * BEHAVIOR SIGNALS — the small builtin set a work senses and acts through, in BOTH
    dialects (French era ≤9.x / English current): ``audio`` (microphone/amplitude INPUT — a
    capture sensor, not playback), ``souris``/``mouse``, ``video`` (camera),
    ``periph``/``device`` (recorded-data replay OR live socket/UDP peripheral),
    ``system``/``exec`` (spawns a file — self-restart loops and doc pages), ``gare``
    (writes a state/param file), ``interaction ascii(..)fonc(..)`` (keyboard map). We assert
    the CAPABILITY and its literal targets; the LLM judges what each means (DESIGN:
    extract, don't set-fit).
  * STRUCTURE — top-level function inventory (entry-point candidates for the ``lan=`` call)
    + ``#include`` / ``nom("...")`` / quoted filename references → run-graph edges.

Never raises: binary/garbage/non-Anyflo text degrades to ``[]`` or a ``note``. Reads bounded.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

_log = logging.getLogger(__name__)

_SRC = "anyflo_fon (python text-walker)"

#: Bound the read — .fon sources are small text; anything huge is not one.
_MAX_BYTES = 4 * 1024 * 1024
_MAX_FUNCS = 200
_MAX_REFS = 100
_MAX_KEYS = 64

# ---------------------------------------------------------------------------
# Anyflo vocabulary — builtins of the language/interpreter. TWO DIALECTS: the era language
# (through ~9.x, FRENCH names: fonc/oeil/souris/valider/vitesse/grille/brou/gare/periph) and
# the current distribution (ENGLISH rename: func/eye/mouse/validate/speed/grid/fog/device —
# anyflo.com help index, 281 builtins, vendored in data/anyflo_builtins.json). Both score;
# used ONLY to decide "is this Anyflo source", generic across works, never tuned to one artwork.
# ---------------------------------------------------------------------------
_VOCAB = (
    # dialect-shared
    "interaction",
    "vol(",
    "poi(",
    "rev(",
    "traj ",
    "audio",
    "rand2f(",
    "calloc(",
    'include "externes()"',
    "extern ",
    "force ",
    "dila ",
    # French era (through ~9.x)
    "fonc(",
    "valider(",
    "numero(",
    "grille(",
    "oeil",
    "gare",
    "periph(",
    "souris",
    "brou",
    "echelle(",
    "moyenne(",
    "chaine(",
    "chainef(",
    "vitesse ",
    # English rename (current distribution)
    "func(",
    "validate(",
    "device(",
    "displ",
    "transp",
    "inclu(",
    "puls(",
)
#: Distinct vocabulary hits needed to call a text file Anyflo source. 4 is far above any
#: plain-C false positive (C has extern/calloc but not interaction/vol(/fonc(/validate().
_MIN_VOCAB = 4

#: Vendored builtin inventory (english = the authoritative 281-name help index;
#: french_era_partial = era names observed in the corpus — the era help is offline).
#: Splits the function inventory into AUTHORED (the work's own code — entry candidates)
#: vs builtin echoes; advisory, the LLM judges.
_BUILTINS_PATH = Path(__file__).parent / "data" / "anyflo_builtins.json"


def _known_builtins() -> frozenset[str]:
    try:
        data = json.loads(_BUILTINS_PATH.read_text())
        return frozenset(data["english"]) | frozenset(data["french_era_partial"])
    except Exception:  # vendored file missing/corrupt — degrade, never raise
        return frozenset()


#: Sensor/actuator builtins → (capability id, human label, layer), BOTH dialects.
#: ``audio`` is an INPUT here: the interpreter's audio builtin returns the sampled
#: amplitude (the mic). Asserting "plays audio" from it would invert the work.
#: ``periph``/``device`` covers recorded-data replay AND live socket peripherals — the
#: interpreter speaks UDP through it (engine strings: "Periph %d: Received msg from %s
#: port %d", recvfrom/WSA) — so it MAY be a network path; the LLM judges per work.
_CAPABILITIES: dict[str, tuple[str, str, Layer]] = {
    "audio": ("audio-input", "audio builtin (microphone amplitude capture)", Layer.GUEST),
    "souris": ("mouse-input", "souris builtin (mouse position input)", Layer.GUEST),
    "mouse": ("mouse-input", "mouse builtin (mouse position input)", Layer.GUEST),
    "video": ("video-input", "video builtin (camera input)", Layer.GUEST),
    "periph": (
        "peripheral-data",
        "periph builtin (recorded-data replay or live socket/UDP peripheral)",
        Layer.GUEST,
    ),
    "device": (
        "peripheral-data",
        "device builtin (recorded-data replay or live socket/UDP peripheral)",
        Layer.GUEST,
    ),
    "gare": ("state-write", "gare builtin (writes a parameter/state file)", Layer.GUEST),
    "system": ("shells-out", "system() spawn (launch a file / self-restart)", Layer.GUEST),
    "exec": ("shells-out", "exec builtin (spawn a process)", Layer.GUEST),
}

# A top-level function definition: name( at column 0, opening brace on the same or a
# following line. Anyflo (like the .fon corpus) writes definitions at column 0 and calls
# indented, so the anchor is cheap and reliable. Control-flow keywords also appear at
# column 0 inside bodies — not definitions, filtered.
_FUNC_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\(", re.MULTILINE)
_NOT_FUNCS = frozenset(("if", "else", "switch", "while", "for", "return", "goto", "case", "break"))
_INCLUDE_RE = re.compile(r'#include\s*"([^"]+)"')
_SYSTEM_RE = re.compile(r'(?:system|exec)\s*\(\s*"([^"]+)"')
_NOM_RE = re.compile(r'nom\s*\(\s*"([^"]+)"')
#: Quoted strings that look like file references (have an extension) — feeds the run graph.
_FILE_STR_RE = re.compile(r'"([\w][\w .\-/\\]{0,80}\.[A-Za-z0-9]{1,4})"')
#: interaction ascii("q")fonc("_q") — the keyboard interaction map (func( in the English dialect).
_KEY_RE = re.compile(r'ascii\s*\(\s*"(.)"\s*\)\s*(?:fonc|func)\s*\(\s*"([^"]+)"\s*\)')
_HEADER_RE = re.compile(r"/\*(.*?)\*/", re.DOTALL)


def _looks_binary(raw: bytes) -> bool:
    return b"\x00" in raw[:4096] or raw[:2] == b"MZ"


def _header_comment(text: str) -> str:
    """First comment block(s) in the opening lines — carries NAME/author/revision by
    Anyflo convention. Verbatim artist hand, capped."""
    blocks = _HEADER_RE.findall(text[:2000])
    return " ".join(" ".join(b.split()) for b in blocks)[:500]


def _vocab_hits(text: str) -> list[str]:
    return [v for v in _VOCAB if v in text]


@register_tool(
    name="anyflo_fon",
    phases=(1, 3),
    handles_ext=(".fon", ".fonc"),
    # Anyflo sources conventionally open with "/* NAME = <file> */" — lets extension-less or
    # renamed sources reach the tool by content.
    handles_magic=(b"/* NAME =",),
    description="Anyflo source reader: function inventory + sensor capabilities + file refs.",
)
def anyflo_fon(target: str, context: IntakeReport) -> list[Finding]:
    """Read an Anyflo ``.fon`` source and surface structure, sensors, spawns, file refs.

    Never raises: a Windows ``.fon`` FONT (NE/PE binary), or text that fails the vocabulary
    score, returns ``[]`` — the file simply isn't ours.
    """
    path = Path(target)
    try:
        if not path.is_file():
            return []
        raw = path.read_bytes()[:_MAX_BYTES]
    except OSError:
        return []
    if not raw or _looks_binary(raw):
        return []  # the .fon extension collision: Windows font files are NE/PE binaries
    text = raw.decode("latin-1", errors="replace")

    hits = _vocab_hits(text)
    if len(hits) < _MIN_VOCAB:
        return []  # some other text file wearing .fon — not Anyflo, nothing to say

    name = path.name
    findings: list[Finding] = []

    funcs = [f for f in dict.fromkeys(_FUNC_RE.findall(text)) if f not in _NOT_FUNCS][:_MAX_FUNCS]
    builtins = _known_builtins()
    authored = [f for f in funcs if f.lower() not in builtins]
    header = _header_comment(text)
    # Interpreter env/command/index reference files (enva/koma/komb/indexa/…) pass the vocabulary
    # gate and ENUMERATE every builtin, but they are documentation, not work behavior. The generic
    # tell is body DENSITY: a reference has zero or a single illustrative brace (indexa.h: 1 in 498
    # lines), while a work that senses/acts has an init + a frame loop + handlers = many bodies
    # (that work's .fon: 244). ponytail: brace-count threshold, a naive density heuristic; a genuine
    # one-function capability work would be missed, but such a thing does not exist (sensing needs
    # setup + loop). Tighten to authored-function density if a counterexample ever appears.
    is_catalog = text.count("{") < 2
    findings.append(
        Finding(
            kind="content-type",
            layer=Layer.GUEST,
            summary=f"{name}: Anyflo-language source ({len(funcs)} function(s)) — "
            'the work\'s program, runs via anyflo.exe env=<dir> lan="<entry>()"',
            detail={
                "from": name,
                "module_id": "anyflo",
                "language": "anyflo",
                "functions": funcs,
                "authored_functions": authored,
                "header_comment": header,
                "vocabulary_hits": hits,
                "is_env_catalog": is_catalog,
                "line_count": text.count("\n") + 1,
            },
            evidence=f"Anyflo vocabulary in source: {', '.join(hits[:8])}",
            source_tool=_SRC,
            confidence=Confidence.HIGH,
            target_path=target,
        )
    )

    # Capabilities are asserted ONLY from WORK CODE, not the interpreter's environment/command/
    # index catalogs. Those catalogs (env/koma/komb/indexa/…) are Anyflo source too — they pass the
    # vocabulary gate and ENUMERATE every builtin (audio, video, souris, …) as reference — but a
    # file that merely LISTS 'video' is documentation, not a work that drives a camera (this fired a
    # spurious 'camera input' on komb.h/indexb.h). The generic tell: a catalog defines no function
    # BODIES (zero '{'), while work logic does. Gate behavioral signals on the presence of a body.
    has_body = not is_catalog
    # Sensor / actuator capabilities — presence asserted, meaning judged by the LLM.
    for builtin, (cap, label, layer) in sorted(_CAPABILITIES.items()) if has_body else ():
        pattern = builtin + "(" if builtin in ("periph", "device", "system", "exec") else builtin
        if pattern not in text:
            continue
        detail: dict[str, object] = {
            "from": name,
            "module_id": "anyflo",
            "signal": "capability",
            "capability": cap,
            "builtin": builtin,
            "needs_llm_opinion": True,
            "via": "anyflo_fon-capability",
        }
        if builtin in ("system", "exec"):
            targets = list(dict.fromkeys(_SYSTEM_RE.findall(text)))[:20]
            detail["spawn_targets"] = targets
            label = f"{label}: {', '.join(targets)}" if targets else label
        if builtin == "gare":
            state_files = list(dict.fromkeys(_NOM_RE.findall(text)))[:20]
            detail["nom_targets"] = state_files
        findings.append(
            Finding(
                kind="dependency",
                layer=layer,
                summary=f"{name}: work uses {label}",
                detail=detail,
                evidence=f"builtin '{builtin}' present in Anyflo source",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )

    # Keyboard interaction map — how a visitor/operator drives the work (work code only).
    keys = list(dict.fromkeys(_KEY_RE.findall(text)))[:_MAX_KEYS] if has_body else []
    if keys:
        findings.append(
            Finding(
                kind="dependency",
                layer=Layer.GUEST,
                summary=f"{name}: keyboard interaction map ({len(keys)} key(s) bound)",
                detail={
                    "from": name,
                    "module_id": "anyflo",
                    "signal": "capability",
                    "capability": "keyboard-input",
                    "key_map": {k: fn for k, fn in keys},
                    "needs_llm_opinion": True,
                    "via": "anyflo_fon-capability",
                },
                evidence=f"interaction ascii(..)fonc(..) bindings: {', '.join(k for k, _ in keys[:10])}",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )

    # File references → run-graph edges (includes, nom(...) data files, system() spawns,
    # any quoted filename-shaped literal).
    refs = list(
        dict.fromkeys(
            [r for r in _INCLUDE_RE.findall(text) if "(" not in r]
            + _NOM_RE.findall(text)
            + _SYSTEM_RE.findall(text)
            + _FILE_STR_RE.findall(text)
        )
    )
    refs = [r for r in refs if r.lower() != name.lower()][:_MAX_REFS]
    if refs:
        findings.append(
            Finding(
                kind="file-reference",
                layer=Layer.GUEST,
                summary=f"{name} references {len(refs)} file(s)",
                detail={"from": name, "references": refs},
                evidence=f"#include / nom(..) / system(..) / filename literals in {name}",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )

    return findings
