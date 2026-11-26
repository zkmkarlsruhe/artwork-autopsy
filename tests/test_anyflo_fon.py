"""Tests for the Anyflo source reader (vocabulary gate + capabilities + refs + font collision).

Fixtures are SYNTHETIC — a minimal Anyflo-shaped source built inline — so the repo carries no
real artwork. Validated against a real 1989 exhibition work out-of-tree.
"""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.model import Confidence, IntakeReport, Layer, SourceInfo
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.anyflo_fon import anyflo_fon

# --------------------------------------------------------------------------- fixtures

_SOURCE = """/* NAME = fleurs.fonc */
/* 1991 (Some Artist)
\trevision 01-01-2005 */

#define AUD 1

fleurs(w,loop_max)
{
extern Loop_Cpt,Loop_Max
gen();
interaction fonc(0,"F0")fonc(2,"F2");
}

F0()
{
#include "externes()"
interaction ascii("q")fonc("_q");
interaction ascii("v")fonc("_v");
interaction moyenne(12)nom("D");
}

F2()
{
a=audio;
v=periph(1)valider;
periph(1)ini("DAT")nom("capture_01.tab.cap");
if(done){system("fleurs_expo.js");exit;}
}

GARE()
{
w="x";
oui gare;gare(w)nom("param");
}

INIT()
{
w=numero vol;interaction valider(-1)vol(w);
p=calloc(4);x=rand2f(0,1);s=chaine(x);
}
"""


def _write(tmp_path: Path, name: str, data: bytes | str) -> str:
    p = tmp_path / name
    if isinstance(data, str):
        p.write_text(data, encoding="latin-1")
    else:
        p.write_bytes(data)
    return str(p)


def _ctx() -> IntakeReport:
    return IntakeReport(job_id="job-test", source=SourceInfo(key="local", filename="a.zip"))


# --------------------------------------------------------------------------- tests


def test_registered_with_fon_ext_and_name_magic():
    spec = next(s for s in REGISTRY if s.name == "anyflo_fon")
    assert ".fon" in spec.handles_ext
    assert b"/* NAME =" in spec.handles_magic


def test_source_yields_content_type_capabilities_and_refs(tmp_path: Path):
    target = _write(tmp_path, "fleurs.fon", _SOURCE)
    findings = anyflo_fon(target, _ctx())

    ct = next(f for f in findings if f.kind == "content-type")
    assert ct.detail["language"] == "anyflo"
    assert "fleurs" in ct.detail["functions"]
    assert "Some Artist" in ct.detail["header_comment"]
    assert ct.confidence is Confidence.HIGH

    caps = {f.detail["capability"] for f in findings if f.detail.get("signal") == "capability"}
    assert {"audio-input", "peripheral-data", "shells-out", "state-write", "keyboard-input"} <= caps

    spawn = next(f for f in findings if f.detail.get("capability") == "shells-out")
    assert spawn.detail["spawn_targets"] == ["fleurs_expo.js"]

    keys = next(f for f in findings if f.detail.get("capability") == "keyboard-input")
    assert keys.detail["key_map"] == {"q": "_q", "v": "_v"}

    refs = next(f for f in findings if f.kind == "file-reference")
    assert "capture_01.tab.cap" in refs.detail["references"]
    assert "fleurs_expo.js" in refs.detail["references"]
    # its own name never self-references
    assert "fleurs.fon" not in refs.detail["references"]
    assert all(f.layer is Layer.GUEST for f in findings)


_SOURCE_ENGLISH = """/* NAME = flowers.func */
/* 2024 english-dialect demo */

flowers(n)
{
extern N
interaction func(2,"STEP");
vol(1)poi(0,0,0);
}

STEP()
{
a=audio;
m=mouse;
v=device(1)validate;
device(1)ini("DAT")nom("session.cap");
if(done)exec("restart.bat");
}
"""


def test_english_dialect_detected_with_authored_split(tmp_path: Path):
    target = _write(tmp_path, "flowers.fon", _SOURCE_ENGLISH)
    findings = anyflo_fon(target, _ctx())

    ct = next(f for f in findings if f.kind == "content-type")
    assert ct.detail["language"] == "anyflo"
    # authored = the work's own functions; builtins from the vendored inventory are split out
    assert "flowers" in ct.detail["authored_functions"]
    assert "STEP" in ct.detail["authored_functions"]

    caps = {f.detail["capability"] for f in findings if f.detail.get("signal") == "capability"}
    assert {"audio-input", "mouse-input", "peripheral-data", "shells-out"} <= caps
    spawn = next(f for f in findings if f.detail.get("capability") == "shells-out")
    assert spawn.detail["spawn_targets"] == ["restart.bat"]


_ENV_CATALOG = """/* NAME = komb.h */
/* komb.h: Fichier de commandes pour l'interpreteur (A. Auteur) */
/* Index general d'ANYFLO */

audio: son
video: camera
souris: mouse
interaction ascii: commande
vol(n): volume
poi(p): point
fonc(f): fonction
valider(v): valider
numero(i): numero

/* one illustrative example with a body; a reference still is not work code */
exemple() { audio; video; souris; }
"""


def test_env_catalog_gets_content_type_but_no_behavioral_capabilities(tmp_path: Path):
    # The interpreter's command/index catalogs ARE Anyflo source and ENUMERATE every builtin, but
    # they define no function bodies — they document the language, they don't drive a camera.
    # A bare 'video' listing must NOT become a 'camera input' capability (the komb.h false positive).
    target = _write(tmp_path, "komb.h", _ENV_CATALOG)
    findings = anyflo_fon(target, _ctx())

    ct = next(f for f in findings if f.kind == "content-type")
    assert ct.detail["is_env_catalog"] is True
    assert not [f for f in findings if f.detail.get("signal") == "capability"]


def test_windows_font_binary_is_not_ours(tmp_path: Path):
    # A real Windows .fon is an MZ/NE executable — the extension collision must yield [].
    target = _write(tmp_path, "vgasys.fon", b"MZ\x90\x00" + b"\x00" * 128)
    assert anyflo_fon(target, _ctx()) == []


def test_non_anyflo_text_fails_vocabulary_gate(tmp_path: Path):
    target = _write(tmp_path, "notes.fon", "just some notes\nabout a font we lost\n")
    assert anyflo_fon(target, _ctx()) == []


def test_plain_c_source_fails_vocabulary_gate(tmp_path: Path):
    c = '#include "stdio.h"\nextern int x;\nint main(){char*p=calloc(1,1);return 0;}\n'
    target = _write(tmp_path, "main.fon", c)
    assert anyflo_fon(target, _ctx()) == []
