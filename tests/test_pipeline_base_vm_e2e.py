"""END-TO-END base_vm regression guard (JOB A): drive the REAL ``run_pipeline``, not the
projection function in isolation.

The projection unit tests (``test_synthesis_projection.py``) hand-build ``runtime`` Findings that
already carry ``detail.base_vm``. That can pass while the *integrated* path still reports
``base_vm = None`` — because the disconnect is upstream of ``project()``: the catalog dispatcher
has to actually RUN over the unpacked members, emit a ``runtime`` Finding carrying the catalog
``era_os_hint`` → ``base_vm``, fold it into the KB, and have ``project()`` pick it up.

So this test drives the whole ``--no-llm`` pipeline (``StubReasoner`` + the real
``autopsy.runtime.dispatch`` dispatcher + ``LocalStorage``) over fixtures shaped like the three
ZKM artworks and asserts the END-TO-END result:

  * native-GL-exe — a PE GUI exe importing OpenGL  → native_pe  → ``windows-xp``
  * Win-Director — a Director ``.dir`` (XFIR)    → director    → ``windows-xp``
  * Java-MRJ    — a Java ``.jar`` (PK + MANIFEST) → java (any)  → ``windows-xp`` (JRE-era fallback)

If the projection ever stops landing in the real path again (the P0/P1 regression), these fail —
the in-isolation projection test cannot catch that.
"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

import pytest

from autopsy.ai.pydanticai import StubReasoner
from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.model import Finding, IntakeReport, Job, JobContext, SourceInfo
from autopsy.domain.pipeline import run_pipeline
from autopsy.domain.ports import Limits
from autopsy.domain.runbook import build_suggestions
from autopsy.runtime.dispatch import dispatch as _catalog_dispatch
from autopsy.storage.local import LocalStorage


def _dispatch_runtimes(
    members: list[tuple[str, str]], kb: IntakeReport, *, declared: str | None
) -> list[Finding]:
    """The same adapter the CLI uses: the yaml-catalog dispatcher as a ``RuntimeDispatcher``."""
    return _catalog_dispatch(members, kb, declared=declared).findings


def _minimal_pe(*, opengl: bool = False) -> bytes:
    """A tiny but VALID-enough PE: DOS stub + ``PE\\0\\0`` at e_lfanew, i386 machine, GUI subsystem.

    Enough for native_pe to fire (MZ + PE) and, with ``opengl``, to carry the OPENGL32.dll import
    NAME as a string so the projection's OpenGL refinement / runtime list have something to read.
    """
    e_lfanew = 0x80
    buf = bytearray(b"MZ" + b"\x00" * (e_lfanew - 2))
    struct.pack_into("<I", buf, 0x3C, e_lfanew)  # e_lfanew → the PE header
    buf += b"PE\x00\x00"  # PE signature
    buf += struct.pack("<H", 0x014C)  # machine = i386
    buf += b"\x00" * 18  # rest of the COFF header (zeros are fine for detection)
    if opengl:
        buf += b"OPENGL32.dll\x00glBegin\x00WINMM.dll\x00timeGetTime\x00"
    buf += b"\x00" * 64
    return bytes(buf)


def _director_dir() -> bytes:
    """A Director cast: little-endian on-disk ``XFIR`` RIFF-like container with an ``MV93`` codec."""
    return b"XFIR" + struct.pack("<I", 0x100) + b"39VM" + b"imap" + b"\x00" * 64


def _java_jar() -> bytes:
    """A real (tiny) JAR: a ZIP whose first member is ``META-INF/MANIFEST.MF`` (the java marker)."""
    import io

    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: SampleApp\n")
        zf.writestr("SampleApp.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34")
    return bio.getvalue()


def _make_zip(tmp_path: Path, name: str, members: dict[str, bytes]) -> Path:
    archive = tmp_path / name
    with zipfile.ZipFile(archive, "w") as zf:
        for rel, data in members.items():
            zf.writestr(rel, data)
    return archive


async def _run(archive: Path, storage_root: Path) -> IntakeReport:
    storage = LocalStorage(root=str(storage_root))
    job_id = f"job-e2e-{archive.stem}"
    ws = Path(storage.workspace_path(job_id))
    (ws / archive.name).write_bytes(archive.read_bytes())
    job = Job(
        job_id=job_id,
        source=SourceInfo(key="local", filename=archive.name),
        workspace=str(ws),
        context=JobContext(),
    )
    return await run_pipeline(
        job,
        reasoner=StubReasoner(),  # the --no-llm deterministic path
        storage=storage,
        deep_reader=None,  # no side-car; the deterministic path must still land base_vm
        dispatcher=_dispatch_runtimes,  # the REAL catalog dispatcher
        limits=Limits(member_cap=2000),
        analysis=STATIC_ANALYSIS,
    )


@pytest.mark.asyncio
async def test_native_gl_exe_shape_base_vm_windows_xp(tmp_path: Path) -> None:
    """native-GL-exe: PE GUI exe + OpenGL → end-to-end ``base_vm = windows-xp`` (no LLM, no side-car)."""
    archive = _make_zip(
        tmp_path,
        "native_gl_exe.zip",
        {
            "app/rec208_full_screen_rel.exe": _minimal_pe(opengl=True),
            "app/params208.txt": b"resolution=1024x768\nfullscreen=1\n",
        },
    )
    kb = await _run(archive, tmp_path / "state")
    assert kb.layers.host.base_os == "windows-xp"
    assert build_suggestions(kb).suggested_base_vm.pick == "windows-xp"


@pytest.mark.asyncio
async def test_windir_shape_base_vm_windows_xp(tmp_path: Path) -> None:
    """A Windows Director projector: a Director ``.dir`` (XFIR) → end-to-end ``base_vm = windows-xp``."""
    archive = _make_zip(
        tmp_path,
        "windir-work.zip",
        {
            "windir-work/front.dir": _director_dir(),
            "windir-work/windir-work.exe": _minimal_pe(),
        },
    )
    kb = await _run(archive, tmp_path / "state")
    assert kb.layers.host.base_os == "windows-xp"
    assert build_suggestions(kb).suggested_base_vm.pick == "windows-xp"


@pytest.mark.asyncio
async def test_mrj_shape_base_vm_windows_xp(tmp_path: Path) -> None:
    """A Java/MRJ work: a pure-Java ``.jar`` (catalog base_vm 'any') → end-to-end ``windows-xp`` (JRE-era).

    This is the exact P0/P1 regression: 'any' must resolve to a concrete period replay base in the
    REAL pipeline, not collapse to None.
    """
    archive = _make_zip(
        tmp_path,
        "mrj-work.zip",
        {
            "mrj-work/launcher.jar": _java_jar(),
            "mrj-work/run.bat": b"java -jar launcher.jar\n",
        },
    )
    kb = await _run(archive, tmp_path / "state")
    assert kb.layers.host.base_os == "windows-xp"
    assert build_suggestions(kb).suggested_base_vm.pick == "windows-xp"
    # The dispatched runtime Finding must actually carry the catalog base_vm into the KB (the seam
    # the in-isolation projection test fakes by hand).
    rt = [f for f in kb.findings if f.kind == "runtime" and f.detail.get("module_id") == "java"]
    assert rt, "the java runtime module must have fired end-to-end"
    assert any(f.detail.get("base_vm") == "any" for f in rt)


@pytest.mark.asyncio
async def test_macosx_cruft_does_not_force_mac_os_9(tmp_path: Path) -> None:
    """A modern-macOS ``__MACOSX/._`` sidecar must NOT force a mac-os-9 base VM (finding 3).

    A web work zipped on a Mac carries ``__MACOSX/`` AppleDouble cruft regardless of platform; the
    classic-Mac heuristic used to read that as resource-fork evidence and override the correct
    detection with mac-os-9 (the runme.org 'universe party' Dashboard-widget case).
    """
    archive = _make_zip(
        tmp_path,
        "widget-work.zip",
        {
            "widget/index.html": b"<!DOCTYPE html><html><body><script>1</script></body></html>",
            "__MACOSX/widget/._index.html": b"\x00\x05\x16\x07"
            + b"\x00" * 32,  # empty-rsrc sidecar
        },
    )
    kb = await _run(archive, tmp_path / "state")
    assert kb.layers.host.base_os != "mac-os-9"
    assert build_suggestions(kb).suggested_base_vm.pick != "mac-os-9"
    # the cruft is still RECORDED (never silently flattened), just flagged non-evidence
    cruft = [f for f in kb.findings if f.kind == "fork-carrier" and f.detail.get("macosx_cruft")]
    assert cruft, "the __MACOSX/ sidecar must still be recorded as a flagged fork-carrier"
