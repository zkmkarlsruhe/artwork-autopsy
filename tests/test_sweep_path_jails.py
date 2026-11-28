"""Paths that come from outside must stay inside the job (2026-09-08 sweep).

Three places took a path from a caller or from the MODEL and used it as given. The jail they
should have honoured already existed in each case — the /enrich route sanitises the same value
before writing the upload, the drive backend's contract is "a file inside artwork/", and
WorkspaceRoot is documented as "a jail boundary" that the investigator's read tools enforce.
"""

from pathlib import Path

import pytest

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.model.report import Workspace, WorkspaceRoot

# --- E3: /enrich target ---------------------------------------------------------------------


def test_enrich_target_stays_in_the_job_workspace(tmp_path, monkeypatch):
    from autopsy.domain import enrich as enrich_mod
    from autopsy.domain.model import IntakeReport, JobStatus, SourceInfo

    seen: list[str] = []

    class _Spec:
        name = "spy"
        handles_ext = ()

        def __call__(self, path, kb):
            seen.append(path)
            return []

    monkeypatch.setattr(STATIC_ANALYSIS, "for_phase", lambda n: [_Spec()])
    kb = IntakeReport(
        job_id="j", source=SourceInfo(key="local", filename="x"), status=JobStatus.RUNNING
    )
    workspace = tmp_path / "jobs" / "mine"
    workspace.mkdir(parents=True)

    victim = tmp_path / "jobs" / "other" / "bundle.zip"
    victim.parent.mkdir(parents=True)
    victim.write_bytes(b"another job's artifact")

    enrich_mod._phase1_over_binary(kb, str(victim), workspace, registry=STATIC_ANALYSIS)
    assert seen == [str(workspace / "bundle.zip")], "an absolute target escaped the workspace"

    seen.clear()
    enrich_mod._phase1_over_binary(kb, "../other/bundle.zip", workspace, registry=STATIC_ANALYSIS)
    assert seen == [str(workspace / "bundle.zip")]


# --- E4: drive backend bundle filename ------------------------------------------------------


def test_drive_bundle_filename_must_be_a_bare_name(tmp_path):
    pytest.importorskip("vmctl_core")
    from autopsy.storage.drive import DriveStorage

    s = DriveStorage(str(tmp_path))
    adir = Path(s.artwork_path("job1"))
    adir.mkdir(parents=True, exist_ok=True)
    (adir / "work.zip").write_bytes(b"the real bundle")

    assert s.resolve_bundle("job1", "work.zip") == "work.zip"

    outsider = tmp_path / "passwd"
    outsider.write_bytes(b"not the artwork")
    for hostile in (str(outsider), "../passwd", "/etc/passwd"):
        with pytest.raises(ValueError, match="bare name"):
            s.resolve_bundle("job1", hostile)


# --- E5: the side-car path the MODEL chooses ------------------------------------------------


def test_binary_import_gate_refuses_a_path_outside_the_evidence_roots(tmp_path):
    import asyncio

    from autopsy.ai.pydanticai import _binary_import_gate

    unpacked = tmp_path / "jobs" / "mine" / "unpacked"
    unpacked.mkdir(parents=True)
    inside = unpacked / "app.exe"
    inside.write_bytes(b"MZ")
    outside = tmp_path / "jobs" / "other" / "secret.exe"
    outside.parent.mkdir(parents=True)
    outside.write_bytes(b"MZ")

    ws = Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(unpacked))])
    gate = _binary_import_gate(ws)
    called: list[dict] = []

    async def call_tool(name, args):
        called.append(args)
        return "imported"

    async def run(path):
        return await gate(None, call_tool, "import_binary", {"binary_path": str(path)})

    assert "REFUSED" in asyncio.run(run(outside))
    assert called == [], "the side-car was called with a path outside the workspace"

    # a path inside the evidence roots still reaches the commodity gate (and the side-car)
    result = asyncio.run(run(inside))
    assert "outside this job's evidence workspace" not in str(result)
