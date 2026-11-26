"""DriveStorage + the artifacts writer + the /jobs/drive endpoint (vmctl research/68)."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from autopsy.api import create_app
from autopsy.config import Settings
from autopsy.domain.kb import build_kb
from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.domain.runbook import build_runbook, build_suggestions
from autopsy.report.artifacts import write_artifacts
from autopsy.storage import build_storage

# DriveStorage needs the optional vmctl-core (the shared artwork-drive schema) — the `drive`
# extra. Skip the whole module when it is absent (CI without a vmctl-core sibling checkout),
# exactly as the S3/JHOVE tests skip when their backend is not configured.
pytest.importorskip(
    "vmctl_core",
    reason="drive storage backend requires the optional vmctl-core (poetry install --extras drive)",
)

from autopsy.storage.drive import DriveStorage
from autopsy.storage.local import LocalStorage


def _drive_with_bundle(root: Path, aid: str = "sample-work") -> Path:
    adir = root / aid / "artwork"
    adir.mkdir(parents=True)
    (adir / "notes.txt").write_bytes(b"x")
    (adir / "bundle.zip").write_bytes(b"y" * 64)  # largest file == the bundle
    return root / aid


# --- layout ------------------------------------------------------------------


def test_workspace_and_reports_paths(tmp_path):
    st = DriveStorage(root=str(tmp_path))
    assert st.workspace_path("aw") == str(tmp_path / "aw" / "unpacked")
    assert st.reports_path("aw") == str(tmp_path / "aw" / "analysis")
    assert (tmp_path / "aw" / "unpacked").is_dir()


def test_invalid_job_ids_rejected(tmp_path):
    st = DriveStorage(root=str(tmp_path))
    for bad in ("", "a/b", ".", ".."):
        with pytest.raises(ValueError):
            st.drive_path(bad)


def test_key_escape_guard(tmp_path):
    st = DriveStorage(root=str(tmp_path))
    with pytest.raises(ValueError):
        st._resolve("../outside")


def test_resolve_rejects_sibling_dir_prefix_bypass(tmp_path):
    """FIX 6: a SIBLING dir whose name shares the root's prefix (``root`` vs ``root-x``) must be
    rejected — the old ``str.startswith`` check let it through; ``is_relative_to`` does not."""
    (tmp_path / "drives").mkdir()
    (tmp_path / "drives-x").mkdir()
    for st in (
        DriveStorage(root=str(tmp_path / "drives")),
        LocalStorage(root=str(tmp_path / "drives")),
    ):
        with pytest.raises(ValueError):
            st._resolve("../drives-x/leak")  # resolves into the sibling, not under root
        # A legitimate in-root key still resolves.
        assert st._resolve("jobs/x/a.bin").is_relative_to((tmp_path / "drives").resolve())


# --- staging -------------------------------------------------------------------


def test_stage_bundle_picks_largest_and_is_idempotent(tmp_path):
    drive = _drive_with_bundle(tmp_path)
    st = DriveStorage(root=str(tmp_path))
    assert st.stage_bundle("sample-work") == "bundle.zip"
    staged = drive / "unpacked" / "bundle.zip"
    assert staged.read_bytes() == b"y" * 64
    # original untouched, second call a no-op
    assert st.stage_bundle("sample-work") == "bundle.zip"
    assert (drive / "artwork" / "bundle.zip").read_bytes() == b"y" * 64
    # a corrected upload under the same name is re-staged (not the old inode's bytes)
    (drive / "artwork" / "bundle.zip").write_bytes(b"z" * 64)
    assert st.stage_bundle("sample-work") == "bundle.zip"
    assert staged.read_bytes() == b"z" * 64


def test_stage_bundle_clears_stale_unpacked_trees(tmp_path):
    """CX5 P1: a rerun analyzes THIS bundle — the previous run's derived trees must not survive
    into the fresh workspace (phase1_static would pick up stale members)."""
    drive = _drive_with_bundle(tmp_path)
    st = DriveStorage(root=str(tmp_path))
    stale = drive / "unpacked" / "old-bundle.zip.unpacked"
    stale.mkdir(parents=True)
    (stale / "leftover.exe").write_bytes(b"MZ old")
    st.stage_bundle("sample-work")
    assert not stale.exists(), "stale unpacked tree survived the rerun staging"
    assert (drive / "unpacked" / "bundle.zip").exists()


def test_resolve_bundle_validates_without_touching_workspace(tmp_path):
    """CX5 P1: validation must not stage — a later-rejected resubmission leaves the live
    workspace byte-identical."""
    drive = _drive_with_bundle(tmp_path)
    st = DriveStorage(root=str(tmp_path))
    assert st.resolve_bundle("sample-work") == "bundle.zip"
    assert st.resolve_bundle("sample-work", "notes.txt") == "notes.txt"
    assert not (drive / "unpacked").exists() or not any((drive / "unpacked").iterdir())
    with pytest.raises(FileNotFoundError):
        st.resolve_bundle("sample-work", "nope.bin")


def test_stage_bundle_explicit_and_missing(tmp_path):
    _drive_with_bundle(tmp_path)
    st = DriveStorage(root=str(tmp_path))
    assert st.stage_bundle("sample-work", "notes.txt") == "notes.txt"
    with pytest.raises(FileNotFoundError):
        st.stage_bundle("sample-work", "nope.bin")
    with pytest.raises(FileNotFoundError):
        st.stage_bundle("empty-drive")


# --- backend factory -----------------------------------------------------------


def test_build_storage_backends(tmp_path):
    s = Settings(storage={"backend": "drive", "root": str(tmp_path)})
    assert isinstance(build_storage(s), DriveStorage)
    s = Settings(storage={"backend": "local", "root": str(tmp_path)})
    assert isinstance(build_storage(s), LocalStorage)
    with pytest.raises(NotImplementedError):
        build_storage(Settings(storage={"backend": "s3", "root": str(tmp_path)}))


# --- artifacts writer ------------------------------------------------------------


def test_write_artifacts(tmp_path):
    kb = IntakeReport(job_id="aw", source=SourceInfo(key="local", filename="b.zip"))
    written = write_artifacts(
        tmp_path / "analysis", build_kb(kb), build_runbook(kb), build_suggestions(kb)
    )
    assert "manifest.json" in written
    assert "runbook.json" in written and "runbook.md" in written
    assert "suggestions.json" in written
    assert (tmp_path / "analysis" / "kb" / "00-overview.md").exists()
    # the autopsy→rvmc transport handoff rides alongside the manifest (schema 1)
    assert "network-config.json" in written
    import json as _json

    net_cfg = _json.loads((tmp_path / "analysis" / "network-config.json").read_text())
    assert net_cfg["schema"] == 1
    assert set(net_cfg) == {"schema", "transport", "wbc", "dns", "endpoints", "confidence"}


# --- typed stage-1 handoff (vmctl_core AnalysisRef) --------------------------------


def test_finalize_analysis_writes_typed_handoff(tmp_path):
    """finalize_analysis records the stage-1 result as a vmctl_core ``AnalysisRef`` in drive.yaml —
    the analysis→workbench handoff (``base_suggestion`` pre-fills rvmc's 'start VM'), advancing the
    stage marker from intake to analysis."""
    from vmctl_core.drive import ArtworkDrive

    st = DriveStorage(root=str(tmp_path))
    mpath = st.finalize_analysis("sample-work", status="done", base_suggestion="windows-xp")

    drive = ArtworkDrive(tmp_path / "sample-work")
    assert Path(mpath) == drive.manifest_path
    m = drive.load()
    assert (m.analysis.job_id, m.analysis.status) == ("sample-work", "done")
    assert m.analysis.base_suggestion == "windows-xp"
    assert m.stage == "analysis"


def test_finalize_analysis_preserves_artwork_bundle(tmp_path):
    """The handoff never touches the immutable original — finalize on a drive that already holds a
    bundle keeps ``artwork/`` byte-identical while writing the manifest."""
    from vmctl_core.drive import ArtworkDrive

    drive_dir = _drive_with_bundle(tmp_path)
    st = DriveStorage(root=str(tmp_path))
    st.finalize_analysis("sample-work", status="done-partial", base_suggestion="mac-os-9")

    assert (drive_dir / "artwork" / "bundle.zip").read_bytes() == b"y" * 64
    assert ArtworkDrive(drive_dir).load().analysis.base_suggestion == "mac-os-9"


def test_finalize_analysis_rejects_bad_id(tmp_path):
    st = DriveStorage(root=str(tmp_path))
    for bad in ("", "a/b", ".."):
        with pytest.raises(ValueError):
            st.finalize_analysis(bad, status="done")


# --- POST /jobs/drive ---------------------------------------------------------------


def _app(tmp_path, backend="drive"):
    return create_app(
        Settings(storage={"backend": backend, "root": str(tmp_path)}, web_ui={"enabled": False})
    )


def test_jobs_drive_endpoint(tmp_path, monkeypatch):
    _drive_with_bundle(tmp_path)
    import autopsy.api as api_module
    from tests.test_api import FakeJobStore

    store = FakeJobStore()
    monkeypatch.setattr(api_module, "_build_jobstore", lambda _s: store)

    client = TestClient(_app(tmp_path))
    r = client.post("/jobs/drive", json={"artwork_id": "sample-work", "title": "Sample"})
    assert r.status_code == 202
    assert r.json() == {"job_id": "sample-work", "filename": "bundle.zip", "status": "queued"}
    assert store.submitted[0].workspace == str(tmp_path / "sample-work" / "unpacked")
    assert (tmp_path / "sample-work" / "unpacked" / "bundle.zip").exists()


def test_jobs_drive_requires_drive_backend(tmp_path):
    client = TestClient(_app(tmp_path, backend="local"))
    r = client.post("/jobs/drive", json={"artwork_id": "x"})
    assert r.status_code == 409


def test_jobs_drive_404_on_missing_bundle(tmp_path, monkeypatch):
    import autopsy.api as api_module
    from tests.test_api import FakeJobStore

    store = FakeJobStore()  # must stay empty — a 404 never reaches the store
    monkeypatch.setattr(api_module, "_build_jobstore", lambda _s: store)
    client = TestClient(_app(tmp_path))
    r = client.post("/jobs/drive", json={"artwork_id": "ghost"})
    assert r.status_code == 404
