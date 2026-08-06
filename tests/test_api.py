"""REST API + web UI + /enrich tests (FastAPI ``TestClient``).

NO live LLM, NO Redis: the queue seam (``enqueue`` / ``read_job_state``) and the Reasoner are
stubbed. We assert the four endpoints' wiring (DESIGN §2 / §6), the web-UI mount + ``web_ui.enabled``
404 (DESIGN §2.1), and the P2 ``/enrich`` path producing an ``EnrichmentProposal`` (DESIGN §3.5/§6.4).
"""

from __future__ import annotations

import importlib.util
import io
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from autopsy import api as api_module
from autopsy.api import create_app
from autopsy.config import Settings, StorageSettings, WebUISettings
from autopsy.storage import build_storage

# The ``drive`` storage backend needs the optional vmctl-core sibling (the shared artwork-drive
# schema). The two drive-workspace tests below skip when it is absent — same convention as
# tests/test_drive_storage.py's module-level importorskip — instead of hard-failing on
# ModuleNotFoundError in a standalone (no vmctl-core) checkout.
_needs_drive = pytest.mark.skipif(
    importlib.util.find_spec("vmctl_core") is None,
    reason="drive storage backend requires the optional vmctl-core (poetry install --extras drive)",
)


@pytest.fixture
def settings(tmp_path: Any) -> Settings:
    """Settings with storage rooted in a tmp dir and the web UI on."""
    return Settings(
        storage=StorageSettings(root=str(tmp_path / "state")),
        web_ui=WebUISettings(enabled=True),
    )


class FakeJobStore:
    """In-memory stand-in with the store's sync surface (submit/get_job/events) + test drivers."""

    def __init__(self) -> None:
        self.rows: dict[str, dict[str, Any]] = {}
        self.evts: dict[str, list[dict[str, Any]]] = {}
        self.msgs: list[dict[str, Any]] = []
        self.submitted: list[Any] = []

    # --- the surface the API uses ---
    def submit(
        self,
        job: Any,
        *,
        timeout_s: int,
        priority: int = 100,
        max_attempts: int = 3,
        claimable: bool = True,
    ):
        from autopsy.jobs import ActiveJobError

        row = self.rows.get(job.job_id)
        if row and row["status"] in ("staging", "queued", "claimed", "running"):
            raise ActiveJobError(f"job {job.job_id!r} is already queued or running")
        self.rows[job.job_id] = {
            "job_id": job.job_id,
            "status": "queued" if claimable else "staging",
            "attempt": 0,
            "max_attempts": max_attempts,
            "timeout_s": timeout_s,
            "submitted_at": "2026-07-19T00:00:00Z",
            "claimed_by": None,
            "claimed_at": None,
            "heartbeat_at": None,
            "finished_at": None,
            "error": None,
            "result": None,
        }
        self.evts[job.job_id] = []  # superseding reset — the store clears the event tail too
        self.submitted.append(job)
        return job.job_id

    def fail_if_active(self, job_id: str, error: str) -> bool:
        row = self.rows.get(job_id)
        if row is None or row["status"] in ("done", "done-partial", "failed"):
            return False
        row.update(status="failed", error=error)
        return True

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        return self.rows.get(job_id)

    def events(self, job_id: str, *, after_id: int = 0, limit: int = 500) -> list[dict[str, Any]]:
        return [e for e in self.evts.get(job_id, []) if e["id"] > after_id][:limit]

    def events_tail(self, job_id: str, *, limit: int = 200) -> list[dict[str, Any]]:
        return self.evts.get(job_id, [])[-limit:]

    def release_staged(self, job_id: str) -> bool:
        row = self.rows.get(job_id)
        if row and row["status"] == "staging":
            row["status"] = "queued"
            return True
        return False

    def resume(self, job_id: str) -> bool:
        row = self.rows.get(job_id)
        if row and row["status"] == "awaiting-confirmation":
            row.update(status="queued", finished_at=None)
            return True
        return False

    def request_cancel(self, job_id: str) -> bool:
        row = self.rows.get(job_id)
        if row and row["status"] in (
            "queued",
            "claimed",
            "running",
            "awaiting-confirmation",
        ):
            row["cancel_requested"] = True
            return True
        return False

    # --- researcher <-> analyst chat (mirrors the pg store's in-memory semantics) ---
    def post_message(
        self, job_id: str, sender: str, kind: str, body: str, *, ref_id: int | None = None
    ) -> int:
        mid = len(self.msgs) + 1
        self.msgs.append(
            {
                "id": mid,
                "job_id": job_id,
                "sender": sender,
                "kind": kind,
                "body": body,
                "ref_id": ref_id,
                "consumed": False,
            }
        )
        return mid

    def messages(self, job_id: str, *, after_id: int = 0, limit: int = 500) -> list[dict[str, Any]]:
        return [m for m in self.msgs if m["job_id"] == job_id and m["id"] > after_id][:limit]

    def drain_guidance(self, job_id: str) -> list[str]:
        out = []
        for m in self.msgs:
            if (
                m["job_id"] == job_id
                and m["sender"] == "researcher"
                and m["kind"] == "guidance"
                and not m["consumed"]
            ):
                m["consumed"] = True
                out.append(m["body"])
        return out

    def answer_for(self, job_id: str, question_id: int) -> str | None:
        for m in self.msgs:
            if (
                m["job_id"] == job_id
                and m["sender"] == "researcher"
                and m["kind"] == "answer"
                and m["ref_id"] == question_id
                and not m["consumed"]
            ):
                m["consumed"] = True
                return str(m["body"])
        return None

    # --- test drivers ---
    def set_status(self, job_id: str, status: str, *, result: Any = None, error: Any = None):
        self.rows[job_id].update(status=status, result=result, error=error)

    def add_event(self, job_id: str, phase: str, message: str, done=None, total=None) -> None:
        evts = self.evts.setdefault(job_id, [])
        evts.append(
            {
                "id": len(evts) + 1,
                "ts": "2026-07-19T00:00:01Z",
                "phase": phase,
                "message": message,
                "members_done": done,
                "members_total": total,
            }
        )


@pytest.fixture
def fake_store(monkeypatch: pytest.MonkeyPatch) -> FakeJobStore:
    """Swap the store builder for the in-memory fake — no Postgres in API tests."""
    store = FakeJobStore()
    monkeypatch.setattr(api_module, "_build_jobstore", lambda _settings: store, raising=True)
    return store


def _zip_bytes() -> bytes:
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("PLAY.exe", b"MZ\x90\x00 fake projector")
    return buf.getvalue()


# ---------------------------------------------------------------------------
# POST /jobs -> stage + job-store submit
# ---------------------------------------------------------------------------


def test_post_jobs_submits(settings: Settings, fake_store: FakeJobStore) -> None:
    client = TestClient(create_app(settings))
    resp = client.post(
        "/jobs",
        files={"file": ("artwork.zip", _zip_bytes(), "application/zip")},
        data={"mode": "intake"},
    )
    assert resp.status_code == 202
    body = resp.json()
    assert body["job_id"].startswith("job-")
    assert body["status"] == "queued"
    # The job was stored through the (fake) job store.
    assert len(fake_store.submitted) == 1
    assert fake_store.submitted[0].source.filename == "artwork.zip"


def test_post_jobs_sanitizes_traversal_filename(
    settings: Settings, fake_store: FakeJobStore
) -> None:
    """FIX 6: a ``../../`` filename is reduced to its basename so the upload can't escape the job
    dir (a 202, not a 500 from the storage escape guard)."""
    client = TestClient(create_app(settings))
    resp = client.post(
        "/jobs",
        files={"file": ("../../evil.zip", _zip_bytes(), "application/zip")},
    )
    assert resp.status_code == 202
    assert fake_store.submitted[-1].source.filename == "evil.zip"  # basename only


def test_post_jobs_rejects_oversize_upload(tmp_path: Any, fake_store: FakeJobStore) -> None:
    """The upload is STREAMED to disk with a byte ceiling — a body over ``max_upload_bytes`` is
    aborted with 413 (never read whole into RAM), and no job row is submitted."""
    settings = Settings(
        storage=StorageSettings(root=str(tmp_path / "state"), max_upload_bytes=512),
        web_ui=WebUISettings(enabled=True),
    )
    client = TestClient(create_app(settings))
    before = len(fake_store.submitted)
    resp = client.post(
        "/jobs",
        files={"file": ("big.bin", b"x" * 4096, "application/octet-stream")},
    )
    assert resp.status_code == 413
    assert len(fake_store.submitted) == before  # nothing enqueued
    # A within-cap upload on the same tight ceiling still succeeds (the cap isn't a hard block).
    ok = client.post(
        "/jobs",
        files={"file": ("small.bin", b"x" * 100, "application/octet-stream")},
    )
    assert ok.status_code == 202


def test_post_jobs_stages_bundle_into_workspace(
    settings: Settings, fake_store: FakeJobStore
) -> None:
    """REGRESSION: the upload must land at ``workspace_path(job_id)/<filename>`` — exactly where
    the pipeline's unpack step reads it — for the enqueued job to have a bundle to unpack."""
    client = TestClient(create_app(settings))
    job_id = client.post(
        "/jobs", files={"file": ("artwork.zip", _zip_bytes(), "application/zip")}
    ).json()["job_id"]
    ws = Path(build_storage(settings).workspace_path(job_id))
    assert (ws / "artwork.zip").is_file()


@_needs_drive
def test_post_jobs_stages_bundle_into_drive_workspace(
    tmp_path: Any, fake_store: FakeJobStore
) -> None:
    """REGRESSION (the DriveStorage bug): jobs used to find no bundle to unpack because the flat
    ``jobs/<id>/<filename>`` put-key wrote to ``<root>/jobs/<id>/…`` while the pipeline reads the
    drive workspace ``<root>/<id>/unpacked/``. Staging into ``workspace_path`` fixes both backends."""
    settings = Settings(
        storage=StorageSettings(backend="drive", root=str(tmp_path / "drives")),
        web_ui=WebUISettings(enabled=True),
    )
    client = TestClient(create_app(settings))
    job_id = client.post(
        "/jobs", files={"file": ("artwork.zip", _zip_bytes(), "application/zip")}
    ).json()["job_id"]
    ws = Path(build_storage(settings).workspace_path(job_id))
    assert ws.name == "unpacked"  # the drive's derived working tree
    assert (ws / "artwork.zip").is_file()


# ---------------------------------------------------------------------------
# GET /jobs/{id} -> status + phase log / summary
# ---------------------------------------------------------------------------


def test_get_job_unknown_404(settings: Settings, fake_store: FakeJobStore) -> None:
    client = TestClient(create_app(settings))
    assert client.get("/jobs/does-not-exist").status_code == 404


def test_get_job_running_then_done(settings: Settings, fake_store: FakeJobStore) -> None:
    client = TestClient(create_app(settings))
    job_id = client.post(
        "/jobs", files={"file": ("artwork.zip", _zip_bytes(), "application/zip")}
    ).json()["job_id"]

    # Queued: submitted, nothing happened yet.
    assert client.get(f"/jobs/{job_id}").json()["status"] == "queued"

    # Claimed reads as running (public vocabulary); the event tail IS the live phase log.
    fake_store.set_status(job_id, "claimed")
    fake_store.add_event(job_id, "static-1", "static-1: unpacked 1 member")
    fake_store.add_event(job_id, "static-1", "member scan 100/300", done=100, total=300)
    running = client.get(f"/jobs/{job_id}").json()
    assert running["status"] == "running"
    assert running["phase_log"] == ["static-1: unpacked 1 member", "member scan 100/300"]
    assert running["progress"] == {"done": 100, "total": 300}

    # Done: the child's result summary is surfaced.
    fake_store.set_status(
        job_id,
        "done",
        result={
            "verdict": "Director CD-ROM work",
            "work_kind": "interactive-multimedia",
            "confidence": "high",
            "entry_point": "PLAY.exe",
        },
    )
    fake_store.add_event(job_id, "reflect", "reflect: gate PASS")
    done = client.get(f"/jobs/{job_id}").json()
    assert done["status"] == "done"
    assert done["summary"]["entry_point"] == "PLAY.exe"
    assert done["phase_log"][-1] == "reflect: gate PASS"


def _write_preflight(settings: Settings, job_id: str) -> dict[str, Any]:
    """Drop a preflight.json into the job's reports dir (what a paused child persists)."""
    import json

    from autopsy.storage import build_storage

    pf = {
        "installers": {"setup.exe.unpacked": "installer:nsis"},
        "total_members": 10,
        "installer_members": 8,
        "needs_confirmation": True,
        "message": "found an installer — proceed?",
    }
    root = Path(build_storage(settings).reports_path(job_id))
    root.mkdir(parents=True, exist_ok=True)
    (root / "preflight.json").write_text(json.dumps(pf), encoding="utf-8")
    return pf


def test_preflight_pause_confirm_flow(settings: Settings, fake_store: FakeJobStore) -> None:
    """STEP 1.5 over HTTP: a paused job surfaces its preflight report on GET /jobs/{id} and
    /preflight; POST /confirm drops the marker + requeues (awaiting-confirmation → queued)."""
    from autopsy.jobs.execute import confirm_marker_path
    from autopsy.storage import build_storage

    client = TestClient(create_app(settings))
    job_id = client.post(
        "/jobs", files={"file": ("artwork.zip", _zip_bytes(), "application/zip")}
    ).json()["job_id"]
    _write_preflight(settings, job_id)
    fake_store.set_status(
        job_id, "awaiting-confirmation", result={"status": "awaiting-confirmation"}
    )

    # Poll surfaces the pause + the report inline.
    poll = client.get(f"/jobs/{job_id}").json()
    assert poll["status"] == "awaiting-confirmation"
    assert poll["preflight"]["installer_members"] == 8

    pf = client.get(f"/jobs/{job_id}/preflight").json()
    assert pf["awaiting_confirmation"] is True
    assert "installer" in pf["preflight"]["message"].lower()

    reports = build_storage(settings).reports_path(job_id)
    assert not confirm_marker_path(reports).exists()
    resp = client.post(f"/jobs/{job_id}/confirm").json()
    assert resp["status"] == "queued" and resp["resumed"] is True
    assert confirm_marker_path(reports).exists()  # the durable YES
    assert fake_store.get_job(job_id)["status"] == "queued"

    # Confirming a job that isn't paused is a 409.
    assert client.post(f"/jobs/{job_id}/confirm").status_code == 409


def test_preflight_decline_cancels_job(settings: Settings, fake_store: FakeJobStore) -> None:
    """POST /cancel on a paused job = the researcher DECLINING the preflight → terminal failed."""
    client = TestClient(create_app(settings))
    job_id = client.post(
        "/jobs", files={"file": ("artwork.zip", _zip_bytes(), "application/zip")}
    ).json()["job_id"]
    _write_preflight(settings, job_id)
    fake_store.set_status(job_id, "awaiting-confirmation")

    resp = client.post(f"/jobs/{job_id}/cancel").json()
    assert resp["status"] == "failed" and resp["cancelled"] is True
    assert fake_store.get_job(job_id)["status"] == "failed"


def test_cancel_running_job_sets_flag(settings: Settings, fake_store: FakeJobStore) -> None:
    """POST /cancel on a RUNNING job flags cooperative cancel (the capless analyst polls it)."""
    client = TestClient(create_app(settings))
    job_id = client.post(
        "/jobs", files={"file": ("artwork.zip", _zip_bytes(), "application/zip")}
    ).json()["job_id"]
    fake_store.set_status(job_id, "running")
    resp = client.post(f"/jobs/{job_id}/cancel").json()
    assert resp["cancel_requested"] is True
    assert fake_store.get_job(job_id)["cancel_requested"] is True


def test_get_job_events_incremental(settings: Settings, fake_store: FakeJobStore) -> None:
    """The incremental tail: ``?after=<id>`` returns only what the UI hasn't seen."""
    client = TestClient(create_app(settings))
    job_id = client.post(
        "/jobs", files={"file": ("artwork.zip", _zip_bytes(), "application/zip")}
    ).json()["job_id"]
    fake_store.set_status(job_id, "running")
    fake_store.add_event(job_id, "static-1", "one")
    fake_store.add_event(job_id, "think", "two")

    first = client.get(f"/jobs/{job_id}/events").json()
    assert [e["message"] for e in first["events"]] == ["one", "two"]
    last_id = first["events"][-1]["id"]
    assert client.get(f"/jobs/{job_id}/events?after={last_id}").json()["events"] == []
    fake_store.add_event(job_id, "reflect", "three")
    delta = client.get(f"/jobs/{job_id}/events?after={last_id}").json()["events"]
    assert [e["message"] for e in delta] == ["three"]


@_needs_drive
def test_resubmit_active_drive_job_409(tmp_path: Any, fake_store: FakeJobStore) -> None:
    """Double-submitting an in-flight artwork must not fork a second run (ActiveJobError -> 409).

    Drive submission uses a STABLE job id (job_id == artwork_id), so the second POST while the
    first is queued must surface the store's ActiveJobError as a 409.
    """
    drives = tmp_path / "drives"
    (drives / "sample-work" / "artwork").mkdir(parents=True)
    (drives / "sample-work" / "artwork" / "bundle.zip").write_bytes(b"PK\x05\x06" + b"\0" * 18)
    settings = Settings(
        storage=StorageSettings(backend="drive", root=str(drives)),
        web_ui=WebUISettings(enabled=False),
    )
    client = TestClient(create_app(settings))
    assert client.post("/jobs/drive", json={"artwork_id": "sample-work"}).status_code == 202
    resp = client.post("/jobs/drive", json={"artwork_id": "sample-work"})
    assert resp.status_code == 409
    assert "already queued or running" in resp.json()["detail"]


# ---------------------------------------------------------------------------
# GET /jobs/{id}/artifacts -> the three artifacts
# ---------------------------------------------------------------------------


def test_get_artifacts_not_ready_409(settings: Settings, fake_store: FakeJobStore) -> None:
    client = TestClient(create_app(settings))
    job_id = client.post(
        "/jobs", files={"file": ("artwork.zip", _zip_bytes(), "application/zip")}
    ).json()["job_id"]
    fake_store.set_status(job_id, "running")
    resp = client.get(f"/jobs/{job_id}/artifacts")
    assert resp.status_code == 409
    assert "running" in resp.json()["detail"]


def test_get_artifacts_returns_three(settings: Settings, fake_store: FakeJobStore) -> None:
    """The disk record (write_artifacts) is the single artifacts source — all three parts serve."""
    client = TestClient(create_app(settings))
    job_id = client.post(
        "/jobs", files={"file": ("artwork.zip", _zip_bytes(), "application/zip")}
    ).json()["job_id"]
    fake_store.set_status(job_id, "done")
    _persist_artifacts_to_disk(settings, job_id)
    arts = client.get(f"/jobs/{job_id}/artifacts").json()
    assert any(d["name"] == "00-overview.md" for d in arts["kb"]["docs"])
    assert arts["kb"]["manifest"]["verdict"] == "Director CD-ROM work"
    assert arts["runbook"] is not None and arts["suggestions"] is not None


def _persistable_report(job_id: str) -> Any:
    """A minimal DONE IntakeReport tests can enrich before writing to disk."""
    from autopsy.domain.model import IntakeReport, JobStatus, SourceInfo

    kb = IntakeReport(
        job_id=job_id,
        source=SourceInfo(key="local", filename="artwork.zip"),
        status=JobStatus.DONE,
    )
    kb.verdict = "Director CD-ROM work"
    return kb


def _write_report_to_disk(settings: Settings, kb: Any) -> None:
    """Write the deliverables to the durable disk record (what the runner's child does)."""
    from autopsy.domain.kb import build_kb
    from autopsy.domain.runbook import build_runbook, build_suggestions
    from autopsy.report.artifacts import write_artifacts
    from autopsy.storage import build_storage

    storage = build_storage(settings)
    write_artifacts(
        storage.reports_path(kb.job_id), build_kb(kb), build_runbook(kb), build_suggestions(kb)
    )


def _persist_artifacts_to_disk(settings: Settings, job_id: str) -> None:
    _write_report_to_disk(settings, _persistable_report(job_id))


def test_get_artifacts_stale_rerun_409(settings: Settings, fake_store: FakeJobStore) -> None:
    """CX5 P2: a superseding rerun must NOT serve the previous run's on-disk artifacts — an
    in-flight store row gates the disk record with a 409."""
    client = TestClient(create_app(settings))
    job_id = client.post(
        "/jobs", files={"file": ("artwork.zip", _zip_bytes(), "application/zip")}
    ).json()["job_id"]
    fake_store.set_status(job_id, "done")
    _persist_artifacts_to_disk(settings, job_id)  # last run's record on disk
    assert client.get(f"/jobs/{job_id}/artifacts").status_code == 200  # finished -> serves

    fake_store.set_status(job_id, "queued")  # superseded: rerun in flight, old record still on disk
    resp = client.get(f"/jobs/{job_id}/artifacts")
    assert resp.status_code == 409
    assert "not ready" in resp.json()["detail"]


def test_get_artifacts_survive_store_outage(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CX6 P2: finished on-disk artifacts must serve even when the job store is unreachable —
    the freshness gate degrades, availability of the durable record wins."""

    def _broken_store(_settings: Settings) -> Any:
        raise RuntimeError("postgres down")

    monkeypatch.setattr(api_module, "_build_jobstore", _broken_store, raising=True)
    job_id = "job-store-outage-01"
    _persist_artifacts_to_disk(settings, job_id)
    client = TestClient(create_app(settings))
    resp = client.get(f"/jobs/{job_id}/artifacts")
    assert resp.status_code == 200
    assert resp.json()["kb"]["manifest"]["job_id"] == job_id


def test_get_artifacts_survive_api_restart(settings: Settings, fake_store: FakeJobStore) -> None:
    """A finished job's artifacts serve from the durable disk record even when THIS app instance
    never saw the job (restart) — nothing about artifacts lives in process memory."""
    job_id = "job-restarted-0001"
    _persist_artifacts_to_disk(settings, job_id)
    client = TestClient(create_app(settings))
    resp = client.get(f"/jobs/{job_id}/artifacts")
    assert resp.status_code == 200
    assert resp.json()["kb"]["manifest"]["job_id"] == job_id
    assert resp.json()["status"] == "done"


# ---------------------------------------------------------------------------
# POST /enrich -> EnrichmentProposal (P2; stubbed Reasoner, no LLM)
# ---------------------------------------------------------------------------


def test_enrich_returns_proposal(
    settings: Settings, fake_store: FakeJobStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``/enrich`` runs Phase-1 static + a single (stubbed) think pass -> EnrichmentProposal.

    We patch ``PydanticAIReasoner`` to the framework-free ``StubReasoner`` so no live LLM is touched.
    """
    import autopsy.ai.pydanticai as reason_module

    monkeypatch.setattr(
        reason_module, "PydanticAIReasoner", lambda _settings: reason_module.StubReasoner()
    )

    client = TestClient(create_app(settings))
    resp = client.post(
        "/enrich",
        data={"tool_id": "shockwave-12.3.5.205"},
        files={"file": ("shockwave.exe", b"MZ\x90\x00 fake", "application/octet-stream")},
    )
    assert resp.status_code == 200
    proposal = resp.json()
    assert proposal["tool_id"] == "shockwave-12.3.5.205"
    assert proposal["enrichment_status_suggestion"] == "draft"
    assert "proposed" in proposal and "confidence" in proposal


def test_enrich_requires_input(settings: Settings, fake_store: FakeJobStore) -> None:
    client = TestClient(create_app(settings))
    resp = client.post("/enrich", data={"tool_id": "x"})
    assert resp.status_code == 422


# ---------------------------------------------------------------------------
# Web UI mount + web_ui.enabled disable (DESIGN §2.1)
# ---------------------------------------------------------------------------


def test_web_ui_enabled_serves_index(settings: Settings) -> None:
    client = TestClient(create_app(settings))
    resp = client.get("/")
    assert resp.status_code == 200
    assert "artwork-autopsy" in resp.text
    assert "hx-post" in resp.text  # the drop zone


def test_web_ui_disabled_404(tmp_path: Any) -> None:
    disabled = Settings(
        storage=StorageSettings(root=str(tmp_path / "state")),
        web_ui=WebUISettings(enabled=False),
    )
    client = TestClient(create_app(disabled))
    # The web UI route is not mounted in fleet mode -> 404 (the API still serves).
    assert client.get("/").status_code == 404
    assert client.get("/health").json() == {"status": "ok"}


def test_web_ui_live_then_report(settings: Settings, fake_store: FakeJobStore) -> None:
    """The web drop posts to /ui/jobs (live fragment), then /ui/jobs/{id} renders the report card."""
    client = TestClient(create_app(settings))
    live = client.post("/ui/jobs", files={"file": ("artwork.zip", _zip_bytes(), "application/zip")})
    assert live.status_code == 200
    assert "hx-get" in live.text  # the polling live fragment
    # Extract the job id from the rendered fragment.
    import re

    m = re.search(r"job-[0-9a-f]{12}", live.text)
    assert m is not None
    job_id = m.group(0)

    # While RUNNING the live fragment renders the store's real event tail (the "no more silent
    # hour" behavior) — not just a spinner.
    fake_store.set_status(job_id, "running")
    fake_store.add_event(job_id, "static-1", "static-1: unpacked 1 member")
    fake_store.add_event(job_id, "static-1", "member scan 10/30", done=10, total=30)
    live2 = client.get(f"/ui/jobs/{job_id}")
    assert "static-1: unpacked 1 member" in live2.text
    assert "10/30" in live2.text

    # DONE -> the report card renders from the durable disk record.
    from autopsy.domain.model import Authority, Confidence, EntryPoint, FidelityRisk

    kb = _persistable_report(job_id)
    kb.entry_point = EntryPoint(
        path="PLAY.exe",
        kind="director-projector",
        authority=Authority.DETERMINISTIC,
        evidence="PE subsystem GUI",
        confidence=Confidence.HIGH,
    )
    kb.fidelity_risks.append(
        FidelityRisk(layer="guest", property="frame-rate/timing", note="runs too fast")
    )
    _write_report_to_disk(settings, kb)
    fake_store.set_status(job_id, "done")
    report = client.get(f"/ui/jobs/{job_id}")
    assert report.status_code == 200
    text = report.text
    # Report card renders the 3 layers + entry point + fidelity risk.
    assert "Director CD-ROM work" in text
    assert (
        "Host / machine" in text and "Guest / application" in text and "Network / service" in text
    )
    assert "PLAY.exe" in text
    assert "frame-rate/timing" in text
    assert "deterministic" in text


def test_web_ui_terminal_without_artifacts_does_not_loop(
    settings: Settings, fake_store: FakeJobStore
) -> None:
    """A terminal job with NO report on disk must render a STATIC notice with no polling elements —
    NOT the live view. The live view's /head poll returns the terminal-reload trigger for a terminal
    job, so falling back to it re-loads the whole view every 2s (the full-screen redraw loop)."""
    import re

    client = TestClient(create_app(settings))
    live = client.post("/ui/jobs", files={"file": ("artwork.zip", _zip_bytes(), "application/zip")})
    job_id = re.search(r"job-[0-9a-f]{12}", live.text).group(0)
    fake_store.set_status(job_id, "failed", error="drained")

    view = client.get(f"/ui/jobs/{job_id}")
    assert "No report artifacts" in view.text
    # crucially: no live-view pollers → nothing that re-arms the terminal reload
    assert 'id="live-head"' not in view.text
    assert 'id="live-log"' not in view.text
    assert f'hx-get="/ui/jobs/{job_id}"' not in view.text  # no bare-view re-fetch trigger


def test_web_ui_researcher_chat_roundtrip(settings: Settings, fake_store: FakeJobStore) -> None:
    """The human-in-the-loop chat through the REAL web routes: a running job whose analyst has
    asked a question renders the 'BLOCKED, waiting on you' prompt; the ONE /say input ALWAYS delivers
    to the analyst as guidance — no 'answer vs guide' mode. Every message the researcher injects lands
    on the guidance channel (the child's ask-loop consumes it as the answer when blocked). The /say
    response re-renders the message log so it shows immediately, and #live-body (the poll target) is
    SEPARATE from the input so typing is never clobbered."""
    import re

    client = TestClient(create_app(settings))
    live = client.post("/ui/jobs", files={"file": ("artwork.zip", _zip_bytes(), "application/zip")})
    job_id = re.search(r"job-[0-9a-f]{12}", live.text).group(0)
    fake_store.set_status(job_id, "running")

    # the analyst asks a question (child side) → the live view seeds the chat + shows the blocked
    # prompt in the polled head; the transcript and chat are APPEND-ONLY (no whole-body swap)
    fake_store.post_message(job_id, "analyst", "question", "which launcher is the artwork?")
    page = client.get(f"/ui/jobs/{job_id}")
    assert "Researcher chat" in page.text
    assert "which launcher is the artwork?" in page.text
    assert 'id="live-log"' in page.text and 'id="chat-log"' in page.text
    assert 'hx-post="/ui/jobs/' in page.text and "/say" in page.text
    # the polled head carries the blocked prompt (it, not the log/chat, is the only replaced region)
    head = client.get(f"/ui/jobs/{job_id}/head")
    assert "waiting on you" in head.text

    # /say ALWAYS lands on the guidance channel — the researcher just injects a thought; the analyst
    # (blocked on its question) consumes it as the answer. The response is the message <li> (echoed
    # immediately into #chat-log, no full swap).
    ans = client.post(f"/ui/jobs/{job_id}/say", data={"body": "mac-work.exe is the work"})
    assert "mac-work.exe is the work" in ans.text and "msg-researcher" in ans.text
    # a second free-form steer also lands as guidance — the researcher can inject any time
    client.post(f"/ui/jobs/{job_id}/say", data={"body": "ignore the installer exe"})
    drained = fake_store.drain_guidance(job_id)
    assert drained == ["mac-work.exe is the work", "ignore the installer exe"]

    # the append feeds return only rows AFTER the cursor (id > after), as bare <li>s
    log = client.get(f"/ui/jobs/{job_id}/log?after=0")
    assert "<li" in log.text or log.text.strip() == ""  # no events on this fake job → empty ok
    chatlog = client.get(f"/ui/jobs/{job_id}/chatlog?after=0")
    assert "which launcher is the artwork?" in chatlog.text and "msg-analyst" in chatlog.text


def test_web_ui_preflight_pause_confirm_and_cancel(
    settings: Settings, fake_store: FakeJobStore
) -> None:
    """STEP 1.5 in the standalone UI: a paused job renders the preflight review fragment (Proceed /
    Cancel); confirm requeues + resumes polling; cancel on a paused job declines it (terminal)."""
    from autopsy.jobs.execute import confirm_marker_path
    from autopsy.storage import build_storage

    client = TestClient(create_app(settings))
    live = client.post("/ui/jobs", files={"file": ("artwork.zip", _zip_bytes(), "application/zip")})
    import re

    job_id = re.search(r"job-[0-9a-f]{12}", live.text).group(0)
    _write_preflight(settings, job_id)
    fake_store.set_status(job_id, "awaiting-confirmation")  # no inline result → reads disk

    # The poll renders the preflight review, not the live poller.
    view = client.get(f"/ui/jobs/{job_id}")
    assert "Proceed — this is the artwork" in view.text
    assert "found an installer" in view.text

    # Proceed → confirm marker written + job requeued + polling resumes.
    reports = build_storage(settings).reports_path(job_id)
    confirmed = client.post(f"/ui/jobs/{job_id}/confirm")
    assert confirmed.status_code == 200 and "hx-get" in confirmed.text
    assert confirm_marker_path(reports).exists()
    assert fake_store.get_job(job_id)["status"] == "queued"

    # A fresh paused job, cancelled → declined terminally.
    live2 = client.post("/ui/jobs", files={"file": ("art2.zip", _zip_bytes(), "application/zip")})
    job2 = re.search(r"job-[0-9a-f]{12}", live2.text).group(0)
    _write_preflight(settings, job2)
    fake_store.set_status(job2, "awaiting-confirmation")
    client.post(f"/ui/jobs/{job2}/cancel")
    assert fake_store.get_job(job2)["status"] == "failed"
