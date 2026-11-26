"""The deliverables of a finished job over HTTP — no container access needed to read a result.

- ``GET /jobs/{id}/artifacts``       the three deliverables as JSON: KB docs + manifest · Runbook ·
  Suggestions (DESIGN §6).
- ``GET /jobs/{id}/<report>``        researcher-report.html/.pdf, report.html/.pdf (202 while written).
- ``GET /jobs/{id}/files``           the names of every file in the job's analysis record.
- ``GET /jobs/{id}/files/{path}``    one file (or folder listing) of that record, served inert.
- ``GET /jobs/{id}/results.zip``     the whole analysis record as one zip.
"""

from __future__ import annotations

import asyncio
import html
import json
import mimetypes
import os
import tempfile
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, Response
from starlette.background import BackgroundTask

from autopsy.api.deps import (
    _PUBLIC_STATUS,
    REPORT_FILES,
    StorageDep,
    _artifacts_from_disk,
    _ensure_store,
)

router = APIRouter()


@router.get("/jobs/{job_id}/artifacts")
async def get_artifacts(job_id: str, request: Request, storage: StorageDep) -> dict[str, Any]:
    """Return the three artifacts: KB (docs + manifest) · Runbook · Suggestions (DESIGN §6).

    The DISK record (``write_artifacts`` under ``analysis/``) is the single source — the job
    store keeps only the result summary. The STORE row gates freshness first (codex CX5 P2):
    a superseding rerun leaves the previous run's ``analysis/`` on disk until the new child
    overwrites it, so an in-flight row must 409 instead of serving the stale record. A job the
    store doesn't know (pre-store analyses on old drives) still serves from disk; unknown
    everywhere is 404. A finished job's artifacts survive any restart (disk + Postgres).
    """
    # Freshness gate BEST-EFFORT (codex CX6 P2): a store outage must not make finished
    # on-disk artifacts unreadable — availability of the durable record beats staleness
    # gating when Postgres is down/absent (restart, migration, pre-store drives). The store is
    # built HERE (not via Depends) so its failure degrades to disk-only rather than 500ing.
    row = None
    try:
        store = await _ensure_store(request.app)
        row = await asyncio.to_thread(store.get_job, job_id)
    except Exception:
        pass  # degrade to disk-only; the gate below simply can't apply
    if row is not None and row["status"] not in ("done", "done-partial", "failed"):
        raise HTTPException(
            status_code=409,
            detail=f"artifacts not ready (status={_PUBLIC_STATUS.get(row['status'], row['status'])})",
        )
    disk = await asyncio.to_thread(_artifacts_from_disk, storage, job_id)
    if disk is not None:
        return disk
    if row is not None:
        raise HTTPException(
            status_code=409, detail=f"artifacts not on disk (status={row['status']})"
        )
    raise HTTPException(status_code=404, detail=f"unknown job {job_id}")


#: Slack past the runner's graceful-stop window: its SIGTERM -> SIGKILL grace and a poll tick.
_KILL_SLACK_S = 60


def _report_pending(row: dict[str, Any], graceful_stop_s: float) -> bool:
    """Whether a terminal row's final record is still being written: the early commit marked it
    provisional, no failure was recorded, and the child that writes it can still be alive (inside
    the job's timeout from its claim, plus the runner's stop grace; a non-positive timeout never
    kills it). A child killed during the narration records nothing — past that horizon the report
    is missing, not pending."""
    result = row.get("result") or {}
    if not (
        isinstance(result, dict)
        and result.get("artifacts") == "provisional"
        and not result.get("artifacts_error")
    ):
        return False
    claimed, timeout_s = row.get("claimed_at"), row.get("timeout_s")
    if not isinstance(claimed, datetime) or not timeout_s or float(timeout_s) <= 0:
        return True  # no horizon (the runner never times it out): "being written", not "missing"
    horizon = claimed + timedelta(seconds=float(timeout_s) + graceful_stop_s + _KILL_SLACK_S)
    return datetime.now(claimed.tzinfo or UTC) < horizon


async def _report_file(job_id: str, name: str, request: Request, storage: Any) -> FileResponse:
    """Serve a rendered report from the job's record, behind the same freshness gate as
    ``GET /jobs/{id}/artifacts``: an in-flight rerun must not serve the previous run's report; a
    job the store doesn't know still serves from disk."""
    if not job_id or job_id in (".", "..") or "/" in job_id or "\\" in job_id:
        raise HTTPException(status_code=404)
    row = None
    try:
        store = await _ensure_store(request.app)
        row = await asyncio.to_thread(store.get_job, job_id)
    except Exception:
        pass  # degrade to disk-only, as the artifacts route does
    if row is not None and row["status"] not in ("done", "done-partial", "failed"):
        raise HTTPException(
            status_code=409,
            detail=f"report not ready (status={_PUBLIC_STATUS.get(row['status'], row['status'])})",
        )
    try:
        path = Path(storage.reports_path(job_id)) / name
    except Exception:
        raise HTTPException(status_code=404) from None
    if not path.is_file():
        grace = float(request.app.state.settings.jobstore.graceful_stop_s)
        if row is not None and _report_pending(row, grace):
            # The terminal status is committed with the deterministic record, BEFORE the LLM
            # narration (a kill during it keeps the result); the final record and its PDFs follow
            # minutes later. That is "being written", not "missing".
            raise HTTPException(
                status_code=202,
                detail=f"{name} is being written for job {job_id} — retry shortly",
                headers={"Retry-After": "30"},
            )
        raise HTTPException(status_code=404, detail=f"{name} not written for job {job_id}")
    return FileResponse(
        path,
        media_type=REPORT_FILES[name],
        filename=f"{job_id}-{name}",
        # the PDF downloads; the HTML opens in the browser, inert like every record file
        content_disposition_type="attachment" if name.endswith(".pdf") else "inline",
        headers=_INERT,
    )


@router.get("/jobs/{job_id}/researcher-report.pdf")
async def get_researcher_report_pdf(
    job_id: str, request: Request, storage: StorageDep
) -> FileResponse:
    """Download the job's ``researcher-report.pdf`` (the work in plain language)."""
    return await _report_file(job_id, "researcher-report.pdf", request, storage)


@router.get("/jobs/{job_id}/researcher-report.html")
async def get_researcher_report_html(
    job_id: str, request: Request, storage: StorageDep
) -> FileResponse:
    """Open the job's ``researcher-report.html``."""
    return await _report_file(job_id, "researcher-report.html", request, storage)


@router.get("/jobs/{job_id}/report.pdf")
async def get_report_pdf(job_id: str, request: Request, storage: StorageDep) -> FileResponse:
    """Download the job's ``report.pdf`` (the technical annex)."""
    return await _report_file(job_id, "report.pdf", request, storage)


@router.get("/jobs/{job_id}/report.html")
async def get_report_html(job_id: str, request: Request, storage: StorageDep) -> FileResponse:
    """Open the job's standalone ``report.html`` (the technical annex)."""
    return await _report_file(job_id, "report.html", request, storage)


# ---------------------------------------------------------------------------
# Every file of the record, by click: listing, inert view/download, the whole record as a zip
# ---------------------------------------------------------------------------

#: Every record file is served INERT: the record holds artwork-derived bytes (recovered sources,
#: extracted pages) that would otherwise run as script on this origin. ``sandbox`` without
#: ``allow-scripts`` gives the document a unique origin and no JS — the generated reports need none.
#: Downloads (the reports' "Download PDF" links) and new tabs stay allowed; none of them runs script.
_INERT = {
    "Content-Security-Policy": "sandbox allow-downloads allow-popups "
    "allow-popups-to-escape-sandbox",
    "X-Content-Type-Options": "nosniff",
}

#: Types a browser may SHOW (under the sandbox CSP); everything else downloads. Markdown and source
#: text read as plain text.
_SHOWN = {
    "text/html": "text/html; charset=utf-8",
    "application/json": "application/json",
    "application/pdf": "application/pdf",
    "image/png": "image/png",
    "image/jpeg": "image/jpeg",
    "image/gif": "image/gif",
    "image/svg+xml": "image/svg+xml",
}
_TEXT = "text/plain; charset=utf-8"


def _hidden(rel: str) -> bool:
    """In-flight atomic temp files and the preflight YES marker are plumbing, not results."""
    return any(part.startswith(".") for part in rel.split("/")) or rel == "preflight.confirmed"


def record_files(base: Path) -> list[str]:
    """Every result file of an analysis record, relative POSIX paths, top-level first then sorted."""
    root = base.resolve()
    files = [
        rel
        for p in base.rglob("*")
        if p.is_file()
        and not p.is_symlink()  # a link could point out of the record (the zip would follow it)
        and p.resolve().is_relative_to(root)
        and not _hidden(rel := p.relative_to(base).as_posix())
    ]
    return sorted(files, key=lambda r: (r.count("/"), r.lower()))


def _media_type(path: Path, head: bytes) -> str | None:
    """The served type: a known showable type by name, plain text for anything that decodes as
    UTF-8 text, else ``None`` (download as bytes)."""
    guessed = mimetypes.guess_type(path.name)[0] or ""
    if guessed in _SHOWN:
        return _SHOWN[guessed]
    if b"\0" not in head:
        try:
            head.decode("utf-8")
            return _TEXT
        except UnicodeDecodeError as exc:  # a multi-byte char cut at the window edge is still text
            if exc.start >= len(head) - 3:
                return _TEXT
    return None


def masked_record_bytes(path: Path, media_type: str | None, rel: str) -> bytes:
    """A record file as served: personal contact data masked in every TEXT file (the same masking
    the reports get on write — idempotent there, and it covers recovered sources and tool output the
    record writer never passed through it); binaries (PDF — masked at render —, images) as stored."""
    from autopsy.textutil import mask_personal_contacts, mask_personal_contacts_in

    data = path.read_bytes()
    if media_type is None or not (media_type.startswith("text/") or "json" in media_type):
        return data
    from autopsy.domain.own_records import OWN_RECORDS

    text = data.decode("utf-8", "replace")
    # Only autopsy's OWN JSON keeps its identifier keys (``id``/``from``/``path`` …: an extension id
    # shaped like an address); recovered JSON from the work is masked as plain text, every key.
    if "json" in media_type and rel.split("/", 1)[0] in OWN_RECORDS:
        try:
            return json.dumps(
                mask_personal_contacts_in(json.loads(text)), indent=2, ensure_ascii=False
            ).encode("utf-8")
        except ValueError:
            pass
    return mask_personal_contacts(text).encode("utf-8")


async def _row_or_none(request: Request, job_id: str) -> dict[str, Any] | None:
    try:
        store = await _ensure_store(request.app)
        return await asyncio.to_thread(store.get_job, job_id)
    except Exception:
        return None  # degrade to disk-only, as the artifacts route does


async def _finished_record(request: Request, storage: Any, job_id: str) -> tuple[Path, Any]:
    """The job's analysis dir once the job is finished, plus its store row. Same freshness rule as
    ``/artifacts``: an in-flight job 409s (a superseding re-run still has the previous record on
    disk), a store outage degrades to disk-only, and a job with no record 404s."""
    if not job_id or job_id in (".", "..") or "/" in job_id or "\\" in job_id:
        raise HTTPException(status_code=404, detail=f"unknown job {job_id}")
    row = await _row_or_none(request, job_id)
    if row is not None and row["status"] not in ("done", "done-partial", "failed"):
        raise HTTPException(
            status_code=409,
            detail=f"results not ready (status={_PUBLIC_STATUS.get(row['status'], row['status'])})",
        )
    try:
        base = Path(storage.reports_path(job_id))
    except Exception:
        raise HTTPException(status_code=404, detail=f"unknown job {job_id}") from None
    if not base.is_dir() or not record_files(base):
        raise HTTPException(status_code=404, detail=f"no results for job {job_id}")
    return base, row


def _still_written(request: Request, row: Any, job_id: str, what: str) -> HTTPException | None:
    if row is not None and _report_pending(
        row, float(request.app.state.settings.jobstore.graceful_stop_s)
    ):
        return HTTPException(
            status_code=202,
            detail=f"{what} is being written for job {job_id} — retry shortly",
            headers={"Retry-After": "30"},
        )
    return None


@router.get("/jobs/{job_id}/files")
async def list_files(job_id: str, request: Request, storage: StorageDep) -> dict[str, Any]:
    base, _row = await _finished_record(request, storage, job_id)
    return {"job_id": job_id, "files": await asyncio.to_thread(record_files, base)}


def _listing(path: Path, rel: str) -> str:
    items = "".join(
        f'<li><a href="{html.escape(quote(p.name))}{"/" if p.is_dir() else ""}">'
        f"{html.escape(p.name)}{'/' if p.is_dir() else ''}</a></li>"
        for p in sorted(path.iterdir())
        if not p.name.startswith(".")
    )
    return (
        f"<!doctype html><meta charset=utf-8><title>{html.escape(rel)}/</title>"
        f'<p><a href="../">..</a></p><h1>{html.escape(rel)}/</h1><ul>{items}</ul>'
    )


@router.get("/jobs/{job_id}/files/{name:path}", response_model=None)
async def get_file(
    job_id: str, name: str, request: Request, storage: StorageDep, download: bool = False
) -> Response:
    """One file of the record — inert (sandbox CSP, nosniff, no sniffable type), jailed to the
    record, text masked. A folder (the full report links recovered-source folders) is listed."""
    base, row = await _finished_record(request, storage, job_id)
    root = base.resolve()
    path = (base / name).resolve()
    if not path.is_relative_to(root) or _hidden(name.strip("/")):
        raise HTTPException(status_code=404, detail=f"no file {name!r} in job {job_id}")
    if path.is_dir():
        if not request.url.path.endswith("/"):  # relative links resolve against the dir itself
            return Response(status_code=307, headers={"Location": request.url.path + "/"})
        rel = path.relative_to(root).as_posix()
        page = await asyncio.to_thread(_listing, path, rel)
        return HTMLResponse(page, headers=_INERT)
    if not path.is_file():
        pending = _still_written(request, row, job_id, name) if name in REPORT_FILES else None
        if pending is not None:
            raise pending
        raise HTTPException(status_code=404, detail=f"no file {name!r} in job {job_id}")
    with path.open("rb") as fh:
        head = fh.read(4096)
    media = _media_type(path, head)
    # a PDF downloads (the browser's PDF viewer does not run in a sandboxed document)
    inline = not download and media is not None and media != "application/pdf"
    disposition = "inline" if inline else "attachment"
    rel = path.relative_to(root).as_posix()
    body = await asyncio.to_thread(masked_record_bytes, path, media, rel)
    return Response(
        body,
        media_type=media or "application/octet-stream",
        headers={
            **_INERT,
            "Content-Disposition": f"{disposition}; filename*=utf-8''{quote(path.name)}",
        },
    )


def _zip_record(base: Path, job_id: str) -> str:
    fd, tmp = tempfile.mkstemp(prefix="autopsy-results-", suffix=".zip")
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
            for rel in record_files(base):
                path = base / rel
                with path.open("rb") as fh:
                    media = _media_type(path, fh.read(4096))
                zf.writestr(f"{job_id}/{rel}", masked_record_bytes(path, media, rel))
    except BaseException:
        os.unlink(tmp)
        raise
    return tmp


@router.get("/jobs/{job_id}/results.zip")
async def get_results_zip(job_id: str, request: Request, storage: StorageDep) -> FileResponse:
    """The whole record as one zip, text masked like the single files. 202 while the final record
    (narration + PDFs) is still being written."""
    base, row = await _finished_record(request, storage, job_id)
    pending = _still_written(request, row, job_id, "the final record")
    if pending is not None:
        raise pending
    tmp = await asyncio.to_thread(_zip_record, base, job_id)
    return FileResponse(
        tmp,
        media_type="application/zip",
        filename=f"{job_id}-results.zip",
        background=BackgroundTask(os.unlink, tmp),
    )
