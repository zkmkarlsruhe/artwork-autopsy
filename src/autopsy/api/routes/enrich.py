"""``POST /enrich`` — a known catalog binary -> ``EnrichmentProposal`` (DESIGN §3.5/§6.4)."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, File, Form, HTTPException, UploadFile

from autopsy.api.deps import SettingsDep, StorageDep, build_context
from autopsy.domain.model import Job, JobStatus, SourceInfo

router = APIRouter()


@router.post("/enrich")
async def enrich_tool(
    settings: SettingsDep,
    storage: StorageDep,
    tool_id: Annotated[str, Form()],
    file: Annotated[UploadFile | None, File()] = None,
    source_uri: Annotated[str | None, Form()] = None,
    context: Annotated[str | None, Form()] = None,
    host_os: Annotated[str | None, Form()] = None,
    runtime: Annotated[str | None, Form()] = None,
    year: Annotated[str | None, Form()] = None,
) -> dict[str, Any]:
    """Run ``domain.enrich`` over ONE known catalog binary -> ``EnrichmentProposal``.

    The API instantiates the REAL ``PydanticAIReasoner`` from config (adapter layer may import
    ``reason/``) and runs the pure-domain ``enrich`` over the ports. The binary may arrive as a
    multipart ``file`` or be referenced by ``source_uri`` (already in storage).
    """
    from autopsy.ai.pydanticai import PydanticAIReasoner
    from autopsy.composition import STATIC_ANALYSIS
    from autopsy.domain.enrich import enrich

    job_id = f"enrich-{uuid.uuid4().hex[:12]}"
    if file is not None:
        from autopsy.atomicio import UploadTooLarge, stream_bytes_atomic

        # Sanitize to a basename — the tool_id must never act as a path (traversal guard).
        safe_name = Path(tool_id).name or "tool.bin"

        async def _chunks() -> AsyncIterator[bytes]:
            while chunk := await file.read(1024 * 1024):
                yield chunk

        # Streamed in bounded chunks with the same byte ceiling as ``POST /jobs`` — a whole-body
        # read of a large binary would take the API container past its memory limit.
        try:
            await stream_bytes_atomic(
                Path(storage.workspace_path(job_id)) / safe_name,
                _chunks(),
                max_bytes=settings.storage.max_upload_bytes,
            )
        except UploadTooLarge as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        key = "local"
    elif source_uri is not None:
        key = source_uri
    else:
        raise HTTPException(status_code=422, detail="provide a file or a source_uri")

    job = Job(
        job_id=job_id,
        source=SourceInfo(key=key, filename=tool_id, members=1),
        mode="enrich",
        workspace=storage.workspace_path(job_id),
        status=JobStatus.RUNNING,
        context=build_context(context, host_os, runtime, year),
    )
    reasoner = PydanticAIReasoner(settings)
    proposal = await enrich(job, reasoner=reasoner, storage=storage, registry=STATIC_ANALYSIS)
    return proposal.model_dump(mode="json")
