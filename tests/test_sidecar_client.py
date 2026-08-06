"""Tests for the HTTP side-car client (``reason/_sidecar_client``) that replaces ``docker exec``.

No docker, no mount, no real network: a fake ASGI app plays the side-car (returns a tar of a
recovered ``.ls`` tree + a ``_meta.json``); the client must extract it into ``outdir`` so the
existing harvest reads it unchanged. This is the parity fix in miniature — same call, no shared path.
"""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import httpx
import pytest

from autopsy.readers._sidecar_client import decompile, sidecar_availability


def _tar_response(files: dict[str, bytes], meta: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        m = json.dumps(meta).encode()
        info = tarfile.TarInfo("_meta.json")
        info.size = len(m)
        tar.addfile(info, io.BytesIO(m))
    return buf.getvalue()


def test_availability_reflects_url() -> None:
    assert sidecar_availability(None) == (False, "url not configured")
    ok, reason = sidecar_availability("http://x:8000")
    assert ok and "x:8000" in reason


@pytest.mark.asyncio
async def test_decompile_extracts_tar_into_outdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = _tar_response(
        {
            "cast0/casts/Internal/MovieScript 1 - net.ls": b'on mouseUp\n  gotoNetPage "http://x"\nend\n'
        },
        {"version": "Director 8.5", "log": "decompiled", "status": "ok"},
    )

    async def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/decompile"
        return httpx.Response(
            200,
            content=body,
            headers={"X-Sidecar-Version": "Director 8.5", "X-Sidecar-Status": "ok"},
        )

    real = httpx.AsyncClient
    monkeypatch.setattr(
        httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler))
    )
    src = tmp_path / "movie.dcr"
    src.write_bytes(b"RIFX....")
    out = tmp_path / "prays"
    res = await decompile("http://sidecar:8000", str(src), "director", outdir=out, timeout=30)

    assert res.status == "ok" and res.version == "Director 8.5" and res.log == "decompiled"
    ls = out / "cast0" / "casts" / "Internal" / "MovieScript 1 - net.ls"
    assert ls.is_file() and b"gotoNetPage" in ls.read_bytes()
    assert not (out / "_meta.json").exists()  # meta consumed, not left in the tree


@pytest.mark.asyncio
async def test_decompile_tars_a_directory_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A DIRECTORY target (unity's bundle root) is uploaded as a tar the server expands — the client
    must send a valid tar of the tree, not the dir path."""
    bundle = tmp_path / "Game_Data"
    (bundle / "Managed").mkdir(parents=True)
    (bundle / "Managed" / "Assembly-CSharp.dll").write_bytes(b"MZ fake assembly")
    uploaded: dict = {}

    async def handler(request: httpx.Request) -> httpx.Response:
        # the multipart body must contain a tar carrying the bundle's file
        uploaded["body"] = request.content
        return httpx.Response(
            200,
            content=_tar_response({"export/Game.cs": b"// x\n"}, {"status": "ok"}),
            headers={"X-Sidecar-Status": "ok"},
        )

    real = httpx.AsyncClient
    monkeypatch.setattr(
        httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler))
    )
    res = await decompile("http://s:8000", str(bundle), "unity", outdir=tmp_path / "o", timeout=30)
    assert res.status == "ok"
    assert b"Assembly-CSharp.dll" in uploaded["body"]  # the tar of the dir tree was sent


@pytest.mark.asyncio
async def test_decompile_422_is_unsupported_not_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(422, json={"detail": "not this format"})

    real = httpx.AsyncClient
    monkeypatch.setattr(
        httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler))
    )
    src = tmp_path / "x.bin"
    src.write_bytes(b"nope")
    res = await decompile("http://s:8000", str(src), "director", outdir=tmp_path / "o", timeout=5)
    assert res.status == "unsupported"
