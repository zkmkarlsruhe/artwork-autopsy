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


def _tar_response(files: dict[str, bytes], meta: object) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        m = meta if isinstance(meta, bytes) else json.dumps(meta).encode()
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
        {"version": "Director 8.5", "log": "decompiled", "status": "ok", "extra": {"n": 1}},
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
    assert res.meta["extra"] == {"n": 1}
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


# --------------------------------------------------------------------------- transfer ceilings


@pytest.mark.asyncio
async def test_decompile_refuses_oversize_file_upload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from autopsy.readers import _sidecar_client

    monkeypatch.setattr(_sidecar_client, "_MAX_XFER_BYTES", 16)
    src = tmp_path / "big.jar"
    src.write_bytes(b"x" * 32)
    with pytest.raises(ValueError, match="refused"):
        await decompile("http://s:8000", str(src), "java", outdir=tmp_path / "o", timeout=5)


@pytest.mark.asyncio
async def test_decompile_refuses_oversize_directory_upload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from autopsy.readers import _sidecar_client

    monkeypatch.setattr(_sidecar_client, "_MAX_XFER_BYTES", 16)
    bundle = tmp_path / "Game_Data"
    bundle.mkdir()
    (bundle / "a.dll").write_bytes(b"x" * 32)
    with pytest.raises(ValueError, match="refused"):
        await decompile("http://s:8000", str(bundle), "unity", outdir=tmp_path / "o", timeout=5)


@pytest.mark.asyncio
async def test_decompile_caps_the_response_body(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A runaway side-car reply must not buffer past the ceiling."""
    from autopsy.readers import _sidecar_client

    monkeypatch.setattr(_sidecar_client, "_MAX_XFER_BYTES", 1024)

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"y" * 4096, headers={"X-Sidecar-Status": "ok"})

    real = httpx.AsyncClient
    monkeypatch.setattr(
        httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler))
    )
    src = tmp_path / "m.dcr"
    src.write_bytes(b"RIFX")
    with pytest.raises(ValueError, match="exceeds"):
        await decompile("http://s:8000", str(src), "director", outdir=tmp_path / "o", timeout=5)


def test_static_sidecar_seam_caps_the_response(monkeypatch: pytest.MonkeyPatch) -> None:
    """The sync JSON seam degrades an over-cap body to json=None instead of buffering it."""
    from autopsy.static.tools import _sidecar_http

    monkeypatch.setattr(_sidecar_http, "_MAX_RESPONSE_BYTES", 64)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b'"' + b"z" * 256 + b'"')

    real_client = httpx.Client
    monkeypatch.setattr(
        httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(handler))
    )
    resp = _sidecar_http.post("http://s:8000/x", files={"file": ("a", b"b")}, timeout=5)
    assert resp is not None and resp.status_code == 200 and resp.json is None

    # and an honest small body still decodes
    def small(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b'{"ok": true}')

    monkeypatch.setattr(
        httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(small))
    )
    resp = _sidecar_http.post("http://s:8000/x", files={"file": ("a", b"b")}, timeout=5)
    assert resp is not None and resp.json == {"ok": True}


@pytest.mark.parametrize(
    ("meta", "limit", "cap", "error"),
    [
        (b"{", None, 0, "_meta.json"),
        ([], None, 0, "_meta.json"),
        ({"version": []}, None, 0, "_meta.json"),
        ({"authored": [7]}, None, 0, "_meta.json"),
        ({}, "_MAX_UNPACK_ENTRIES", 2, "entry count"),
        ({}, "_MAX_UNPACK_TOTAL_BYTES", 3, "uncompressed size"),
    ],
)
async def test_rejects_invalid_tar_before_extraction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    meta: object,
    limit: str | None,
    cap: int,
    error: str,
) -> None:
    from autopsy.static.tools import unpack

    if limit:
        monkeypatch.setattr(unpack, limit, cap)
    body = _tar_response({"first": b"aa", "../outside": b"b"}, meta)
    transport = httpx.MockTransport(lambda req: httpx.Response(200, content=body))
    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=transport))
    src = tmp_path / "input"
    src.write_bytes(b"x")
    out = tmp_path / "out"

    with pytest.raises(ValueError, match=error):
        await decompile("http://sidecar", str(src), "director", outdir=out, timeout=5)
    assert not list(out.rglob("*"))
    assert not (tmp_path / "outside").exists()
