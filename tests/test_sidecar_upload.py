"""Upload boundaries through the side-car's multipart endpoint."""

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "docker"))
import sidecar_server as server

pytestmark = pytest.mark.integration


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setattr(server.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(server, "RUNTIME", "director")

    def commands(inp: Path, out: Path):
        assert inp.name == "x"
        assert inp.resolve().is_relative_to(out.parent)
        assert inp.read_bytes() == b"sample"
        return [], str

    monkeypatch.setitem(server._ARGV, "director", commands)
    return TestClient(server.app)


@pytest.mark.parametrize("form", [True, False])
def test_upload_confines_filename(client: TestClient, tmp_path: Path, form: bool) -> None:
    response = client.post(
        "/decompile",
        files={"file": ("upload" if form else "../x", b"sample")},
        data={"filename": "../x"} if form else {},
    )
    assert response.status_code == 200
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("name", ["", "/", ".", ".."])
def test_upload_rejects_invalid_basename(client: TestClient, name: str) -> None:
    response = client.post("/decompile", files={"file": ("x", b"sample")}, data={"filename": name})
    assert response.status_code == 422


def test_upload_byte_ceiling(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server, "MAX_UPLOAD_BYTES", 6, raising=False)
    assert client.post("/decompile", files={"file": ("x", b"sample")}).status_code == 200
    response = client.post("/decompile", files={"file": ("x", b"sample!")})
    assert response.status_code == 413
    assert list(tmp_path.iterdir()) == []
