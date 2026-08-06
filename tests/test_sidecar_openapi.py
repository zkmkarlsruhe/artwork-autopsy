"""Drift gate: the committed ``docker/sidecar-openapi.json`` must match the server's live schema.

OpenAPI is the side-car contract (client + server share it); a schema change that isn't
regenerated (``scripts/dump_sidecar_openapi.py``) fails here so the committed spec can't rot.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "docker"))


def test_committed_openapi_matches_server() -> None:
    import sidecar_server

    live = json.dumps(sidecar_server.app.openapi(), indent=2, sort_keys=True) + "\n"
    committed = (_ROOT / "docker" / "sidecar-openapi.json").read_text()
    assert live == committed, (
        "run scripts/dump_sidecar_openapi.py — committed OpenAPI spec is stale"
    )


def test_contract_has_decompile_and_health() -> None:
    import sidecar_server

    spec = sidecar_server.app.openapi()
    assert spec["openapi"].startswith("3.1")
    assert set(spec["paths"]) == {"/decompile", "/health"}
