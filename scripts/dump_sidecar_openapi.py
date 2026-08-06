"""Dump the side-car server's OpenAPI 3.1 schema to ``docker/sidecar-openapi.json`` (the committed
contract). Run in CI + the drift test compares the running app's schema to the committed file.

    python scripts/dump_sidecar_openapi.py          # write
    python scripts/dump_sidecar_openapi.py --check   # exit 1 if the committed file is stale
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "docker"))

import sidecar_server  # noqa: E402

SPEC_PATH = _ROOT / "docker" / "sidecar-openapi.json"


def current() -> str:
    return json.dumps(sidecar_server.app.openapi(), indent=2, sort_keys=True) + "\n"


def main() -> int:
    spec = current()
    if "--check" in sys.argv:
        on_disk = SPEC_PATH.read_text() if SPEC_PATH.exists() else ""
        if on_disk != spec:
            print(
                "sidecar-openapi.json is STALE — run scripts/dump_sidecar_openapi.py",
                file=sys.stderr,
            )
            return 1
        print("sidecar-openapi.json up to date")
        return 0
    SPEC_PATH.write_text(spec)
    print(f"wrote {SPEC_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
