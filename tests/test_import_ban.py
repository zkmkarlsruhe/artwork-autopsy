"""The framework-isolation rule (charter #1) is enforced: pydantic_ai only inside reason/."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_import_ban_check_passes() -> None:
    """The CI grep check exits 0 on the current tree (no stray pydantic_ai imports)."""
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_import_ban.py")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
