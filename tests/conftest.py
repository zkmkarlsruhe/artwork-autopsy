"""Shared pytest fixtures."""

from __future__ import annotations

import os
import zipfile
from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, SourceInfo

# HARD safety: no test may ever reach a real model endpoint (pydantic-ai testing doctrine).
# Loop tests use FunctionModel/TestModel doubles; a stray real-model request raises instead.
try:  # the framework is an optional runtime dep — a slim env still runs the deterministic tests
    import pydantic_ai.models as _pai_models

    _pai_models.ALLOW_MODEL_REQUESTS = False
except ImportError:  # pragma: no cover
    pass


# The artifact writer exports report.pdf in a child process (seconds per record). Off by default in
# the suite; the PDF tests (test_report_pdf.py) turn it on explicitly.
os.environ.setdefault("AUTOPSY_REPORT_PDF_TIMEOUT", "0")


@pytest.fixture
def sample_archive(tmp_path: Path) -> Path:
    """A small zip with a normal file, a nested dir, and an AppleDouble resource-fork sidecar."""
    archive = tmp_path / "artwork.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("PLAY.exe", b"MZ\x90\x00 fake projector")
        zf.writestr("assets/main.dir", b"XFIR fake director movie")
        zf.writestr("._PLAY.exe", b"\x00\x05\x16\x07 AppleDouble resource fork")
    return archive


@pytest.fixture
def empty_kb() -> IntakeReport:
    return IntakeReport(
        job_id="job-test",
        source=SourceInfo(key="local", filename="artwork.zip"),
    )
