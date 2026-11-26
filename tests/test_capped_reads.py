"""Bounded reads over untrusted bundle members — nothing slurps a whole file to look at a header.

Every path exercised here is handed a member of an artwork bundle we did not author, and the runner
container has no ``mem_limit``, so an unbounded read is an OOM on the HOST, not a failed job. These
tests assert on BYTES ACTUALLY READ (a counting proxy around ``Path.open`` / ``ZipFile.open``, which
is what ``read_bytes`` and ``ZipFile.read`` both route through), not on which API a caller happens to
use — the property under test is the ceiling, not the spelling.

The oversized fixtures are SPARSE (``truncate``), so a 64 MiB "file" costs no disk; only a caller
that actually reads it pays for it, which is exactly what makes the counter meaningful.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import Any

import pytest

from autopsy.domain.model import IntakeReport
from autopsy.readers.java import _manifest_and_era_findings
from autopsy.static.tools._capped_read import read_capped
from autopsy.static.tools.binary_parse import _classify
from autopsy.static.tools.extract_meta import extract_meta
from autopsy.static.tools.validate import validate

#: Comfortably above any legitimate header/manifest probe, far below the oversized fixtures — so the
#: assertion separates "read a header" from "read the file" without pinning an exact cap value.
_PROBE_BUDGET = 4 * 1024 * 1024

#: Oversized fixture size: past the 64 MiB side-car upload caps, cheap because it is sparse.
_OVERSIZED = 65 * 1024 * 1024


class _CountingReader:
    """Wraps a file object and tallies every byte handed back by ``read``."""

    def __init__(self, fh: Any, counter: list[int]) -> None:
        self._fh = fh
        self._counter = counter

    def read(self, *args: Any, **kwargs: Any) -> bytes:
        data = self._fh.read(*args, **kwargs)
        self._counter[0] += len(data)
        return data

    def __enter__(self) -> _CountingReader:
        self._fh.__enter__()
        return self

    def __exit__(self, *exc: Any) -> Any:
        return self._fh.__exit__(*exc)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._fh, name)


def _count_file_bytes(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Tally bytes read through ``Path.open`` (``Path.read_bytes`` routes through it too)."""
    counter = [0]
    real_open = Path.open

    def counting_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        return _CountingReader(real_open(self, *args, **kwargs), counter)

    monkeypatch.setattr(Path, "open", counting_open)
    return counter


def _count_zip_bytes(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Tally bytes INFLATED out of a zip (``ZipFile.read`` routes through ``ZipFile.open``)."""
    counter = [0]
    real_open = zipfile.ZipFile.open

    def counting_open(self: zipfile.ZipFile, *args: Any, **kwargs: Any) -> Any:
        return _CountingReader(real_open(self, *args, **kwargs), counter)

    monkeypatch.setattr(zipfile.ZipFile, "open", counting_open)
    return counter


def _sparse_file(path: Path, head: bytes, size: int) -> Path:
    """A ``size``-byte sparse file starting with ``head`` — huge to read, ~nothing on disk."""
    with open(path, "wb") as fh:
        fh.write(head)
        fh.truncate(size)
    return path


# ---------------------------------------------------------------------------
# The shared helper itself.
# ---------------------------------------------------------------------------


def test_read_capped_never_exceeds_its_cap(tmp_path: Path) -> None:
    sample = _sparse_file(tmp_path / "big.bin", b"\x7fELF", 8 * 1024 * 1024)
    assert read_capped(sample, 4) == b"\x7fELF"
    assert len(read_capped(sample, 1024)) == 1024


# ---------------------------------------------------------------------------
# binary_parse._classify — four magic bytes, not the file.
# ---------------------------------------------------------------------------


def test_classify_reads_only_the_magic_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A 64 MiB member must not be pulled into RAM to compare four bytes of magic."""
    sample = _sparse_file(tmp_path / "huge.bin", b"\x7fELF", 64 * 1024 * 1024)
    counter = _count_file_bytes(monkeypatch)

    assert _classify(sample) == "elf"
    assert counter[0] <= 4096, f"_classify read {counter[0]} bytes to look at 4"


# ---------------------------------------------------------------------------
# The side-car uploads — every sampled member reaches these (handles_ext=() = applies to all).
# ---------------------------------------------------------------------------


def test_extract_meta_refuses_an_oversized_upload(
    empty_kb: IntakeReport, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Past the cap: a flagged note, and NOT one byte of the file read."""
    sample = _sparse_file(tmp_path / "master.mov", b"\x00" * 16, _OVERSIZED)
    monkeypatch.setattr(
        "autopsy.static.tools.extract_meta._tika_base_url", lambda: "http://127.0.0.1:9"
    )
    counter = _count_file_bytes(monkeypatch)

    findings = extract_meta(str(sample), empty_kb)

    assert [f.kind for f in findings] == ["note"]
    assert "exceeds" in findings[0].summary
    assert findings[0].detail["size_bytes"] == _OVERSIZED
    assert counter[0] == 0, f"extract_meta read {counter[0]} bytes of an over-cap file"


def test_validate_refuses_an_oversized_upload(
    empty_kb: IntakeReport, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same shape for the JHOVE POST — a prefix of a file is never 'well-formed', so refuse it."""
    sample = _sparse_file(tmp_path / "master.tif", b"II*\x00", _OVERSIZED)
    monkeypatch.setattr(
        "autopsy.static.tools.validate._jhove_base_url", lambda: "http://127.0.0.1:9"
    )
    counter = _count_file_bytes(monkeypatch)

    findings = validate(str(sample), empty_kb)

    assert [f.kind for f in findings] == ["note"]
    assert "exceeds" in findings[0].summary
    assert counter[0] == 0, f"validate read {counter[0]} bytes of an over-cap file"


# ---------------------------------------------------------------------------
# Jars — exempt from the nested-archive guard, so the zip reads must bound themselves.
# ---------------------------------------------------------------------------


def _jar(path: Path, entries: dict[str, bytes]) -> Path:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    path.write_bytes(buf.getvalue())
    return path


def test_jar_manifest_is_not_inflated_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A jar may DECLARE a 64 MiB manifest that compresses to nothing; we read a bounded prefix."""
    manifest = b"Manifest-Version: 1.0\nMain-Class: art.Work\nFiller: " + b"A" * (64 * 1024 * 1024)
    jar = _jar(tmp_path / "bomb.jar", {"META-INF/MANIFEST.MF": manifest})
    counter = _count_zip_bytes(monkeypatch)

    findings = _manifest_and_era_findings(str(jar))

    assert counter[0] <= _PROBE_BUDGET, f"manifest read inflated {counter[0]} bytes"
    # Truncating the tail must not cost us the fact the manifest exists to carry.
    entries = [f for f in findings if f.kind == "entry-point"]
    assert entries and entries[0].detail["main_class"] == "art.Work"


def test_jar_class_era_probe_is_not_inflated_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The era probe wants 8 bytes of a .class; a 64 MiB entry must not be inflated to get them."""
    klass = b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * (64 * 1024 * 1024)
    jar = _jar(tmp_path / "fat.jar", {"art/Work.class": klass})
    counter = _count_zip_bytes(monkeypatch)

    findings = _manifest_and_era_findings(str(jar))

    assert counter[0] <= _PROBE_BUDGET, f"class-era probe inflated {counter[0]} bytes"
    eras = [f for f in findings if f.kind == "toolchain"]
    assert eras and eras[0].detail["jre_era"] == "Java 8 (2014)"
