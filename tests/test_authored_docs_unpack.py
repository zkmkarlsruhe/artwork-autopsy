"""Documentation search covers the final tree after bounded nested extraction."""

from pathlib import Path

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.domain.phases.synthesis import report_fact_table
from autopsy.static.tools.authored_docs import authored_docs
from tests.test_authored_docs import _kb


def _nested_bundle(
    tmp_path: Path, inner: dict[str, bytes], *, disc: bytes | None = None, **limits: int
) -> IntakeReport:
    """Phase 1 over a zip whose documentation sits in a NESTED container (as on a disc image);
    ``disc`` replaces the inner container's bytes, ``limits`` go to ``phase1_static``."""
    import io
    import zipfile

    from autopsy.domain.model import Job, JobContext, JobStatus
    from autopsy.domain.phases.static import phase1_static
    from autopsy.storage.local import LocalStorage

    storage = LocalStorage(root=str(tmp_path / "state"))
    ws = Path(storage.workspace_path("job-doc"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in inner.items():
            zf.writestr(name, data)
    with zipfile.ZipFile(ws / "bundle.zip", "w") as zf:
        zf.writestr("disc.zip", buf.getvalue() if disc is None else disc)
    source = SourceInfo(key="local", filename="bundle.zip")
    job = Job(
        job_id="job-doc",
        source=source,
        workspace=str(ws),
        status=JobStatus.QUEUED,
        context=JobContext(),
    )
    return phase1_static(
        job,
        IntakeReport(job_id="job-doc", source=source),
        storage,
        **limits,
        analysis=STATIC_ANALYSIS,
    )


def test_a_search_before_the_nested_unpack_never_survives(tmp_path: Path) -> None:
    kb = _nested_bundle(tmp_path, {"Read Me.txt": b"Double-click Movie.", "Movie": b"\x00" * 8})
    assert [f.kind for f in kb.findings if "documentation" in f.kind] == ["authored-documentation"]


def _search_status(kb: IntakeReport) -> tuple[str, list[str], str]:
    [f] = [f for f in kb.findings if f.kind == "documentation-search"]
    return f.detail["status"], f.detail["unexpanded_containers"], f.summary


def test_an_unexpandable_container_makes_the_search_incomplete(tmp_path: Path) -> None:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:  # stored, so the payload bytes sit verbatim in the zip
        zf.writestr("Read Me.txt", b"A" * 64)
    corrupt = buf.getvalue().replace(b"A" * 64, b"B" * 64)  # CRC mismatch: extraction fails
    kb = _nested_bundle(tmp_path, {}, disc=corrupt)
    status, unexpanded, summary = _search_status(kb)
    assert status == "incomplete" and unexpanded == ["disc.zip"]
    assert "disc.zip" in summary and "no shipped" not in summary
    table = report_fact_table(kb)
    assert "OPEN" in table and "disc.zip" in table and "NO shipped documentation" not in table


def test_a_spent_unpack_allowance_makes_the_search_incomplete(tmp_path: Path) -> None:
    kb = _nested_bundle(tmp_path, {"Movie": b"\x00" * 50_000}, unpack_bytes=20_000)
    assert kb.budgets.unpack_exhausted
    status, unexpanded, _ = _search_status(kb)
    assert status == "incomplete" and unexpanded == ["disc.zip"]


def test_containers_left_by_the_recursion_bound_are_a_kb_fact(tmp_path: Path) -> None:
    import io
    import zipfile

    from autopsy.domain.phases.static import _recursively_unpack

    def _zip(members: dict[str, bytes]) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for name, data in members.items():
                zf.writestr(name, data)
        return buf.getvalue()

    (tmp_path / "outer.zip").write_bytes(_zip({"inner.zip": _zip({"Movie": b"\x00" * 8})}))
    kb = _kb()
    _recursively_unpack(kb, tmp_path, max_rounds=1, analysis=STATIC_ANALYSIS)
    [gap] = [f for f in kb.findings if f.source_tool == "unpack (nested recursion)"]
    nested = "outer.zip.unpacked/inner.zip"
    assert gap.detail["containers"] == [nested] and gap.detail["status"] == "flagged"
    f = next(f for f in authored_docs(str(tmp_path), kb) if f.kind == "documentation-search")
    assert f.detail["status"] == "incomplete" and f.detail["unexpanded_containers"] == [nested]
    # the member pass expands what the recursion left: the gap closes, the search is whole again
    from autopsy.static.tools.unpack import unpack

    unpack(str(tmp_path / nested), kb)
    f = next(f for f in authored_docs(str(tmp_path), kb) if f.kind == "documentation-search")
    assert f.detail["status"] == "none-found" and f.detail["unexpanded_containers"] == []


def test_one_search_over_the_final_tree(tmp_path: Path) -> None:
    kb = _nested_bundle(tmp_path, {"Movie": b"\x00" * 8, "notes.txt": b"some notes"})
    [f] = [f for f in kb.findings if f.kind == "documentation-search"]
    assert f.detail["status"] == "none-found" and f.detail["not_classified"]["count"] == 1
