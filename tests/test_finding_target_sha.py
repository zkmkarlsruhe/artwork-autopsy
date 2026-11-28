"""``Finding.target_sha256``: the content identity of the member a file-scoped finding is about.

Stamped from the run-graph node digest on every fold path (pipeline ``_add_findings`` /
``_add_findings_priority``, analyst ``_merge_findings``) and backfilled once the graph is built,
because the static phases fold before any digest exists. ``finding_key`` ignores it.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from autopsy.ai.investigate import _merge_findings
from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo, finding_key
from autopsy.domain.phases.findings import _add_findings_priority
from autopsy.domain.phases.graph import _build_graph_phase
from autopsy.domain.pipeline import _add_findings
from autopsy.domain.runtime_graph import NodeRole

_NESTED = "cd.iso.unpacked/Desktop Folder/movie.dir"
_SHA = "ab" * 32


def _kb() -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="cd.zip"))
    kb.run_graph.upsert(_NESTED, NodeRole.ASSET).digest = _SHA
    kb.run_graph.upsert("http://example.org", NodeRole.NETWORK)
    return kb


def _f(target: str | None, summary: str = "fact") -> Finding:
    return Finding(
        kind="format",
        layer=Layer.GUEST,
        summary=summary,
        evidence="e",
        source_tool="t",
        target_path=target,
    )


def test_member_id_and_absolute_workspace_path_get_the_node_digest() -> None:
    kb = _kb()
    _add_findings(
        kb,
        [
            _f(_NESTED, "rel"),
            # absolute path: only the OUTERMOST .unpacked/ is the workspace frame; the nested
            # ``cd.iso.unpacked/`` belongs to the member id
            _f(f"/state/jobs/job-1/cd.zip.unpacked/{_NESTED}", "abs"),
            _f(f"unpacked:{_NESTED}", "label"),
        ],
    )
    assert [f.target_sha256 for f in kb.findings] == [_SHA, _SHA, _SHA]


def test_unmappable_targets_stay_none() -> None:
    kb = _kb()
    _add_findings(
        kb,
        [
            _f(None, "no target"),
            _f("/state/jobs/job-1/cd.zip", "the source archive"),
            _f(f"{_NESTED}::casts/script.ls", "decompiled member"),
            _f("movie.dir", "basename only: never guessed"),
            _f("http://example.org", "network node has no digest"),
            _f(
                "/state/jobs/job-1/cd.zip.unpacked/other.iso.unpacked/Desktop Folder/movie.dir", "x"
            ),
        ],
    )
    assert [f.target_sha256 for f in kb.findings] == [None] * 6


def test_every_fold_path_stamps_and_the_dedup_key_ignores_it() -> None:
    kb = _kb()
    _add_findings_priority(kb, [_f(_NESTED, "priority")])
    _merge_findings(kb, [_f(_NESTED, "analyst")])
    assert all(f.target_sha256 == _SHA for f in kb.findings)
    assert finding_key(kb.findings[0]) == finding_key(_f(_NESTED, "priority"))
    assert _add_findings(kb, [_f(_NESTED, "priority")]) == 0  # same fact, still a duplicate


def test_graph_build_backfills_findings_folded_before_it(tmp_path: Path) -> None:
    root = tmp_path / "work.zip.unpacked"
    root.mkdir()
    (root / "a.bin").write_bytes(b"payload")
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="work.zip"))
    _add_findings(kb, [_f(str(root / "a.bin"))])
    assert kb.findings[0].target_sha256 is None  # no graph yet
    _build_graph_phase(kb, tmp_path, analysis=STATIC_ANALYSIS)
    assert kb.findings[0].target_sha256 == hashlib.sha256(b"payload").hexdigest()


def test_legacy_manifest_without_the_field_loads() -> None:
    old = _f(_NESTED).model_dump(mode="json")
    del old["target_sha256"]
    assert Finding.model_validate(old).target_sha256 is None
    kb = _kb()
    _add_findings(kb, [_f(_NESTED)])
    again = IntakeReport.model_validate_json(kb.model_dump_json())
    assert again.findings[0].target_sha256 == _SHA
