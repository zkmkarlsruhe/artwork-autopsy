"""Cross-corpus prevalence: a library the corpus holds in >= 2 OTHER works is commodity; each
work's own code DLL (unique bytes) never is. Synthetic works only."""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.network_profile import classify_network_use
from autopsy.domain.phases.prevalence import name_key, prevalence_phase
from autopsy.domain.ports import NullSessionHost
from autopsy.domain.runtime_graph import NodeRole, RunGraph

LIB = "Data/Managed/Shared.Net.dll"
OWN = "Data/Managed/Work-Code.dll"


class _Index(NullSessionHost):
    """In-memory stand-in for the job store's member index."""

    def __init__(self) -> None:
        super().__init__()
        self.rows: dict[str, list[tuple[str, str]]] = {}

    def member_prevalence(self, work: str, keys: set[str]) -> dict[str, int]:
        out: dict[str, int] = {}
        for k in keys:
            n = sum(1 for w, rs in self.rows.items() if w != work and any(k in r for r in rs))
            if n:
                out[k] = n
        return out

    def record_members(self, work: str, rows: list[tuple[str, str]]) -> None:
        self.rows[work] = rows


def _work(tmp_path: Path, name: str, index: _Index) -> IntakeReport:
    root = tmp_path / name / f"{name}.zip.unpacked"
    (root / LIB).parent.mkdir(parents=True, exist_ok=True)
    (root / LIB).write_bytes(b"MZ shared library bytes, identical in every work")
    (root / OWN).write_bytes(f"MZ the artist's own code for {name}".encode())
    kb = IntakeReport(job_id=name, source=SourceInfo(key="local", filename=f"{name}.zip"))
    prevalence_phase(kb, tmp_path / name, index)
    return kb


def test_a_library_in_two_other_works_is_commodity_the_works_own_code_never(
    tmp_path: Path,
) -> None:
    index = _Index()
    first, second = _work(tmp_path, "work-a", index), _work(tmp_path, "work-b", index)
    assert first.member_prevalence == {}
    assert second.member_prevalence == {LIB: 1}  # one other work is no corpus yet
    kb = _work(tmp_path, "work-c", index)
    assert kb.member_prevalence == {LIB: 2}  # the own DLL is unique: absent, i.e. authored
    _work(tmp_path, "work-c", index)  # a re-run replaces its rows, never counts twice
    assert len(index.rows) == 3

    kb.run_graph = RunGraph()
    for m in (LIB, OWN):
        kb.run_graph.upsert(m, NodeRole.BINARY, label=Path(m).name)
    kb.findings.extend(
        Finding(
            kind="fetch-mechanism",
            layer=Layer.NETWORK,
            summary=f"on load: url =(→ http://{host}/x)",
            detail={"host": host, "seam": f"http://{host}/x", "decompiled_from": member},
            evidence="t",
            source_tool="codesem",
            target_path=member,
        )
        for member, host in ((LIB, "telemetry.lib-example.net"), (OWN, "data.work-example.org"))
    )
    use = classify_network_use(kb)
    assert use.fetched == ["data.work-example.org"]
    assert use.components == {"Shared.Net.dll": ["telemetry.lib-example.net"]}
    assert name_key("lib/jquery-1.4.2.min.js") == "jquery.min.js@1.4.2"
    assert name_key("Work-Code.dll") == name_key("app-1.0.js") == ""
