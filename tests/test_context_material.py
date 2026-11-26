"""A bundle's context/ folder: read and listed, kept out of the work's assets; without it, a work whose
code addresses missing equipment gets a request for the material."""

from __future__ import annotations

from autopsy.domain.inventory import asset_catalogue, context_material, context_notice, is_context
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo


def _f(kind: str, path: str, summary: str, **detail: object) -> Finding:
    return Finding(
        kind=kind,
        layer=Layer.HOST,
        summary=summary,
        detail=detail,
        evidence="e",
        source_tool="t",
        confidence=Confidence.HIGH,
        target_path=path,
    )


def test_context_folder_is_listed_and_not_an_asset():
    assert is_context("/w/a.zip.unpacked/work/context/disk.img")
    assert is_context("/w/a.zip.unpacked/_Context/manual.pdf")
    assert is_context("context/manual.pdf")  # a run-graph member path
    assert not is_context(
        "/w/a.zip.unpacked/work/src/js/context/store.js"
    )  # deeper: the work's code
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    disk = "/w/a.zip.unpacked/work/context/disk.img"
    kb.findings += [
        _f("format", disk, "raw data", group="application"),
        _f("content-type", disk, "bmp (image/bmp) score=0.514"),
        _f("content-type", disk, "sampler disk 'VOL'", container="roland-s7xx-disk"),
        _f("format", "/w/a.zip.unpacked/work/main.mov", "QuickTime", group="video"),
    ]
    assert context_material(kb) == [{"path": "work/context/disk.img", "what": "sampler disk 'VOL'"}]
    assert [a["path"] for v in asset_catalogue(kb).values() for a in v] == ["work/main.mov"]
    assert context_notice(kb) == ""


def test_missing_equipment_without_context_asks_for_it():
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings.append(
        _f(
            "midi-emit",
            "/w/a.zip.unpacked/patch",
            "sends",
            **{"from": "patch", "outputs": [{"object": "noteout 7", "channels": [7]}]},
        )
    )
    notice = context_notice(kb)
    assert notice.startswith("Related material not submitted: the code addresses MIDI receiver")
    assert "'context/'" in notice


def test_context_files_leave_the_behaviour_map():
    from autopsy.domain.behavior import _drop_context
    from autopsy.domain.behavior_map import BehaviorMap, BehaviorNodeKind

    bmap = BehaviorMap()
    for nid, ref in (("c:main", "work/main"), ("c:manual", "context/manual.pdf")):
        bmap.upsert(nid, BehaviorNodeKind.COMPONENT, label=nid, source_refs=[ref])
    _drop_context(bmap)
    assert [n.id for n in bmap.nodes] == ["c:main"]
