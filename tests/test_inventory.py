"""Dependency manifest + asset catalogue — researcher-facing synthesis over existing findings."""

from __future__ import annotations

from autopsy.domain.inventory import asset_catalogue, dependency_manifest
from autopsy.domain.kb import build_kb
from autopsy.domain.model import (
    Confidence,
    Finding,
    IntakeReport,
    Layer,
    NetworkEndpoint,
    OpaqueSubtreeRecord,
    SourceInfo,
)


def _kb() -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="art.zip"))
    kb.opaque_subtrees = [
        OpaqueSubtreeRecord(
            root="_w_/MRJ Install",
            kind="runtime",
            label="MRJ Install",
            member_count=2513,
            opaque=True,
            confidence=Confidence.HIGH,
            reason="bundled MRJ",
            judged_by="specialist",
        )
    ]
    kb.findings += [
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary="Director/Shockwave",
            detail={"runtime": "Macromedia Director", "base_vm": "windows-xp"},
            evidence="RIFX magic",
            source_tool="runtime-dispatch",
        ),
        Finding(
            kind="format",
            layer=Layer.GUEST,
            summary="a cast",
            detail={"format": "Director DCR", "group": "application"},
            evidence="siegfried",
            source_tool="siegfried",
            target_path="art.zip.unpacked/movie.dcr",
        ),
        Finding(
            kind="content-type",
            layer=Layer.GUEST,
            summary="an image",
            detail={"label": "png", "group": "image", "mime_type": "image/png"},
            evidence="magika",
            source_tool="magika",
            target_path="art.zip.unpacked/bg.png",
        ),
        # a member INSIDE the opaque runtime — must NOT appear in the catalogue
        Finding(
            kind="format",
            layer=Layer.GUEST,
            summary="runtime class",
            detail={"format": "Java class", "group": "application"},
            evidence="siegfried",
            source_tool="siegfried",
            target_path="art.zip.unpacked/_w_/MRJ Install/x.class",
        ),
        # a generated/minified file — must NOT appear
        Finding(
            kind="content-type",
            layer=Layer.GUEST,
            summary="min js",
            detail={"label": "js", "group": "text"},
            evidence="magika",
            source_tool="magika",
            target_path="art.zip.unpacked/jquery.min.js",
        ),
    ]
    kb.layers.network.endpoints = [
        NetworkEndpoint(url="http://dead.example.com", status="likely-dead", handling="proxy")
    ]
    return kb


def test_dependency_manifest_bundled_required_network() -> None:
    deps = dependency_manifest(_kb())
    classes = {d["class"] for d in deps}
    assert classes == {"bundled", "required", "network"}
    bundled = next(d for d in deps if d["class"] == "bundled")
    assert bundled["name"] == "MRJ Install" and bundled["members"] == 2513
    assert any(d["name"] == "Macromedia Director" for d in deps if d["class"] == "required")
    assert any("dead.example.com" in d["name"] for d in deps if d["class"] == "network")


def test_asset_catalogue_excludes_deps_and_generated() -> None:
    cat = asset_catalogue(_kb())
    paths = {e["path"] for items in cat.values() for e in items}
    assert "movie.dcr" in paths  # the work's own cast
    assert "bg.png" in paths  # the work's own image
    assert not any("MRJ Install" in p for p in paths)  # runtime member excluded
    assert "jquery.min.js" not in paths  # generated/minified excluded


def test_kb_bundle_has_dependency_and_asset_docs() -> None:
    names = {d.name for d in build_kb(_kb()).docs}
    assert "35-dependencies.md" in names
    assert "55-assets.md" in names
