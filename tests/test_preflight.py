"""Preflight (step 1.5) — detect a bundled-runtime installer and ASK, never decide (a bundled Director projector)."""

from __future__ import annotations

from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.preflight import preflight


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="up.zip"))


def _installer_tree(dest: str, members: int, kind: str = "wise") -> Finding:
    return Finding(
        kind="tree",
        layer=Layer.GUEST,
        summary="unpacked",
        detail={"dest": dest, "members": members, "container": f"installer:{kind}"},
        evidence="e",
        source_tool="unpack",
    )


def test_clean_artwork_no_confirmation() -> None:
    """A clean upload (a projector + its cast, no installer) never prompts."""
    pf = preflight(_kb(), ["windir-work.exe", "piece.dir", "assets/img.png"])
    assert pf.needs_confirmation is False
    assert pf.message == ""


def test_bundled_runtime_installer_asks() -> None:
    """A runtime-installer subtree dominating the upload → put the question to the researcher
    (a bundled Director projector: Shockwave_Installer_Full.exe expanded to most of the tree)."""
    kb = _kb()
    kb.findings.append(_installer_tree("ZKM/Shockwave_Installer_Full.exe.unpacked", 69))
    members = [f"ZKM/Shockwave_Installer_Full.exe.unpacked/f{i}" for i in range(60)]
    members += ["piece.dir", "windir-work.exe"]  # the real artwork, a minority
    pf = preflight(kb, members)
    assert pf.needs_confirmation is True
    assert pf.installer_members >= 60 and pf.total_members == 62
    assert "installer" in pf.message.lower()
    # generic — NEVER names the vendor
    assert "macromedia" not in pf.message.lower() and "shockwave" not in pf.message.lower()
    # it does NOT decide — the message explicitly allows a self-installing artwork to proceed
    assert "self-installing" in pf.message.lower() or "proceed" in pf.message.lower()


def test_installer_is_the_artwork_still_asks_but_message_allows() -> None:
    """When the installer IS most of the upload (a self-installing / packed artwork), preflight
    still ASKS (it cannot know), but the message tells the human that proceeding is fine — the
    human, who knows, decides. Preflight never rejects."""
    kb = _kb()
    kb.findings.append(_installer_tree("art.exe.unpacked", 200, kind="nsis"))
    members = [f"art.exe.unpacked/f{i}" for i in range(200)] + ["art.exe"]
    pf = preflight(kb, members)
    assert pf.needs_confirmation is True  # asks
    assert "proceed" in pf.message.lower()  # but never a verdict


def test_installer_detected_but_extraction_failed_still_asks() -> None:
    """An installer whose EXTRACTION FAILED emits a flagged re-deep-read finding (not a tree) with
    detail['container']='installer:wise' — preflight must still catch it (a bundled Director projector.s clau.exe /
    YCOMP_SETUP_WAVE.EXE: detected installers 7z couldn't unpack)."""
    kb = _kb()
    kb.findings.append(
        Finding(
            kind="re-deep-read",
            layer=Layer.GUEST,
            summary="installer:wise clau.exe not extracted: extractor failed",
            detail={
                "target": "ZKM/Director MX 2004/clau.exe",
                "container": "installer:wise",
                "status": "flagged",
            },
            evidence="e",
            source_tool="unpack",
        )
    )
    pf = preflight(kb, ["ZKM/Director MX 2004/clau.exe", "piece.dir", "windir-work.exe"])
    assert pf.needs_confirmation is True
    assert "installer:wise" in pf.installers.values()
    # no misleading "0%" share when extraction failed (no expanded subtree)
    assert "0%" not in pf.message


def test_installer_is_shown_as_a_path_inside_the_upload() -> None:
    """The researcher sees the installer where it sits in THEIR upload, not the runner's disk."""
    kb = _kb()
    dest = "/state/jobs/j/up.zip.unpacked/disc/Setup.exe.unpacked"
    kb.findings.append(_installer_tree(dest, 40))
    members = [f"disc/Setup.exe.unpacked/f{i}" for i in range(40)] + ["piece.dir"]
    assert list(preflight(kb, members).installers) == ["disc/Setup.exe"]
