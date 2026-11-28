"""The runbook says only what holds for THIS work: platform-filtered catalog steps, a base-VM line
whose CPU is the base's own, catalog fidelity notes labelled as templates, and no serve-from-archive
move for an endpoint whose archive capture was never measured. Synthetic fixtures only."""

from __future__ import annotations

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.graph import build_run_graph, project
from autopsy.domain.model import (
    Finding,
    IntakeReport,
    Layer,
    NetworkEndpoint,
    SourceInfo,
)
from autopsy.domain.model.layers import RISK_BASIS_LABEL, FidelityRisk, HostLayer
from autopsy.domain.runbook import (
    base_vm_label,
    build_runbook,
    build_suggestions,
    render_runbook_md,
)
from autopsy.runtime.catalog import load_catalog
from autopsy.runtime.dispatch import _module_findings


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _module(mod_id: str):  # type: ignore[no-untyped-def]
    modules, _ = load_catalog(None)
    return next(m for m in modules if m.id == mod_id)


def _code(fmt: str, arch: str = "") -> Finding:
    return Finding(
        kind="toolchain",
        layer=Layer.HOST,
        summary=f"{fmt} code",
        detail={"format": fmt, **({"arch": arch} if arch else {})},
        evidence="test",
        source_tool="test",
    )


def _guest_text(kb: IntakeReport) -> str:
    return "\n".join(s.text for s in build_runbook(kb).steps if s.layer is not Layer.NETWORK)


# -- platform filter ----------------------------------------------------------------------------


def test_mac_only_director_disc_gets_no_windows_steps() -> None:
    kb = _kb()
    kb.layers.host.base_os = "mac-os-9"
    kb.findings = [*_module_findings(_module("director"), None), _code("mac-app", "68k")]
    text = _guest_text(kb)
    assert "Mac projector" in text
    assert "Win-XP" not in text and ".exe" not in text and "IML32" not in text
    assert "A movie WITHOUT a projector" in text  # untagged, conditional step stays


def test_hybrid_disc_keeps_both_platforms() -> None:
    kb = _kb()
    kb.layers.host.base_os = "mac-os-9"
    kb.findings = [*_module_findings(_module("director"), None), _code("pe")]
    text = _guest_text(kb)
    assert "Windows projector" in text and "Mac projector" in text


def _needs_qt() -> Finding:
    return Finding(
        kind="runtime",
        layer=Layer.GUEST,
        summary="codec verdict",
        detail={"module_id": "quicktime", "codecs": ["SVQ3"], "verdict": "needs_quicktime"},
        evidence="stsd",
        source_tool="quicktime",
    )


def test_no_platform_evidence_drops_nothing() -> None:
    kb = _kb()
    kb.findings = [*_module_findings(_module("quicktime"), None), _needs_qt()]
    text = _guest_text(kb)
    assert "QTMLClient" in text and "Mac-only QTVR" in text


def test_when_drops_steps_without_their_evidence() -> None:
    kb = _kb()
    kb.findings = list(_module_findings(_module("quicktime"), None))  # no codec needing QuickTime
    text = _guest_text(kb)
    assert "QTMLClient" in text and "Mac-only QTVR" not in text and "QuickTime 7" not in text


def test_document_entry_is_no_classic_version() -> None:
    """68k code inside stacks (an NBA) is not a classic-Mac version of the work: on an OS X base
    the classic emulator steps stay out."""
    kb = _kb()
    kb.layers.host.base_os = "mac-os-x-tiger"
    stack = Finding(
        kind="runtime",
        layer=Layer.HOST,
        summary="stack",
        detail={"module_id": "classic_mac", "arch": "68k", "kind": "hyperstudio"},
        evidence="t",
        source_tool="mac_resource",
    )
    kb.findings = [*_module_findings(_module("hyperstudio"), None), stack, _code("macho", "ppc")]
    text = _guest_text(kb)
    assert "classic Mac base" not in text and "Legacy Player" in text


def test_hybrid_steps_carry_their_version() -> None:
    kb = _kb()
    kb.layers.host.base_os = "windows-xp"
    kb.findings = [
        *_module_findings(_module("native_pe"), None),
        *_module_findings(_module("macosx_native"), None),
        _code("pe"),
        _code("macho", "ppc"),
    ]
    steps = build_runbook(kb).steps
    assert {s.platform for s in steps if "Mac OS X VM" in s.text} == {"macosx"}
    assert {s.platform for s in steps if "period Windows VM" in s.text} == {"windows"}
    md = render_runbook_md(build_runbook(kb))
    assert "[Mac OS X version] Provision a Mac OS X VM" in md
    assert "Install runtime" not in md  # the platforms themselves are the base VMs


def test_macho_ppc_slice_is_not_classic_mac_evidence() -> None:
    kb = _kb()
    kb.layers.host.base_os = "windows-xp"
    kb.findings = [
        *_module_findings(_module("quicktime"), None),
        _code("macho", "ppc"),
        _needs_qt(),
    ]
    text = _guest_text(kb)
    assert "QTMLClient" in text and "Mac-only QTVR" in text  # macosx evidenced via the Mach-O


# -- base VM label ------------------------------------------------------------------------------


def test_68k_work_on_ppc_base_names_the_68k_base() -> None:
    label = base_vm_label(HostLayer(base_os="mac-os-9", arch="68k"))
    assert label.startswith("mac-os-9 (ppc) does not run 68k code natively")
    assert "system-7.5.3" in label and "mac-os-9 (68k)" not in label
    assert "no matching base" not in label and "Basilisk" not in label


def test_base_vm_label_native_mixed_and_unknown() -> None:
    assert base_vm_label(HostLayer(base_os="mac-os-9", arch="ppc")) == "mac-os-9 (ppc)"
    assert base_vm_label(HostLayer(base_os="system-7.5.3", arch="68k")) == "system-7.5.3 (68k)"
    mixed = base_vm_label(HostLayer(base_os="mac-os-9", arch="68k, ppc"))
    assert mixed.startswith("mac-os-9 (ppc); work code: 68k, ppc — 68k code runs")
    assert base_vm_label(HostLayer(base_os="windows-xp", arch="x86")) == "windows-xp (x86)"


def test_runbook_and_suggestions_carry_the_68k_caveat() -> None:
    kb = _kb()
    kb.layers.host.base_os = "mac-os-9"
    kb.layers.host.arch = "68k"
    host_steps = [s.text for s in build_runbook(kb).steps if s.layer is Layer.HOST]
    assert host_steps[0].startswith("Base VM: mac-os-9 (ppc) does not run 68k code natively")
    sug = build_suggestions(kb).suggested_base_vm
    assert (
        sug.pick == "mac-os-9"
    )  # a pick made elsewhere (a human prior) is kept; the caveat travels
    assert "system-7.5.3" in sug.rationale


# -- template vs evidence fidelity risks --------------------------------------------------------


def test_catalog_fidelity_notes_render_as_templates() -> None:
    kb = _kb()
    kb.findings = list(_module_findings(_module("native_pe"), None))
    kb.findings.append(
        Finding(
            kind="fidelity_risk",
            layer=Layer.HOST,
            summary="interlaced 50 Hz output measured in the stream header",
            detail={"risk": "interlaced 50 Hz output measured in the stream header"},
            evidence="stream header",
            source_tool="a-reader",
        )
    )
    kb.run_graph = build_run_graph(kb, None, analysis=STATIC_ANALYSIS)
    project(kb)
    # no import/display evidence for any native_pe note: only the reader's measurement is a risk
    assert [fr.basis for fr in kb.fidelity_risks] == ["observed"]
    verify = [v.text for v in build_runbook(kb).verify]
    observed = [v for v in verify if "interlaced" in v]
    assert observed and not observed[0].startswith("[")
    assert not any("palette cycling" in v for v in verify)
    generic = {fr.note: fr.basis for fr in kb.generic_risks}
    assert any("palette cycling" in n for n in generic) and set(generic.values()) == {"template"}
    from autopsy.domain.kb import _fidelity_md

    md = _fidelity_md(kb)
    annex = md.split("## Generic risks for this runtime family (not observed in this work)")
    assert len(annex) == 2 and "palette cycling" in annex[1] and "palette cycling" not in annex[0]


def _imports(*names: str, frm: str = "show.exe") -> Finding:
    dlls = [n for n in names if n.lower().endswith(".dll")]
    fns = [n for n in names if not n.lower().endswith(".dll")]
    return Finding(
        kind="dependency",
        layer=Layer.GUEST,
        summary="imports",
        detail={"from": frm, "needs": dlls, "imports": {"X.dll": fns}, "format": "pe"},
        evidence="PE import table",
        source_tool="lief",
    )


def test_catalog_note_listed_only_with_its_trigger_and_cites_it() -> None:
    kb = _kb()
    kb.findings = [
        *_module_findings(_module("native_pe"), None),
        _imports("WINMM.dll", "timeGetTime"),
    ]
    kb.run_graph = build_run_graph(kb, None, analysis=STATIC_ANALYSIS)
    project(kb)
    winmm = [fr for fr in kb.fidelity_risks if "WinMM" in fr.note]
    assert len(winmm) == 1 and winmm[0].basis == "inferred"
    assert winmm[0].evidence.startswith("imports timeGetTime")
    assert not any("WinMM" in fr.note for fr in kb.generic_risks)
    assert any("palette cycling" in fr.note for fr in kb.generic_risks)


def test_document_entry_engine_imports_do_not_trigger() -> None:
    """A player that opens a stack is the engine: its Quesa link is no evidence about the work."""
    kb = _kb()
    kb.entry_point = _entry("disc/HOME", kind="hyperstudio-stack")
    kb.findings = [
        *_module_findings(_module("macosx_native"), None),
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary="Player: links 2 libraries",
            detail={
                "from": "Player",
                "needs": [
                    "/usr/lib/libSystem.B.dylib",
                    "@executable_path/../Frameworks/Quesa.framework/Versions/A/Quesa",
                ],
                "format": "macho",
            },
            evidence="load commands",
            source_tool="lief",
        ),
        Finding(
            kind="fidelity_risk",
            layer=Layer.GUEST,
            summary="Quesa.framework bundled with the player — 3D may not survive",
            detail={
                "risk": "Quesa.framework bundled with the player — 3D may not survive",
                "via": "investigator",
            },
            evidence="agentic",
            source_tool="investigate/m",
        ),
    ]
    project(kb)
    assert not any("Quesa" in fr.note for fr in kb.fidelity_risks)  # analyst echo dropped too
    assert any("Quesa" in fr.note for fr in kb.generic_risks)
    kb.entry_point = _entry("disc/App", kind="macosx-app")
    project(kb)
    assert any("Quesa" in fr.note and fr.basis == "inferred" for fr in kb.fidelity_risks)


def test_per_member_reader_risk_groups_into_one_line() -> None:
    kb = _kb()
    for name, fps in (("a.dir", 60), ("b.dir", 120), ("c.dir", 60), ("a.dir", 60)):
        text = f"{name}: tempo up to {fps} fps — the CPU set the pace"
        kb.findings.append(
            Finding(
                kind="fidelity_risk",
                layer=Layer.GUEST,
                summary=text,
                detail={"from": name, "behavior": "cpu-paced-tempo", "basis": "inferred"},
                evidence="score",
                source_tool="director",
            )
        )
    project(kb)
    assert len(kb.fidelity_risks) == 1
    assert kb.fidelity_risks[0].note == (
        "tempo up to 60-120 fps — the CPU set the pace — 3 files, e.g. a.dir, b.dir, c.dir"
    )


def test_observed_risk_wins_dedup_over_same_property_flag() -> None:
    kb = _kb()
    for via, note in (("investigator", "flag text"), ("", "observed text")):
        kb.findings.append(
            Finding(
                kind="fidelity_risk",
                layer=Layer.HOST,
                summary=note,
                detail={"risk": note, "property": "p", **({"via": via} if via else {})},
                evidence="t",
                source_tool="t",
            )
        )
    kb.run_graph = build_run_graph(kb, None, analysis=STATIC_ANALYSIS)
    project(kb)
    kept = [fr for fr in kb.fidelity_risks if fr.property == "p"]
    assert [fr.note for fr in kept] == ["observed text"]


# -- network: archive availability ----------------------------------------------------------------


def _falsified(url: str, likelihood: str) -> Finding:
    return Finding(
        kind="falsification",
        layer=Layer.NETWORK,
        summary="falsify",
        detail={"oracle": "archive-replay", "endpoint": url, "archive_likelihood": likelihood},
        evidence="cdx",
        source_tool="falsify-archive",
    )


def _net(kb: IntakeReport) -> list[str]:
    return [s.text for s in build_runbook(kb).steps if s.layer is Layer.NETWORK]


def _fetch(host: str) -> Finding:
    """The work's code fetches from ``host`` — only such hosts get a network stand-in."""
    return Finding(
        kind="fetch-mechanism",
        layer=Layer.NETWORK,
        summary=f"loads a page from {host}",
        detail={"host": host},
        evidence="code",
        source_tool="codesem",
    )


def test_unchecked_endpoints_get_no_serve_from_archive_step() -> None:
    kb = _kb()
    kb.layers.network.endpoints = [
        NetworkEndpoint(url=f"http://art.example/cell/{i}.html") for i in range(3)
    ]
    kb.findings = [_fetch("art.example")]
    net = _net(kb)
    assert not any("-> serve from archive" in t for t in net)
    assert "no archive capture measured" in net[0]
    assert "3 archive status NOT checked" in net[1]


def test_measured_archive_status_decides_the_action() -> None:
    kb = _kb()
    urls = [f"http://art.example/{n}" for n in ("a", "b", "c")]
    kb.layers.network.endpoints = [NetworkEndpoint(url=u) for u in urls]
    kb.layers.network.endpoints.append(NetworkEndpoint(url="http://other.example/x"))
    kb.findings = [
        _falsified(urls[0], "high"),
        _falsified(urls[1], "none"),
        _falsified("http://other.example/x", "medium"),
        _fetch("art.example"),
        _fetch("other.example"),
    ]
    net = _net(kb)
    assert "serve-from-archive (wayback/pywb) for 2 host(s)" in net[0]
    art = next(t for t in net if t.startswith("art.example"))
    assert (
        "1 captured" in art and "1 never captured" in art and "1 archive status NOT checked" in art
    )
    other = next(t for t in net if t.startswith("other.example"))
    assert other.endswith("archive capture measured for all: serve from archive")


def test_archive_oracle_overrides_a_refuted_investigator_claim() -> None:
    kb = _kb()
    url = "http://art.example/a"
    kb.layers.network.endpoints = [NetworkEndpoint(url=url)]
    claim = Finding(
        kind="dead-link",
        layer=Layer.NETWORK,
        summary="artwork endpoint",
        detail={"url": url, "archived": True, "archive_snapshot": "http://snapshot.example/a"},
        evidence="investigator",
        source_tool="investigate/m",
    )
    kb.findings = [claim, _falsified(url, "none"), _fetch("art.example")]
    art = next(t for t in _net(kb) if t.startswith("art.example"))
    assert "1 never captured" in art and "serve from archive" not in art.split("->")[1]


# -- projector-bundled runtimes and non-launched entries ----------------------------------------


def _projector(path: str = "/state/jobs/j/a.zip.unpacked/disc/Start") -> Finding:
    return Finding(
        kind="runtime",
        layer=Layer.GUEST,
        summary="Director projector",
        detail={"module_id": "director", "kind": "projector"},
        evidence="appended RIFX movie",
        source_tool="director_cast_extract",
        target_path=path,
    )


def _entry(path: str, kind: str = "classic-mac-app"):  # type: ignore[no-untyped-def]
    from autopsy.domain.model import Authority, EntryPoint

    return EntryPoint(path=path, kind=kind, authority=Authority.DETERMINISTIC, evidence="t")


def _director_kb(entry: str | None) -> IntakeReport:
    kb = _kb()
    kb.layers.host.base_os = "mac-os-9"
    kb.layers.guest.runtime = ["Director/Shockwave"]
    kb.findings = [*_module_findings(_module("director"), None), _projector()]
    kb.entry_point = _entry(entry) if entry else None
    return kb


def test_projector_entry_gets_no_player_install() -> None:
    kb = _director_kb("disc/Start")
    text = _guest_text(kb)
    assert "Install runtime: Director/Shockwave" not in text
    assert "embedded in the work's own projector" in text
    assert "Shockwave Player" not in text and "A .dcr without a projector" not in text
    assert "Launch the Mac projector" in text


def test_movie_carved_from_the_projector_counts_as_the_projector() -> None:
    text = _guest_text(_director_kb("disc/Start.director-cast-0.dir"))
    assert "embedded in the work's own projector" in text


def test_sibling_movie_entry_or_no_entry_keeps_player_install() -> None:
    for entry in ("disc/web/main.dcr", None):
        text = _guest_text(_director_kb(entry))
        assert "Install runtime: Director/Shockwave" in text, entry
        assert "A .dcr without a projector" in text, entry


def test_movie_without_projector_keeps_player_install() -> None:
    kb = _kb()
    kb.layers.guest.runtime = ["Director/Shockwave"]
    kb.findings = list(_module_findings(_module("director"), None))
    text = _guest_text(kb)
    assert "Install runtime: Director/Shockwave" in text and "Shockwave Player" in text


def test_host_loaded_or_document_entry_drops_launch_steps() -> None:
    from autopsy.domain.model import Authority, EntryPoint

    for kind in (
        "windows-screensaver",
        "macosx-hosted-bundle",
        "director-movie",
        "HyperStudio stack",
    ):
        kb = _kb()
        kb.layers.host.base_os = "windows-xp"
        kb.findings = [*_module_findings(_module("native_pe"), None), _code("pe")]
        kb.entry_point = EntryPoint(
            path="w/entry", kind=kind, authority=Authority.DETERMINISTIC, evidence="t"
        )
        assert "Launch the GUI entry .exe" not in _guest_text(kb), kind
    kb.entry_point = EntryPoint(
        path="w/a.exe", kind="windows-gui", authority=Authority.DETERMINISTIC, evidence="t"
    )
    assert "Launch the GUI entry .exe" in _guest_text(kb)


# -- risk basis: observed / inferred / template --------------------------------------------------


def _gl_kb(entry_name: str) -> IntakeReport:
    kb = _kb()
    kb.entry_point = _entry(entry_name, kind="windows-gui")
    kb.findings = [
        *_module_findings(_module("native_pe"), None),
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary="imports",
            detail={"from": entry_name, "needs": ["OPENGL32.dll"], "format": "pe"},
            evidence="PE import table",
            source_tool="pefile",
        ),
    ]
    kb.run_graph = build_run_graph(kb, None, analysis=STATIC_ANALYSIS)
    project(kb)
    return kb


def test_opengl_import_alone_seeds_no_crt_risk() -> None:
    kb = _gl_kb("saver.scr")
    assert not any("CRT" in fr.property for fr in kb.fidelity_risks)


def test_full_screen_gl_crt_risk_is_inferred_and_conditional() -> None:
    kb = _gl_kb("show_fullscreen.exe")
    crt = next(fr for fr in kb.fidelity_risks if "CRT" in fr.property)
    assert crt.basis == "inferred"
    assert crt.evidence.startswith("imports opengl32.dll; entry point show_fullscreen.exe")
    verify = next(v.text for v in build_runbook(kb).verify if "CRT" in v.text)
    assert verify.startswith(RISK_BASIS_LABEL["inferred"])


def test_investigator_risk_is_inferred_reader_risk_observed() -> None:
    kb = _kb()
    for via, text in (("investigator", "analyst flag"), ("", "measured interlace")):
        kb.findings.append(
            Finding(
                kind="fidelity_risk",
                layer=Layer.GUEST,
                summary=text,
                detail={"risk": text, **({"via": via} if via else {})},
                evidence="t",
                source_tool="t",
            )
        )
    kb.run_graph = build_run_graph(kb, None, analysis=STATIC_ANALYSIS)
    project(kb)
    basis = {fr.note: fr.basis for fr in kb.fidelity_risks}
    assert basis == {"measured interlace": "observed", "analyst flag": "inferred"}


def test_legacy_manifest_catalog_risk_stays_template() -> None:
    old = {
        "layer": "host",
        "property": "p",
        "note": "n",
        "evidence": "runtime-module x fidelity_notes",
    }
    assert FidelityRisk.model_validate(old).basis == "template"
    assert FidelityRisk.model_validate({**old, "evidence": "PE import"}).basis == "observed"
    kb = _kb()
    kb.findings = [
        Finding(
            kind="fidelity_risk",
            layer=Layer.HOST,
            summary="old catalog risk",
            detail={"risk": "old catalog risk"},
            evidence="runtime-module x fidelity_notes",
            source_tool="runtime-dispatch (catalog)",
        )
    ]
    kb.run_graph = build_run_graph(kb, None, analysis=STATIC_ANALYSIS)
    project(kb)
    assert not kb.fidelity_risks  # no when: clause -> never the work's risk
    assert kb.generic_risks[0].basis == "template"
