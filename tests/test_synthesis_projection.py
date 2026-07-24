"""Tests for the synthesis projection gaps: suggestions.base_vm + deterministic fidelity_risks.

These must fire from DETERMINISTIC evidence alone (so risks/picks exist even in --no-llm mode).
"""

from __future__ import annotations

from autopsy.domain.graph import build_run_graph, project
from autopsy.domain.model import (
    Authority,
    EntryPoint,
    Finding,
    IntakeReport,
    Layer,
    OpaqueSubtreeRecord,
    SourceInfo,
)
from autopsy.domain.runbook import build_runbook, build_suggestions


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _rt_by_member(name: str, target: str) -> Finding:
    """A ``detect_runtime``-shaped ``runtime`` Finding carrying its source ``target_path`` member."""
    return Finding(
        kind="runtime",
        layer=Layer.GUEST,
        summary=f"required runtime: {name}",
        detail={"runtime": name},
        evidence="test",
        source_tool="detect_runtime (python)",
        target_path=target,
    )


def test_requires_gate_drops_library_jars_and_wrapper_internal_runtimes() -> None:
    """Commodity subtraction: a bundled library-artifact runtime (a lib/ classpath jar) and a
    runtime evidenced from INSIDE a wrapper/opaque subtree (a Wineskin prefix's GStreamer) are not
    the artwork's engines — only the real engine survives the requires list."""
    kb = _kb()
    kb.opaque_subtrees = [
        OpaqueSubtreeRecord(root="Wrapper.app", kind="runtime", label="Wrapper.app", opaque=True)
    ]
    kb.findings = [
        _rt_by_member("Java", "launcher.jar"),  # real engine — kept
        _rt_by_member("antlr-2.7.7.jar", "lib/antlr-2.7.7.jar"),  # bundled lib — dropped by name
        _rt_by_member("GStreamer", "Wrapper.app/Contents/wine/gstreamer.dll"),  # wrapper-internal
    ]
    project(kb)
    runtimes = kb.layers.guest.runtime
    assert "Java" in runtimes
    assert not any(".jar" in r for r in runtimes)  # library filename never an engine
    assert "GStreamer" not in runtimes  # provided by the wrapper, not the artwork


def _gl_fullscreen_kb() -> IntakeReport:
    """The native-GL-exe shape: a full-screen GUI exe importing OpenGL + WINMM timeGetTime."""
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="rec208_full_screen_rel.exe",
        kind="windows-gui",
        authority=Authority.DETERMINISTIC,
        evidence="PE subsystem=2",
    )
    kb.findings.append(
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary="imports",
            detail={
                "from": "rec208_full_screen_rel.exe",
                "needs": ["OPENGL32.dll", "WINMM.dll", "KERNEL32.dll"],
                "imports": {
                    "OPENGL32.dll": ["glBegin"],
                    "WINMM.dll": ["timeGetTime"],
                    "KERNEL32.dll": ["ExitProcess"],
                },
                "format": "pe",
            },
            evidence="PE import table",
            source_tool="pefile",
        )
    )
    kb.findings.append(
        Finding(
            kind="toolchain",
            layer=Layer.GUEST,
            summary="PE",
            detail={"from": "rec208_full_screen_rel.exe", "format": "pe", "machine": 0x14C},
            evidence="PE header",
            source_tool="pefile",
        )
    )
    kb.run_graph = build_run_graph(kb, None)
    return kb


def test_base_vm_refined_to_windows_xp_from_opengl() -> None:
    """Windows + OpenGL -> the Win-XP-class base VM (suggestions.base_vm), with a rationale."""
    kb = _gl_fullscreen_kb()
    project(kb)
    assert kb.layers.host.base_os == "windows-xp"
    assert kb.layers.host.base_vm_rationale and "OpenGL" in kb.layers.host.base_vm_rationale

    sugg = build_suggestions(kb)
    assert sugg.suggested_base_vm.pick == "windows-xp"
    assert "windows-9x" in sugg.suggested_base_vm.alternatives


def test_deterministic_fidelity_risks_seeded() -> None:
    """Full-screen OpenGL -> CRT display risk; WINMM timeGetTime + GUI -> timing risk (no LLM)."""
    kb = _gl_fullscreen_kb()
    project(kb)
    risks = {(fr.layer, fr.property) for fr in kb.fidelity_risks}
    assert (Layer.HOST, "display (CRT vs LCD)") in risks
    assert (Layer.GUEST, "frame-rate/timing") in risks


def test_fidelity_risks_deduped_across_reprojection() -> None:
    """Re-projecting (every round) never duplicates a (layer, property) risk."""
    kb = _gl_fullscreen_kb()
    project(kb)
    project(kb)
    project(kb)
    keys = [(fr.layer, fr.property) for fr in kb.fidelity_risks]
    assert len(keys) == len(set(keys))


def test_human_base_os_not_overridden_by_refinement() -> None:
    """A specific human/already-classed base_os is kept (refinement only sharpens generic 'windows')."""
    kb = _gl_fullscreen_kb()
    kb.layers.host.base_os = "windows-98"  # a specific human prior
    project(kb)
    assert kb.layers.host.base_os == "windows-98"  # not clobbered to windows-xp


def _runtime_finding(module_id: str, name: str, base_vm: str) -> Finding:
    """A dispatcher-shaped ``runtime`` Finding carrying the catalog ``base_vm`` (era_os_hint)."""
    return Finding(
        kind="runtime",
        layer=Layer.GUEST,
        summary=f"required runtime: {name}",
        detail={"runtime": name, "module_id": module_id, "base_vm": base_vm, "status": "open"},
        evidence="runtime-dispatch (catalog)",
        source_tool="runtime-dispatch (catalog)",
    )


def test_base_vm_projects_for_pure_java_jre_era() -> None:
    """REGRESSION: a pure-Java work (catalog base_vm 'any') must still land a concrete JRE-era base.

    Post-P0 ``suggestions.base_vm`` read None for a Java/QuickTime-for-Java (MRJ) work because Java's OS-agnostic ``any`` was
    dropped. The projection now resolves a generic pick to its period replay base (Win-XP-class).
    """
    kb = _kb()
    kb.findings.append(_runtime_finding("java", "Java", "any"))
    kb.run_graph = build_run_graph(kb, None)
    project(kb)
    assert kb.layers.host.base_os == "windows-xp"
    assert "era_os_hint" in (kb.layers.host.base_vm_rationale or "")
    assert build_suggestions(kb).suggested_base_vm.pick == "windows-xp"


def test_base_vm_concrete_wins_over_generic() -> None:
    """Java (any) + QuickTime (windows-xp) → the concrete class is preferred (a Java/QuickTime-for-Java (MRJ) work's real shape)."""
    kb = _kb()
    kb.findings.append(_runtime_finding("java", "Java", "any"))
    kb.findings.append(_runtime_finding("quicktime", "QuickTime", "windows-xp"))
    kb.run_graph = build_run_graph(kb, None)
    project(kb)
    assert kb.layers.host.base_os == "windows-xp"


def test_base_vm_native_pe_xp_plus_dotnet_picks_latest() -> None:
    """Composition rule survives the regression fix: native_pe XP + .NET Win7 → windows-7 (latest)."""
    kb = _kb()
    kb.findings.append(_runtime_finding("native_pe", "Native PE", "windows-xp"))
    kb.findings.append(_runtime_finding("dotnet", ".NET", "windows-7"))
    kb.run_graph = build_run_graph(kb, None)
    project(kb)
    assert kb.layers.host.base_os == "windows-7"


# ---------------------------------------------------------------------------
# Platform-aware base VM: classic-Mac evidence overrides a module's era default (a classic-Mac Director projector)
# ---------------------------------------------------------------------------


def _mac_carrier_finding() -> Finding:
    """A ``mac_resource``-shaped runtime Finding: the work arrived as a classic-Mac carrier."""
    return Finding(
        kind="runtime",
        layer=Layer.HOST,
        summary="stack.bin: classic Mac macbinary carrier — arch=ppc, kind=application",
        detail={"module_id": "classic_mac", "carrier": "macbinary", "arch": "ppc"},
        evidence="macbinary header parse; resource types: CODE, cfrg",
        source_tool="mac_resource (python/struct)",
    )


def test_base_vm_mac_carrier_evidence_overrides_windows_era_default() -> None:
    """A classic-Mac Director projector: a Director work shipped as a classic-Mac carrier must suggest
    the mac-era base (mac-os-9), NOT the director module's windows-xp ``era_os_hint`` default —
    the platform comes from the evidence, not the module."""
    kb = _kb()
    kb.findings.append(
        _runtime_finding("director", "Macromedia/Adobe Director & Shockwave", "windows-xp")
    )
    kb.findings.append(_mac_carrier_finding())
    kb.run_graph = build_run_graph(kb, None)
    project(kb)
    assert kb.layers.host.base_os == "mac-os-9"
    assert "classic-Mac" in (kb.layers.host.base_vm_rationale or "")
    assert build_suggestions(kb).suggested_base_vm.pick == "mac-os-9"


def test_base_vm_fork_carriers_in_structure_prefer_mac() -> None:
    """Structure-level fork carriers (AppleDouble sidecars flagged at intake) are platform
    evidence too — same override, no runtime Finding needed."""
    kb = _kb()
    kb.findings.append(_runtime_finding("director", "Director", "windows-xp"))
    kb.structure.fork_carriers = ["mac-work/._projector"]
    kb.run_graph = build_run_graph(kb, None)
    project(kb)
    assert kb.layers.host.base_os == "mac-os-9"


def test_base_vm_windows_director_without_mac_evidence_stays_windows() -> None:
    """The counter-case: a Director work with NO classic-Mac evidence keeps the module's
    windows-xp era default (the override is evidence-driven, not a blanket re-bias)."""
    kb = _kb()
    kb.findings.append(
        _runtime_finding("director", "Macromedia/Adobe Director & Shockwave", "windows-xp")
    )
    kb.run_graph = build_run_graph(kb, None)
    project(kb)
    assert kb.layers.host.base_os == "windows-xp"
    assert build_suggestions(kb).suggested_base_vm.pick == "windows-xp"


# ---------------------------------------------------------------------------
# Runbook verify items: no doubled "X: X" rendering (a classic-Mac Director projector)
# ---------------------------------------------------------------------------


def test_runbook_verify_not_doubled_for_catalog_seeded_risks() -> None:
    """Catalog ``fidelity_notes`` carry only a risk text → the seeded property is a truncated copy
    of the note; the verify item must render the note ONCE, not "X: X" (classic-Mac projector live-run bug)."""
    kb = _kb()
    risk = (
        "frame-rate/tempo timing — playback speed = min(tempo, render cost, CPU); "
        "runs TOO FAST on modern CPUs (pacing IS the work)."
    )
    kb.findings.append(
        Finding(
            kind="fidelity_risk",
            layer=Layer.GUEST,
            summary=risk,
            detail={"risk": risk},
            evidence="module director fidelity_notes",
            source_tool="runtime-dispatch (catalog)",
        )
    )
    kb.run_graph = build_run_graph(kb, None)
    project(kb)
    rb = build_runbook(kb)
    assert len(rb.verify) == 1
    assert rb.verify[0].text == risk  # rendered once — no "risk[:80]: risk" doubling


def test_runbook_verify_keeps_distinct_property_prefix() -> None:
    """A genuinely distinct property still renders as 'property: note' (nothing lost)."""
    kb = _gl_fullscreen_kb()
    project(kb)
    rb = build_runbook(kb)
    display = next(v for v in rb.verify if "CRT" in v.text)
    assert display.text.startswith("display (CRT vs LCD): full-screen OpenGL")


def test_runbook_consolidates_dead_endpoints_by_host() -> None:
    """Many dead URLs across a few hosts collapse to ONE serve-from-archive proxy step + one line and
    one flag PER HOST — not a per-URL wall (runtime-modules §4: 'one proxy covering the union'). A
    net.art work reaching dozens of dead frames/assets/counters would otherwise flood the runbook."""
    from autopsy.domain.model import IntakeReport, NetworkEndpoint, SourceInfo

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.layers.network.endpoints = [
        NetworkEndpoint(url="http://www.art.example/frames/a.html"),
        NetworkEndpoint(url="http://www.art.example/frames/b.html"),
        NetworkEndpoint(url="http://www.art.example/counter.cgi?id=1"),
        NetworkEndpoint(url="http://cdn.other.example/plugin.cab"),
        NetworkEndpoint(url="http://live.example/ok", status="live"),
    ]
    rb = build_runbook(kb)
    net = [s.text for s in rb.steps if s.layer is Layer.NETWORK]
    assert sum("ONE serve-from-archive proxy" in t for t in net) == 1  # one consolidated proxy move
    # one grouped line per DEAD host (2 hosts), not one per URL (4 dead URLs).
    assert any(t.startswith("www.art.example: 3 dead endpoint(s)") for t in net)
    assert any(t.startswith("cdn.other.example: 1 dead endpoint(s)") for t in net)
    assert any("live.example/ok is live" in t for t in net)  # live backend stays explicit
    # ONE consolidated execution-gate flag carrying the totals — the per-host detail is in Layer 3,
    # so re-listing every host as its own flag just doubled the wall.
    net_flags = [f for f in rb.flags if f.layer is Layer.NETWORK]
    assert len(net_flags) == 1
    assert "4 dead endpoint(s) across 2 host(s)" in net_flags[0].text
