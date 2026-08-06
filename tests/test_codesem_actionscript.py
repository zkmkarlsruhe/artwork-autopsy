"""ActionScript behaviour via the QUERY-FIRST codesem engine — the parity successor to the deleted
``reason/actionscript_behavior.py`` regex scanner.

Every assertion encodes a signal the old scanner produced (verified equivalent during the port): the
net / timeline-nav / interaction / external / media behaviours, the relative-backend refs, and the
hosted-URL reach (now owned by the generic ``causal`` pass, not this analyzer). The old scanner is
gone, so these fixtures pin the behaviour of the replacement directly.
"""

from __future__ import annotations

from autopsy.readers.codesem import causal_source


def _run(src: str, member: str = "movie.swf"):
    """Decompiled ActionScript flows through the UNIFIED post-decompile pass (``causal_source`` on a
    decompiled tree = the per-language BEHAVIOURS + the causal ENDPOINTS, with provenance) — keyed off
    the ``.as`` export member (lang from suffix), owner = the ``.swf``. Mirrors what ``_causal_phase``
    runs in the pipeline over FFDec's persisted export."""
    data = src.encode() if isinstance(src, str) else src
    return causal_source(
        f"{member}::frame1.as", data, source_kind="decompiled", decompiled_from=member
    )


def _behaviors(fs):
    return {f.detail.get("behavior_kind") for f in fs if f.kind == "behavior"}


def _summaries(fs, kind: str):
    return [f.summary for f in fs if f.detail.get("behavior_kind") == kind]


def _refs(fs):
    return {f.detail.get("ref") for f in fs if f.detail.get("ref")}


_FIXTURE = """on (release) {
    getURL("http://tracker.example.com/hit.php", "_blank");
    loadVariables("data.php", 0);
    loadMovie("scene2.swf", 1);
    gotoAndPlay(5);
    fscommand("fullscreen", "true");
}
onClipEvent (load) {
    stopAllSounds();
    nextFrame();
}
var s = new Sound();
attachMovie("clip", "target", 1);
navigateToURL(new URLRequest("http://x.example.com/y"), "_blank");
XML.load("feed.xml");
btn.addEventListener(MouseEvent.CLICK, onClick);
ExternalInterface.call("hostFn");
"""


def test_all_behaviour_kinds_present():
    fs = _run(_FIXTURE)
    kinds = _behaviors(fs)
    for expected in (
        "net-navigation",
        "timeline-navigation",
        "interaction",
        "external-call",
        "media-control",
    ):
        assert expected in kinds, f"missing {expected} in {kinds}"


def test_net_navigation_verbs_and_backend_refs():
    fs = _run(_FIXTURE)
    net = " | ".join(_summaries(fs, "net-navigation"))
    assert "getURL" in net
    assert "navigateToURL" in net
    assert 'net: loadVariables -> "data.php"' in _summaries(fs, "net-navigation")
    assert 'net: XML.load -> "feed.xml"' in _summaries(fs, "net-navigation")
    # relative backend targets are welded refs for the linker (Flash->script / Flash->movie seams)
    assert {"data.php", "feed.xml", "scene2.swf"} <= _refs(fs)


def test_hosted_url_reach_is_owned_by_causal():
    """The old scanner emitted the hosted host itself; that endpoint is now the generic causal pass's
    job — the fetch-mechanism host node must still appear (division of labour, not a regression)."""
    fs = _run(_FIXTURE)
    hosts = {f.detail.get("host") for f in fs if f.kind == "fetch-mechanism"}
    assert "tracker.example.com" in hosts
    assert "x.example.com" in hosts


def test_timeline_navigation():
    fs = _run(_FIXTURE)
    navs = _summaries(fs, "timeline-navigation")
    assert 'loads movie "scene2.swf"' in navs
    assert any("gotoAndPlay(5)" in s for s in navs)
    assert any("stopAllSounds()" in s for s in navs)


def test_interaction_events_collected():
    fs = _run(_FIXTURE)
    inter = _summaries(fs, "interaction")
    assert inter and inter[0].startswith("Responds to:")
    joined = inter[0]
    assert "release" in joined
    assert "load" in joined
    assert "MouseEvent" in joined


def test_external_calls():
    fs = _run(_FIXTURE)
    ext = _summaries(fs, "external-call")
    assert "fscommand: fullscreen" in ext
    assert "ExternalInterface (calls host/JS)" in ext


def test_media_control():
    fs = _run(_FIXTURE)
    media = _summaries(fs, "media-control")
    assert media and media[0].startswith("Drives media")


def test_loadmovie_ref_only_for_swf():
    fs = _run('loadMovie("chapter2.swf", 1); loadMovie(dynamicPath, 2);', "m.swf")
    assert "chapter2.swf" in _refs(fs)


def test_empty_source():
    assert _run("") == []


def test_no_regex_match_predicate_in_queries():
    """Charter: pattern location uses structural predicates only — #match? (regex) is banned."""
    from pathlib import Path

    import autopsy.readers.codesem.queryrun as qr

    qdir = Path(qr.__file__).parent / "queries" / "actionscript"
    for scm in qdir.glob("*.scm"):
        code = "\n".join(
            ln for ln in scm.read_text().splitlines() if not ln.lstrip().startswith(";")
        )
        assert "#match?" not in code, f"{scm.name} uses a banned #match? predicate"
