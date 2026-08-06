"""Parity: the QUERY-FIRST codesem Java analyzers reproduce ``reason/java_behavior.py``.

Asserts that ``codesem.analyze_text(src, "java", …)`` emits, for a decompiled-Java fixture, a
behaviour for every behaviour_kind the old regex scanner extracted — with the matching
mechanism / ref — plus that ``causal`` still owns the URL ENDPOINT (the division of labour). The
new engine emits at FINER granularity (one behaviour per call, not one per family), so parity is
asserted as SUPERSET containment on (behaviour_kind, mechanism/ref), never exact-count equality.
"""

from __future__ import annotations

import pytest

from autopsy.readers.codesem import causal_source
from autopsy.readers.codesem import parse as P

pytestmark = pytest.mark.skipif(
    not P.availability("java")[0], reason="tree-sitter java grammar not installed"
)

# A synthetic CFR-style decompile exercising every family the old scanner recognised.
_FIXTURE = """
import quicktime.QTSession;
public class Demo extends java.applet.Applet {
    QTFactory qtf;
    public void init() {
        URL u = new URL("http://example.com/data.txt");
        HttpURLConnection c = (HttpURLConnection) u.openConnection();
        java.io.InputStream s = u.openStream();
        Socket sock = new Socket("host", 80);
        Runtime.getRuntime().exec("helper.sh --go");
        ProcessBuilder pb = new ProcessBuilder("run.exe");
        Class.forName("com.foo.Bar").newInstance();
        method.invoke(obj);
        QTSession.open();
        Movie mv = new Movie();
        addMouseListener(this);
        addKeyListener(this);
        getAudioClip(getCodeBase(), "a.au");
        FileInputStream fis = new FileInputStream(new File("x.dat"));
        InetAddress.getByName("h");
    }
    public void start() {}
    public void stop() {}
    public void paint(Graphics g) {}
    public void run() {}
}
"""

_MEMBER = "Demo.class"


def _findings():
    """Decompiled Java through the UNIFIED post-decompile pass (``causal_source`` on a decompiled tree
    = behaviours + causal endpoints, with provenance), keyed off the ``.java`` export member (lang from
    suffix), owner = the ``.class``. Mirrors ``_causal_phase`` over CFR's persisted ``.java``."""
    data = _FIXTURE.encode() if isinstance(_FIXTURE, str) else _FIXTURE
    return causal_source(
        f"{_MEMBER}::Demo.java", data, source_kind="decompiled", decompiled_from=_MEMBER
    )


def _behaviors():
    return [f for f in _findings() if f.kind == "behavior"]


def _by_kind(kind: str) -> list:
    return [f for f in _behaviors() if f.detail.get("behavior_kind") == kind]


def _mechanisms(kind: str) -> set[str]:
    return {str(f.detail.get("mechanism", "")) for f in _by_kind(kind)}


# The behaviour_kinds the retired ``reason/java_behavior.py`` regex scanner produced for this
# fixture (verified live before the module was deleted). The codesem port must reproduce all of them.
_OLD_SCANNER_KINDS = {
    "network-call",
    "shells-out",
    "external-call",
    "interaction",
    "lifecycle",
    "media-control",
    "file-io",
}


def test_old_scanner_behavior_kinds_are_reproduced():
    """Every behaviour_kind the old regex scanner produced is present in the codesem output."""
    new_kinds = {f.detail.get("behavior_kind") for f in _behaviors()}
    assert new_kinds >= _OLD_SCANNER_KINDS, f"missing kinds: {_OLD_SCANNER_KINDS - new_kinds}"


def test_network_call_mechanisms():
    mechs = _mechanisms("network-call")
    for expected in ("new URL", "openConnection", "openStream", "new Socket"):
        assert expected in mechs, f"{expected!r} not in {mechs}"
    # URL-literal host recorded as ENRICHMENT on the behaviour (not deduped against causal).
    assert any(f.detail.get("host") == "example.com" for f in _by_kind("network-call"))


def test_exec_shells_out_with_script_ref():
    facts = _by_kind("shells-out")
    refs = {f.detail.get("ref") for f in facts}
    argv = {f.detail.get("argv_script") for f in facts}
    assert "helper.sh" in refs and "helper.sh" in argv
    assert "run.exe" in refs
    assert {"Runtime.exec", "ProcessBuilder"} <= _mechanisms("shells-out")


def test_reflection_external_call():
    mechs = _mechanisms("external-call")
    assert {"forName", "newInstance", "invoke"} <= mechs


def test_applet_lifecycle_and_interaction():
    interaction = _mechanisms("interaction")
    assert "extends Applet" in interaction
    assert "addMouseListener" in interaction and "addKeyListener" in interaction
    assert "init()" in interaction and "start()" in interaction  # applet lifecycle -> interaction
    # paint/update/run are the render loop -> the ``lifecycle`` kind
    assert {"paint()", "run()"} <= _mechanisms("lifecycle")


def test_ui_widening_action_window_listeners_and_implements():
    """Wave-1 parity widen: the old regex scanner's bare ``ActionListener``/``MouseListener`` match
    covered button/window wiring + interface impls — reproduced structurally (add*Listener method set
    + a ``implements <Listener>`` super-interface query, bare and fully-qualified)."""
    from autopsy.readers.codesem.facade import analyze_text

    src = (
        "public class Art extends Applet implements java.awt.event.MouseListener {"
        "  void f(){ b.addActionListener(this); w.addWindowListener(a); }"
        "}"
    )
    mechs = {
        f.detail.get("mechanism")
        for f in analyze_text(src, "java", "Art.class")
        if f.detail.get("behavior_kind") == "interaction"
    }
    assert {"addActionListener", "addWindowListener", "implements MouseListener"} <= mechs


def test_media_and_file_io():
    assert _by_kind("media-control"), "QTJava / sound not detected"
    assert "getAudioClip" in _mechanisms("media-control")
    assert any(m.startswith("new ") for m in _mechanisms("media-control"))  # new Movie
    assert {"new File", "new FileInputStream"} <= _mechanisms("file-io")


def test_causal_owns_the_url_endpoint():
    """Division of labour: the generic causal pass emits the host ENDPOINT for the URL seam — a
    DIFFERENT node kind than the network-call behaviour, so both coexist (never deduped)."""
    findings = _findings()
    fetch = [f for f in findings if f.kind == "fetch-mechanism"]
    assert any(f.detail.get("host") == "example.com" for f in fetch), "causal endpoint missing"
