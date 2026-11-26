"""Parity gate for the QUERY-FIRST C# behaviour analyzer (feat/invocation-causality).

The hand-written regex scanner ``autopsy.reason.dotnet_behavior`` was converted to the query-first
codesem engine: LOCATION now lives in ``codesem/queries/c_sharp/*.scm`` (structural predicates only —
``#eq?`` / ``#any-of?``; ``#match?`` regex is BANNED) and dataflow/resolution stays in
``codesem/lang/csharp.py``. This test pins that the new path recovers the SAME defining behaviours on
a decompiled-C# fixture (net + ``Process.Start`` + reflection + UI + file-IO):

* :func:`test_csharp_behavior_findings` — GOLDEN expected behaviours (kind + the load-bearing detail
  keys: behavior_kind / mechanism / host / ref / argv_script). Self-contained — the real gate; it
  survives the deletion of the old scanner.
* :func:`test_causal_owns_url_endpoint` — the division of labour: causal owns the URL-literal ENDPOINT
  (a ``fetch-mechanism`` with a host), the analyzer owns the call BEHAVIOUR — the hosted call is NOT
  de-duped away.
* :func:`test_parity_vs_head_dotnet_behavior` — a literal old-vs-new diff: reconstructs the old
  regex scanner from git HEAD and asserts identical behaviour-kind coverage. Self-skips once the old
  module is gone from HEAD (the goldens remain the gate).
* :func:`test_no_match_predicate_in_csharp_queries` — grep-confirms ZERO ``#match?`` in the queries.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from autopsy.readers import codesem
from autopsy.readers.codesem import parse as P

# A decompiled-C# fixture exercising every category the old scanner covered. ILSpy output uses short
# type names + usings, so the primitives appear unqualified — exactly what the queries match.
FIXTURE = """
using System;
using System.IO;
using System.Net;
using System.Diagnostics;
using System.Reflection;
using System.Windows.Forms;

namespace Art
{
    public class MainForm : Form
    {
        private void Boot()
        {
            WebClient wc = new WebClient();
            string page = wc.DownloadString("http://tracker.example.net/ping");
            Process.Start("updater.exe");
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = "run.bat";
            Type t = Type.GetType("Art.Plugin");
            Assembly.LoadFrom("plugin.dll");
            Activator.CreateInstance(t);
            MessageBox.Show("hello");
            File.Open("cfg.txt", FileMode.Open);
        }
    }
}
"""

MEMBER = "Art.dll"
_QUERIES_DIR = Path(__file__).resolve().parents[1] / "src/autopsy/readers/codesem/queries"


pytestmark = pytest.mark.skipif(
    not P.availability("c_sharp")[0], reason="tree-sitter c_sharp grammar not installed"
)


def _mine(findings: list) -> list:
    """Behaviour findings emitted by THIS analyzer (not the generic causal pass)."""
    return [
        f
        for f in findings
        if f.kind == "behavior" and f.detail.get("via") == "code-semantics-dotnet"
    ]


def _by_behavior(findings: list) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in _mine(findings):
        out.setdefault(f.detail["behavior_kind"], []).append(f)
    return out


# ── golden expected behaviours (the real parity gate) ────────────────────────────────────────────
def test_csharp_behavior_findings() -> None:
    """Every category the old scanner covered, with the load-bearing detail keys."""
    out = codesem.analyze_text(FIXTURE, "c_sharp", MEMBER)
    by = _by_behavior(out)

    assert set(by) == {"network-call", "shells-out", "external-call", "interaction", "file-io"}

    # NETWORK — the WebClient ctor (runtime endpoint) + the DownloadString call that reaches a host.
    mechs = {f.detail["mechanism"] for f in by["network-call"]}
    assert "WebClient" in mechs
    assert "DownloadString" in mechs
    hosted = [f for f in by["network-call"] if f.detail.get("host")]
    assert len(hosted) == 1
    assert hosted[0].detail["host"] == "tracker.example.net"

    # PROCESS — Process.Start + the ProcessStartInfo.FileName that welds a .bat as an argv script.
    exec_mechs = {f.detail["mechanism"] for f in by["shells-out"]}
    assert {"Process.Start", "ProcessStartInfo.FileName"} <= exec_mechs
    welded = [f for f in by["shells-out"] if f.detail.get("argv_script")]
    scripts = {f.detail["argv_script"] for f in welded}
    assert scripts == {"updater.exe", "run.bat"}
    for f in welded:
        assert f.detail["ref"] == f.detail["argv_script"]

    # REFLECTION — one external-call.
    assert len(by["external-call"]) == 1
    assert by["external-call"][0].detail["mechanism"] == "reflection"

    # UI — WinForms interaction.
    assert by["interaction"][0].detail["mechanism"] == "WinForms"

    # FILE-IO — File.Open captured (the old regex missed `File.ReadAllText`; the query catches File.*).
    assert len(by["file-io"]) == 1


def test_causal_owns_url_endpoint() -> None:
    """Division of labour: causal emits the URL ENDPOINT (fetch-mechanism host); the analyzer emits
    the network-call BEHAVIOUR with the same host — the hosted call is NOT de-duped away. Both flow
    through the UNIFIED decompiled pass (``causal_source`` over the persisted ``.cs``, keyed off the
    export member, owner = the ``.dll``) — the path ``_causal_phase`` runs in the pipeline."""
    data = FIXTURE.encode() if isinstance(FIXTURE, str) else FIXTURE
    out = codesem.causal_source(
        f"{MEMBER}::Art.cs", data, source_kind="decompiled", decompiled_from=MEMBER
    )
    endpoints = [
        f
        for f in out
        if f.kind == "fetch-mechanism" and f.detail.get("host") == "tracker.example.net"
    ]
    assert endpoints, "causal did not emit the URL-literal endpoint"
    behaviors = [
        f
        for f in out
        if f.kind == "behavior"  # a real analyzer behaviour, NOT the causal endpoint finding
        and f.detail.get("behavior_kind") == "network-call"
        and f.detail.get("host") == "tracker.example.net"
    ]
    assert behaviors, "analyzer did not emit the hosted network-call behaviour"
    # the analyzer really ran (a rich fixture yields MANY behaviours, not just the 1 causal endpoint)
    assert len([f for f in out if f.kind == "behavior"]) >= 3


# ── literal old-vs-new parity: the pre-deletion regex scanner vs the query-first analyzer ─────────
def _load_head_scanner():
    """Reconstruct the git-HEAD ``dotnet_behavior`` scanner, or None if its source is gone from HEAD.

    HEAD's module is standalone (imports only ``re`` / ``urllib`` / ``autopsy.domain.model``), so
    exec'ing its source in a fresh namespace yields a runnable ``dotnet_behaviors``."""
    repo = Path(__file__).resolve().parents[1]
    try:
        res = subprocess.run(
            ["git", "-C", str(repo), "show", "HEAD:src/autopsy/reason/dotnet_behavior.py"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception:
        return None
    if res.returncode != 0 or not res.stdout.strip():
        return None
    ns: dict = {}
    try:
        exec(compile(res.stdout, "<head-dotnet_behavior>", "exec"), ns)  # test-only parity harness
    except Exception:
        return None
    return ns.get("dotnet_behaviors")


def test_parity_vs_head_dotnet_behavior() -> None:
    """Same behaviour-kind coverage old (regex scanner) vs new (query-first), on the same fixture."""
    old_fn = _load_head_scanner()
    if old_fn is None:
        pytest.skip("git HEAD dotnet_behavior.py unavailable (deleted) — goldens cover parity")
    old_kinds = {f.detail["behavior_kind"] for f in old_fn(FIXTURE, MEMBER) if f.kind == "behavior"}
    new_kinds = set(_by_behavior(codesem.analyze_text(FIXTURE, "c_sharp", MEMBER)))
    assert new_kinds == old_kinds, f"behaviour-kind parity broke: old={old_kinds} new={new_kinds}"


# ── doctrine guard: no regex predicate anywhere in the C# query files ────────────────────────────
def test_namespace_constants_are_identifiers_not_fetches() -> None:
    """A URL a namespace-named field holds is an XML/JSON namespace identifier (a library compares
    element names against it); a URL a call hands to the network stays a fetch. The classifier
    also drops the same identifier where another variable copies it."""
    from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
    from autopsy.domain.network_profile import classify_network_use

    src = """
namespace Lib
{
    public class Reader
    {
        private const string JsonNamespaceUri = "http://ns.lib-example.org/projects/json";
        private const string XsdNs = "http://schemas.lib-example.net/2004/07/";
        private void Boot()
        {
            string elementPrefix = "http://ns.lib-example.org/projects/json";
            string page = new WebClient().DownloadString("http://api.work-example.org/feed");
        }
    }
}
"""
    out = codesem.causal_source(
        f"{MEMBER}::Lib.cs", src.encode(), source_kind="decompiled", decompiled_from=MEMBER
    )
    fetched = {f.detail["host"] for f in out if f.kind == "fetch-mechanism"}
    assert "schemas.lib-example.net" not in fetched
    assert {
        f.detail["host"] for f in out if f.detail.get("behavior_kind") == "namespace-identifier"
    } == {"ns.lib-example.org", "schemas.lib-example.net"}
    kb = IntakeReport(job_id="n", source=SourceInfo(key="local", filename="w.zip"))
    kb.findings.extend(
        Finding(
            kind=f.kind,
            layer=Layer.NETWORK,
            summary=f.summary,
            detail=f.detail,
            evidence="t",
            source_tool="codesem",
            target_path=MEMBER,
        )
        for f in out
    )
    assert classify_network_use(kb).fetched == ["api.work-example.org"]
    # the same fetch read out of a version-named vendored library is the library's, not the work's
    from autopsy.domain.runtime_graph import NodeRole, RunGraph

    lib = "Data/Managed/Lib.Json-13.0.2.dll"
    kb.run_graph = RunGraph()
    kb.run_graph.upsert(lib, NodeRole.ASSET, label="Lib.Json-13.0.2.dll")
    kb.findings = [
        f.model_copy(update={"target_path": lib, "detail": {**f.detail, "decompiled_from": lib}})
        for f in kb.findings
    ]
    from autopsy.domain.url_hygiene import names_namespace

    assert names_namespace("XsdNs =") and not names_namespace("fetchNamespace")  # a call may fetch
    use = classify_network_use(kb)
    assert use.fetched == [] and use.components == {"Lib.Json-13.0.2.dll": ["api.work-example.org"]}


def test_compared_namespaces_broken_parse_constants_and_doc_links_are_no_fetches() -> None:
    """A bundled runtime's decompiled C# holds XSLT namespaces and help links (regression: a .NET XML
    library and engine packages turned a work into one that "fetches" exslt.org, a collation base and
    a documentation site). A literal compared against a value is an identifier; a constant whose
    holder the grammar lost in error recovery is read off its own line; a documentation link — by
    its holder name, its URL, or as the base of the doc pages beside it — is a mention."""
    from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
    from autopsy.domain.network_profile import classify_network_use

    src = """
namespace Lib
{
    public class Xslt
    {
        int num = Build(x => { ; ; ) )
        internal const string NsExsltCommon = "http://ns.xslt-example.org/common";
        private bool Known(string text) { return text == "http://ns.xslt-example.org/sets"; }
        internal const string kDocUrl = "https://help.engine-example.com/pkg@1.7";
        public const string BaseURL = "https://docs.engine-example.com/pkg@2.9/";
        private const string Page = "https://docs.engine-example.com/pkg@2.9/manual/Camera.html";
        private void Boot()
        {
            string page = new WebClient().DownloadString("http://api.work-example.org/feed");
            string data = new WebClient().DownloadString("https://data.work-example.org/docs/a.json");
        }
    }
}
"""
    out = codesem.causal_source(
        f"{MEMBER}::Xslt.cs", src.encode(), source_kind="decompiled", decompiled_from=MEMBER
    )
    seams = {f.detail["seam"]: f for f in out if f.detail.get("via") == "seam-causal"}
    assert "http://ns.xslt-example.org/sets" not in seams  # compared, never reached
    common = seams["http://ns.xslt-example.org/common"]
    assert common.detail["behavior_kind"] == "namespace-identifier"
    assert common.detail["mechanism"] == "NsExsltCommon ="
    kb = IntakeReport(job_id="n", source=SourceInfo(key="local", filename="w.zip"))
    kb.findings.extend(
        Finding(
            kind=f.kind,
            layer=Layer.NETWORK,
            summary=f.summary,
            detail=f.detail,
            evidence="t",
            source_tool="codesem",
            target_path=MEMBER,
        )
        for f in out
    )
    use = classify_network_use(kb)
    # a CALL handed a doc-shaped URL still fetches it; only held doc links are mentions
    assert sorted(use.fetched) == ["api.work-example.org", "data.work-example.org"]
    assert {"help.engine-example.com", "docs.engine-example.com"} <= set(use.mentioned)


def test_no_match_predicate_in_csharp_queries() -> None:
    """STRUCTURAL PREDICATES ONLY — ``#match?`` (a regex) is banned from every C# .scm query file."""
    scm_files = list((_QUERIES_DIR / "c_sharp").rglob("*.scm"))
    assert scm_files, "no c_sharp .scm query files found"
    offenders = [p for p in scm_files if "#match?" in p.read_text(encoding="utf-8")]
    assert not offenders, f"#match? (regex) found in: {[str(p) for p in offenders]}"


def test_a_constructor_keeps_its_holder() -> None:
    """``NsUri = new Uri("http://…")`` is a held namespace identifier, not a constructor call."""
    src = """
namespace Lib
{
    public class R
    {
        private static readonly Uri JsonNamespaceUri = new Uri("http://ns.lib-example.org/v1");
    }
}
"""
    out = codesem.causal_source(
        f"{MEMBER}::R.cs", src.encode(), source_kind="decompiled", decompiled_from=MEMBER
    )
    seam = next(f for f in out if f.detail.get("seam") == "http://ns.lib-example.org/v1")
    assert seam.detail["behavior_kind"] == "namespace-identifier"
