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
def test_no_match_predicate_in_csharp_queries() -> None:
    """STRUCTURAL PREDICATES ONLY — ``#match?`` (a regex) is banned from every C# .scm query file."""
    scm_files = list((_QUERIES_DIR / "c_sharp").rglob("*.scm"))
    assert scm_files, "no c_sharp .scm query files found"
    offenders = [p for p in scm_files if "#match?" in p.read_text(encoding="utf-8")]
    assert not offenders, f"#match? (regex) found in: {[str(p) for p in offenders]}"
