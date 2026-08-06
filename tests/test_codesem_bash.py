"""Tests for the BASH/shell code-semantics analyzers (``codesem/lang/bash.py``) — the QUERY-FIRST
replacement for the shell half of the old ``static/tools/script_behavior.py`` regex scan.

The full bash behaviour set is produced by THREE cooperating passes the façade runs together:
  * ``analyzers.fetch_bash`` (CORE, already registered) — the network FETCH mechanism (curl/wget/…);
  * the generic seam-first ``causal`` pass — the URL ENDPOINT (a literal ``http://…`` → network-call);
  * ``lang/bash.py`` (THIS module, auto-discovered + appended) — the exec/process/input/file GAPS +
    the raw-socket network gap (/dev/tcp, nc) that neither of the other two covers.

Parity is measured BAKED-GOLDEN style (as for Lingo): the OLD scanner ``script_behavior`` is run NOW
over the fixture and its ``behavior_kind`` Counter is the GOLDEN baseline. The combined code-semantics
path (``causal_source`` over a decompiled member = fetch_bash + causal + bash.py) must REPRODUCE that
baseline — i.e. be a superset of it: every category the old scanner found is still found, with no
regression. It is a strict SUPERSET (not exact equality) because ``script_behavior`` is a weak,
Perl/Python-centric general scanner that MISSES bash-specific behaviours the new analyzer closes:
  * the classic shell FORK BOMB ``:(){ :|:& };:`` (the old ``\\bfork\\b`` regex needs a literal "fork");
  * argv/STDIN input (``$1`` / ``$@`` / ``read``) — the old ``@ARGV``/``sys.argv`` patterns miss them;
  * redirect file-io (``> f``) — the old ``fopen(``/``File::`` patterns miss shell redirection;
  * script-invocation shell-outs (``./x.sh`` / ``python foo.py`` / ``source`` / ``.``) — the old exec
    regex only catches ``exec``/backticks, so the new analyzer widens ``shells-out`` coverage.

When the bash grammar is absent (the slim check env installs no grammars) every test SKIPS — the same
degradation contract as the rest of the code-semantics layer.
"""

from __future__ import annotations

import os
import tempfile
from collections import Counter

import pytest

from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.facade import analyze_text, causal_source

pytestmark = pytest.mark.skipif(
    not P.availability("bash")[0],
    reason="tree-sitter bash grammar not installed (regex fallback tier)",
)

MEMBER = "backend.sh"

# ── a realistic net.art shell backend: a literal fetch, helper shell-outs, dynamic exec, a fork bomb,
#    background work, argv/STDIN input, file redirects, and a raw socket. Faithful to the runme.org /
#    net.art corpus (a fetch-and-run launcher + a forkbomb piece). ────────────────────────────────
FIXTURE = """#!/bin/bash
# a net.art shell backend: fetch a list, run helpers, background work
curl "http://data.example.com/list.txt" > /tmp/out.txt

./setup.sh --flag
python fetch_images.py
perl scrape.pl arg1
source ./lib.sh
. ./other.sh
eval "$cmd"
exec /usr/bin/foo
result=$(date +%s)
back=`whoami`

# classic shell fork bomb
:(){ :|:& };:

sleep 10 &

name="$1"
allargs="$@"
read -r answer

cat config.ini
echo "log" >> output.log

cat < /dev/tcp/1.2.3.4/80
nc -l 4444
"""

#: The baseline the OLD ``script_behavior`` regex scanner produces on FIXTURE, measured live in
#: :func:`test_golden_baseline_is_stable` and re-used as the reproduction target. The old scanner sees
#: only the literal URL (network-call) + its exec/backtick shell-outs (shells-out); it MISSES the fork
#: bomb, argv/STDIN input, redirect file-io, and the script-invocation shell-outs — the gaps the new
#: analyzer closes (so the combined mix is a strict superset).
GOLDEN: dict[str, int] = {"network-call": 1, "shells-out": 3}


def _measure_golden() -> Counter:
    """Run the OLD scanner over the fixture NOW and return its ``behavior_kind`` Counter (measured the
    SAME way the combined mix is: over EVERY finding that carries a ``behavior_kind``)."""
    from autopsy.domain.model import IntakeReport, SourceInfo
    from autopsy.static.tools.script_behavior import script_behavior

    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f:
        f.write(FIXTURE)
        path = f.name
    try:
        report = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
        findings = script_behavior(path, report)
    finally:
        os.unlink(path)
    return Counter(f.detail.get("behavior_kind") for f in findings if f.detail.get("behavior_kind"))


def _mix(findings: list) -> Counter:
    """The combined ``behavior_kind`` Counter — measured EXACTLY as the golden was (over every finding
    with a ``behavior_kind``, so causal's ``fetch-mechanism``/``network-call`` endpoint counts too)."""
    return Counter(f.detail.get("behavior_kind") for f in findings if f.detail.get("behavior_kind"))


def _combined() -> list:
    """The REAL post-decompile path ``_causal_phase`` runs: ``causal_source`` over a decompiled member
    executes fetch_bash (core) + causal (endpoint) + bash.py (this module's analyzers)."""
    return causal_source(MEMBER, FIXTURE.encode(), source_kind="decompiled")


def _kinds(findings: list, behavior_kind: str) -> list:
    return [f for f in findings if f.detail.get("behavior_kind") == behavior_kind]


def _refs(findings: list, behavior_kind: str) -> set[str]:
    return {
        str(f.detail.get("ref"))
        for f in findings
        if f.detail.get("behavior_kind") == behavior_kind and f.detail.get("ref")
    }


# ── the baked-golden parity spine ─────────────────────────────────────────────────────────────────
def test_golden_baseline_is_stable() -> None:
    """The old scanner still produces the baked GOLDEN baseline on the fixture (guards against drift)."""
    assert dict(_measure_golden()) == GOLDEN


def test_combined_mix_reproduces_golden() -> None:
    """The combined code-semantics mix REPRODUCES the golden baseline (superset — every category the
    old scanner found is still found, with no regression). Also asserts the two headline captures the
    task calls out: the FORK BOMB and a shells-out SCRIPT REF."""
    golden = _measure_golden()
    combined = _mix(_combined())
    for kind, count in golden.items():
        assert combined[kind] >= count, f"regression on {kind}: {combined[kind]} < {count}"
    # the two headline captures the golden asserts for
    fork = _kinds(_combined(), "process-control")
    assert any("FORK BOMB" in f.summary for f in fork), "fork bomb not detected"
    assert "./setup.sh" in _refs(_combined(), "shells-out"), "shells-out script ref missing"


def test_combined_mix_is_a_strict_superset() -> None:
    """The new analyzer closes gaps the old scanner missed — the combined mix carries MORE categories
    (input + file-io) and MORE shells-out than the golden (documents the improvement, not a regression)."""
    combined = _mix(_combined())
    assert combined["input"] >= 1  # $1 / $@ / read — the old scanner misses these in bash
    assert combined["file-io"] >= 1  # `> f` redirect — the old scanner misses shell redirection
    assert combined["shells-out"] > GOLDEN["shells-out"]  # ./x.sh + interp + source widen coverage


# ── shells-out (the core of shell) ─────────────────────────────────────────────────────────────────
def test_shells_out_covers_scripts_interpreters_dynamic_and_substitution() -> None:
    """A script command, an interpreter+script, source/., eval/exec, and $()/backtick are all
    ``shells-out``; the invoked scripts ride in ``ref`` (so the linker welds them)."""
    out = _combined()
    summaries = " || ".join(f.summary for f in _kinds(out, "shells-out"))
    refs = _refs(out, "shells-out")
    assert {"./setup.sh", "fetch_images.py", "scrape.pl", "./lib.sh", "./other.sh"} <= refs
    assert "eval" in summaries and "exec" in summaries  # dynamic-exec sinks
    assert "command substitution" in summaries  # $(date) / `whoami`


def test_shells_out_excludes_the_fetch_tool() -> None:
    """``curl`` is the fetch mechanism (fetch_bash's), NOT a shells-out — the new analyzer must not
    reclassify it (no overlap with the core analyzer)."""
    out = _combined()
    assert not any("curl" in str(f.detail.get("ref", "")) for f in _kinds(out, "shells-out"))
    assert not any(f.detail.get("mechanism") == "curl" for f in _kinds(out, "shells-out"))


# ── process-control ────────────────────────────────────────────────────────────────────────────────
def test_fork_bomb_is_high_severity_and_distinct_from_background() -> None:
    """The classic ``:(){ :|:& };:`` is flagged as a FORK BOMB (its own summary), and a plain
    ``sleep 10 &`` is a separate, lower-severity background job — the two do not collapse."""
    pc = _kinds(_combined(), "process-control")
    fork = [f for f in pc if f.detail.get("mechanism") == "fork-bomb"]
    bg = [f for f in pc if f.detail.get("mechanism") == "background-job"]
    assert fork and "FORK BOMB" in fork[0].summary
    assert fork[0].confidence.name == "HIGH"
    assert bg and "sleep 10" in bg[0].summary
    assert bg[0].confidence.name != "HIGH"  # a background job is not the bomb


# ── input + file-io ──────────────────────────────────────────────────────────────────────────────
def test_input_argv_and_stdin() -> None:
    inp = " || ".join(f.summary for f in _kinds(_combined(), "input"))
    assert "command-line arguments" in inp  # $1 / $@
    assert "STDIN" in inp  # read


def test_file_io_redirects_but_not_devtcp() -> None:
    """``> f`` redirects are file-io; a ``/dev/tcp/`` redirect target is a raw socket, NOT file-io."""
    fio = _kinds(_combined(), "file-io")
    targets = " || ".join(f.summary for f in fio)
    assert "/tmp/out.txt" in targets and "output.log" in targets
    assert "/dev/tcp" not in targets  # the raw-socket redirect is network, not file-io


# ── network — the raw-socket gap, no double vs fetch_bash / causal ─────────────────────────────────
def test_raw_socket_gap_is_covered() -> None:
    """``/dev/tcp/host/port`` and ``nc`` are the raw-socket gap fetch_bash does NOT cover — the new
    analyzer emits a network-call for them (with the /dev/tcp host resolved)."""
    net = _kinds(_combined(), "network-call")
    mechs = {str(f.detail.get("mechanism")) for f in net}
    assert any("/dev/tcp" in m for m in mechs)
    assert any("nc" in m for m in mechs)
    assert any(f.detail.get("host") == "1.2.3.4" for f in net)  # /dev/tcp/1.2.3.4/80 host resolved


def test_no_double_network_for_the_fetch_url() -> None:
    """The literal ``curl "http://data.example.com/…"`` reach is owned by fetch_bash (fetch-mechanism)
    + causal (endpoint); the bash analyzer must NOT re-emit a network-call for it (no double finding).
    The host appears as a fetch-mechanism, and no ``behavior``-kind network-call carries that host."""
    out = _combined()
    assert any(
        f.kind == "fetch-mechanism" and f.detail.get("host") == "data.example.com" for f in out
    )
    # the bash analyzer's network-calls are raw sockets only — none carries the fetch URL's host
    assert not any(
        f.kind == "behavior"
        and f.detail.get("behavior_kind") == "network-call"
        and f.detail.get("host") == "data.example.com"
        for f in out
    )


# ── façade parity + degradation ───────────────────────────────────────────────────────────────────
def test_analyzer_owned_categories_match_across_facades() -> None:
    """The categories THIS module owns (shells-out / process-control / input / file-io + the raw-socket
    network gap) are identical whether reached via ``analyze_text`` (analyzers only, no causal) or the
    unified ``causal_source`` path. Only the causal-owned URL endpoint differs (it needs the causal
    pass), so it is excluded from this comparison."""
    owned = {"shells-out", "process-control", "input", "file-io"}
    at = Counter(k for k in _mix(analyze_text(FIXTURE, "bash", MEMBER)) if k in owned)
    cs = Counter(k for k in _mix(_combined()) if k in owned)
    at2 = {k: _mix(analyze_text(FIXTURE, "bash", MEMBER))[k] for k in owned}
    cs2 = {k: _mix(_combined())[k] for k in owned}
    assert at2 == cs2
    assert at == cs


def test_fetch_mechanism_http_method() -> None:
    """Beyond-parity enrichment (#14): ``fetch_bash`` reads the fetch tool's HTTP verb off its flags
    (``curl -X POST`` / ``wget --method=PUT``), defaulting to GET when none is named."""
    src = (
        "curl -X POST http://a.example/x\n"
        "curl http://b.example/y\n"
        "wget --method=PUT http://c.example/z\n"
    )
    fm = {
        f.detail.get("host"): f.detail
        for f in analyze_text(src, "bash", MEMBER)
        if f.kind == "fetch-mechanism"
    }
    assert fm["a.example"]["method"] == "POST"
    assert fm["b.example"]["method"] == "GET"
    assert fm["c.example"]["method"] == "PUT"


def test_fetch_mechanism_is_per_method_call() -> None:
    """A GET and a POST to the SAME host each survive — the verb rides the dedup key (per-call)."""
    src = "curl http://d.example/q\ncurl -X POST http://d.example/q\n"
    methods = {
        f.detail.get("method")
        for f in analyze_text(src, "bash", MEMBER)
        if f.kind == "fetch-mechanism" and f.detail.get("host") == "d.example"
    }
    assert methods == {"GET", "POST"}


def test_blank_source_no_findings() -> None:
    """Empty / whitespace source yields nothing (degrades, never raises)."""
    assert analyze_text("", "bash", MEMBER) == []
    assert analyze_text("   \n  \n", "bash", MEMBER) == []
