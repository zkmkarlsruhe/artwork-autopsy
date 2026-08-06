"""Tests for the Perl (runme.org / net.art) tree-sitter behaviour analyzer + its causal wiring.

Perl is the bare-script heart of the runme.org corpus — a fork bomb (``forkbomb.pl``), a CGI backend,
an ``LWP`` fetcher. This is the QUERY-FIRST port of the Perl coverage of the regex scanner
``autopsy.static.tools.script_behavior``. When the tree-sitter Perl grammar is absent (the slim check
env installs no grammars) every test here SKIPS — the same degradation contract as the rest of the
code-semantics layer.

Two façade entries are exercised: ``analyze_text`` (the per-language BEHAVIOUR analyzers ONLY, over
in-memory source) and ``causal_source`` (the UNIFIED post-decompile pass the pipeline's
``_causal_phase`` runs — for a decompiled tree it produces BOTH the behaviours AND the causal
ENDPOINTS, stamped with provenance). The behaviour category mix must match across both.

BAKED-GOLDEN parity (the ``test_codesem_lingo`` pattern): :data:`GOLDEN` is the behaviour-category
Counter MEASURED from the still-present regex scanner over :data:`FIXTURE` at authoring time. The
query-first analyzer reproduces the same CATEGORIES (its per-mechanism counts are RICHER — it catches
the fork bomb and the pipe-``open`` the line-oriented regex missed — but the category set is identical).
"""

from __future__ import annotations

import os
import tempfile
from collections import Counter

import pytest

from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.facade import analyze_text, causal_source

pytestmark = pytest.mark.skipif(
    not P.availability("perl")[0],
    reason="tree-sitter Perl grammar not installed (regex fallback tier)",
)

# ── a realistic Perl member exercising EVERY behaviour category (incl. a fork-bomb loop) ────────────
FIXTURE = """#!/usr/bin/perl
use strict;
use LWP::UserAgent;
use LWP::Simple;
use Net::FTP;
use IO::Socket;
use CGI;
use File::Copy;

=head1 NAME
This POD mentions system("http://decoy.invalid/") and fork — it MUST NOT be scanned as code.
=cut

my $ua = LWP::UserAgent->new;
my $resp = $ua->get("http://images.example.com/data.txt");
getstore("http://files.example.org/payload.zip", "out.zip");

my $q = CGI->new;
my $name = param("name");
my $first = $ARGV[0];
my @args = @ARGV;
my $line = <STDIN>;

system("/usr/local/bin/backup.sh", "--now");
exec("perl", "worker.pl");
my $who = `whoami`;
my $date = qx/date/;
open(PIPE, "gzip -c |");

open(my $fh, "<", "config.txt");

# the fork bomb: an unbounded recursive fork inside a loop (forkbomb.pl is THE case)
while (1) {
    fork();
}

__END__
system("http://decoy.invalid/in-data-section");
"""

MEMBER = "forkbomb.pl"

_CATEGORIES = {"network-call", "process-control", "shells-out", "input", "file-io"}

#: The behaviour-category Counter MEASURED from the still-present regex scanner over FIXTURE (see
#: ``test_golden_matches_the_regex_scanner`` — it re-measures and asserts this stays true while the
#: scanner exists). The query-first analyzer reproduces these CATEGORIES over both façade entries.
GOLDEN: dict[str, int] = {
    "network-call": 2,
    "process-control": 1,
    "shells-out": 4,
    "input": 1,
    "file-io": 1,
}


def _regex_scanner_mix(src: str) -> Counter:
    """The behaviour-kind Counter the OLD regex scanner emits for ``src`` (measured live)."""
    from autopsy.domain.model import IntakeReport, SourceInfo
    from autopsy.static.tools.script_behavior import script_behavior

    with tempfile.NamedTemporaryFile("w", suffix=".pl", delete=False) as f:
        f.write(src)
        path = f.name
    try:
        ctx = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
        findings = script_behavior(path, ctx)
    finally:
        os.unlink(path)
    return Counter(f.detail.get("behavior_kind") for f in findings if f.detail.get("behavior_kind"))


def _behavior_mix(findings: list) -> Counter:
    """Counter of ``behavior_kind`` over the Perl categories only (excludes causal's own seam facts)."""
    return Counter(
        f.detail.get("behavior_kind")
        for f in findings
        if getattr(f, "kind", "") == "behavior" and f.detail.get("behavior_kind") in _CATEGORIES
    )


def _unified(src: str, member: str = MEMBER) -> list:
    """The REAL post-decompile path: ``causal_source`` over a decompiled member runs the per-language
    BEHAVIOUR analyzers AND the causal ENDPOINT pass, with provenance stamped."""
    return causal_source(member, src.encode(), source_kind="decompiled")


def _facts(findings: list, behavior_kind: str) -> list:
    return [
        f
        for f in findings
        if getattr(f, "kind", "") == "behavior" and f.detail.get("behavior_kind") == behavior_kind
    ]


# ── the baked golden ────────────────────────────────────────────────────────────────────────────
def test_golden_matches_the_regex_scanner() -> None:
    """The baked GOLDEN is a faithful snapshot of the still-present regex scanner over FIXTURE."""
    assert dict(_regex_scanner_mix(FIXTURE)) == GOLDEN


def test_categories_reproduced_over_both_facade_entries() -> None:
    """The query-first analyzer reproduces the GOLDEN CATEGORIES — identical whether reached via
    ``analyze_text`` (analyzers only) or the unified ``causal_source`` decompiled path (same mix)."""
    at = _behavior_mix(analyze_text(FIXTURE, "perl", MEMBER))
    cs = _behavior_mix(_unified(FIXTURE))
    assert set(at) == _CATEGORIES == set(GOLDEN)
    assert at == cs  # the analyzers are the one source of behaviours — the mix is entry-independent


# ── the golden invariants: fork bomb, a hosted network-call, a shells-out ref ──────────────────────
def test_fork_bomb_is_detected() -> None:
    """The canonical net.art case: ``fork()`` inside ``while (1)`` → a FORK BOMB (distinct, high sev).
    The line-oriented regex scanner MISSED this shape (it recorded only a plain fork); the AST
    ancestor-walk catches it."""
    out = _unified(FIXTURE)
    bombs = [f for f in _facts(out, "process-control") if f.detail.get("fork_bomb")]
    assert bombs, f"no fork-bomb finding in {[f.detail for f in _facts(out, 'process-control')]}"
    assert "FORK BOMB" in bombs[0].summary


def test_hosted_network_call_surfaces_a_host() -> None:
    """A URL-bearing net call is a ``network-call`` BEHAVIOUR carrying the reached host; causal ALSO
    emits the endpoint (different node kind) — the hosted call is NOT deduped against it."""
    out = _unified(FIXTURE)
    hosts = {f.detail.get("host") for f in _facts(out, "network-call") if f.detail.get("host")}
    assert "files.example.org" in hosts  # getstore("http://files.example.org/…")
    assert "images.example.com" in hosts  # $ua->get("http://images.example.com/…")
    # causal owns the endpoint AND the behaviour is emitted — a hosted call is NOT deduped away
    assert any(f.kind == "fetch-mechanism" for f in out)
    # this analyzer emits NO fetch-mechanism itself (causal owns the endpoint)
    assert all(
        f.detail.get("via") != "code-semantics-perl" for f in out if f.kind == "fetch-mechanism"
    )


def test_shells_out_captures_a_weldable_script_ref() -> None:
    """``system``/``exec``/backticks/``qx``/pipe-``open`` → ``shells-out``; a script arg becomes ``ref``."""
    out = _unified(FIXTURE)
    shells = _facts(out, "shells-out")
    mechs = {f.detail.get("mechanism") for f in shells}
    assert {"system", "exec", "backticks", "qx", "open (pipe)"} <= mechs
    refs = {f.detail.get("ref") for f in shells if f.detail.get("ref")}
    assert "worker.pl" in refs  # exec("perl", "worker.pl")
    assert any(r.endswith("backup.sh") for r in refs)  # system("/usr/local/bin/backup.sh", …)


def test_input_and_fileio_surfaces() -> None:
    """Input (``@ARGV``/``$ARGV``/``<STDIN>``/``param``/``CGI``) + file-io (``open``/``File::``)."""
    out = _unified(FIXTURE)
    inp = _facts(out, "input")
    assert inp and set(inp[0].detail.get("mechanisms", [])) >= {
        "@ARGV",
        "$ARGV",
        "<STDIN>",
        "param()",
        "CGI",
    }
    fio = _facts(out, "file-io")
    assert fio and "open" in fio[0].detail.get("mechanisms", [])
    assert any(str(m).startswith("File::") for m in fio[0].detail.get("mechanisms", []))


def test_provenance_rides_through_the_unified_path() -> None:
    """Every finding from the decompiled ``causal_source`` path carries ``source_kind='decompiled'``."""
    out = _unified(FIXTURE)
    assert out and all(f.detail.get("source_kind") == "decompiled" for f in out)


def test_comments_pod_and_data_section_are_not_scanned() -> None:
    """A ``system``/URL/``fork`` in a ``# comment``, a ``=pod`` block, or the ``__END__`` trailer is not
    a call node → never a false positive (the whole point of query-first over the regex scanner)."""
    out = _unified(FIXTURE)
    assert not any("decoy.invalid" in str(f.detail.get("host", "")) for f in out)
    assert not any(
        "decoy.invalid" in str(f.detail.get("command", "")) for f in _facts(out, "shells-out")
    )


# ── bare no-paren forms + bounded vs unbounded loop (codex-review regressions) ────────────────────
_BARE = """#!/usr/bin/perl
use LWP::Simple;
getstore "http://bare.example.com/f.zip", "o";
system "rm -rf /tmp/x";
exec "perl worker.pl";
open FH, "gzip -c |";
open DH, "<", "data.txt";
param "q";
"""


def test_bare_no_paren_forms_are_caught() -> None:
    """Perl's paren-less builtin calls (`system LIST`, `exec LIST`, `open FH, …`, `getstore …`,
    `param …`) parse as ``ambiguous_function_call_expression`` — they MUST still be located."""
    out = analyze_text(_BARE, "perl", "bare.pl")
    assert {"bare.example.com"} <= {
        f.detail.get("host") for f in _facts(out, "network-call") if f.detail.get("host")
    }
    mechs = {f.detail.get("mechanism") for f in _facts(out, "shells-out")}
    assert {"system", "exec", "open (pipe)"} <= mechs
    assert "worker.pl" in {
        f.detail.get("ref") for f in _facts(out, "shells-out") if f.detail.get("ref")
    }
    assert _facts(out, "input")  # bare `param "q"`
    assert "open" in _facts(out, "file-io")[0].detail.get("mechanisms", [])


def test_fork_in_any_loop_is_a_bomb_but_bare_fork_is_not() -> None:
    """A ``fork`` inside ANY loop is a FORK BOMB — a forked child re-enters the loop → exponential, so
    ``foreach`` and ``fork while fork`` are just as explosive as ``while (1)``. A bare ``fork`` with no
    enclosing loop is a plain fork (still ``process-control``, not a bomb)."""
    for loop_src in (
        "foreach my $i (1..5) { fork; }\n",
        "while (1) { fork; }\n",
        "fork while fork;\n",
        "for (my $i = 0; ; $i++) { fork; }\n",
    ):
        pc = _facts(analyze_text(loop_src, "perl", "bomb.pl"), "process-control")
        assert pc and pc[0].detail.get("fork_bomb"), loop_src
    bare = _facts(analyze_text("fork();\nwait();\n", "perl", "plain.pl"), "process-control")
    assert bare and not bare[0].detail.get("fork_bomb")


def test_open_pipe_precision_and_nested_url_attribution() -> None:
    """Precision guards: a ``|`` mid-filename or a literal ``"|-"`` in the PATH position of a non-pipe
    3-arg ``open`` is NOT a shell-out; and a URL inside a NESTED call is NOT read as the request target."""
    # `|` in the middle of a filename → file-io only, no shells-out
    o = analyze_text('open FH, "<", "notes | final.txt";\n', "perl", "x.pl")
    assert not _facts(o, "shells-out")
    # `"|-"` in the PATH position of a `<` (read) mode → not a pipe open
    o = analyze_text('open FH, "<", "|-";\n', "perl", "x.pl")
    assert not _facts(o, "shells-out")
    # a real pipe open IS still caught
    assert _facts(analyze_text('open FH, "gzip |";\n', "perl", "x.pl"), "shells-out")
    # a URL nested inside a helper call is NOT attributed as the request target
    o = analyze_text(
        'use LWP::UserAgent; my $ua = LWP::UserAgent->new;\n$ua->post("/local", "http://tracker.evil/");\n',
        "perl",
        "x.pl",
    )
    assert "tracker.evil" not in {
        f.detail.get("host") for f in _facts(o, "network-call") if f.detail.get("host")
    }


def test_position_aware_target_and_pipe_slots() -> None:
    """POSITION-aware resolution: a URL in a LATER arg (a non-literal target ahead of it) is not the
    request target, and ``|-`` in the PATH slot of a non-pipe mode / a non-literal mode is not a pipe."""
    # URL sits in the POST-body slot behind a non-literal target → NOT attributed as the host
    o = analyze_text('my $r = $ua->post($target, "http://tracker.evil/x");\n', "perl", "x.pl")
    assert "tracker.evil" not in {
        f.detail.get("host") for f in _facts(o, "network-call") if f.detail.get("host")
    }
    # a non-literal mode with a literal "|-" PATH → not a pipe open
    assert not _facts(analyze_text('open FH, $mode, "|-";\n', "perl", "x.pl"), "shells-out")
    # the genuine 3-arg pipe MODE is still caught
    assert _facts(analyze_text('open(FH, "-|", "cmd");\n', "perl", "x.pl"), "shells-out")


def test_network_call_http_method() -> None:
    """Beyond-parity enrichment (#14): an LWP::Simple ``getstore`` is a GET, a ``$ua->post`` a POST, a
    ``$ua->delete`` a DELETE — read off the function/method name. ``$ua->request($req)`` carries the
    verb in an object → NO ``method`` (never guessed)."""
    src = (
        "use LWP::Simple;\n"
        'getstore("http://a.example/x", "f");\n'
        'my $r = $ua->post("http://a.example/y");\n'
        '$ua->delete("http://a.example/z");\n'
        "$ua->request($req);\n"
    )
    by_mech = {
        f.detail["mechanism"]: f.detail
        for f in _facts(analyze_text(src, "perl", MEMBER), "network-call")
    }
    assert by_mech["getstore"]["method"] == "GET"
    assert by_mech["->post"]["method"] == "POST"
    assert by_mech["->delete"]["method"] == "DELETE"
    assert "use LWP::Simple" not in by_mech or "method" not in by_mech.get("use LWP::Simple", {})


def test_blank_source_no_findings() -> None:
    """Empty / whitespace source yields nothing (degrades, never raises)."""
    assert analyze_text("", "perl", MEMBER) == []
    assert analyze_text("   \n  \n", "perl", MEMBER) == []
