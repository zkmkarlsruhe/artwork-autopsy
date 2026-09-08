"""Unit tests for the ``script_behavior`` static tool."""

from __future__ import annotations

from autopsy.domain.model import IntakeReport
from autopsy.static.tools.script_behavior import script_behavior


def _run(tmp_path, name, source, empty_kb: IntakeReport):
    p = tmp_path / name
    p.write_text(source)
    return script_behavior(str(p), empty_kb)


def _kinds(findings):
    return {f.detail.get("behavior_kind") for f in findings if f.kind == "behavior"}


def test_fork_bomb(tmp_path, empty_kb):
    fs = _run(
        tmp_path,
        "forkbomb.pl",
        "#!/usr/bin/perl\nwhile (not fork) { fork while fork; }\n",
        empty_kb,
    )
    proc = [f for f in fs if f.detail.get("behavior_kind") == "process-control"]
    assert proc and "FORK BOMB" in proc[0].summary


def test_plain_fork_is_not_a_bomb(tmp_path, empty_kb):
    fs = _run(tmp_path, "s.pl", "my $pid = fork();\nprint 'hi';\n", empty_kb)
    proc = [f for f in fs if f.detail.get("behavior_kind") == "process-control"]
    assert proc and "FORK BOMB" not in proc[0].summary


def test_network_url_emits_fetch_host(tmp_path, empty_kb):
    fs = _run(tmp_path, "s.pl", 'use LWP::Simple;\nget("http://slab.org/feed");\n', empty_kb)
    hosts = {f.detail.get("host") for f in fs if f.kind == "fetch-mechanism"}
    assert "slab.org" in hosts
    assert "network-call" in _kinds(fs)


def test_exec_sink_names_the_invoked_script(tmp_path, empty_kb):
    fs = _run(tmp_path, "s.sh", '#!/bin/sh\nsystem "./getnews.sh"\n', empty_kb)
    ex = [f for f in fs if f.kind == "exec-sink"]
    assert ex and (
        ex[0].detail.get("ref") == "./getnews.sh" or "getnews.sh" in ex[0].detail.get("command", "")
    )


def test_input_from_argv(tmp_path, empty_kb):
    fs = _run(tmp_path, "s.pl", "my $x = $ARGV[0];\n", empty_kb)
    assert "input" in _kinds(fs)


def test_pod_and_comments_are_not_scanned(tmp_path, empty_kb):
    src = (
        "#!/usr/bin/perl\n"
        "print 'hi';  # calls system() over at http://example.com/danger\n"
        "=head1 WARNING\n"
        "This can damage your system; see http://www.cpan.org/x for details.\n"
        "=cut\n"
    )
    fs = _run(tmp_path, "s.pl", src, empty_kb)
    assert not any(f.kind == "exec-sink" for f in fs)
    assert not any(f.kind == "fetch-mechanism" for f in fs)
