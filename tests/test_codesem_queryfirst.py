"""Parity gate for the QUERY-FIRST codesem substrate (feat/invocation-causality).

The PHP/bash analyzers were converted from hand-written tree-walkers (manual ``.children`` /
``node.type``) to tree-sitter ``.scm`` queries run through :mod:`autopsy.readers.codesem.queryrun`
(structural predicates only — ``#any-of?`` / ``#eq?``; ``#match?`` regex is BANNED). This test pins
that the new path emits the SAME Findings as before:

* :func:`test_*_findings` — golden expected Findings per analyzer (kind + the load-bearing detail
  keys the task enumerates: role/param/routes, sink/argv_script/command, host/ships/constructed/rfi,
  max_version/removed_features, behavior_kind, mechanism/tool/host). These are the real gate and are
  self-contained.
* :func:`test_old_vs_new_codefacts_identical` — a LITERAL old-vs-new diff: it reconstructs the
  pre-conversion (git HEAD) hand-walking analyzers and asserts they produce byte-identical CodeFacts
  to the query-first analyzers on the same parsed sources. Skipped if the HEAD source is unavailable.
* :func:`test_no_match_predicate_in_queries` — grep-confirms ZERO ``#match?`` in the ``.scm`` files.
"""

from __future__ import annotations

import subprocess
from dataclasses import astuple
from pathlib import Path

import pytest

from autopsy.readers.codesem import analyze_source
from autopsy.readers.codesem import parse as P

# ── fixtures: one per analyzer, covering every detail key in the parity contract ──────────────────
DISPATCH_PHP = b"""<?php
$m = $_GET['m'];
switch ($m) {
  case 'news': include('news.php'); break;
  case 'gallery': require_once('gallery.php'); break;
  case 'about': include('about.php'); break;
}
"""
SINK_PHP = b"""<?php
$cmd = './getnews.sh';
shell_exec($cmd);
system('ls -la');
"""
RFI_PHP = (
    b"<?php\ninclude('http://feeds.example.org/x.php?ip=' . $_SERVER['REMOTE_ADDR']"
    b" . '&ua=' . $_SERVER['HTTP_USER_AGENT']);\n"
)
DEAD_PHP = b"""<?php
ereg('a', $x);
split(',', $y);
mysql_query('select 1');
mysql_connect('h');
"""
BEHAVIOR_PHP = b"""<?php
session_start();
function apply_filter($node){ $f = file_get_contents('filters/x.txt'); return $f; }
"""
FETCH_BASH = b"""#!/bin/bash
URL=http://news.example.net/latest
lynx -dump $URL > out.html
curl http://api.example.com/v1
"""

_ALL_FIXTURES: list[tuple[str, bytes]] = [
    ("index.php", DISPATCH_PHP),
    ("backend.php", SINK_PHP),
    ("rfi.php", RFI_PHP),
    ("dead.php", DEAD_PHP),
    ("behav.php", BEHAVIOR_PHP),
    ("fetch.sh", FETCH_BASH),
]

_QUERIES_DIR = Path(__file__).resolve().parents[1] / "src/autopsy/readers/codesem/queries"


def _grammars_present() -> bool:
    return all(P.availability(lang)[0] for lang in ("php", "bash"))


pytestmark = pytest.mark.skipif(
    not _grammars_present(), reason="tree-sitter php/bash grammars not installed"
)


def _by_kind(findings: list, kind: str) -> list:
    return [f for f in findings if f.kind == kind]


# ── golden expected Findings per analyzer (the real parity gate) ─────────────────────────────────
def test_dispatch_php_findings() -> None:
    """dispatch_php: front-controller role/param/routes + the companion file-reference edge."""
    out = analyze_source("index.php", DISPATCH_PHP)
    cf = _by_kind(out, "control-flow")
    assert len(cf) == 1
    d = cf[0].detail
    assert d["role"] == "front-controller"
    assert d["param"] == "m"
    assert d["tainted_by_request"] is True
    assert d["route_count"] == 3
    assert d["routes"] == {"news": "news.php", "gallery": "gallery.php", "about": "about.php"}
    ref = _by_kind(out, "file-reference")
    assert len(ref) == 1
    assert ref[0].detail["references"] == ["news.php", "gallery.php", "about.php"]


def test_sinks_php_findings() -> None:
    """sinks_php: sink/command/argv_script/resolved_from_variable — including a $var-resolved cmd."""
    out = analyze_source("backend.php", SINK_PHP)
    sinks = {f.detail["sink"]: f.detail for f in _by_kind(out, "exec-sink")}
    assert set(sinks) == {"shell_exec", "system"}
    assert sinks["shell_exec"]["command"] == "./getnews.sh"
    assert sinks["shell_exec"]["argv_script"] == "./getnews.sh"
    assert sinks["shell_exec"]["resolved_from_variable"] is True
    assert sinks["system"]["command"] == "ls -la"
    assert sinks["system"]["argv_script"] == ""
    assert sinks["system"]["resolved_from_variable"] is False


def test_includes_php_findings() -> None:
    """includes_php: RFI host/constructed/rfi/ships + the telemetry behavior twin."""
    out = analyze_source("rfi.php", RFI_PHP)
    ri = _by_kind(out, "remote-include")
    assert len(ri) == 1
    d = ri[0].detail
    assert d["host"] == "feeds.example.org"
    assert d["rfi"] is True
    assert d["constructed"] is True
    assert d["ships"] == ["remote_addr", "http_user_agent"]
    tele = [f for f in _by_kind(out, "behavior") if f.detail.get("behavior_kind") == "telemetry"]
    assert len(tele) == 1
    assert tele[0].detail["host"] == "feeds.example.org"
    assert tele[0].detail["mechanism"] == "remote-file-include"


def test_deadness_php_findings() -> None:
    """deadness_php: version ceiling + removed_features — mysql_* caught by the Python prefix rule."""
    out = analyze_source("dead.php", DEAD_PHP)
    rc = _by_kind(out, "runtime-constraint")
    assert len(rc) == 1
    d = rc[0].detail
    assert d["interpreter"] == "php"
    assert d["max_version"] == "5.6"
    assert d["removed_in"] == "7.0"
    assert d["removed_features"] == {"ereg": 1, "split": 1, "mysql_query": 1, "mysql_connect": 1}


def test_behavior_php_findings() -> None:
    """behavior_php: curation (filter fn reads sidecar) + the light session/auth gate."""
    out = analyze_source("behav.php", BEHAVIOR_PHP)
    kinds = {f.detail.get("behavior_kind") for f in _by_kind(out, "behavior")}
    assert "curation" in kinds
    assert "auth" in kinds
    cur = [f for f in _by_kind(out, "behavior") if f.detail.get("behavior_kind") == "curation"]
    assert cur[0].detail["function"] == "apply_filter"
    assert cur[0].detail["reads_sidecar"] is True


def test_fetch_bash_findings() -> None:
    """fetch_bash: mechanism/tool/host — incl. a $URL var resolved to its assigned value."""
    out = analyze_source("fetch.sh", FETCH_BASH)
    fm = {f.detail["tool"]: f.detail for f in _by_kind(out, "fetch-mechanism")}
    assert set(fm) == {"lynx", "curl"}
    assert fm["lynx"]["host"] == "news.example.net"  # resolved from URL=... assignment
    assert fm["lynx"]["mechanism"] == "lynx screen-scrape"
    assert fm["curl"]["host"] == "api.example.com"


# ── literal old-vs-new parity: the pre-conversion hand-walking analyzers vs the query-first ones ──
def _load_head_analyzers():
    """Reconstruct the git-HEAD (pre-conversion) analyzers module, or None if HEAD source absent.

    HEAD's analyzers.py hand-walked the tree (P.descendants) and imported only ``parse`` + ``facts``
    (never ``queryrun``), so exec'ing its source in a fresh namespace yields a standalone module."""
    repo = Path(__file__).resolve().parents[1]
    try:
        src = subprocess.run(
            ["git", "-C", str(repo), "show", "HEAD:src/autopsy/readers/codesem/analyzers.py"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception:
        return None
    if src.returncode != 0 or not src.stdout.strip():
        return None
    if "Q.captures" in src.stdout or "queryrun" in src.stdout:
        return None  # HEAD already carries the conversion → nothing to diff against
    ns: dict = {}
    try:
        exec(compile(src.stdout, "<head-analyzers>", "exec"), ns)  # test-only parity harness
    except Exception:
        return None
    return ns


def _codefact_tuples(analyzers: list, parsed, member: str) -> list:
    facts = []
    for fn in analyzers:
        facts.extend(fn(parsed, member))
    return sorted(astuple(f) for f in facts)


def test_old_vs_new_codefacts_identical() -> None:
    """Byte-identical CodeFacts old (hand-walk) vs new (query-first) for every PHP/bash analyzer."""
    head = _load_head_analyzers()
    if head is None:
        pytest.skip(
            "git HEAD analyzers.py unavailable or already converted — golden tests cover parity"
        )
    from autopsy.readers.codesem.analyzers import ANALYZERS as NEW

    old_reg = head["ANALYZERS"]
    for member, data in _ALL_FIXTURES:
        lang = P.lang_for_path(member)
        assert lang is not None
        parsed = P.parse(data, lang)
        assert parsed is not None
        old = _codefact_tuples(old_reg[lang], parsed, member)
        new = _codefact_tuples(NEW[lang], parsed, member)
        assert old == new, f"CodeFact parity broke for {member}"


# ── doctrine guard: no regex predicate anywhere in the query files ───────────────────────────────
def test_no_match_predicate_in_queries() -> None:
    """STRUCTURAL PREDICATES ONLY — ``#match?`` (a regex) is banned from every .scm query file."""
    scm_files = list(_QUERIES_DIR.rglob("*.scm"))
    assert scm_files, "no .scm query files found"
    offenders = [p for p in scm_files if "#match?" in p.read_text(encoding="utf-8")]
    assert not offenders, f"#match? (regex) found in: {[str(p) for p in offenders]}"
